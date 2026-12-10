"""Loopback REALITY/Vision client interoperability. Requires openssl, Python 3.11+."""
import argparse
import asyncio
import contextlib
import copy
import json
import pathlib
import socket
import ssl
import struct
import subprocess
import tempfile


def hello_shape(record):
    """Compare the negotiated offer, excluding key material and randomized values."""
    def array(b, width=2):
        return list(int.from_bytes(b[i:i + width], "big") for i in range(0, len(b), width))

    def grease(i):
        return "GREASE" if (i & 0x0f0f) == 0x0a0a and i >> 8 == i & 255 else i

    assert record[0] == 1
    pos = 38  # handshake header, version, random
    sid_len = record[pos]
    pos += 1 + sid_len
    length = int.from_bytes(record[pos:pos + 2], "big")
    ciphers = list(map(grease, array(record[pos + 2: pos + 2 + length])))
    pos += 2 + length
    comp = record[pos]
    pos += 1 + comp
    end = pos + 2 + int.from_bytes(record[pos:pos + 2], "big")
    pos += 2
    exts = []
    fields = {}
    while pos < end:
        kind, length = struct.unpack_from("!HH", record, pos)
        pos += 4
        value = record[pos:pos + length]
        pos += length
        exts.append(grease(kind))
        if kind in (10, 13, 50):
            fields[kind] = list(map(grease, array(value[2:])))
        elif kind in (27, 43):
            fields[kind] = list(map(grease, array(value[1:])))
        elif kind in (11, 45):
            fields[kind] = list(value[1:])
        elif kind == 16:
            fields[kind] = value[2:]
        elif kind == 51:
            groups = []
            j = 2
            while j < len(value):
                group, size = struct.unpack_from("!HH", value, j)
                groups.append((grease(group), size))
                j += 4 + size
            fields[kind] = groups
        elif kind == 65037:
            # ECH GREASE advertises an outer hello with changing nonces, config ID
            # and ciphertext. Validate framing without equating individual draws.
            assert len(value) >= 10 and value[0] == 0
            keylen = int.from_bytes(value[6:8], "big")
            off = 8 + keylen
            plen = int.from_bytes(value[off:off + 2], "big")
            assert keylen == 32 and plen > 0 and off + 2 + plen == len(value)
            fields[kind] = (value[0], keylen)
        elif kind == 21:
            assert not any(value)
        elif grease(kind) == "GREASE":
            assert value in (b"", b"\0")
        else:
            fields[kind] = value
    assert pos == end == len(record)
    return (sid_len, ciphers, exts, fields)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


async def relay(reader, writer):
    while chunk := await reader.read(65536):
        writer.write(chunk)
        await writer.drain()


async def echo(reader, writer):
    try:
        await relay(reader, writer)
    finally:
        writer.close()


class EchoUDP(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, packet, sender):
        self.transport.sendto(packet, sender)


@contextlib.asynccontextmanager
async def run_core(exe, cfg, directory, port):
    path = directory / f"{port}.json"
    path.write_text(json.dumps(cfg))
    process = await asyncio.create_subprocess_exec(
        exe, "run", "-c", path, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    try:
        async with asyncio.timeout(10):
            while True:
                if process.returncode is not None:
                    raise RuntimeError(f"{exe.name} exited during startup ({process.returncode})")
                try:
                    _, writer = await asyncio.open_connection("127.0.0.1", port)
                except OSError:
                    await asyncio.sleep(.025)
                    continue
                writer.close()
                await writer.wait_closed()
                break
        yield
    finally:
        if process.returncode is None:
            process.terminate()
        try:
            await asyncio.wait_for(process.wait(), 3)
        except TimeoutError:
            process.kill()
            await process.wait()


async def socks(local_port, command, port):
    r, w = await asyncio.open_connection("127.0.0.1", local_port)
    try:
        w.write(b"\x05\x01\x00")
        assert await r.readexactly(2) == b"\x05\x00"
        w.write(b"\x05" + bytes([command]) + b"\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", port))
        header = await r.readexactly(4)
        assert header[:3] == b"\x05\x00\x00", header
        addr = socket.inet_ntop(socket.AF_INET if header[3] == 1 else socket.AF_INET6,
                               await r.readexactly(4 if header[3] == 1 else 16))
        relay_port = int.from_bytes(await r.readexactly(2), "big")
        return r, w, (addr, relay_port)
    except BaseException:
        w.close()
        raise


async def denied(local_port, sink):
    reader, writer = await asyncio.open_connection("127.0.0.1", local_port)
    try:
        writer.write(b"\x05\x01\x00")
        assert await reader.readexactly(2) == b"\x05\x00"
        writer.write(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", sink))
        header = await reader.readexactly(4)
        assert header[0] == 5
        if header[1] == 0:
            await reader.readexactly(6 if header[3] == 1 else 18)
            writer.write(b"credentials should be rejected")
            await writer.drain()
            assert not await reader.read(1)
    except (ConnectionResetError, BrokenPipeError, asyncio.IncompleteReadError):
        pass
    finally:
        writer.close()


async def traffic(local_port, clear, encrypted, udp, tls_client):
    for dst, wrapped in ((clear, False), (encrypted, True)):
        r, w, _ = await socks(local_port, 1, dst)
        try:
            if wrapped:
                await w.start_tls(tls_client, server_hostname="localhost")
            data = bytes(range(251)) * 623
            w.write(data)
            await w.drain()
            assert await r.readexactly(len(data)) == data
        finally:
            w.close()
    r, w, bind_addr = await socks(local_port, 3, 0)
    try:
        loop = asyncio.get_running_loop()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            for msg in (b"native-xudp", bytes(range(255)) * 5):
                header = b"\0\0\0\x01\x7f\0\0\x01" + struct.pack("!H", udp)
                await loop.sock_sendto(sock, header + msg, bind_addr)
                response, _ = await loop.sock_recvfrom(sock, 65535)
                assert response == header + msg
    finally:
        w.close()


async def run(native, reference):
    with tempfile.TemporaryDirectory() as work:
        work = pathlib.Path(work)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-keyout", work / "key", "-out", work / "cert"], check=True, capture_output=True)
        server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_tls.load_cert_chain(work / "cert", work / "key")
        server_tls.set_alpn_protocols(["h2", "http/1.1"])
        client_tls = ssl.create_default_context(cafile=str(work / "cert"))
        client_tls.minimum_version = client_tls.maximum_version = ssl.TLSVersion.TLSv1_3
        udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(EchoUDP, local_addr=("127.0.0.1", 0))
        try:
            async with contextlib.AsyncExitStack() as stack:
                connections = set()

                async def stop_connections():
                    pending = list(connections)
                    for task in pending:
                        task.cancel()
                    await asyncio.gather(*pending, return_exceptions=True)

                stack.push_async_callback(stop_connections)

                async def listener(cb, tls=None):
                    def connected(reader, writer):
                        task = asyncio.create_task(cb(reader, writer))
                        connections.add(task)
                        task.add_done_callback(connections.discard)

                    srv = await stack.enter_async_context(await asyncio.start_server(connected, "127.0.0.1", 0, ssl=tls))
                    return srv.sockets[0].getsockname()[1]

                port, cover, clear = free_port(), await listener(echo, server_tls), await listener(echo)
                denied_calls = []
                async def denied_sink(reader, writer):
                    denied_calls.append(True)
                    writer.close()
                sink = await listener(denied_sink)
                async def after_eof(reader, writer):
                    received = await reader.read()
                    writer.write(received[::-1])
                    await writer.drain()
                    writer.close()
                half = await listener(after_eof)
                captures = []
                async def capture(r, w):
                    remote = None
                    try:
                        upstream, remote = await asyncio.open_connection("127.0.0.1", port)
                        header = await r.readexactly(5)
                        record = await r.readexactly(int.from_bytes(header[3:], "big"))
                        captures.append(hello_shape(record))
                        remote.write(header + record)
                        async def forward(source, destination):
                            await relay(source, destination)
                            with contextlib.suppress(OSError):
                                destination.write_eof()

                        async with asyncio.TaskGroup() as group:
                            group.create_task(forward(r, remote))
                            group.create_task(forward(upstream, w))
                    except* (EOFError, ConnectionError):
                        pass
                    finally:
                        w.close()
                        if remote:
                            remote.close()

                tap = await listener(capture)
                keys = subprocess.check_output([reference, "generate", "reality-keypair"], text=True).splitlines()
                private, public = [line.split()[-1] for line in keys]
                user = "11111111-1111-1111-1111-111111111111"
                cfg = {"inbounds": [{"type": "vless", "listen": "127.0.0.1", "listen_port": port,
                        "users": [{"uuid": user, "flow": "xtls-rprx-vision"}], "tls": {"enabled": True,
                        "server_name": "localhost", "reality": {"enabled": True, "private_key": private,
                        "short_id": ["ab"], "handshake": {"server": "127.0.0.1", "server_port": cover}}}}],
                       "outbounds": [{"type": "direct", "tag": "direct"}]}
                server_cfg = cfg
                for server in (reference, native):
                    async with run_core(server, server_cfg, work, port):
                        # Unauthenticated ordinary TLS reaches the configured cover.
                        r, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port, ssl=client_tls, server_hostname="localhost"), 5)
                        w.write(b"cover echo")
                        assert await asyncio.wait_for(r.readexactly(10), 3) == b"cover echo"
                        w.close()
                        for browser in ["chrome", "firefox"]:
                            runs = []
                            for exe in (reference, native):
                                local_port = free_port()
                                cfg = {"inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": local_port}],
                                       "outbounds": [{"type": "vless", "tag": "v", "uuid": user, "flow": "xtls-rprx-vision",
                                       "server": "127.0.0.1", "server_port": tap, "packet_encoding": "xudp",
                                       "tls": {"enabled": True, "server_name": "localhost", "utls": {"enabled": True, "fingerprint": browser},
                                               "reality": {"enabled": True, "public_key": public, "short_id": "ab"}}}],
                                       "route": {"final": "v"}}
                                idx = len(captures)
                                async with run_core(exe, cfg, work, local_port), asyncio.timeout(20):
                                    await traffic(local_port, clear, cover, udp.get_extra_info("sockname")[1], client_tls)
                                    if exe == native:
                                        r, w, _ = await socks(local_port, 1, half)
                                        w.write(b"half-close")
                                        await w.drain()
                                        w.write_eof()
                                        assert await r.readexactly(10) == b"esolc-flah"
                                        w.close()

                                run_captures = captures[idx:]
                                assert len(run_captures) >= 3
                                runs.append(run_captures)
                            ref = runs[0][0]
                            for sid, ciphers, exts, fields in runs[1]:
                                assert (sid, ciphers) == ref[:2], (browser, "cipher suites or session ID length")
                                assert fields == ref[3], (browser, "extension values", fields, ref[3])
                                if browser == "firefox":
                                    assert exts == ref[2], (browser, "extension order", exts, ref[2])
                                else:
                                    assert sorted(map(str, exts)) == sorted(map(str, ref[2])), (browser, "extensions", exts, ref[2])
                            if browser == "chrome":
                                assert len({tuple(c[2]) for c in runs[1]}) > 1, "Chrome extension order is fixed"
                            print(f"{server.name} server, {browser}: ClientHello, TCP echo, TLS 1.3 echo, XUDP echo passed")
                        # Bad authentication must never cause a connection to the nominated destination.
                        client = reference if server == native else native
                        for kind in ("short_id", "uuid"):
                            bad = copy.deepcopy(cfg)
                            outbound = bad["outbounds"][0]
                            if kind == "short_id":
                                outbound["tls"]["reality"][kind] = "ac"
                            else:
                                outbound[kind] = "22222222-2222-2222-2222-222222222222"
                            lp = free_port()
                            bad["inbounds"][0]["listen_port"] = lp
                            async with run_core(client, bad, work, lp), asyncio.timeout(10):
                                await denied(lp, sink)
                            assert not denied_calls
                        print(f"{server.name} server: rejected bad short ID and UUID")
        finally:
            udp.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=pathlib.Path)
    parser.add_argument("sing_box", type=pathlib.Path)
    args = parser.parse_args()
    asyncio.run(run(args.native.resolve(), args.sing_box.resolve()))
