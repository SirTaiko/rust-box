"""One subscription, then 72 UDP replies spanning the 60-second inactivity window."""
import argparse
import asyncio
import contextlib
import pathlib
import socket
import ssl
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from vless_vision_interop import echo, free_port, run_core, socks


class Origin(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport
        self.clients = set()

    def datagram_received(self, name, addr):
        assert name not in self.clients, "client sent another subscription"
        self.clients.add(name)
        loop = asyncio.get_running_loop()
        for seq in range(72):
            loop.call_later(seq, self.transport.sendto, name + bytes([seq]), addr)


async def subscriber(proxy, origin, name):
    _, control, relay = await socks(proxy, 3, 0)
    header = bytes([0, 0, 0, 1]) + socket.inet_aton("127.0.0.1") + struct.pack("!H", origin)
    try:
        with socket.socket(type=socket.SOCK_DGRAM) as udp:
            udp.setblocking(False)
            loop = asyncio.get_running_loop()
            await loop.sock_sendto(udp, header + name, relay)
            for seq in range(72):
                packet, _ = await asyncio.wait_for(loop.sock_recvfrom(udp, 512), 6)
                assert packet == header + name + bytes([seq]), (name, seq)
            print(name.decode(), "72/72 received after a single request", flush=True)
    finally:
        control.close()


async def test(native, reference):
    with tempfile.TemporaryDirectory() as work:
        work = pathlib.Path(work)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-keyout", work/"key", "-out", work/"cert"],
                       check=True, capture_output=True)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(work/"cert", work/"key")
        tls.set_alpn_protocols(["h2", "http/1.1"])
        private, public = [line.split()[-1] for line in
                           subprocess.check_output([reference, "generate", "reality-keypair"], text=True).splitlines()]
        user = "b2237aff-d9ec-4ec1-9af0-111111111111"
        async with contextlib.AsyncExitStack() as st:
            cover = await st.enter_async_context(await asyncio.start_server(echo, "127.0.0.1", 0, ssl=tls))
            udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(Origin, local_addr=("127.0.0.1", 0))
            st.callback(udp.close)
            cases = []
            for server, client, role in [(reference, native, "native-client"), (native, reference, "native-server"),
                                         (reference, reference, "reference-control")]:
                for vision in (False, True):
                    port, local = free_port(), free_port()
                    while local == port:
                        local = free_port()
                    inbound = {"type":"vless", "listen":"127.0.0.1", "listen_port":port, "users":[{"uuid":user}]}
                    outbound = {"type":"vless", "server":"127.0.0.1", "server_port":port, "uuid":user, "packet_encoding":""}
                    if vision:
                        inbound["users"][0]["flow"] = "xtls-rprx-vision"
                        inbound["tls"] = {"enabled":True, "server_name":"localhost", "reality":{
                            "enabled":True, "private_key":private, "short_id":["ab"],
                            "handshake":{"server":"127.0.0.1", "server_port":cover.sockets[0].getsockname()[1]}}}
                        outbound.update(flow="xtls-rprx-vision", packet_encoding="xudp", tls={
                            "enabled":True, "server_name":"localhost", "reality":{"enabled":True,"public_key":public,"short_id":"ab"},
                            "utls":{"enabled":True,"fingerprint":"firefox"}})
                    await st.enter_async_context(run_core(server, {"inbounds":[inbound],"outbounds":[{"type":"direct"}]}, work, port))
                    await st.enter_async_context(run_core(client, {"inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":local}],
                                                                    "outbounds":[outbound]}, work, local))
                    cases.append((local, f"{role}-{'xudp' if vision else 'legacy'}".encode()))
            async with asyncio.TaskGroup() as group:
                for local, name in cases:
                    group.create_task(subscriber(local, udp.get_extra_info("sockname")[1], name))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("native", type=pathlib.Path)
    p.add_argument("sing_box", type=pathlib.Path)
    a = p.parse_args()
    asyncio.run(test(a.native.resolve(), a.sing_box.resolve()))
