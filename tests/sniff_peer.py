"""Route real TLS and QUIC ClientHello bytes by SNI; all endpoints are on loopback."""
import argparse
import contextlib
from pathlib import Path
import socket
import ssl
import struct
import tempfile

from process_route import core, free_port, inbound, receive


def command(proxy, command_id, dst):
    sock = socket.create_connection(("127.0.0.1", proxy), timeout=5)
    sock.sendall(b"\x05\x01\x00")
    assert receive(sock, 2) == b"\x05\x00"
    sock.sendall(bytes([5, command_id, 0, 1]) + socket.inet_aton(dst[0]) + struct.pack("!H", dst[1]))
    return sock


def tls_check(proxy, host, allowed):
    ctx = ssl.create_default_context()
    outbound = ssl.MemoryBIO()
    conn = ctx.wrap_bio(ssl.MemoryBIO(), outbound, server_hostname=host)
    with contextlib.suppress(ssl.SSLWantReadError):
        conn.do_handshake()
    hello = outbound.read()
    with socket.socket() as echo:
        echo.bind(("127.0.0.1", 0))
        echo.listen(1)
        echo.settimeout(4 if allowed else .35)
        with command(proxy, 1, echo.getsockname()) as sock:
            assert receive(sock, 10)[1] == 0  # Client may now transmit the inspected bytes.
            sock.sendall(hello[:12])
            sock.sendall(hello[12:])
            if allowed:
                peer, _ = echo.accept()
                with peer:
                    assert receive(peer, len(hello)) == hello
                    peer.sendall(b"verified")
                    assert receive(sock, 8) == b"verified"
            else:
                try:
                    unexpected, _ = echo.accept()
                except TimeoutError:
                    return
                unexpected.close()
                raise AssertionError("TLS route accepted a foreign SNI")


def quic_check(native_proxy, sing_box, tmp, host, allowed):
    with socket.socket(type=socket.SOCK_DGRAM) as capture, socket.socket(type=socket.SOCK_DGRAM) as sink, socket.socket(type=socket.SOCK_DGRAM) as sender:
        for sock in (capture, sink, sender):
            sock.bind(("127.0.0.1", 0))
        capture.settimeout(4)
        # A Go Hysteria2 outbound originates the QUIC handshake independently.
        peer_config = {"log": {"disabled": True}, "inbounds": [inbound(free_port())], "outbounds": [{"type": "hysteria2", "tag": "peer", "server": "127.0.0.1", "server_port": capture.getsockname()[1], "password": "synthetic", "tls": {"enabled": True, "server_name": host}}]}
        with core(sing_box, tmp, "go-quic", peer_config) as go_proxy, command(native_proxy, 3, ("0.0.0.0", 0)) as control, command(go_proxy, 1, ("192.0.2.1", 80)):
            reply = receive(control, 10)
            assert reply[:4] == b"\x05\x00\x00\x01"
            relay = (socket.inet_ntoa(reply[4:8]), struct.unpack("!H", reply[8:])[0])
            encapsulation = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", sink.getsockname()[1])
            packets = []
            # Include every datagram of the initial client flight, including a split ClientHello.
            while len(packets) < 8:
                try:
                    packet, _ = capture.recvfrom(65535)
                except TimeoutError:
                    break
                packets.append(packet)
                sender.sendto(encapsulation + packet, relay)
                capture.settimeout(.07)
            assert packets and packets[0][0] & 0xC0 == 0xC0
            sink.settimeout(3 if allowed else .5)
            if allowed:
                for expected in packets:
                    actual, remote = sink.recvfrom(65535)
                    assert actual == expected
                sink.sendto(b"verified", remote)
                sender.settimeout(3)
                reply, _ = sender.recvfrom(65535)
                assert reply.endswith(b"verified")
            else:
                try:
                    sink.recvfrom(65535)
                except TimeoutError:
                    return
                raise AssertionError("QUIC route accepted a foreign SNI")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--sing-box", type=Path, required=True)
    args = parser.parse_args()
    allowed = "allowed.example.invalid"
    cfg = {"inbounds": [inbound(free_port())], "outbounds": [{"type": "direct", "tag": "allow"}, {"type": "block", "tag": "deny"}], "route": {"final": "deny", "rules": [
        {"action": "sniff", "sniffer": ["http", "tls", "quic"], "timeout": "300ms"},
        {"protocol": ["tls", "quic"], "domain": allowed, "outbound": "allow"}]}}
    with tempfile.TemporaryDirectory() as work, core(args.core.resolve(), Path(work), "native", cfg) as proxy:
        for host, permitted in [(allowed, True), ("other.example.invalid", False)]:
            tls_check(proxy, host, permitted)
            quic_check(proxy, args.sing_box.resolve(), Path(work), host, permitted)
    print("TLS and independent QUIC SNI routing passed with positive and negative controls")


if __name__ == "__main__":
    main()
