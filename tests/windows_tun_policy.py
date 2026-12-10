"""Private loopback/LAN-local DNS fixture for the Windows Wintun policy checks."""
import contextlib
import os
import socket
import struct
import threading

LABEL = ("wintun-" + os.urandom(4).hex()).encode("ascii")
HOSTNAME = LABEL.decode("ascii") + ".test"
NAME = bytes([len(LABEL)]) + LABEL + b"\x04test\x00"
QUESTION = NAME + b"\x00\x01\x00\x01"
ANSWER = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x7b"


def answer(query):
    if len(query) < 12 + len(QUESTION) or query[12:12 + len(QUESTION)] != QUESTION:
        return None
    return query[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + QUESTION + ANSWER


def exchange(host, kind, timeout=3):
    request = os.urandom(2) + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + QUESTION
    with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, kind) as s:
        s.settimeout(timeout)
        s.connect((host, 53))
        if kind == socket.SOCK_DGRAM:
            s.sendall(request)
            reply = s.recv(4096)
        else:
            s.sendall(struct.pack("!H", len(request)) + request)
            with s.makefile("rb") as reader:
                length = struct.unpack("!H", reader.read(2))[0]
                reply = reader.read(length)
        assert reply[:2] == request[:2] and reply[-4:] == ANSWER[-4:]


def serve(sock, host, datagram):
    while True:
        try:
            if datagram:
                data, peer = sock.recvfrom(4096)
                if peer[0] == host and (reply := answer(data)):
                    sock.sendto(reply, peer)
            else:
                client, peer = sock.accept()
                with client:
                    if peer[0] != host:
                        continue
                    client.settimeout(3)
                    with client.makefile("rb") as reader:
                        size = reader.read(2)
                        if len(size) == 2:
                            reply = answer(reader.read(struct.unpack("!H", size)[0]))
                            if reply:
                                client.sendall(struct.pack("!H", len(reply)) + reply)
        except OSError:
            return


@contextlib.contextmanager
def local_dns(host):
    with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
        for s, datagram in ((tcp, False), (udp, True)):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            s.bind((host, 53))
            if not datagram:
                s.listen()
            threading.Thread(target=serve, args=(s, host, datagram), daemon=True).start()
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            exchange(host, kind)
        yield


def verify_dns(powershell, index, mode, physical):
    configured = powershell(f"(Get-DnsClientServerAddress -InterfaceIndex {index} -AddressFamily IPv4).ServerAddresses")
    assert configured == (physical if mode == "native" else "192.0.2.2"), configured
    if mode in ("hijack", "strict"):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            # Synthetic external query entering the TUN. Only the core process
            # is allowed to contact our physical-interface upstream in strict mode.
            exchange("192.0.2.2", kind)
    if mode == "strict":
        # DnsClient performs a normal adapter-selected query. Only the
        # synthetic upstream is reachable on port 53 during this check.
        resolved = powershell(f"(Resolve-DnsName {HOSTNAME} -Type A -DnsOnly -QuickTimeout -ErrorAction Stop).IPAddress")
        assert resolved == "192.0.2.123", resolved
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            try:
                exchange(physical, kind)
            except OSError:
                continue
            raise AssertionError("an application reached off-TUN DNS in strict mode")
