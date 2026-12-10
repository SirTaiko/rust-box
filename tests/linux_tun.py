"""Run under sudo unshare --net. Refuses a namespace with existing network interfaces."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import threading
import time


def wait_for(predicate):
    for _ in range(150):
        if predicate():
            return
        time.sleep(0.03)
    raise RuntimeError("local service did not become ready")


@contextlib.contextmanager
def run(binary, directory, name, config):
    path = directory / (name + ".json")
    path.write_text(json.dumps(config))
    with subprocess.Popen([binary, "run", "-c", path]) as p:
        try:
            yield p, path
        finally:
            p.terminate()
            p.wait(timeout=10)


def echo(sock, udp):
    while True:
        if udp:
            data, peer = sock.recvfrom(65535)
            sock.sendto(data, peer)
        else:
            c, _ = sock.accept()
            with c:
                while data := c.recv(16384):
                    c.sendall(data)


def test(native, reference, mtu=None):
    interfaces = {name for _, name in socket.if_nameindex()}
    if interfaces != {"lo"} or os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"):
        raise RuntimeError("requires a fresh network namespace")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
        tmp = Path(tmp)
        udp.bind(("127.0.0.1", 0))
        tcp.bind(("127.0.0.1", 0))
        tcp.listen()
        for sock, datagram in ((tcp, False), (udp, True)):
            threading.Thread(target=echo, args=(sock, datagram), daemon=True).start()
        user = "23456789-2345-4678-8345-234567890123"
        reference_port = 21081
        server = {"inbounds": [{"type": "vless", "listen": "127.0.0.1", "listen_port": reference_port,
                                "users": [{"uuid": user}]}],
                  "outbounds": [{"type": "direct", "tag": "out"}],
                  "route": {"rules": [{"ip_cidr": "198.51.100.40/32", "action": "route",
                                       "outbound": "out", "override_address": "127.0.0.1"}]}}
        config = {"inbounds": [{"type": "tun", "tag": "test-in", "interface_name": "coretest0",
                                "address": ["192.0.2.1/30"], "auto_route": False}],
                  "outbounds": [{"type": "vless", "tag": "remote", "server": "127.0.0.1", "server_port": reference_port,
                                 "uuid": user, "packet_encoding": ""}]}
        if mtu is not None:
            config["inbounds"][0]["mtu"] = mtu
        with run(reference, tmp, "server", server), run(native, tmp, "client", config) as (proc, path):
            def peer_ready():
                with socket.socket() as check:
                    check.settimeout(.1)
                    return check.connect_ex(("127.0.0.1", reference_port)) == 0
            wait_for(peer_ready)
            wait_for(lambda: "coretest0" in {n for _, n in socket.if_nameindex()})
            subprocess.run(["ip", "route", "add", "198.51.100.40/32", "dev", "coretest0"], check=True)
            info = json.loads(subprocess.check_output(["ip", "-json", "link", "show", "dev", "coretest0"]))
            assert info[0]["mtu"] == (mtu or 65535)
            index = socket.if_nametoindex("coretest0")
            def verify():
                for kind, port in ((socket.SOCK_STREAM, tcp.getsockname()[1]), (socket.SOCK_DGRAM, udp.getsockname()[1])):
                    with socket.socket(type=kind) as c:
                        c.settimeout(4)
                        c.connect(("198.51.100.40", port))
                        c.sendall(b"through-real-tun")
                        if kind == socket.SOCK_STREAM:
                            with c.makefile("rb") as reader:
                                assert reader.read(len(b"through-real-tun")) == b"through-real-tun"
                        else:
                            assert c.recv(64) == b"through-real-tun"
            verify()
            config["route"] = {"rules": [{"port": 1, "action": "reject"}]}
            path.write_text(json.dumps(config))
            proc.send_signal(signal.SIGHUP)
            time.sleep(.15)
            assert socket.if_nametoindex("coretest0") == index
            verify()
        wait_for(lambda: {n for _, n in socket.if_nameindex()} == {"lo"})
    print("Linux TUN TCP/UDP echo, interface preserved on reload, cleanup passed")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("native", type=Path)
    p.add_argument("sing_box", type=Path)
    p.add_argument("--mtu", type=int, help="Omit to test the sing-box default of 65535")
    a = p.parse_args()
    test(a.native.resolve(), a.sing_box.resolve(), a.mtu)
