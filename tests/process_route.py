"""Exercise native process_name with two genuinely different local socket owners."""
import argparse
import contextlib
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time


def receive(sock, size):
    data = b""
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise EOFError("socket closed")
        data += part
    return data


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def core(binary, directory, name, config):
    path = directory / (name + ".json")
    path.write_text(json.dumps(config), encoding="utf-8")
    proc = subprocess.Popen([binary, "run", "-c", path], stdout=subprocess.DEVNULL)
    try:
        port = config["inbounds"][0]["listen_port"]
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"{name} exited with {proc.returncode}")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=.2):
                    break
            except OSError:
                time.sleep(.025)
        else:
            raise TimeoutError("listener not ready")
        yield port
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=10)


def inbound(port):
    return {"type": "socks", "tag": "input", "listen": "127.0.0.1", "listen_port": port}


def request(proxy, origin, expect_success):
    with socket.create_connection(("127.0.0.1", proxy), timeout=5) as conn:
        conn.sendall(b"\x05\x01\x00")
        assert receive(conn, 2) == b"\x05\x00"
        conn.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", origin))
        reply = receive(conn, 10)
        assert (reply[1] == 0) == expect_success, (reply[1], expect_success)
        if expect_success:
            conn.sendall(b"owner")
            assert receive(conn, 5) == b"owner"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--core", type=Path, required=True)
    args = parser.parse_args()
    program = args.core.resolve()
    executable = Path(sys.executable).resolve().name
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(8)
        origin = server.getsockname()[1]

        def echo():
            conn, _ = server.accept()
            with conn:
                conn.sendall(receive(conn, 5))

        thread = threading.Thread(target=echo, daemon=True)
        thread.start()
        primary = {
            "inbounds": [inbound(free_port())],
            "outbounds": [{"type": "direct", "tag": "allow"}, {"type": "block", "tag": "deny"}],
            "route": {"rules": [{"type": "logical", "mode": "and", "rules": [
                {"process_name": executable}, {"port": origin}, {"ip_is_private": True}
            ], "outbound": "allow"}], "final": "deny"},
        }
        work = Path(tmp)
        with core(program, work, "primary", primary) as port:
            request(port, origin, True)
            via = {"inbounds": [inbound(free_port())], "outbounds": [{"type": "socks", "network": "tcp", "tag": "transit", "server": "127.0.0.1", "server_port": port}]}
            with core(program, work, "other-process", via) as indirect:
                request(indirect, origin, False)
        thread.join(timeout=3)
        assert not thread.is_alive()
    print(f"process_name passed for {executable}, denied second native process")


if __name__ == "__main__":
    main()
