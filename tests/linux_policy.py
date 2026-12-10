"""Automatic routing, protected Direct egress, isolated resolved, reload and rollback.
Run with: sudo unshare --net --mount --propagation private python3 tests/linux_policy.py CORE SING_BOX
"""
import argparse
import contextlib
import json
import os
import re
from pathlib import Path
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time

from linux_tun import run, wait_for


def command(*args, **kwargs):
    return sp.run(args, check=True, text=True, capture_output=True, timeout=15, **kwargs).stdout


def snapshot():
    return [json.loads(command("ip", "-j", family, "rule")) for family in ("-4", "-6")]


def test(native, peer, stack_name):
    for ns in ("net", "mnt"):
        if os.readlink(f"/proc/self/ns/{ns}") == os.readlink(f"/proc/1/ns/{ns}"):
            raise RuntimeError(f"requires a private {ns} namespace")
    if socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("requires a fresh network namespace")
    # Keep D-Bus, resolver sockets and runtime files separate from the host.
    command("mount", "--make-rprivate", "/")
    command("mount", "-t", "tmpfs", "tmpfs", "/run")
    # The host can have global DNS= and Domains=~. drop-ins for its live VPN.
    # This resolver must see only the synthetic links in this mount namespace.
    command("mount", "-t", "tmpfs", "tmpfs", "/etc/systemd")
    Path("/etc/systemd/resolved.conf").write_text("[Resolve]\nDNS=\nDomains=\nFallbackDNS=\nLLMNR=no\nMulticastDNS=no\n")
    Path("/run/dbus").mkdir()
    Path("/run/systemd").mkdir()
    command("ip", "link", "set", "lo", "up")
    with contextlib.ExitStack() as stack:
        def process(*args):
            p = sp.Popen(args, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
            def stop():
                p.terminate()
                p.wait(timeout=8)
            stack.callback(stop)
            return p
        process("dbus-daemon", "--system", "--nofork", "--nopidfile")
        wait_for(lambda: Path("/run/dbus/system_bus_socket").exists())
        process("/usr/lib/systemd/systemd-resolved")
        def resolver_ready():
            return sp.run(["busctl", "--system", "status", "org.freedesktop.resolve1"],
                          stdout=sp.DEVNULL, stderr=sp.DEVNULL).returncode == 0
        wait_for(resolver_ready)
        work = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        # Only the test's private mount namespace sees this hosts entry.
        hosts = work / "hosts"
        hosts.write_text(Path("/etc/hosts").read_text() + "\n192.0.2.78 inhosts.example.test\n")
        command("mount", "--bind", str(hosts), "/etc/hosts")
        child = process("unshare", "--net", "sleep", "180")
        wait_for(lambda: os.readlink(f"/proc/{child.pid}/ns/net") != os.readlink("/proc/self/ns/net"))
        remote = ["nsenter", "-n", "-t", str(child.pid)]
        command("ip", "link", "add", "underlay", "type", "veth", "peer", "name", "origin", "netns", str(child.pid))
        command("ip", "addr", "add", "203.0.113.1/30", "dev", "underlay")
        command("ip", "link", "set", "underlay", "up")
        command(*remote,"ip","link","set","lo","up")
        command(*remote,"ip","addr","add","203.0.113.2/30","dev","origin")
        command(*remote,"ip","link","set","origin","up")
        command(*remote,"ip","addr","add","198.51.100.40/32","dev","lo")
        command("ip","route","add","198.51.100.0/24","via","203.0.113.2")
        command("ip","-6","route","add","2001:db8:20::/64","dev","underlay")
        command("ip","-6","route","get","2001:db8:20::3")
        (work/"payload").write_text("protected-direct")
        process(*remote,sys.executable,"-m","http.server","19080","--bind","198.51.100.40","--directory",str(work))
        curl=["curl","--noproxy","*","-fsS","--max-time","3","http://198.51.100.40:19080/payload"]
        wait_for(lambda: sp.run(curl,capture_output=True).stdout==b"protected-direct")
        fixture={"inbounds":[{"type":"direct","tag":"queries","listen":"127.0.0.1","listen_port":19553}],
                 "route":{"rules":[{"inbound":"queries","action":"hijack-dns"}]},
                 "dns":{"servers":[{"type":"local","tag":"unused"}],"rules":[{"domain":"policy.example.test","action":"predefined",
                     "answer":["policy.example.test. 1 IN A 192.0.2.77"]}]}}
        stack.enter_context(run(peer,work,"dns-peer",fixture))
        ns_procs=[]
        for suffix in (53,54):
            upstream=f"203.0.113.{suffix}"
            command(*remote,"ip","addr","add",upstream+"/32","dev","lo")
            command("ip","route","add",upstream+"/32","via","203.0.113.2")
            cfg={"log":{"disabled":True},"inbounds":[{"type":"direct","tag":"queries","listen":upstream,"listen_port":53}],
                 "route":{"rules":[{"inbound":"queries","action":"hijack-dns"}]},
                 "dns":{"servers":[{"type":"local","tag":"unused"}],"rules":[{"domain":"physical.example.test","action":"predefined",
                     "answer":[f"physical.example.test. 1 IN A 192.0.2.{suffix}"]}]}}
            cfg["dns"]["rules"].append({"domain":"host.split.example.test","action":"predefined",
                                        "answer":[f"host.split.example.test. 1 IN A 192.0.2.{suffix}"]})
            flip = {"domain": "flip.example.test", "action": "predefined"}
            if suffix == 53:
                flip.update(rcode="NXDOMAIN", ns=["example.test. 300 IN SOA ns.example.test. admin.example.test. 1 300 60 3600 300"])
            else:
                flip["answer"] = ["flip.example.test. 300 IN A 192.0.2.54"]
            cfg["dns"]["rules"].extend([flip, {"domain": "inhosts.example.test", "action": "predefined", "query_type": "TXT",
                                             "answer": ['inhosts.example.test. 60 IN TXT "physical-text"']}])
            fname=work/f"dns{suffix}.json";fname.write_text(json.dumps(cfg))
            ns_procs.append(process(*remote,str(peer),"run","-c",str(fname)))
        command("resolvectl","dns","underlay","203.0.113.53")
        command("resolvectl","default-route","underlay","yes")
        # Both remote namespaces own the same DNS IPv4. The plain host route
        # prefers underlay; the DNS domain on scope0 requires the other server.
        scoped = process("unshare", "--net", "sleep", "180")
        wait_for(lambda: os.readlink(f"/proc/{scoped.pid}/ns/net") != os.readlink("/proc/self/ns/net"))
        link_peer = ["nsenter", "-n", "-t", str(scoped.pid)]
        command("ip", "link", "add", "scope0", "type", "veth", "peer", "name", "scopepeer", "netns", str(scoped.pid))
        command("ip", "link", "set", "scope0", "up")
        command(*link_peer, "ip", "link", "set", "lo", "up")
        command(*link_peer, "ip", "link", "set", "scopepeer", "up")
        command("ip", "addr", "add", "192.0.2.81/30", "dev", "scope0")
        command(*link_peer, "ip", "addr", "add", "192.0.2.82/30", "dev", "scopepeer")
        command(*link_peer, "ip", "addr", "add", "203.0.113.53/32", "dev", "lo")
        command("ip", "route", "add", "203.0.113.53/32", "via", "192.0.2.82", "dev", "scope0", "metric", "500")
        assert json.loads(command("ip", "-j", "route", "get", "203.0.113.53"))[0]["dev"] == "underlay"
        command("ip", "-6", "addr", "add", "fe80::81/64", "dev", "scope0", "nodad")
        command(*link_peer, "ip", "-6", "addr", "add", "fe80::53/64", "dev", "scopepeer", "nodad")
        scoped_dns = {
            "log": {"disabled": True},
            "inbounds": [{"type": "direct", "tag": tag, "listen": addr, "listen_port": 53}
                         for tag, addr in [("v4", "203.0.113.53"), ("v6", "fe80::53%scopepeer")]],
            "route": {"rules": [{"inbound": ["v4", "v6"], "action": "hijack-dns"}]},
            "dns": {"servers": [{"type": "local"}], "rules": [{"domain": "host.split.example.test", "action": "predefined",
                      "answer": ["host.split.example.test. 300 IN A 192.0.2.88"]}]},
        }
        scoped_file = work / "scoped.json"
        scoped_file.write_text(json.dumps(scoped_dns))
        process(*link_peer, str(peer), "run", "-c", str(scoped_file))
        command("resolvectl", "dns", "scope0", "203.0.113.53")
        command("resolvectl", "domain", "scope0", "~split.example.test")
        command("resolvectl", "default-route", "scope0", "no")
        before=snapshot()
        original_dns=command("resolvectl","dns")
        config={"inbounds":[{"type":"tun","tag":"capture","interface_name":"managed0","mtu":1400,"address":"192.0.2.1/30","auto_route":True,
                              "auto_redirect":True,"strict_route":True,"stack":stack_name,"route_address":"198.51.100.0/24","route_exclude_address":"198.51.100.99/32",
                              "iproute2_table_index":21022,"iproute2_rule_index":9100}],
                "outbounds":[{"type":"direct","tag":"direct"}],
                "dns":{"servers":[{"type":"udp","tag":"local-fixture","server":"127.0.0.1","server_port":19553},{"type":"local","tag":"physical"}],
                       "rules":[{"domain":["physical.example.test","host.split.example.test","flip.example.test","inhosts.example.test"],"server":"physical"}],"strategy":"ipv4_only"}}
        def verify():
            assert json.loads(command("ip","-j","route","get","198.51.100.40"))[0]["dev"]=="managed0"
            assert json.loads(command("ip","-j","route","get","198.51.100.99"))[0]["dev"]=="underlay"
            assert sp.run(["ip","-6","route","get","2001:db8:20::3"],capture_output=True).returncode!=0
            assert command(*curl)=="protected-direct"
            assert "192.0.2.77" in command("resolvectl","-4","query","policy.example.test")
            rules=json.loads(command("nft","-j","list","table","inet","rustbox_tun_"+str(socket.if_nametoindex("managed0"))))["nftables"]
            assert any(expr.get("counter",{}).get("packets",0)>0 for r in rules for expr in r.get("rule",{}).get("expr",[]))
        for crash in (False,True):
            with run(native,work,"managed",config) as (proc,path):
                wait_for(lambda:"managed0" in {n for _,n in socket.if_nameindex()} and
                         "rustbox_tun_" in command("nft","list","tables"))
                verify()
                # Bypass the outer resolved cache and send identical questions
                # to the engine on both sides of the physical DNS change.
                dig = ["dig", "+tries=1", "+time=3", "+noedns", "@192.0.2.2"]
                assert "192.0.2.78" in command(*dig, "inhosts.example.test", "A", "+short")
                assert '"physical-text"' in command(*dig, "inhosts.example.test", "TXT", "+short")
                negative = command(*dig, "flip.example.test", "A", "+noall", "+comments", "+authority")
                assert "status: NXDOMAIN" in negative and re.search(r"example\.test\.\s+0\s+IN\s+SOA", negative), negative
                command("resolvectl", "dns", "underlay", "203.0.113.54")
                assert command(*dig, "flip.example.test", "A", "+short").strip() == "192.0.2.54"
                for suffix in (53,54,53):
                    command("resolvectl","dns","underlay",f"203.0.113.{suffix}")
                    command("resolvectl","flush-caches")
                    assert f"192.0.2.{suffix}" in command("resolvectl","-4","query","physical.example.test")
                    # Force the outer query onto TUN; the core must pick the longer physical DNS scope.
                    assert "192.0.2.88" in command("resolvectl","-4","-i","managed0","query","host.split.example.test")
                command("resolvectl", "dns", "scope0", "fe80::53")
                assert command(*dig, "host.split.example.test", "A", "+short").strip() == "192.0.2.88"
                command("resolvectl", "dns", "scope0", "203.0.113.53")
                index=socket.if_nametoindex("managed0")
                path.write_text(json.dumps({**config,"route":{"rules":[{"port":1,"action":"reject"}]}}))
                proc.send_signal(signal.SIGHUP)
                time.sleep(.15)
                assert socket.if_nametoindex("managed0")==index
                verify()
                if crash:proc.kill()
            wait_for(lambda:snapshot()==before and "rustbox_tun_" not in command("nft","list","tables"))
            wait_for(lambda:command("resolvectl","dns")==original_dns)
            assert {n for _,n in socket.if_nameindex()}=={"lo","underlay","scope0"}
            command("ip","-6","route","get","2001:db8:20::3")
        # A foreign rule at the requested priority must survive a failed start.
        command("ip","rule","add","pref","9100","to","192.0.2.190","lookup","main")
        conflict=snapshot()
        path=work/"conflict.json";path.write_text(json.dumps(config))
        p=sp.run([native,"run","-c",path],capture_output=True,timeout=10)
        assert p.returncode!=0 and snapshot()==conflict
        assert {n for _,n in socket.if_nameindex()}=={"lo","underlay","scope0"}
        print("Linux policy passed: captured/excluded routes, Direct underlay, nft TCP, system DNS, reload, SIGTERM/SIGKILL and conflict rollback")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("native",type=Path);p.add_argument("sing_box",type=Path)
    p.add_argument("--stack",choices=["smoltcp","system"],default="smoltcp")
    a=p.parse_args();test(a.native.resolve(),a.sing_box.resolve(),a.stack)
