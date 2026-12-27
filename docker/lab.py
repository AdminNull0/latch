"""Isolated Docker integration laboratory. Runtime state is ephemeral."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import random
import signal
import socket
import subprocess
import sys
import threading
import time

from latch.identity import Identity, create_invite, verify_invite
from latch.ice import IceLink
from latch.peer import PeerClient, PeerServer
from latch.policy import PolicyAuthority, PolicyClient, SCOPES
from latch.privatefile import write_private_file
from latch.quic import QuicGateway, quic_dialer
from latch.relay import RelayAgent, RelayBroker, bridge, relay_dialer
from latch.security import invite_fingerprint

STATE = Path("/state")
ROLES = ("server", "policy", "relay", "controller", "python1", "python2", "node1", "node2")
AGENTS = ROLES[4:]
STOP = threading.Event()


def read(name):
    return (STATE / name).read_text(encoding="utf-8").strip()


def put(name, value):
    write_private_file(STATE / name, value)


def read_json(name):
    return json.loads(read(name))


def put_json(name, value):
    put(name, json.dumps(value, separators=(",", ":")))


def wait_for(predicate, timeout=60):
    end = time.monotonic() + timeout
    while not STOP.is_set() and time.monotonic() < end:
        try:
            value = predicate()
            if value:
                return value
        except (FileNotFoundError, ConnectionError, OSError):
            pass
        STOP.wait(.1)
    raise TimeoutError("lab_wait_timeout")


def identity():
    return Identity.load("/keys/identity.json")


def config():
    return read_json("ids.json")


def initialize():
    ids = {}
    for role in ROLES:
        path = Path("/keys") / role / "identity.json"
        ident = Identity.load(path) if path.exists() else Identity.generate()
        if not path.exists():
            ident.save(path)
        ids[role] = ident.peer_id
    put_json("ids.json", ids)
    put_json("netem.json", {"delay_ms": 0, "loss_pct": 0})
    os.chmod(STATE / "netem.json", 0o640)


def policy():
    ids = config()
    ident = identity()
    authority = PolicyAuthority("/keys/policy.db", requests_per_minute=100000, admins=[ids["controller"]])
    while not STOP.is_set():
        if (STATE / "policy.off").exists():
            STOP.wait(.2)
            continue
        server = PeerServer(ident, host="0.0.0.0", port=19010, task_scopes=SCOPES,
                            authorize=authority.authorize, on_task=authority.handle, requests_per_minute=100000)
        server.start()
        try:
            for role, scope in (("server", "policy.decide"), ("controller", "policy.revoke")):
                put(role + ".policy", server.invite(advertise_host="policy", subject_peer_id=ids[role], scopes=[scope]))
            put("policy.ready", "ready")
            while not STOP.wait(.2) and not (STATE / "policy.off").exists():
                pass
        finally:
            server.stop()
            (STATE / "policy.ready").unlink(missing_ok=True)


def relay():
    ids = config()
    broker = RelayBroker(identity(), {ids["server"]: [ids[r] for r in AGENTS]}, host="0.0.0.0", port=19011)
    broker.start()
    try:
        put("server.register", broker.invite(ids["server"], "register", "relay"))
        for role in AGENTS:
            put(role + ".relay", broker.invite(ids[role], "connect", "relay"))
        put("relay.ready", "ready")
        STOP.wait()
    finally:
        broker.stop()


def target():
    ids = config()
    ident = identity()
    wait_for(lambda: (STATE / "policy.ready").exists() and (STATE / "relay.ready").exists())
    policy_client = PolicyClient(ident, STATE / "server.policy", ids["policy"])
    server = PeerServer(ident, host="0.0.0.0", port=19001, distributed_policy=policy_client,
                        max_connections=128, requests_per_minute=100000)
    server.start()
    gateway = QuicGateway(ident, 19001, host="0.0.0.0", port=19003)
    gateway.start()
    agent_stop = threading.Event()
    thread = threading.Thread(target=RelayAgent(ident, STATE / "server.register", ids["relay"], 19001).run,
                              args=(agent_stop,), daemon=True)
    thread.start()

    async def ice_target():
        link = None
        try:
            while not STOP.is_set() and not (STATE / "ice.start").exists():
                await asyncio.sleep(.1)
            if STOP.is_set():
                return
            link = IceLink(ident, ids["python2"], controlling=False, stun_server=("stun", 3478), allow_private=True)
            put("ice.target.offer", await link.offer())
            deadline = time.monotonic() + 60
            while not (STATE / "ice.client.offer").exists():
                if STOP.is_set() or time.monotonic() > deadline:
                    raise TimeoutError("ice_offer_timeout")
                await asyncio.sleep(.1)
            await link.connect(read("ice.client.offer"))
            await link.udp_bridge(target_port=gateway.port)
            put("ice.target.ready", "ready")
            while not STOP.is_set() and not (STATE / "ice.stop").exists():
                await asyncio.sleep(.1)
        except Exception as exc:
            put("ice.target.error", type(exc).__name__)
        finally:
            if link:
                await link.close()

    threading.Thread(target=lambda: asyncio.run(ice_target()), daemon=True).start()

    def publish():
        for role in AGENTS:
            original = server.invite(advertise_host="target", subject_peer_id=ids[role], scopes=["tool.echo"])
            cert = verify_invite(original)["tls_cert"]
            put(role + ".target", create_invite(ident, host="impairment", port=19002, scopes=["tool.echo"],
                                                subject_peer_id=ids[role], tls_cert=cert))
        descriptor = verify_invite(gateway.invite("target"))
        put("quic.descriptor", create_invite(ident, host="impairment", port=19004, scopes=["transport.quic"],
                                             tls_cert=descriptor["tls_cert"]))
    try:
        publish()
        put("target.ready", "ready")
        while not STOP.wait(.2):
            if (STATE / "target.rotate").exists():
                server.rotate_tls()
                gateway.rotate_tls()
                publish()
                (STATE / "target.rotate").unlink()
                put("target.rotated", "ready")
    finally:
        agent_stop.set()
        gateway.stop()
        server.stop()


def impairment():
    # Only this container has NET_ADMIN, in its own network namespace.
    interfaces = [p.name for p in Path("/sys/class/net").iterdir() if p.name.startswith("eth")]
    last = None
    settings_now = {"delay_ms": 0, "loss_pct": 0}
    kernel_netem = False
    def configure():
        nonlocal last, settings_now, kernel_netem
        settings = read_json("netem.json")
        if settings == last:
            return
        delay, loss = settings["delay_ms"], settings["loss_pct"]
        if not 0 <= delay <= 500 or not 0 <= loss <= 20:
            raise ValueError("invalid_netem")
        supported = True
        for interface in interfaces:
            command = ["tc", "qdisc", "replace", "dev", interface, "root", "netem",
                       "delay", str(delay) + "ms", "loss", str(loss) + "%"]
            try:
                subprocess.run(command, check=True, capture_output=True, timeout=5)
            except (OSError, subprocess.SubprocessError):
                supported = False
        last = settings
        settings_now = settings
        kernel_netem = supported
        if settings.get("cut"):
            with lock:
                for sock in list(active):
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
        put_json("netem.status", {**settings, "supported": supported,
                                  "mode": "netem" if supported else "application"})
        os.chmod(STATE / "netem.status", 0o640)
    configure()
    os.chmod(STATE / "netem.status", 0o640)
    slots = threading.BoundedSemaphore(64)
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", 19002))
    listener.listen(64)
    listener.settimeout(.5)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("0.0.0.0", 19004))
    udp.settimeout(.5)
    mappings = {}
    lock = threading.Lock()
    active = set()

    def delay_and_drop(udp_packet=False):
        if not kernel_netem:
            settings = settings_now
            if udp_packet and random.random() * 100 < settings["loss_pct"]:
                return True
            if settings["delay_ms"]:
                time.sleep(settings["delay_ms"] / 1000)
        return False

    def tcp_bridge(left, right):
        done = threading.Event()
        left.settimeout(1)
        right.settimeout(1)
        with lock:
            active.update((left, right))
        def copy(source, dest):
            try:
                while not done.is_set() and not STOP.is_set():
                    try:
                        data = source.recv(65536)
                    except socket.timeout:
                        continue
                    if not data:
                        break
                    delay_and_drop()
                    dest.sendall(data)
            except OSError:
                pass
            finally:
                done.set()
        worker = threading.Thread(target=copy, args=(left, right), daemon=True)
        worker.start()
        copy(right, left)
        for sock in (left, right):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()
        worker.join(timeout=2)
        with lock:
            active.difference_update((left, right))

    def tcp(local):
        remote = None
        try:
            if settings_now.get("cut"):
                return
            remote = socket.create_connection(("target", 19001), timeout=10)
            tcp_bridge(local, remote)
        except OSError:
            pass
        finally:
            local.close()
            if remote:
                remote.close()
            slots.release()

    def udp_responses():
        while not STOP.is_set():
            try:
                data, source = udp.recvfrom(65507)
                with lock:
                    item = mappings.get(source)
                    if item:
                        upstream, _ = item
                        item[1] = time.monotonic()
                    elif len(mappings) < 64:
                        upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        upstream.bind(("0.0.0.0", 0))
                        upstream.settimeout(.5)
                        upstream.connect(("target", 19003))
                        mappings[source] = [upstream, time.monotonic()]
                        threading.Thread(target=udp_return, args=(source, upstream), daemon=True).start()
                    else:
                        continue
                if not settings_now.get("cut") and not delay_and_drop(udp_packet=True):
                    upstream.send(data)
            except socket.timeout:
                continue
            except OSError:
                continue

    def udp_return(source, upstream):
        try:
            while not STOP.is_set():
                try:
                    data = upstream.recv(65507)
                    if not settings_now.get("cut") and not delay_and_drop(udp_packet=True):
                        udp.sendto(data, source)
                except socket.timeout:
                    with lock:
                        if time.monotonic() - mappings[source][1] > 60:
                            break
        except OSError:
            pass
        finally:
            with lock:
                mappings.pop(source, None)
            upstream.close()

    def accept():
        while not STOP.is_set():
            try:
                local, _ = listener.accept()
                if slots.acquire(False):
                    threading.Thread(target=tcp, args=(local,), daemon=True).start()
                else:
                    local.close()
            except socket.timeout:
                pass
            except OSError:
                return
    threading.Thread(target=accept, daemon=True).start()
    threading.Thread(target=udp_responses, daemon=True).start()
    try:
        while not STOP.wait(.2):
            configure()
    finally:
        listener.close()
        udp.close()


def agent(role):
    ids, ident = config(), identity()
    wait_for(lambda: (STATE / "target.ready").exists())
    last = None
    while not STOP.wait(.1):
        try:
            job = read_json("job-" + role + ".json")
        except FileNotFoundError:
            continue
        if job["id"] == last:
            continue
        last = job["id"]
        counts = {"allowed": 0, "denied": 0, "exception": 0, "unexpected": 0}
        failures = {}
        samples = []
        node = forward = None
        try:
            token_role = job.get("token_role", role)
            if token_role not in AGENTS:
                raise ValueError("invalid_token_role")
            token = read(token_role + ".target")
            transport = job["transport"]
            dial = None
            forward_port = None
            if transport == "ice":
                if role != "python2":
                    raise ValueError("invalid_ice_agent")
            elif transport == "relay":
                dial = relay_dialer(ident, STATE / (role + ".relay"), ids["relay"])
            elif transport == "quic":
                dial = quic_dialer(read("quic.descriptor"), ids["server"])
            elif transport != "direct":
                raise ValueError("invalid_transport")
            if role.startswith("node"):
                if transport != "direct":
                    forward_port = 19100
                    if transport == "relay":
                        command = ["-m", "latch.relay", "forward", "--identity", "/keys/identity.json",
                                   "--invite", str(STATE / (role + ".relay")), "--relay-peer-id", ids["relay"],
                                   "--target-peer-id", ids["server"], "--port", str(forward_port)]
                    else:
                        command = ["-m", "latch.quic", "forward", "--descriptor", str(STATE / "quic.descriptor"),
                                   "--expected-peer-id", ids["server"], "--port", str(forward_port)]
                    forward = subprocess.Popen([sys.executable, *command], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    def listening():
                        if forward.poll() is not None:
                            raise RuntimeError("forwarder_failed")
                        with socket.create_connection(("127.0.0.1", forward_port), timeout=.2):
                            return True
                    wait_for(listening, 15)
                node = subprocess.Popen(["node", "/app/docker/lab_node.mjs"], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
            peer = PeerClient(ident, expected_peer_id=ids["server"], dialer=dial)
            parallel = job.get("parallel", 1)
            if parallel > 1 and transport == "direct":
                def direct_call(_):
                    start = time.perf_counter()
                    try:
                        result = peer.ask(token, task="tool.echo", args={"lab": True}, timeout=8)
                        kind = ("allowed" if result["type"] == "task.result" else
                                "denied" if result["payload"].get("error") in ("access_denied", "scope_denied") else "exception")
                    except (OSError, ValueError, RuntimeError):
                        kind = "exception"
                    return kind, (time.perf_counter() - start) * 1000
                if node:
                    for offset in range(0, job["count"], parallel):
                        batch = [{"token": token, "serverId": ids["server"], "task": "tool.echo",
                                  "args": {"lab": True}} for _ in range(min(parallel, job["count"] - offset))]
                        start = time.perf_counter()
                        node.stdin.write(json.dumps(batch) + "\n")
                        node.stdin.flush()
                        for result in json.loads(node.stdout.readline()):
                            kind = ("allowed" if result["type"] == "task.result" else
                                    "denied" if result.get("error") in ("access_denied", "scope_denied") else "exception")
                            counts[kind] += 1
                            samples.append(result["elapsedMs"])
                else:
                    with ThreadPoolExecutor(max_workers=parallel) as pool:
                        for kind, elapsed in pool.map(direct_call, range(job["count"])):
                            counts[kind] += 1
                            samples.append(elapsed)
            for _ in range(0 if parallel > 1 and transport == "direct" else job["count"]):
                start = time.perf_counter()
                try:
                    if transport == "ice":
                        async def ice_request():
                            link = IceLink(ident, ids["server"], controlling=True,
                                           stun_server=("stun", 3478), allow_private=True)
                            try:
                                put("ice.start", "start")
                                put("ice.client.offer", await link.offer())
                                deadline = time.monotonic() + 60
                                while not (STATE / "ice.target.offer").exists():
                                    if time.monotonic() > deadline or (STATE / "ice.target.error").exists():
                                        raise RuntimeError("ice_target_failed")
                                    await asyncio.sleep(.1)
                                await link.connect(read("ice.target.offer"))
                                port = await link.udp_bridge()
                                while not (STATE / "ice.target.ready").exists():
                                    if time.monotonic() > deadline or (STATE / "ice.target.error").exists():
                                        raise RuntimeError("ice_target_failed")
                                    await asyncio.sleep(.1)
                                client = PeerClient(ident, expected_peer_id=ids["server"],
                                    dialer=quic_dialer(read("quic.descriptor"), ids["server"], local_proxy_port=port))
                                return await asyncio.to_thread(client.ask, token, task="tool.echo", args={"lab": True})
                            finally:
                                put("ice.stop", "stop")
                                await link.close()
                        result = asyncio.run(ice_request())
                        kind = ("allowed" if result["type"] == "task.result" else
                                "denied" if result["payload"].get("error") in ("access_denied", "scope_denied") else "exception")
                    elif node:
                        request = {"token": token, "serverId": ids["server"], "forwardPort": forward_port,
                                   "task": "tool.echo", "args": {"lab": True}}
                        node.stdin.write(json.dumps(request) + "\n")
                        node.stdin.flush()
                        result = json.loads(node.stdout.readline())
                        kind = ("allowed" if result["type"] == "task.result" else
                                "denied" if result.get("error") in ("access_denied", "scope_denied") else "exception")
                    else:
                        result = peer.ask(token, task="tool.echo", args={"lab": True}, timeout=8)
                        kind = ("allowed" if result["type"] == "task.result" else
                                "denied" if result["payload"].get("error") in ("access_denied", "scope_denied") else "exception")
                except (OSError, ValueError, RuntimeError) as exc:
                    kind = "exception"
                    reason = type(exc).__name__
                    failures[reason] = failures.get(reason, 0) + 1
                counts[kind] += 1
                samples.append((time.perf_counter() - start) * 1000)
        except (OSError, ValueError, RuntimeError, TimeoutError):
            counts["exception"] += 1
        finally:
            for process in (node, forward):
                if process:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
        samples.sort()
        def pct(p):
            return round(samples[min(len(samples) - 1, int(len(samples) * p))], 2) if samples else None
        put_json("result-" + role + ".json", {"id": last, "counts": counts, "requests": len(samples), "failures": failures,
                 "latency_ms": {"p50": pct(.5), "p95": pct(.95), "p99": pct(.99)}})


def controller():
    ids = config()
    wait_for(lambda: all((STATE / name).exists() for name in
                         ("target.ready", "relay.ready", "policy.ready", "netem.status")), 90)
    phases = []
    def phase(name, roles=AGENTS, transport="direct", count=3, expected="allowed", token_role=None, parallel=1):
        ident = str(len(phases)) + "-" + name
        started = time.monotonic()
        for role in roles:
            job = {"id": ident, "transport": transport, "count": count, "parallel": parallel}
            if token_role:
                job["token_role"] = token_role
            put_json("job-" + role + ".json", job)
        results = {}
        for role in roles:
            def result():
                value = read_json("result-" + role + ".json")
                return value if value["id"] == ident else None
            results[role] = wait_for(result, 180)
        elapsed = round(time.monotonic() - started, 2)
        passed = all(v["counts"][expected] == count and v["requests"] == count for v in results.values())
        phases.append({"name": name, "status": "PASS" if passed else "FAIL", "seconds": elapsed,
                       "expected": expected, "agents": results})

    def netem(delay, loss, cut=False):
        settings = {"delay_ms": delay, "loss_pct": loss, "cut": cut}
        put_json("netem.json", settings)
        os.chmod(STATE / "netem.json", 0o640)
        return wait_for(lambda: (s if all(s.get(k) == v for k, v in settings.items()) else None)
                        if (s := read_json("netem.status")) else None, 20)

    try:
        phase("direct")
        phase("relay", transport="relay")
        phase("quic", transport="quic")
        phase("ice-stun-quic", roles=("python2",), transport="ice", count=1)
        phase("wrong-subject", roles=("python2", "node2"), count=1, expected="exception", token_role="python1")
        status = netem(50, 1)
        phase("delay-50ms-loss-1pct-" + status["mode"], roles=("python1", "node1"), count=3)
        phase("quic-loss-" + status["mode"], roles=("python2",), transport="quic", count=2)
        netem(0, 0, cut=True)
        phase("network-cut", roles=("python2",), count=1, expected="exception")
        phase("relay-while-direct-cut", roles=("python2",), transport="relay", count=1)
        netem(0, 0)
        put("target.rotate", "rotate")
        wait_for(lambda: (STATE / "target.rotated").exists(), 30)
        phase("after-certificate-rotation", count=2)
        load_count = int(os.environ.get("LATCH_LAB_LOAD_COUNT", "25"))
        if not 1 <= load_count <= 1000:
            raise ValueError("invalid_load_count")
        phase("concurrent-load", count=load_count, parallel=4)
        put("policy.off", "off")
        wait_for(lambda: not (STATE / "policy.ready").exists(), 30)
        phase("policy-unavailable", roles=("python1", "node1"), count=1, expected="denied")
        (STATE / "policy.off").unlink()
        wait_for(lambda: (STATE / "policy.ready").exists(), 30)
        phase("policy-recovered", roles=("python2", "node2"), count=1)
        token = read("python1.target")
        admin = PeerClient(identity(), task_scopes=SCOPES, expected_peer_id=ids["policy"])
        result = admin.ask(read("controller.policy"), task="policy.revoke",
                           args={"issuer": ids["server"], "fingerprint": invite_fingerprint(token)})
        if result["type"] != "task.result" or not result["payload"].get("revoked"):
            raise RuntimeError("revoke_failed")
        phase("revoked-invite", roles=("python1",), count=1, expected="denied")
        phase("other-invite-unaffected", roles=("node2",), count=1)
    except Exception as exc:
        phases.append({"name": "controller", "status": "FAIL", "reason": type(exc).__name__})
    passed = not any(p["status"] == "FAIL" for p in phases)
    report = {"status": "PASS" if passed else "FAIL", "phases": phases,
              "limitations": ["single Docker host", "no real independent NAT", "no independent audit"]}
    put_json("report.json", report)
    print(json.dumps({"status": report["status"], "phases": [(p["name"], p["status"]) for p in phases]}), flush=True)
    return 0 if passed else 1


def main():
    signal.signal(signal.SIGTERM, lambda *_: STOP.set())
    role = sys.argv[1]
    if role == "init":
        initialize()
    elif role == "controller":
        return controller()
    elif role in AGENTS:
        agent(role)
    elif role in ("policy", "relay", "target", "impairment"):
        globals()[role]()
    elif role == "stun":
        from latch.stun import main as stun_main
        return stun_main(["--host", "0.0.0.0"])
    else:
        raise ValueError("unknown_role")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
