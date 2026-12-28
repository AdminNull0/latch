"""Experimental resumable logical transfers over paired Chunked Context DHT keys."""
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import sys
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from chunked import MAX_BYTES, bundle, recover, validate_manifest
from peer import atomic_json, canonical, get, load, make_session, put, require, write_new
from latch.secure_mail import open_envelope, seal
from publish_window import publish_window

MAX_LOGICAL = 64 * 1024 * 1024
PART_BYTES = MAX_BYTES


class Deadline(BaseException):
    pass


def file_hash(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def salt(session, index, ack=False):
    return f"ls1:{'a' if ack else 'm'}:{session.hex}:{index}".encode("ascii")


def read_json(path):
    require(path.is_file() and not path.is_symlink(), "invalid checkpoint")
    return json.loads(path.read_text(encoding="utf-8"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--session", required=True, type=uuid.UUID)
    parser.add_argument("--bootstrap", action="append", default=[])
    parser.add_argument("--timeout", type=int, default=7200)
    parser.add_argument("--max-bytes", type=int, default=8 * 1024 * 1024)
    parser.add_argument("--lab-bootstrap", help=argparse.SUPPRESS)
    parser.add_argument("--stop-after", type=int, help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="role", required=True)
    sub.add_parser("send").add_argument("--file", type=Path, required=True)
    sub.add_parser("receive").add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(60 <= args.timeout <= 14400 and 1 <= args.max_bytes <= MAX_LOGICAL, "invalid limits")
    require(args.stop_after is None or args.stop_after > 0, "invalid stop limit")
    root = args.state.absolute()
    require(root.is_dir() and not root.is_symlink(), "invalid state directory")
    if os.name == "posix":
        require(not root.stat().st_mode & 0o077, "state directory must be private")
    private, identity, box, offer, peer = load(root, "chunks")
    parent = root / "segmented"
    parent.mkdir(mode=0o700, exist_ok=True)
    require(not parent.is_symlink(), "invalid checkpoint directory")
    directory = parent / str(args.session)
    directory.mkdir(mode=0o700, exist_ok=True)
    require(not directory.is_symlink(), "invalid checkpoint directory")
    if os.name == "posix":
        require(not (parent.stat().st_mode & 0o077) and not (directory.stat().st_mode & 0o077),
                "checkpoint directories must be private")
    lock = directory / "active.lock"
    write_new(lock, canonical({"role": args.role, "session": str(args.session)}))

    def emit(phase, **fields):
        print(json.dumps({"session": str(args.session), "phase": phase, **fields}), flush=True)

    def encrypted(body):
        return seal(identity, peer["descriptor"], peer["descriptor"]["peer_id"], canonical(body).decode())

    def decrypted(envelope):
        return json.loads(open_envelope(envelope, peer["descriptor"], identity, box))

    def lookup(field, index, ack=False):
        if not args.lab_bootstrap:
            # Publishing a full part is paced and can take several minutes.
            wait = 90 if ack else min(1200, args.timeout)
            return get(ses, bytes.fromhex(peer[field]), salt(args.session, index, ack), timeout=wait)[0]
        # Short polling is confined to the private lab; public DHT traffic stays paced.
        deadline = time.monotonic() + (30 if ack else 90)
        while time.monotonic() < deadline:
            try:
                return get(ses, bytes.fromhex(peer[field]), salt(args.session, index, ack),
                           timeout=min(3, deadline - time.monotonic()))[0]
            except TimeoutError:
                pass
        raise TimeoutError("DHT item unavailable")

    def publish_ack(index, envelope):
        put(ses, private, offer, "receipt", salt(args.session, index, True), envelope)

    def save_state(state):
        atomic_json(directory / "state.json", state)

    def checkpoint():
        path = directory / "state.json"
        if not path.exists():
            return None
        state = read_json(path)
        require(state["role"] == args.role and state["peer"] == peer["descriptor"]["peer_id"]
                and state["local"] == identity.peer_id, "checkpoint identity mismatch")
        return state

    def alarm(signum, frame):
        raise Deadline()

    signal.signal(signal.SIGALRM, alarm)
    signal.alarm(args.timeout)
    stage = "preflight"
    try:
        state = checkpoint()
        if args.role == "send":
            source = args.file.absolute()
            require(source.is_file() and not source.is_symlink(), "invalid source")
            require(0 < source.stat().st_size <= args.max_bytes, "logical size exceeds policy")
        stage = "bootstrap"
        ses = make_session(args.lab_bootstrap, args.bootstrap)
        if args.role == "send":
            size = source.stat().st_size
            require(0 < size <= args.max_bytes, "logical size exceeds policy")
            digest = file_hash(source)
            if state is None:
                state = {"role": "send", "local": identity.peer_id, "peer": peer["descriptor"]["peer_id"],
                         "path": str(source), "size": size, "sha256": digest, "next": 0, "republications": 0}
                save_state(state)
            require(state["path"] == str(source) and state["size"] == size and state["sha256"] == digest,
                    "source changed since checkpoint")
            count = (size + PART_BYTES - 1) // PART_BYTES
            with source.open("rb") as stream:
                for index in range(state["next"], count + 1):
                    stage = f"send_{index}"
                    packet = directory / f"packet-{index}.json"
                    reused = packet.exists()
                    if reused:
                        saved = read_json(packet)
                    elif index == 0:
                        saved = {"envelope": encrypted([1, args.session.hex, 0, size, digest, PART_BYTES])}
                        write_new(packet, canonical(saved))
                    else:
                        stream.seek((index - 1) * PART_BYTES)
                        data = stream.read(min(PART_BYTES, size - (index - 1) * PART_BYTES))
                        require(len(data) == min(PART_BYTES, size - (index - 1) * PART_BYTES), "source changed")
                        manifest, items = bundle(data)
                        body = [1, args.session.hex, index, manifest["root"], manifest["size"],
                                manifest["sha256"], manifest["key"], manifest["nonce"]]
                        saved = {"envelope": encrypted(body), "items": items}
                        write_new(packet, canonical(saved))
                    envelope = saved["envelope"]
                    published = directory / f"published-{index}.json"
                    complete = reused and (index == 0 or
                               (published.exists() and len(read_json(published)) == len(saved["items"])))
                    expected = [1, args.session.hex, index, envelope["id"], "ok",
                                digest if index == count else None]
                    if reused:
                        try:
                            ack = decrypted(lookup("receipt_key", index, True))
                            require(ack == expected, "unexpected receipt")
                        except TimeoutError:
                            pass
                        else:
                            state["next"] = index + 1
                            save_state(state)
                            emit("delivered", index=index, parts=count)
                            continue
                    for attempt in range(3):
                        if reused or attempt:
                            state["republications"] += 1
                            save_state(state)
                        # Retry the small manifest first when all items were published.
                        if index and not (complete and attempt == 0):
                            publish_window(ses, saved["items"], published,
                                           interval=0.05 if args.lab_bootstrap else 2.5,
                                           fresh=attempt > 0)
                        put(ses, private, offer, "mailbox", salt(args.session, index), envelope)
                        try:
                            ack = decrypted(lookup("receipt_key", index, True))
                            require(ack == expected, "unexpected receipt")
                            break
                        except TimeoutError:
                            if attempt == 2:
                                raise
                    state["next"] = index + 1
                    save_state(state)
                    emit("delivered", index=index, parts=count)
                    if args.stop_after and index == args.stop_after:
                        emit("paused", next=state["next"])
                        return
            emit("completed", bytes=size, sha256=digest, republications=state["republications"],
                 peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        else:
            output = args.output.absolute()
            part = output.with_name(output.name + f".{args.session}.part")
            if state is None:
                require(not output.exists() and not output.is_symlink() and not part.exists()
                        and not part.is_symlink(), "output already exists")
                envelope = lookup("mailbox_key", 0)
                header = decrypted(envelope)
                require(isinstance(header, list) and len(header) == 6 and header[:3] == [1, args.session.hex, 0]
                        and type(header[3]) is int and 0 < header[3] <= args.max_bytes
                        and isinstance(header[4], str) and len(header[4]) == 64
                        and all(c in "0123456789abcdef" for c in header[4]) and header[5] == PART_BYTES,
                        "invalid transfer header")
                state = {"role": "receive", "local": identity.peer_id, "peer": peer["descriptor"]["peer_id"],
                         "path": str(output), "size": header[3], "sha256": header[4], "next": 0}
                save_state(state)
            require(state["path"] == str(output) and state["size"] <= args.max_bytes, "output policy mismatch")
            size, digest = state["size"], state["sha256"]
            count = (size + PART_BYTES - 1) // PART_BYTES
            recover_retries = 0
            if state["next"]:
                last = state["next"] - 1
                publish_ack(last, read_json(directory / f"ack-{last}.json"))
            for index in range(state["next"], count + 1):
                stage = f"receive_{index}"
                envelope = lookup("mailbox_key", index)
                body = decrypted(envelope)
                require(isinstance(body, list) and body[:3] == [1, args.session.hex, index], "unexpected part")
                if index == 0:
                    require(body == [1, args.session.hex, 0, size, digest, PART_BYTES], "header changed")
                    if not part.exists():
                        write_new(part, b"")
                else:
                    require(len(body) == 8 and not part.is_symlink(), "invalid part")
                    manifest = {"v": 1, "root": body[3], "size": body[4], "sha256": body[5],
                                "key": body[6], "nonce": body[7]}
                    validate_manifest(manifest)
                    stage = f"recover_{index}"
                    for attempt in range(6):
                        try:
                            data = recover(ses, manifest)
                            break
                        except ValueError as exc:
                            if str(exc) != "DHT chunks unavailable" or attempt == 5:
                                raise
                            recover_retries += 1
                            emit("retrying", index=index, attempt=attempt + 1)
                            time.sleep(3)
                    expected_size = min(PART_BYTES, size - (index - 1) * PART_BYTES)
                    require(len(data) == expected_size, "invalid part length")
                    if index == count and output.exists():
                        require(not output.is_symlink() and output.stat().st_size == size
                                and file_hash(output) == digest, "output already exists")
                    else:
                        require(part.is_file() and not part.is_symlink(), "missing partial output")
                        with part.open("r+b") as stream:
                            stream.seek((index - 1) * PART_BYTES)
                            stream.write(data)
                            stream.flush()
                            os.fsync(stream.fileno())
                        if index == count:
                            require(part.stat().st_size == size and file_hash(part) == digest, "digest mismatch")
                            os.link(part, output)
                            part.unlink()
                ack = encrypted([1, args.session.hex, index, envelope["id"], "ok", digest if index == count else None])
                atomic_json(directory / f"ack-{index}.json", ack)
                state["next"] = index + 1
                save_state(state)
                stage = f"ack_{index}"
                publish_ack(index, ack)
                emit("received", index=index, parts=count)
                if args.stop_after and index == args.stop_after:
                    emit("paused", next=state["next"])
                    return
            emit("completed", bytes=size, sha256=digest, recover_retries=recover_retries,
                 peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    except Deadline:
        emit("stopped", reason="timeout", stage=stage)
        raise SystemExit(1) from None
    except Exception as exc:
        safe = {"DHT chunks unavailable", "DHT item unavailable", "DHT operation timed out",
                "digest mismatch", "invalid part length", "invalid transfer header", "source changed",
                "unexpected receipt", "public DHT bootstrap timed out", "invalid source",
                "logical size exceeds policy"}
        emit("failed", error=type(exc).__name__, stage=stage,
             detail=str(exc) if str(exc) in safe else "operation failed")
        raise SystemExit(1) from None
    finally:
        signal.alarm(0)
        lock.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
