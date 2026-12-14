"""Exercise upgrade, lost acknowledgements, and per-target storage on loopback."""

import json
import os
import socket
import sqlite3
import subprocess as sp
import sys
import tempfile
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

new = Path(sys.argv[1]).resolve()
old = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else new
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def run(*args, ok=True):
    r = sp.run(args, capture_output=True, text=True, timeout=30)
    if (r.returncode == 0) != ok:
        raise RuntimeError(f"{args[1]} returned {r.returncode}: {r.stderr}")
    return r.stdout if ok else r.stderr


def state(draft=None):
    req = urllib.request.Request(
        url + ("/v1/state" if draft is None else "/v1/draft"),
        method="GET" if draft is None else "PUT",
        headers={"Authorization": "Bearer " + admin, "Content-Type": "application/json"},
        data=None if draft is None else json.dumps(draft).encode(),
    )
    with opener.open(req, timeout=10) as res:
        return json.load(res)


@contextmanager
def relay(binary):
    proc = sp.Popen([binary, "serve", "owner/trust.json", "state.db", "--listen", addr])
    try:
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError("relay exited during startup")
            try:
                state()
                break
            except OSError:
                time.sleep(0.05)
        else:
            raise RuntimeError("startup timeout")
        yield
    finally:
        proc.terminate()
        proc.wait(5)


def publish(binary, clear=False):
    digest = run(binary, "review", "owner").split("Review SHA256: ")[1].splitlines()[0]
    run(binary, "publish", "owner", digest, *(["--allow-clear"] if clear else []))


def test():
    with relay(old):
        draft = state()["draft"]
        draft["policy"] = {
            "devices": [{"name": "test", "targets": ["first"], "key": pub}],
            "targets": [{"id": "first", "login": "deploy"}],
        }
        state(draft)
        publish(old)
        run(old, "export", "owner", "first", "node.json")
        run(old, "sync", "node.json", "managed/deploy", "--bootstrap")
        initial = state()
        file = Path("managed/deploy")
        original = file.read_bytes()
        node = Path("node.json")
    # In CI, emulate the exact v0.1.0 state layout without downloading old binaries.
    if new == old:
        with sqlite3.connect("state.db") as db:
            data = json.loads(db.execute("SELECT data FROM state").fetchone()[0])
            data["reports"] = initial["reports"]
            db.execute("UPDATE state SET data=?", (json.dumps(data).encode(),))
            db.execute("DROP TABLE feeds")
            db.execute("DROP TABLE receipts")
        path = Path("owner/owner.json")
        owner = json.loads(path.read_text())
        owner.pop("confirmed")
        path.write_text(json.dumps(owner))
    with relay(new):
        assert state()["reports"] == initial["reports"]
        run(new, "export", "owner", "first", "legacy.json")
        assert node.read_bytes() == Path("legacy.json").read_bytes()
        run(new, "sync", node, file)
        assert file.read_bytes() == original
        node.chmod(0o644)
        assert "private" in run(new, "sync", node, file, ok=False)
        node.chmod(0o600)
        Path("linked").symlink_to(node)
        run(new, "sync", "linked", file, ok=False)
        # An unacknowledged publish cannot bootstrap a node. Retry the same envelope.
        owner_path = Path("owner/owner.json")
        owner = json.loads(owner_path.read_text())
        owner["confirmed"] = 0
        owner_path.write_text(json.dumps(owner))
        assert "not confirmed" in run(new, "export", "owner", "first", "new.json", ok=False)
        run(new, "retry", "owner")
        run(new, "export", "owner", "first", "new.json")
        assert node.read_bytes() == Path("new.json").read_bytes()
        # Guard against rewriting the entire policy on each periodic heartbeat.
        with sqlite3.connect("state.db") as db:
            db.execute(
                "CREATE TRIGGER guard BEFORE UPDATE ON state BEGIN SELECT RAISE(ABORT,'snapshot rewritten'); END;"
            )
        run(new, "sync", node, file)
        with sqlite3.connect("state.db") as db:
            db.execute("DROP TRIGGER guard")
        draft = state()["draft"]
        draft["policy"]["devices"] = []
        state(draft)
        # Fail after signing but before the relay commits. The next review must
        # still show the removal against v1 and retry must reuse the signed v2.
        digest = run(new, "review", "owner").split("Review SHA256: ")[1].splitlines()[0]
        with sqlite3.connect("state.db") as db:
            db.execute(
                "CREATE TRIGGER interrupt BEFORE UPDATE ON state "
                "BEGIN SELECT RAISE(ABORT,'interrupted upload'); END;"
            )
        run(new, "publish", "owner", digest, "--allow-clear", ok=False)
        assert state()["seq"] == 1
        assert "not confirmed" in run(new, "export", "owner", "first", "lost.json", ok=False)
        assert "- SHA256:" in run(new, "review", "owner")
        with sqlite3.connect("state.db") as db:
            db.execute("DROP TRIGGER interrupt")
        run(new, "retry", "owner")
        assert state()["seq"] == 2
        run(new, "sync", node, file)
        assert pub not in file.read_text()
        assert state()["reports"]["first"][0]["seq"] == 2
        # Concurrent writers with the same revision must not overwrite one another.
        current = state()["draft"]

        def save(_):
            try:
                state(current)
                return 200
            except urllib.error.HTTPError as e:
                return e.code

        with ThreadPoolExecutor(4) as pool:
            assert sorted(pool.map(save, range(4))) == [200, 409, 409, 409]
    with relay(new):
        assert state()["reports"]["first"][0]["seq"] == 2
        run(new, "sync", node, file)
    print(
        "PASS: upgrade, signed file continuity, secret modes, retries, isolated receipts, concurrent edits"
    )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        os.chdir(directory)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            addr = "127.0.0.1:" + str(s.getsockname()[1])
        url = "http://" + addr
        run(old, "init", "owner", url)
        admin = Path("owner/admin.token").read_text().strip()
        Path("managed").mkdir(mode=0o755)
        run("ssh-keygen", "-q", "-t", "ed25519", "-f", "key", "-N", "")
        pub = " ".join(Path("key.pub").read_text().split()[:2])
        test()
