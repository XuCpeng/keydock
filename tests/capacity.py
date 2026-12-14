"""Exercise all documented device/target slots against a disposable relay."""

import json
import socket
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

binary = Path(sys.argv[1]).resolve()
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def run(*args):
    return subprocess.check_output([binary, *args], cwd=work, text=True, timeout=60)


def request(path, data=None):
    req = urllib.request.Request(
        url + "/v1/" + path,
        headers={"Authorization": "Bearer " + admin, "Content-Type": "application/json"},
        data=json.dumps(data).encode() if data else None,
        method="PUT" if data else "GET",
    )
    with opener.open(req, timeout=30) as response:
        return json.load(response)


def device(i):
    # Generate valid public keys without keeping private keys.
    p = Path(work) / "temp"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-f", p, "-N", ""], check=True)
    text = p.with_suffix(".pub").read_text()
    p.unlink()
    p.with_suffix(".pub").unlink()
    return {"name": f"device-{i}", "key": " ".join(text.split()[:2]), "targets": ids}


with tempfile.TemporaryDirectory() as work, socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    addr = "127.0.0.1:" + str(sock.getsockname()[1])
    sock.close()
    url = "http://" + addr
    run("init", "owner", url)
    admin = (Path(work) / "owner/admin.token").read_text().strip()
    server = subprocess.Popen(
        [binary, "serve", "owner/trust.json", "relay.db", "--listen", addr], cwd=work
    )
    try:
        ids = [f"host-{i:03d}".ljust(48, "x") for i in range(100)]
        policy = {
            "targets": [{"id": i, "login": "deploy"} for i in ids],
            "devices": [device(i) for i in range(128)],
        }
        request("draft", {"revision": 0, "policy": policy})
        digest = run("review", "owner").split("Review SHA256: ")[1].strip()
        run("publish", "owner", digest)
        assert "128 devices" in run("status", "owner")
        run("export", "owner", ids[-1], "node.json")
        (Path(work) / "managed").mkdir(mode=0o700)
        run("sync", "node.json", "managed/deploy", "--bootstrap")
        assert (
            len(
                [
                    line
                    for line in (Path(work) / "managed/deploy").read_text().splitlines()
                    if line.startswith("ssh-")
                ]
            )
            == 128
        )
        assert request("state")["reports"][ids[-1]][0]["seq"] == 1
        print(
            "PASS: 128 devices × 100 long target IDs, review, publish, status, export, sync, receipt"
        )
    finally:
        server.terminate()
        server.wait(5)
