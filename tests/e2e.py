"""Linux: two temporary, loopback-only OpenSSH instances, no production config."""

import json
import os
import pwd
import socket
import subprocess as sp
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

KD = str(Path(sys.argv[1] if len(sys.argv) > 1 else "target/debug/keydock").resolve())
procs = []
user = pwd.getpwuid(os.getuid()).pw_name
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def run(*args, ok=True, **kw):
    p = sp.run(args, capture_output=True, text=True, timeout=30, **kw)
    if (p.returncode == 0) != ok:
        raise RuntimeError(f"Unexpected status {p.returncode} for {args[0:2]}: {p.stderr}")
    return p.stdout.strip()


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def start(*args):
    p = sp.Popen(args, stdout=sp.DEVNULL)
    procs.append(p)
    return p


def serve():
    proc = start(KD, "serve", "owner/trust.json", "state.db", "--listen", addr)
    for _ in range(100):
        try:
            with opener.open(url + "/healthz", timeout=1) as r:
                if r.read() == b"ok\n" and proc.poll() is None:
                    return proc
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("startup failed")


def api(path="state", data=None, status=200, bearer=None):
    request = urllib.request.Request(
        url + "/v1/" + path,
        method="GET" if data is None else "PUT",
        data=None if data is None else json.dumps(data).encode(),
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + (bearer or admin),
        },
    )
    try:
        r = opener.open(request, timeout=5)
    except urllib.error.HTTPError as exc:
        r = exc
    with r:
        assert r.status == status, (path, r.status)
        return json.load(r) if status == 200 else None


def sshd(name):
    root = Path(name).resolve()
    root.mkdir(mode=0o755)
    number = port()
    cfg = root / "sshd_config"
    cfg.write_text(f"""ListenAddress 127.0.0.1
Port {number}
HostKey {root.parent}/host
PidFile {root}/pid
AuthorizedKeysFile {root.parent}/rescue.pub {root}/{user}
AllowUsers {user}
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
ForceCommand /usr/bin/true
DisableForwarding yes
PermitTTY no
PermitUserRC no
LogLevel ERROR
""")
    run("/usr/sbin/sshd", "-t", "-f", cfg)
    p = start("/usr/sbin/sshd", "-D", "-e", "-f", cfg)
    known = root / "known_hosts"
    known.write_text(f"[127.0.0.1]:{number} " + Path("host.pub").read_text())
    time.sleep(0.3)
    assert p.poll() is None

    def check(key, ok=True):
        result = sp.run(
            [
                "ssh",
                "-F",
                "/dev/null",
                "-oBatchMode=yes",
                "-oIdentitiesOnly=yes",
                "-oIdentityAgent=none",
                "-oStrictHostKeyChecking=yes",
                "-oUserKnownHostsFile=" + str(known),
                "-p",
                str(number),
                "-i",
                key,
                user + "@127.0.0.1",
                "true",
            ],
            text=True,
            capture_output=True,
            timeout=10,
        )
        if ok:
            assert result.returncode == 0, result.stderr
        else:
            assert result.returncode == 255 and "Permission denied" in result.stderr, result.stderr

    return check


def sync(name, *flags, ok=True):
    run(KD, "sync", name + ".json", name + "/" + user, *flags, ok=ok)


def review():
    return run(KD, "review", "owner").split("Review SHA256: ")[1].splitlines()[0]


def test():
    global admin, addr, url
    addr = "127.0.0.1:" + str(port())
    url = "http://" + addr
    for k in ("host", "rescue", "device"):
        run("ssh-keygen", "-q", "-t", "ed25519", "-f", k, "-N", "")
    pub = Path("device.pub").read_text()
    assert run(KD, "fingerprint", input=pub) == run("ssh-keygen", "-lf", "device.pub").split()[1]
    run(KD, "init", "owner", url)
    admin = Path("owner/admin.token").read_text().strip()
    server = serve()
    api(bearer="wrong", status=401)
    api("release", {}, 401)
    api("draft", {}, 401, bearer=json.loads(Path("owner/owner.json").read_text())["publisher"])
    api("draft", {}, 401, bearer="0" * 64)
    d = api()["draft"]
    d["policy"] = {
        "devices": [dict(name="laptop", key=" ".join(pub.split()[:2]), targets=["a", "b"])],
        "targets": [dict(id=i, login=user) for i in ("a", "b")],
    }
    d = api("draft", d)
    stale = review()
    d = api("draft", d)
    api("draft", dict(d, revision=0), 409)
    run(KD, "publish", "owner", stale, ok=False)
    run(KD, "publish", "owner", review())
    run(KD, "retry", "owner")
    api("release", json.loads(Path("owner/release-1.json").read_text()), 401)
    a, b = sshd("a"), sshd("b")
    a("device", False)
    for i in ("a", "b"):
        run(KD, "export", "owner", i, i + ".json")
        sync(i, "--bootstrap")
        sync(i, "--bootstrap", ok=False)
        sync(i)
    api("targets/b", bearer=json.loads(Path("a.json").read_text())["token"], status=401)
    assert len(api()["reports"]) == 2
    a("device")
    b("device")
    a("rescue")
    print("PASS: CLI, concurrency, token isolation, two SSH targets and recovery access")
    server.terminate()
    server.wait(5)
    sync("a", ok=False)
    a("device")
    server = serve()
    assert api()["seq"] == 1
    d["policy"]["devices"][0]["targets"] = ["b"]
    api("draft", d)
    run(KD, "publish", "owner", review(), ok=False)
    run(KD, "publish", "owner", review(), "--allow-clear")
    sync("a")
    sync("b")
    a("device", False)
    b("device")
    a("rescue")
    print("PASS: outage, SQLite restart, selective revocation, independent fallback")
    managed = Path("b") / user
    managed.write_text(managed.read_text() + "# unauthorized edit\n")
    sync("b", ok=False)
    managed.unlink()
    sync("b", ok=False)
    print("PASS: local alteration and missing-state fail closed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=Path.home()) as work:
        os.chdir(work)
        try:
            test()
        finally:
            for child in procs:
                if child.poll() is None:
                    child.terminate()
                child.wait(5)
