"""Build deterministic release archives from tested binaries and a Cargo vendor tree."""

import argparse
import gzip
import hashlib
import io
import json
import tarfile
from pathlib import Path

import tomllib

ROOT = Path(__file__).resolve().parents[1]
FILES = (
    "README.md",
    "LICENSE",
    "SECURITY.md",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "docs/operations.md",
    "docs/zh-CN.md",
    "docs/console.png",
    "docs/mobile.png",
    "deploy/keydock-sync@.service",
    "deploy/keydock-sync@.timer",
    "tools/ssh-capabilities.sh",
)


def inventory(vendor: Path, version: str):
    """Include build and platform dependencies, even for inactive targets."""
    components = []
    notices = ["Dependency notices from Cargo.lock (all targets and build dependencies)."]
    for package in tomllib.loads((ROOT / "Cargo.lock").read_text())["package"]:
        name, ver = package["name"], package["version"]
        if "source" not in package:
            if (name, ver) != ("keydock", version):
                raise ValueError(f"Unexpected local dependency or stale lockfile: {name} {ver}")
            continue
        checksum = package["checksum"]
        for directory in (vendor / f"{name}-{ver}", vendor / name):
            manifest = directory / "Cargo.toml"
            if not manifest.exists():
                continue
            meta = tomllib.loads(manifest.read_text())["package"]
            if (meta["name"], meta["version"]) == (name, ver):
                break
        else:
            raise ValueError(f"Missing vendored dependency: {name} {ver}")
        if json.loads((directory / ".cargo-checksum.json").read_text())["package"] != checksum:
            raise ValueError(f"Checksum mismatch: {name} {ver}")
        components.append(
            {
                "type": "library",
                "name": name,
                "version": ver,
                "purl": f"pkg:cargo/{name}@{ver}",
                "hashes": [{"alg": "SHA-256", "content": checksum}],
            }
        )
        notices.append(
            f"\n### {name} {ver} — {meta.get('license', 'see below')} — https://crates.io/crates/{name}/{ver}"
        )
        for path in sorted(directory.iterdir()):
            if path.is_file() and path.name.upper().startswith(
                ("LICENSE", "COPYING", "NOTICE", "COPYRIGHT", "UNLICENSE")
            ):
                notices.append(path.read_text(errors="replace"))
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "keydock", "version": version}},
        "components": components,
    }
    return bom, "\n".join(notices).encode()


def archive(out, name, binary, notices):
    entries = {"keydock": binary.read_bytes(), "THIRD-PARTY.txt": notices}
    entries.update({path: (ROOT / path).read_bytes() for path in FILES})
    with (
        (out / f"{name}.tar.gz").open("xb") as raw,
        gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as compressed,
        tarfile.open(fileobj=compressed, mode="w") as tar,
    ):
        for path, contents in entries.items():
            info = tarfile.TarInfo(f"{name}/{path}")
            info.size = len(contents)
            info.mode = 0o755 if path == "keydock" or path.endswith(".sh") else 0o644
            tar.addfile(info, io.BytesIO(contents))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vendor", type=Path, required=True)
    parser.add_argument("--linux-x86-64", type=Path, required=True)
    parser.add_argument("--macos-arm64", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="new directory")
    args = parser.parse_args()
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]["version"]
    bom, notices = inventory(args.vendor, version)
    out = args.out
    out.mkdir()
    for target, binary in (("linux-x86_64", args.linux_x86_64), ("macos-arm64", args.macos_arm64)):
        archive(out, f"keydock-{version}-{target}", binary, notices)
    (out / f"keydock-{version}.cdx.json").write_text(json.dumps(bom, indent=2) + "\n")
    checksums = [
        f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}\n" for f in sorted(out.iterdir())
    ]
    (out / "SHA256SUMS").write_text("".join(checksums))


if __name__ == "__main__":
    main()
