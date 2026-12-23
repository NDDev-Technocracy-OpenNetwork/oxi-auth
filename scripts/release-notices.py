"""Third-party notices for the Linux server. Run from the workspace root."""

import hashlib
import json
import re
import subprocess
import tomllib
from collections import defaultdict
from pathlib import Path

TARGET = "x86_64-unknown-linux-gnu"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
VERIFIER = "https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify"
GIT_SOURCE = f"git+{VERIFIER}?tag=v0.4.0"
SERVER = "oxi-auth-server"
LOCAL = re.compile(rb"file://|/(home|Users|root|tmp|var/tmp|dev/shm)/|[.]cargo/")


def dependencies():
    cmd = f"cargo metadata --locked --format-version 1 --filter-platform {TARGET}"
    data = json.loads(subprocess.check_output(cmd.split()))
    packages = {p["id"]: p for p in data["packages"]}
    nodes = {n["id"]: n["deps"] for n in data["resolve"]["nodes"]}
    members = data["workspace_members"]
    (server,) = [i for i in members if packages[i]["name"] == SERVER]
    pending, seen = [server], set()
    while pending:
        ident = pending.pop()
        if ident in seen:
            continue
        seen.add(ident)
        pkg = packages[ident]
        if any("proc-macro" in t["kind"] for t in pkg["targets"]):
            continue
        if ident not in members:
            yield pkg
        for dep in nodes[ident]:
            if any(k["kind"] is None for k in dep["dep_kinds"]):
                pending.append(dep["pkg"])


def read_notice(path):
    if path.resolve() != path:
        raise SystemExit("Invalid license path")
    text = path.read_bytes()
    if not text.strip() or LOCAL.search(text):
        raise SystemExit("Empty notice or local path in notice")
    return text


def documents(root, pkg, mit):
    licenses = set()
    if pkg["license_file"]:
        licenses.add(root / pkg["license_file"])
    for f in sorted(root.rglob("*")):
        if not f.is_file():
            continue
        if (
            f.name.upper().startswith(("LICENSE", "LICENCE", "UNLICENSE", "COPYING"))
            or f.parent.name.upper() == "LICENSES"
        ):
            licenses.add(f)
        elif f.name.upper().startswith(("COPYRIGHT", "NOTICE", "AUTHORS")):
            yield str(f.relative_to(root)), read_notice(f)
    if pkg["source"].startswith("git+"):
        yield "Repository NOTICE", read_notice(root.parents[1] / "NOTICE")
    if licenses:
        for f in sorted(licenses):
            yield str(f.relative_to(root)), read_notice(f)
        return

    # These crates declare a license but omit its text. Keep source attributions.
    name = pkg["name"]
    if name in {"ts-rs", "rlibphonenumber"}:
        lines = {
            line.strip(b" */")
            for f in root.rglob("*")
            if f.is_file()
            for line in f.read_bytes().splitlines()
            if b"copyright" in line.lower()
        }
        if not lines or any(LOCAL.search(line) for line in lines):
            raise SystemExit(f"Review source notices for {name}")
        yield "Source notices", b"\n".join(sorted(lines))
    if name in {"base64-simd", "vsimd", "ts-rs"} and pkg["license"] == "MIT":
        path = mit
        digest = "23f18e03dc49df91622fe2a76176497404e46ced8a715d9d2b67a7446571cca3"
    elif name in {"kbkdf", "zeroes_itoa", "rlibphonenumber"} and pkg["license"] in {
        "Apache-2.0",
        "MIT OR Apache-2.0",
    }:
        path = Path("/usr/share/common-licenses/Apache-2.0")
        digest = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"
    elif pkg["license"] == "MPL-2.0":
        path = Path("/usr/share/common-licenses/MPL-2.0")
        digest = "fab3dd6bdab226f1c08630b1dd917e11fcb4ec5e1e020e2c16f83a0a13863e85"
    else:
        raise SystemExit(f"Missing license text for {name}")
    text = path.read_bytes()
    if hashlib.sha256(text).hexdigest() != digest:
        raise SystemExit(f"Review standard license text for {name}")
    yield f"Standard {path.name} text", text


def main():
    lock = tomllib.loads(Path("Cargo.lock").read_text())
    checksums = {
        (p["name"], p["version"]): p["checksum"]
        for p in lock["package"]
        if p.get("source") == REGISTRY
    }
    packages = sorted(dependencies(), key=lambda p: (p["name"], p["version"]))
    (serde,) = [p for p in packages if p["name"] == "serde"]
    mit = Path(serde["manifest_path"]).with_name("LICENSE-MIT")
    texts = defaultdict(list)
    print(f"{SERVER} ({TARGET}), normal Cargo dependencies including optional code")
    print("Download unmodified sources, including MPL-2.0 packages, at the URLs below.")
    print("Package, version, declared license, source URL, SHA-256 or Git revision\n")
    for pkg in packages:
        name, version, source = pkg["name"], pkg["version"], pkg["source"]
        label = f"{name} {version}"
        if source == REGISTRY:
            url = f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
            ref = checksums[name, version]
        elif source and source.partition("#")[0] == GIT_SOURCE:
            ref = source.partition("#")[2]
            if not re.fullmatch("[0-9a-f]{40}", ref):
                raise SystemExit(f"Missing Git revision for {label}")
            url = f"{VERIFIER}/tree/{ref}"
        else:
            raise SystemExit(f"Review source for {label}")
        print(label, pkg["license"] or "See license file", url, ref)
        root = Path(pkg["manifest_path"]).parent.resolve()
        for title, text in documents(root, pkg, mit):
            texts[text].append(f"{label} / {title}")
    for text, titles in texts.items():
        print("\n" + "=" * 72)
        print(*titles, sep="\n")
        print("\n" + text.decode())


if __name__ == "__main__":
    main()
