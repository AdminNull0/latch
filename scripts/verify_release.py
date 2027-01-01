"""Validate release archives and write a manifest, runtime SBOM and checksums."""
import email
import hashlib
import importlib.metadata
import json
import pathlib
import re
import sys
import tarfile
import tomllib
import zipfile


def safe(name):
    p = pathlib.PurePosixPath(name)
    return (not p.is_absolute() and ".." not in p.parts and "\\" not in name and
            not re.match(r"^[a-zA-Z]:", name) and
            not re.search(r"(^|/)([^/]*identity[^/]*\.json|box\.json|ratchet-key\.json|"
                          r"[^/]*box-key[^/]*\.json|\.env(?:\.[^/]*)?)(/|$)|"
                          r"\.(key|pem|db|sqlite|invite)(?:-(?:wal|shm|journal))?$", name, re.I))


def main():
    root, commit, runtime = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("a full source commit is required")
    wheel, sdist, npm = (next(root.glob(pattern)) for pattern in ("*.whl", "*.tar.gz", "*.tgz"))
    with zipfile.ZipFile(wheel) as archive:
        names = archive.namelist()
        assert all(safe(n) for n in names)
        assert "latch/task_runtime.py" in names and "latch/trust.py" in names
        meta = email.message_from_bytes(archive.read(next(n for n in names if n.endswith(".dist-info/METADATA"))))
        assert meta["Name"] == "latch-sdk"
        assert any(n.endswith("/LICENSE-MIT") for n in names)
        assert any(n.endswith("/LICENSE-APACHE") for n in names)
        version = meta["Version"]
    for path in (sdist, npm):
        with tarfile.open(path) as archive:
            members = archive.getmembers()
            assert all(safe(m.name) and not (m.issym() or m.islnk()) for m in members)
            if path == npm:
                package = json.load(archive.extractfile("package/package.json"))
                assert package["name"] == "@latch/sdk" and package["version"] == version
                assert any(m.name == "package/src/task-runtime.js" for m in members)
            else:
                info = next(m for m in members if m.name.endswith("/PKG-INFO"))
                assert email.message_from_bytes(archive.extractfile(info).read())["Version"] == version
    components = []
    for dist in importlib.metadata.distributions(path=[runtime]):
        name = dist.metadata["Name"]
        components.append({"type": "library", "name": name, "version": dist.version,
                           "purl": f"pkg:pypi/{re.sub(r'[-_.]+', '-', name).lower()}@{dist.version}"})
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "components": sorted(components, key=lambda c: c["name"].lower())}
    (root / "python-sbom.cdx.json").write_text(json.dumps(sbom, indent=2) + "\n")
    manifest = {"version": version, "source_commit": commit, "packages": [wheel.name, sdist.name, npm.name]}
    (root / "release.json").write_text(json.dumps(manifest, indent=2) + "\n")
    files = sorted(p for p in root.iterdir() if p.name != "SHA256SUMS")
    (root / "SHA256SUMS").write_text("".join(hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name + "\n" for p in files))


if __name__ == "__main__":
    main()
