#!/usr/bin/env python3
"""Validate QwenWork release identity and its public four-locale descriptor."""
import json
import re
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile

PLUGIN_ID = "omc-qwenwork-oauth"
ROOT = Path(__file__).resolve().parents[2]
LICENSE_FILES = ("LICENSE", "NOTICE.md")
TARGETS = {
    ("linux", "amd64"): "so",
    ("linux", "arm64"): "so",
    ("darwin", "amd64"): "dylib",
    ("darwin", "arm64"): "dylib",
    ("windows", "amd64"): "dll",
    ("windows", "arm64"): "dll",
}


def read_metadata(root=ROOT, version=None, tag=None):
    raw = (root / "go/assets/omc.json").read_bytes()
    descriptor = json.loads(raw.decode("utf-8"))
    if descriptor.get("plugin_id") != PLUGIN_ID:
        raise ValueError(f"descriptor plugin_id must be {PLUGIN_ID}")
    actual_version = descriptor.get("plugin_version")
    if not isinstance(actual_version, str) or not re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", actual_version):
        raise ValueError("descriptor must have an exact release version X.Y.Z")
    if version is not None and version != actual_version:
        raise ValueError("build version differs from descriptor plugin_version")
    if tag is not None and tag != "v" + actual_version:
        raise ValueError("release tag differs from descriptor plugin_version")
    i18n = descriptor.get("i18n")
    descriptions = i18n.get("description") if isinstance(i18n, dict) else None
    if not isinstance(descriptions, dict) or set(descriptions) != {"zh", "en", "zh-Hant", "ms"}:
        raise ValueError("descriptor must contain the four approved description locales")
    if any(not isinstance(text, str) or not text.strip() for text in descriptions.values()):
        raise ValueError("localized descriptions must be nonempty public text")
    return actual_version, raw


def write_checksum(path):
    digest = sha256(path.read_bytes()).hexdigest()
    path.with_name(path.name + ".sha256").write_text(f"{digest}  {path.name}\n", encoding="utf-8")


def verify_checksum(path):
    expected = f"{sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
    if path.with_name(path.name + ".sha256").read_text(encoding="utf-8") != expected:
        raise ValueError(f"{path.name}: checksum sidecar differs from file bytes")


def verify_distribution(directory, descriptor, version):
    attachment = directory / f"{PLUGIN_ID}.omc.json"
    if attachment.read_bytes() != descriptor:
        raise ValueError("release attachment differs from descriptor source")
    verify_checksum(attachment)
    expected = {f"{PLUGIN_ID}_{version}_{goos}_{goarch}.zip" for goos, goarch in TARGETS}
    if {path.name for path in directory.glob("*.zip")} != expected:
        raise ValueError("release must contain exactly the six expected platform archives")
    for (goos, goarch), ext in TARGETS.items():
        archive = directory / f"{PLUGIN_ID}_{version}_{goos}_{goarch}.zip"
        verify_checksum(archive)
        with ZipFile(archive) as zipped:
            if zipped.namelist() != [f"{PLUGIN_ID}.{ext}", *LICENSE_FILES]:
                raise ValueError(f"{archive.name}: unexpected archive members")
            for name in LICENSE_FILES:
                if zipped.read(name) != (ROOT / name).read_bytes():
                    raise ValueError(f"{archive.name}: {name} differs from source")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--version")
    parser.add_argument("--tag")
    args = parser.parse_args()
    version, _ = read_metadata(version=args.version, tag=args.tag)
    print(version)


if __name__ == "__main__":
    main()
