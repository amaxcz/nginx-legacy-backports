#!/usr/bin/env python3
"""Check upstream nginx, Ubuntu resolute sources, and module tags, and optionally update sources.lock."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import subprocess
import tempfile
import tomllib
import urllib.request
from pathlib import Path

__version__ = "2026.12.03"

ROOT = Path(__file__).resolve().parent.parent


def fetch_bytes(url: str, timeout: int = 30) -> bytes:
    """Fetch raw bytes from an HTTP(S) URL and ensure a non-empty response."""
    assert url.startswith(("http://", "https://")), f"Unsupported URL scheme: {url!r}"
    assert timeout > 0, f"timeout must be positive, got {timeout}"
    headers = {"User-Agent": "nginx-legacy-backports/1.0"}
    if url.startswith("https://api.github.com/"):
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read()
    assert data, f"Empty response body from {url}"
    return data


def sha256_bytes(data: bytes) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of a byte buffer."""
    assert isinstance(data, (bytes, bytearray)), "data must be bytes-like"
    return hashlib.sha256(data).hexdigest()


def resolve_nginx_stable(pgp_key_rel: str) -> dict:
    """Scrape the latest nginx stable release, verify its PGP signature, and return lock metadata."""
    assert pgp_key_rel, "pgp_key_rel must be non-empty"
    pgp_key = ROOT / pgp_key_rel
    if not pgp_key.is_file():
        raise FileNotFoundError(f"Missing nginx PGP key file: {pgp_key}")

    html = fetch_bytes("https://nginx.org/en/download.html").decode("utf-8", "replace")
    m = re.search(r"Stable version.*?/download/nginx-(\d+\.\d+\.\d+)\.tar\.gz", html, re.S)
    if not m:
        raise RuntimeError("Could not parse latest stable nginx version from nginx.org/en/download.html")
    ver = m.group(1)
    url = f"https://nginx.org/download/nginx-{ver}.tar.gz"
    asc_url = f"https://nginx.org/download/nginx-{ver}.tar.gz.asc"

    tar_bytes = fetch_bytes(url, timeout=60)
    asc_bytes = fetch_bytes(asc_url, timeout=30)
    sha = sha256_bytes(tar_bytes)
    assert len(sha) == 64, f"Unexpected SHA-256 length: {sha!r}"

    blocks = re.findall(
        r"-----BEGIN PGP PUBLIC KEY BLOCK-----.*?-----END PGP PUBLIC KEY BLOCK-----",
        pgp_key.read_text(encoding="utf-8"),
        re.S,
    )
    if not blocks:
        raise RuntimeError(f"No PGP key blocks found in {pgp_key}")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_p = Path(tmp)
        keyring = tmp_p / "nginx.gpg"
        with keyring.open("wb") as out:
            for block in blocks:
                res = subprocess.run(
                    ["gpg", "--dearmor"],
                    input=(block + "\n").encode("utf-8"),
                    capture_output=True,
                    check=True,
                )
                out.write(res.stdout)
        assert keyring.is_file() and keyring.stat().st_size > 0, "Failed to build nginx GPG keyring"
        tar_p = tmp_p / f"nginx-{ver}.tar.gz"
        asc_p = tmp_p / f"nginx-{ver}.tar.gz.asc"
        tar_p.write_bytes(tar_bytes)
        asc_p.write_bytes(asc_bytes)
        subprocess.run(["gpgv", "--keyring", str(keyring), str(asc_p), str(tar_p)], check=True)

    return {
        "version": ver,
        "url": url,
        "asc_url": asc_url,
        "sha256": sha,
        "pgp_key": pgp_key_rel,
    }


def dpkg_gt(a: str, b: str) -> bool:
    """Return True if Debian/upstream version string `a` is strictly greater than `b`."""
    assert a and b, f"Version strings must be non-empty: a={a!r}, b={b!r}"
    res = subprocess.run(["dpkg", "--compare-versions", a, "gt", b], check=False)
    return res.returncode == 0


def resolve_ubuntu_sources_apt(suite: str, packages: list[str]) -> dict[str, dict]:
    """Query highest source versions from GPG-authenticated local apt-cache."""
    assert suite, "suite must be non-empty"
    assert packages, "packages list must be non-empty"
    best: dict[str, dict] = {}
    for pkg in packages:
        assert pkg, "package name must be non-empty"
        out = subprocess.run(
            ["apt-cache", "showsrc", pkg],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        for block in out.split("\n\n"):
            vm = re.search(r"^Version:\s*(\S+)\s*$", block, re.M)
            if not vm:
                continue
            ver = vm.group(1)
            if pkg not in best or dpkg_gt(ver, best[pkg]["version"]):
                best[pkg] = {
                    "package": pkg,
                    "version": ver,
                    "pocket": suite,
                }
    missing = set(packages) - set(best.keys())
    if missing:
        raise RuntimeError(f"Missing Ubuntu source packages in apt-cache: {sorted(missing)}")
    return best


def resolve_ubuntu_sources(suite: str, packages: list[str]) -> dict[str, dict]:
    """Fetch Ubuntu Sources.gz indices over HTTP and pick the highest version per package."""
    assert suite, "suite must be non-empty"
    assert packages, "packages list must be non-empty"
    pockets = [
        ("http://security.ubuntu.com/ubuntu", f"{suite}-security", "main"),
        ("http://security.ubuntu.com/ubuntu", f"{suite}-security", "universe"),
        ("http://archive.ubuntu.com/ubuntu", f"{suite}-updates", "main"),
        ("http://archive.ubuntu.com/ubuntu", f"{suite}-updates", "universe"),
        ("http://archive.ubuntu.com/ubuntu", suite, "main"),
        ("http://archive.ubuntu.com/ubuntu", suite, "universe"),
    ]
    wanted = set(packages)
    best: dict[str, dict] = {}
    for mirror, sname, comp in pockets:
        url = f"{mirror}/dists/{sname}/{comp}/source/Sources.gz"
        try:
            data = gzip.decompress(fetch_bytes(url, timeout=30)).decode("utf-8", "replace")
        except Exception:
            continue
        for block in data.split("\n\n"):
            pm = re.search(r"^Package:\s*(\S+)\s*$", block, re.M)
            if not pm or pm.group(1) not in wanted:
                continue
            pkg = pm.group(1)
            vm = re.search(r"^Version:\s*(\S+)\s*$", block, re.M)
            if not vm:
                continue
            ver = vm.group(1)
            if pkg not in best or dpkg_gt(ver, best[pkg]["version"]):
                best[pkg] = {
                    "package": pkg,
                    "version": ver,
                    "pocket": f"{sname}/{comp}",
                }
    missing = wanted - set(best.keys())
    if missing:
        raise RuntimeError(f"Missing Ubuntu source packages in {suite}: {sorted(missing)}")
    return best


def resolve_github_module(repo: str) -> dict:
    """Resolve the highest semver release tag for a GitHub repo and hash its tarball."""
    assert "/" in repo, f"Expected owner/repo format, got {repo!r}"
    tags = json.loads(fetch_bytes(f"https://api.github.com/repos/{repo}/tags?per_page=30").decode("utf-8"))
    assert isinstance(tags, list), f"Unexpected GitHub tags payload for {repo}"
    semver_tags = []
    for t in tags:
        name = t["name"]
        m = re.match(r"^v?(\d+)\.(\d+)(?:\.(\d+))?$", name)
        if m:
            semver_tags.append(((int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)), name))
    if not semver_tags:
        raise RuntimeError(f"No release semver tags found for {repo}")
    semver_tags.sort(reverse=True)
    tag = semver_tags[0][1]
    url = f"https://github.com/{repo}/archive/refs/tags/{tag}.tar.gz"
    sha = sha256_bytes(fetch_bytes(url, timeout=60))
    assert len(sha) == 64, f"Unexpected SHA-256 length: {sha!r}"
    return {"version": tag, "url": url, "sha256": sha}


def format_sources_lock(lock: dict) -> str:
    """Serialize resolved source metadata into the deterministic sources.lock TOML format."""
    for required in ("container", "nginx_upstream", "ubuntu_sources"):
        assert required in lock, f"Missing required section {required!r} in lock data"
    lines = [
        "# Pinned source versions and verification metadata.",
        "# Updated via resolve_sources.py; regular builds strictly verify against this lockfile.",
        "",
        "[container]",
        f'image = "{lock["container"]["image"]}"',
        f'suite = "{lock["container"]["suite"]}"',
        "",
        "[nginx_upstream]",
        f'version = "{lock["nginx_upstream"]["version"]}"',
        f'url = "{lock["nginx_upstream"]["url"]}"',
        f'asc_url = "{lock["nginx_upstream"]["asc_url"]}"',
        f'sha256 = "{lock["nginx_upstream"]["sha256"]}"',
        f'pgp_key = "{lock["nginx_upstream"]["pgp_key"]}"',
    ]
    for name, info in lock["ubuntu_sources"].items():
        lines += [
            "",
            f"[ubuntu_sources.{name}]",
            f'package = "{info["package"]}"',
            f'version = "{info["version"]}"',
            f'pocket = "{info["pocket"]}"',
        ]
    for name, info in lock.get("modules", {}).items():
        lines += [
            "",
            f"[modules.{name}]",
            f'version = "{info["version"]}"',
            f'url = "{info["url"]}"',
            f'sha256 = "{info["sha256"]}"',
        ]
    if "fortify_headers" in lock:
        fh = lock["fortify_headers"]
        lines += [
            "",
            "[fortify_headers]",
            f'version = "{fh["version"]}"',
            f'url = "{fh["url"]}"',
            f'sha256 = "{fh["sha256"]}"',
        ]
    return "\n".join(lines) + "\n"


def main() -> int:
    """CLI entrypoint: resolve upstream versions, guard against downgrades, and optionally update sources.lock."""
    parser = argparse.ArgumentParser(description="Resolve latest upstream and Ubuntu resolute sources.")
    parser.add_argument("--write", action="store_true", help="Write updates back to sources.lock")
    parser.add_argument("--use-apt", action="store_true", help="Read Ubuntu versions from GPG-authenticated apt-cache")
    args = parser.parse_args()

    lock_path = ROOT / "sources.lock"
    if not lock_path.is_file():
        raise FileNotFoundError(f"Missing sources.lock at {lock_path}")
    old_lock = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    suite = old_lock["container"]["suite"]
    assert suite, "container.suite in sources.lock must be non-empty"

    new_nginx = resolve_nginx_stable(old_lock["nginx_upstream"]["pgp_key"])
    if dpkg_gt(old_lock["nginx_upstream"]["version"], new_nginx["version"]):
        raise RuntimeError(
            f"Refusing downgrade for nginx_upstream: {old_lock['nginx_upstream']['version']} -> {new_nginx['version']}"
        )

    ubuntu_pkgs = [v["package"] for v in old_lock["ubuntu_sources"].values()]
    resolved_ubuntu = (
        resolve_ubuntu_sources_apt(suite, ubuntu_pkgs)
        if args.use_apt
        else resolve_ubuntu_sources(suite, ubuntu_pkgs)
    )

    new_ubuntu = {}
    for name, old_info in old_lock["ubuntu_sources"].items():
        candidate = resolved_ubuntu[old_info["package"]]
        if dpkg_gt(old_info["version"], candidate["version"]):
            raise RuntimeError(
                f"Refusing downgrade for ubuntu.{name}: {old_info['version']} -> {candidate['version']}"
            )
        # Preserve original pocket label if version did not change and --use-apt was used.
        if candidate["version"] == old_info["version"] and args.use_apt:
            candidate = dict(candidate, pocket=old_info["pocket"])
        new_ubuntu[name] = candidate

    repo_map = {
        "headers-more": "openresty/headers-more-nginx-module",
        "fancyindex": "aperezdc/ngx-fancyindex",
    }
    new_modules = {}
    for name in old_lock.get("modules", {}):
        if name in repo_map:
            new_modules[name] = resolve_github_module(repo_map[name])
        else:
            new_modules[name] = old_lock["modules"][name]

    new_fortify = resolve_github_module("jvoisin/fortify-headers") if "fortify_headers" in old_lock else None

    new_lock = {
        "container": old_lock["container"],
        "nginx_upstream": new_nginx,
        "ubuntu_sources": new_ubuntu,
        "modules": new_modules,
    }
    if new_fortify:
        new_lock["fortify_headers"] = new_fortify

    rendered = format_sources_lock(new_lock)
    changed = rendered != lock_path.read_text(encoding="utf-8")
    if changed:
        print("Updates detected in sources.lock:")
        print(f"  nginx_upstream: {old_lock['nginx_upstream']['version']} -> {new_nginx['version']}")
        for name in new_ubuntu:
            ov = old_lock["ubuntu_sources"][name]["version"]
            nv = new_ubuntu[name]["version"]
            if ov != nv:
                print(f"  ubuntu.{name}: {ov} -> {nv}")
        for name in new_modules:
            ov = old_lock.get("modules", {}).get(name, {}).get("version")
            nv = new_modules[name]["version"]
            if ov != nv:
                print(f"  module.{name}: {ov} -> {nv}")
        if args.write:
            lock_path.write_text(rendered, encoding="utf-8")
            print("Updated sources.lock")
    else:
        print("sources.lock is already up to date.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
