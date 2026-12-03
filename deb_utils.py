"""Shared pure-Python utilities for Debian packaging, TOML config, and HTTP.

Works with Python 3.9+ (for local macOS development) and Python 3.14+ (used in
GitHub Actions, including stdlib ``tomllib`` and ``compression.zstd``).
"""

from __future__ import annotations

import bz2
import dataclasses
import gzip
import hashlib
import io
import lzma
import os
import pathlib
import re
import shutil
import subprocess
import tarfile
import time
import urllib.error
import urllib.request
from typing import Any, BinaryIO, Optional

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11 fallback
    tomllib = None  # type: ignore[assignment]

try:
    from compression import zstd as _stdlib_zstd  # Python 3.14+
except ModuleNotFoundError:
    _stdlib_zstd = None  # type: ignore[assignment]


CHUNK_SIZE = 64 * 1024
__version__ = "2026.12.02.1314"
AR_MAGIC = b"!<arch>\n"
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
VALID_SIG_MODES = frozenset({"auto", "require", "off"})


class RepackError(RuntimeError):
    """Raised when downloading, verifying, repacking, or indexing fails."""


@dataclasses.dataclass(frozen=True)
class PackageConfig:
    """Control metadata and compression defaults for generated ``.deb`` packages."""

    name: str = "ca-certificates"
    maintainer: str = "amaxcz <amaxcz@users.noreply.github.com>"
    version_suffix: str = "amaxcz"
    append_timestamp: bool = True
    section: str = "misc"
    priority: str = "optional"
    xz_preset: int = 6


@dataclasses.dataclass(frozen=True)
class SecurityConfig:
    """Upstream Ubuntu Release GPG verification settings."""

    verify_upstream_sig: str = "auto"
    ubuntu_keyring: str = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"


@dataclasses.dataclass(frozen=True)
class AptConfig:
    """APT repository metadata and publishing settings."""

    suite: str = "legacy"
    component: str = "main"
    architectures: tuple[str, ...] = ("all", "amd64", "i386", "armhf", "arm64")
    origin: str = "ca-certificates-legacy-backports"
    label: str = "CA Certificates Legacy Backports"
    description: str = (
        "Current Ubuntu ca-certificates repackaged for legacy Debian/Ubuntu."
    )
    base_url: str = "http://ca-certificates-legacy-backports.dont-stop-me-now.com"
    homepage: str = "https://github.com/amaxcz/ca-certificates-legacy-backports"
    portal_url: str = "https://dont-stop-me-now.com/"
    author: str = "Aleksey Maximov"
    author_url: str = "https://github.com/amaxcz"
    keep_versions: int = 1


@dataclasses.dataclass(frozen=True)
class UpstreamConfig:
    """Upstream Ubuntu pocket and package lookup configuration."""

    mirror: str = "http://archive.ubuntu.com/ubuntu"
    security_mirror: str = "http://security.ubuntu.com/ubuntu"
    suites: tuple[str, ...] = ("noble", "noble-updates", "noble-security")
    component: str = "main"
    arch: str = "amd64"
    package: str = "ca-certificates"


@dataclasses.dataclass(frozen=True)
class RepoConfig:
    """Top-level parsed ``config.toml``."""

    package: PackageConfig
    security: SecurityConfig
    apt: AptConfig
    upstream: UpstreamConfig


# ---------------------------------------------------------------------------
# TOML Loader (stdlib tomllib on 3.11+, lightweight fallback on 3.9/3.10)
# ---------------------------------------------------------------------------


def _strip_toml_comment(line: str) -> str:
    in_quote: Optional[str] = None
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quote == '"':
            escaped = True
            continue
        if ch in ('"', "'"):
            if in_quote is None:
                in_quote = ch
            elif in_quote == ch:
                in_quote = None
        elif ch == "#" and in_quote is None:
            return line[:idx]
    return line


def _parse_toml_value(raw: str) -> Any:
    val = raw.strip()
    if val == "true":
        return True
    if val == "false":
        return False
    if (val.startswith('"') and val.endswith('"')) or (
        val.startswith("'") and val.endswith("'")
    ):
        inner = val[1:-1]
        if val.startswith('"'):
            return bytes(inner, "utf-8").decode("unicode_escape")
        return inner
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        items: list[Any] = []
        buf: list[str] = []
        in_quote: Optional[str] = None
        escaped = False
        for ch in inner:
            if escaped:
                buf.append(ch)
                escaped = False
                continue
            if ch == "\\" and in_quote == '"':
                buf.append(ch)
                escaped = True
                continue
            if ch in ('"', "'"):
                if in_quote is None:
                    in_quote = ch
                elif in_quote == ch:
                    in_quote = None
                buf.append(ch)
            elif ch == "," and in_quote is None:
                items.append(_parse_toml_value("".join(buf)))
                buf = []
            else:
                buf.append(ch)
        tail = "".join(buf).strip()
        if tail:
            items.append(_parse_toml_value(tail))
        return items
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    raise RepackError(f"Unsupported TOML value: {raw!r}")


def _parse_toml_fallback(text: str) -> dict[str, Any]:
    data: dict[str, Any] = {}
    section: dict[str, Any] = data
    for raw_line in text.splitlines():
        line = _strip_toml_comment(raw_line).strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            name = line[1:-1].strip()
            section = data.setdefault(name, {})
            continue
        if "=" not in line:
            raise RepackError(f"Invalid TOML line: {raw_line!r}")
        key, val = line.split("=", 1)
        section[key.strip()] = _parse_toml_value(val)
    return data


def load_config(path: pathlib.Path) -> RepoConfig:
    """Load and validate ``config.toml``."""
    raw_bytes = path.read_bytes()
    if tomllib is not None:
        raw = tomllib.loads(raw_bytes.decode("utf-8"))
    else:  # pragma: no cover
        raw = _parse_toml_fallback(raw_bytes.decode("utf-8"))

    pkg_raw = raw.get("package", {})
    sec_raw = raw.get("security", {})
    apt_raw = raw.get("apt", {})
    up_raw = raw.get("upstream", {})

    sig_mode = str(sec_raw.get("verify_upstream_sig", "auto"))
    if sig_mode not in VALID_SIG_MODES:
        raise RepackError(f"Invalid verify_upstream_sig: {sig_mode!r}")

    package = PackageConfig(
        name=str(pkg_raw.get("name", "ca-certificates")),
        maintainer=str(pkg_raw.get("maintainer", PackageConfig.maintainer)),
        version_suffix=str(pkg_raw.get("version_suffix", "amaxcz")),
        append_timestamp=bool(pkg_raw.get("append_timestamp", True)),
        section=str(pkg_raw.get("section", "misc")),
        priority=str(pkg_raw.get("priority", "optional")),
        xz_preset=int(pkg_raw.get("xz_preset", 6)),
    )
    security = SecurityConfig(
        verify_upstream_sig=sig_mode,
        ubuntu_keyring=str(sec_raw.get("ubuntu_keyring", SecurityConfig.ubuntu_keyring)),
    )
    apt = AptConfig(
        suite=str(apt_raw.get("suite", "legacy")),
        component=str(apt_raw.get("component", "main")),
        architectures=tuple(
            str(a) for a in apt_raw.get("architectures", AptConfig.architectures)
        ),
        origin=str(apt_raw.get("origin", AptConfig.origin)),
        label=str(apt_raw.get("label", AptConfig.label)),
        description=str(apt_raw.get("description", AptConfig.description)),
        base_url=str(apt_raw.get("base_url", AptConfig.base_url)).rstrip("/"),
        homepage=str(apt_raw.get("homepage", AptConfig.homepage)),
        portal_url=str(apt_raw.get("portal_url", AptConfig.portal_url)),
        author=str(apt_raw.get("author", AptConfig.author)),
        author_url=str(apt_raw.get("author_url", AptConfig.author_url)),
        keep_versions=int(apt_raw.get("keep_versions", 1)),
    )
    upstream = UpstreamConfig(
        mirror=str(up_raw.get("mirror", UpstreamConfig.mirror)).rstrip("/"),
        security_mirror=str(
            up_raw.get("security_mirror", UpstreamConfig.security_mirror)
        ).rstrip("/"),
        suites=tuple(str(s) for s in up_raw.get("suites", UpstreamConfig.suites)),
        component=str(up_raw.get("component", "main")),
        arch=str(up_raw.get("arch", "amd64")),
        package=str(up_raw.get("package", "ca-certificates")),
    )
    return RepoConfig(package=package, security=security, apt=apt, upstream=upstream)


# ---------------------------------------------------------------------------
# Debian Version Comparison (dpkg --compare-versions semantics)
# ---------------------------------------------------------------------------


def _split_epoch(ver: str) -> tuple[int, str, str]:
    if ":" in ver:
        epoch_str, rest = ver.split(":", 1)
        epoch = int(epoch_str)
    else:
        epoch, rest = 0, ver
    if "-" in rest:
        upstream, revision = rest.rsplit("-", 1)
    else:
        upstream, revision = rest, "0"
    return epoch, upstream, revision


def _char_order(ch: str) -> int:
    if ch == "~":
        return -1
    if ch.isdigit():
        return 0
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _compare_deb_part(a: str, b: str) -> int:
    i, j = 0, 0
    na, nb = len(a), len(b)
    while i < na or j < nb:
        while (i < na and not a[i].isdigit()) or (j < nb and not b[j].isdigit()):
            ca = _char_order(a[i]) if i < na else 0
            cb = _char_order(b[j]) if j < nb else 0
            if ca != cb:
                return -1 if ca < cb else 1
            i += 1
            j += 1
        while i < na and a[i] == "0":
            i += 1
        while j < nb and b[j] == "0":
            j += 1
        si, sj = i, j
        while i < na and a[i].isdigit():
            i += 1
        while j < nb and b[j].isdigit():
            j += 1
        da = a[si:i]
        db = b[sj:j]
        if len(da) != len(db):
            return -1 if len(da) < len(db) else 1
        if da != db:
            return -1 if da < db else 1
    return 0


def compare_deb_versions(v1: str, v2: str) -> int:
    """Compare two Debian version strings (-1, 0, or 1)."""
    e1, u1, r1 = _split_epoch(v1)
    e2, u2, r2 = _split_epoch(v2)
    if e1 != e2:
        return -1 if e1 < e2 else 1
    cmp_u = _compare_deb_part(u1, u2)
    if cmp_u != 0:
        return cmp_u
    return _compare_deb_part(r1, r2)


def deb_version_gt(v1: str, v2: str) -> bool:
    """Return True if Debian version ``v1`` is strictly greater than ``v2``."""
    return compare_deb_versions(v1, v2) > 0


# ---------------------------------------------------------------------------
# Stanza / Index Parsing
# ---------------------------------------------------------------------------


def parse_stanza(block: str) -> dict[str, str]:
    """Parse a single Debian control/Packages stanza preserving multiline fields."""
    fields: dict[str, str] = {}
    current_key: Optional[str] = None
    for line in block.splitlines():
        if not line.strip():
            continue
        if line[0] in (" ", "\t"):
            if current_key is not None:
                fields[current_key] = fields[current_key] + "\n" + line
        elif ":" in line:
            key, val = line.split(":", 1)
            current_key = key.strip()
            fields[current_key] = val.strip()
    return fields


def parse_packages_index(text: str) -> list[dict[str, str]]:
    """Parse an APT ``Packages`` file into a list of stanza dicts."""
    blocks = re.split(r"\n\s*\n", text.strip())
    return [parse_stanza(b) for b in blocks if b.strip()]


def parse_release_sha256(release_text: str) -> dict[str, tuple[str, int]]:
    """Extract ``path -> (sha256_hex, size)`` from an APT ``Release``/``InRelease``."""
    hashes: dict[str, tuple[str, int]] = {}
    in_sha256 = False
    for line in release_text.splitlines():
        if line.startswith("SHA256:"):
            in_sha256 = True
            continue
        if in_sha256:
            if not line or not line[0].isspace():
                if line.startswith("-----BEGIN PGP"):
                    break
                if ":" in line:
                    break
                continue
            parts = line.split()
            if len(parts) >= 3 and SHA256_HEX_RE.match(parts[0]):
                digest, size_str, rel_path = parts[0].lower(), parts[1], parts[2]
                hashes[rel_path] = (digest, int(size_str))
    return hashes


# ---------------------------------------------------------------------------
# AR & TAR Archive Helpers (Pure Python .deb)
# ---------------------------------------------------------------------------


def format_ar_header(name: str, size: int, mtime: int = 0) -> bytes:
    """Format a 60-byte GNU/BSD ``ar`` member header."""
    if len(name) > 16:
        raise RepackError(f"ar member name exceeds 16 bytes: {name!r}")
    header = (
        f"{name:<16}"
        f"{mtime:<12}"
        f"{0:<6}"
        f"{0:<6}"
        f"{'100644':<8}"
        f"{size:<10}"
        f"`\n"
    ).encode("ascii")
    if len(header) != 60:
        raise RepackError(f"Unexpected ar header length: {len(header)}")
    return header


def iter_ar_members(deb_bytes: bytes):
    """Yield ``(name, payload_bytes)`` for every member of a ``.deb`` ``ar`` archive."""
    if not deb_bytes.startswith(AR_MAGIC):
        raise RepackError("Not a valid .deb ar archive (missing !<arch> magic)")
    pos = len(AR_MAGIC)
    total = len(deb_bytes)
    while pos < total:
        if pos + 60 > total:
            raise RepackError("Truncated ar member header")
        hdr = deb_bytes[pos : pos + 60]
        if hdr[58:60] != b"`\n":
            raise RepackError("Corrupt ar member header trailer")
        raw_name = hdr[0:16].decode("ascii", errors="replace").rstrip(" ")
        if raw_name.endswith("/") and len(raw_name) > 1:
            raw_name = raw_name[:-1]
        size = int(hdr[48:58].decode("ascii").strip())
        pos += 60
        if pos + size > total:
            raise RepackError(f"Truncated ar member payload for {raw_name}")
        payload = deb_bytes[pos : pos + size]
        pos += size
        if pos % 2 == 1:
            pos += 1
        yield raw_name, payload


def decompress_tar_payload(name: str, payload: bytes) -> bytes:
    """Decompress a ``control.tar.*`` or ``data.tar.*`` payload to raw tar bytes."""
    if name.endswith(".tar"):
        return payload
    if name.endswith(".gz"):
        return gzip.decompress(payload)
    if name.endswith(".xz"):
        return lzma.decompress(payload)
    if name.endswith(".bz2"):
        return bz2.decompress(payload)
    if name.endswith(".zst"):
        if _stdlib_zstd is not None:
            return _stdlib_zstd.decompress(payload)
        zstd_bin = shutil.which("zstd")
        if not zstd_bin:
            raise RepackError(
                "zstd decompression requires Python 3.14+ or the 'zstd' CLI binary"
            )
        proc = subprocess.run(
            [zstd_bin, "-dc"],
            input=payload,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RepackError(
                f"zstd -dc failed: {proc.stderr.decode('utf-8', errors='replace')}"
            )
        return proc.stdout
    raise RepackError(f"Unsupported .deb tar member format: {name}")


def read_deb_control(deb_path: pathlib.Path) -> dict[str, str]:
    """Read and parse ``DEBIAN/control`` from a ``.deb`` file."""
    deb_bytes = deb_path.read_bytes()
    for name, payload in iter_ar_members(deb_bytes):
        if name.startswith("control.tar"):
            tar_bytes = decompress_tar_payload(name, payload)
            with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
                for member in tf.getmembers():
                    clean = member.name.lstrip("./")
                    if clean == "control":
                        extracted = tf.extractfile(member)
                        if extracted is None:
                            break
                        text = extracted.read().decode("utf-8", errors="replace")
                        return parse_stanza(text)
    raise RepackError(f"No control file found in {deb_path}")


def write_deb_archive(
    out_path: pathlib.Path,
    control_tar_gz: bytes,
    data_tar_bytes: bytes,
    data_member_name: str = "data.tar.xz",
) -> None:
    """Write a legacy-compatible ``.deb`` ``ar`` archive atomically."""
    members = [
        ("debian-binary", b"2.0\n"),
        ("control.tar.gz", control_tar_gz),
        (data_member_name, data_tar_bytes),
    ]
    tmp_path = out_path.with_suffix(out_path.suffix + ".tmp")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tmp_path.open("wb") as fh:
        fh.write(AR_MAGIC)
        for name, payload in members:
            fh.write(format_ar_header(name, len(payload)))
            fh.write(payload)
            if len(payload) % 2 == 1:
                fh.write(b"\n")
    os.replace(tmp_path, out_path)


# ---------------------------------------------------------------------------
# HTTP & GPG Verification Helpers
# ---------------------------------------------------------------------------


def download_bytes(url: str, retries: int = 3, timeout: int = 30) -> bytes:
    """Fetch URL content with simple exponential backoff."""
    last_err: Optional[Exception] = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": (
                        "Mozilla/5.0 (X11; Linux x86_64) "
                        "AppleWebKit/537.36 (KHTML, like Gecko) "
                        "Chrome/131.0.0.0 Safari/537.36"
                    )
                },
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(2 ** (attempt - 1))
    raise RepackError(f"Failed to download {url}: {last_err}")


def verify_release_signature(
    suite_url: str,
    keyring_path: pathlib.Path,
    mode: str,
) -> tuple[str, dict[str, tuple[str, int]]]:
    """Download ``InRelease`` (or ``Release`` + ``Release.gpg``) and verify via ``gpgv``."""
    if mode not in VALID_SIG_MODES:
        raise RepackError(f"Invalid signature verification mode: {mode!r}")

    gpgv_bin = shutil.which("gpgv")
    should_verify = mode == "require" or (
        mode == "auto" and gpgv_bin is not None and keyring_path.is_file()
    )
    if mode == "require":
        if not gpgv_bin:
            raise RepackError("gpgv is required to verify upstream Release signatures")
        if not keyring_path.is_file():
            raise RepackError(f"Ubuntu keyring not found: {keyring_path}")

    inrelease_url = f"{suite_url}/InRelease"
    release_text: Optional[str] = None
    try:
        inrelease_bytes = download_bytes(inrelease_url)
        release_text = inrelease_bytes.decode("utf-8", errors="replace")
        if should_verify:
            proc = subprocess.run(
                [gpgv_bin, "--keyring", str(keyring_path), "-"],  # type: ignore[list-item]
                input=inrelease_bytes,
                capture_output=True,
                check=False,
            )
            if proc.returncode != 0:
                raise RepackError(
                    f"InRelease GPG verification failed for {suite_url}: "
                    f"{proc.stderr.decode('utf-8', errors='replace')}"
                )
    except RepackError:
        if mode == "require":
            # Fallback to Release + Release.gpg if InRelease was missing.
            release_bytes = download_bytes(f"{suite_url}/Release")
            sig_bytes = download_bytes(f"{suite_url}/Release.gpg")
            import tempfile

            with tempfile.TemporaryDirectory() as tmpdir:
                rel_p = pathlib.Path(tmpdir) / "Release"
                sig_p = pathlib.Path(tmpdir) / "Release.gpg"
                rel_p.write_bytes(release_bytes)
                sig_p.write_bytes(sig_bytes)
                proc = subprocess.run(
                    [gpgv_bin, "--keyring", str(keyring_path), str(sig_p), str(rel_p)],  # type: ignore[list-item]
                    capture_output=True,
                    check=False,
                )
                if proc.returncode != 0:
                    raise RepackError(
                        f"Release.gpg verification failed for {suite_url}: "
                        f"{proc.stderr.decode('utf-8', errors='replace')}"
                    )
            release_text = release_bytes.decode("utf-8", errors="replace")
        elif release_text is None:
            release_bytes = download_bytes(f"{suite_url}/Release")
            release_text = release_bytes.decode("utf-8", errors="replace")

    assert release_text is not None
    return release_text, parse_release_sha256(release_text)


def sha256_file(path: pathlib.Path) -> str:
    """Compute lowercase SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    """Compute lowercase SHA-256 hex digest of bytes."""
    return hashlib.sha256(data).hexdigest()
