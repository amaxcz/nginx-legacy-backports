#!/usr/bin/env python3
"""Generate a classic Debian/Ubuntu APT repository (``pool/`` + ``dists/``) in pure Python.

Reads ``.deb`` packages from one or more input directories, keeps the newest
``apt.keep_versions`` builds per package, builds ``pool/`` and ``dists/`` for
all configured architectures (including ``all``), optionally signs ``Release``
with GPG, and renders ``index.html`` and ``releases.json`` for GitHub Pages.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import email.utils
import gzip
import hashlib
import html
import json
import logging
import lzma
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
from typing import Optional

import deb_utils
from deb_utils import (
    AptConfig,
    CHUNK_SIZE,
    RepackError,
    RepoConfig,
    deb_version_gt,
    load_config,
    read_deb_control,
    sha256_file,
)

__version__ = "2026.12.02.1314"
LOG = logging.getLogger("apt_repo")

CONTROL_FIELD_ORDER = (
    "Package",
    "Version",
    "Architecture",
    "Maintainer",
    "Installed-Size",
    "Depends",
    "Recommends",
    "Suggests",
    "Conflicts",
    "Breaks",
    "Replaces",
    "Provides",
    "Enhances",
    "Section",
    "Priority",
    "Homepage",
    "Description",
)


@dataclasses.dataclass(frozen=True)
class IndexedPackage:
    """Metadata for a single ``.deb`` included in the APT repository."""

    source_path: pathlib.Path
    control: dict[str, str]
    pool_relpath: str
    size: int
    md5: str
    sha1: str
    sha256: str


def _hash_file_all(path: pathlib.Path) -> tuple[int, str, str, str]:
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            size += len(chunk)
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return size, md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest()


def _format_stanza(pkg: IndexedPackage) -> str:
    lines: list[str] = []
    seen: set[str] = set()
    for key in CONTROL_FIELD_ORDER:
        if key in pkg.control:
            lines.append(f"{key}: {pkg.control[key]}")
            seen.add(key)
    for key, val in pkg.control.items():
        if key not in seen and key not in ("Filename", "Size", "MD5sum", "SHA1", "SHA256"):
            lines.append(f"{key}: {val}")
    lines.append(f"Filename: {pkg.pool_relpath}")
    lines.append(f"Size: {pkg.size}")
    lines.append(f"MD5sum: {pkg.md5}")
    lines.append(f"SHA1: {pkg.sha1}")
    lines.append(f"SHA256: {pkg.sha256}")
    return "\n".join(lines) + "\n"


def collect_packages(
    input_dirs: list[pathlib.Path],
    component: str,
    keep_versions: int,
) -> list[tuple[pathlib.Path, dict[str, str]]]:
    """Collect, deduplicate, and prune ``.deb`` files by newest Debian version."""
    by_key: dict[tuple[str, str, str], tuple[pathlib.Path, dict[str, str]]] = {}
    for d in input_dirs:
        if not d.exists():
            continue
        for deb in sorted(d.rglob("*.deb")):
            ctrl = read_deb_control(deb)
            name = ctrl.get("Package", "")
            ver = ctrl.get("Version", "")
            arch = ctrl.get("Architecture", "all")
            if not name or not ver:
                continue
            key = (name, ver, arch)
            if key not in by_key:
                by_key[key] = (deb, ctrl)

    by_pkg: dict[tuple[str, str], list[tuple[pathlib.Path, dict[str, str]]]] = {}
    for (name, _, arch), item in by_key.items():
        by_pkg.setdefault((name, arch), []).append(item)

    selected: list[tuple[pathlib.Path, dict[str, str]]] = []
    for (_, _), items in sorted(by_pkg.items()):
        # Sort newest first via insertion-style comparison using deb_version_gt.
        ordered: list[tuple[pathlib.Path, dict[str, str]]] = []
        for item in items:
            ver = item[1]["Version"]
            inserted = False
            for idx, existing in enumerate(ordered):
                if deb_version_gt(ver, existing[1]["Version"]):
                    ordered.insert(idx, item)
                    inserted = True
                    break
            if not inserted:
                ordered.append(item)
        selected.extend(ordered[: max(1, keep_versions)])

    return selected


def _pool_relpath(component: str, pkg_name: str, filename: str) -> str:
    prefix = pkg_name[0] if pkg_name else "_"
    return f"pool/{component}/{prefix}/{pkg_name}/{filename}"


def _format_size(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KiB"
    return f"{num_bytes / (1024 * 1024):.2f} MiB"


def _render_favicon_svg() -> str:
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">\n'
        '  <rect width="64" height="64" rx="14" fill="#0f172a"/>\n'
        '  <path d="M32 10L50 18V31C50 42.5 42.2 51.8 32 55C21.8 51.8 14 42.5 14 31V18L32 10Z" '
        'stroke="#38bdf8" stroke-width="3.5" stroke-linejoin="round"/>\n'
        '  <path d="M24 32L30 38L41 26" stroke="#34d399" stroke-width="4" '
        'stroke-linecap="round" stroke-linejoin="round"/>\n'
        "</svg>\n"
    )


def _render_discovery_files(
    apt: AptConfig,
    packages: list[IndexedPackage],
    key_meta: dict[str, str],
    now_iso: str,
) -> tuple[str, str, str]:
    base_url = apt.base_url.rstrip("/")
    host_part = base_url.split("://", 1)[1] if "://" in base_url else base_url
    http_url = f"http://{host_part}" if host_part else base_url
    https_url = f"https://{host_part}" if host_part else base_url

    fp = key_meta.get("fingerprint", "")
    key_gpg_sha = key_meta.get("key_gpg_sha256", "")
    key_asc_sha = key_meta.get("key_asc_sha256", "")

    pkg_lines = [
        f"- {p.control['Package']} ({p.control['Version']}, {p.control.get('Architecture', 'all')}, "
        f"{p.size} bytes): {https_url}/{p.pool_relpath} | sha256={p.sha256}"
        for p in packages
    ]

    llms_lines = [
        f"# {apt.label}",
        "",
        "> Fifty Shades of GET",
        "> Current stable Nginx statically linked with musl, OpenSSL 3.5, PCRE2, and zlib for legacy Debian (7-11),",
        "> Ubuntu (12.04-20.04), and Linux Mint — without upgrading glibc, OpenSSL, or the underlying OS.",
        "",
        "## Key Facts",
        "- Package: nginx-legacy-static (Architecture: amd64; Provides: nginx, httpd, httpd-cgi).",
        "- Upstream source: nginx.org stable + Ubuntu 26.04 LTS (resolute) musl, OpenSSL, PCRE2, zlib, and configs.",
        "- Format: control.tar.gz + data.tar.xz (dpkg >= 1.16), SysVinit + systemd, RSA-4096 GPG signed APT repo.",
        f"- Plain HTTP endpoint: {http_url}/",
        f"- HTTPS endpoint: {https_url}/",
        f"- Source code & documentation: {apt.homepage}",
        f"- Machine-readable release manifest: {https_url}/releases.json",
        *(
            [
                f"- OpenPGP RSA-4096 fingerprint: {fp}",
                f"- key.gpg SHA-256: {key_gpg_sha}",
                f"- key.asc SHA-256: {key_asc_sha}",
            ]
            if fp or key_gpg_sha
            else []
        ),
        f"- Last repository build: {now_iso}",
        "",
        "## Published Packages",
        *pkg_lines,
        "",
    ]
    robots_txt = (
        "User-agent: *\n"
        "Content-Signal: ai-train=yes, search=yes, ai-input=yes\n"
        "Allow: /\n"
        f"Sitemap: {https_url}/sitemap.xml\n"
    )
    sitemap_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"  <url><loc>{html.escape(https_url)}/</loc><lastmod>{now_iso}</lastmod></url>\n"
        f"  <url><loc>{html.escape(https_url)}/llms.txt</loc><lastmod>{now_iso}</lastmod></url>\n"
        "</urlset>\n"
    )
    return "\n".join(llms_lines), robots_txt, sitemap_xml


def _render_index_html(
    apt: AptConfig,
    packages: list[IndexedPackage],
    key_meta: dict[str, str],
    updated_iso: str,
) -> str:
    title = html.escape(apt.label)
    base_url = apt.base_url.rstrip("/")
    host_part = base_url.split("://", 1)[1] if "://" in base_url else base_url
    http_url = f"http://{host_part}" if host_part else base_url
    https_url = f"https://{host_part}" if host_part else base_url

    homepage = html.escape(apt.homepage, quote=True)
    gh_pages_url = f"{homepage}/tree/gh-pages" if apt.homepage else ""
    author = html.escape(apt.author)
    author_url = html.escape(apt.author_url, quote=True)
    author_html = f'<a href="{author_url}">{author}</a>' if apt.author_url else author
    now_utc_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    year = datetime.datetime.now(datetime.timezone.utc).year

    key_gpg_sha = key_meta.get("key_gpg_sha256", "")
    key_asc_sha = key_meta.get("key_asc_sha256", "")
    key_fp = key_meta.get("fingerprint", "")

    keyring_name = "dont-stop-me-now-archive-keyring.gpg"
    http_key_path = f"/etc/apt/trusted.gpg.d/{keyring_name}"
    https_key_path = f"/etc/apt/keyrings/{keyring_name}"

    if key_gpg_sha:
        http_key_block = (
            "(\n"
            f'  KEY_SHA256="{key_gpg_sha}"\n'
            f'  KEY_PATH="{http_key_path}"\n'
            '  [ -r "$KEY_PATH" ] && echo "$KEY_SHA256  $KEY_PATH" | sha256sum -c - >/dev/null 2>&1 || {\n'
            "    TEMP_KEYRING=$(mktemp) && \\\n"
            f'    wget -qO "$TEMP_KEYRING" {http_url}/key.gpg && \\\n'
            '    echo "$KEY_SHA256  $TEMP_KEYRING" | sha256sum -c - && \\\n'
            '    install -m 0644 "$TEMP_KEYRING" "$KEY_PATH"\n'
            '    rc=$?; rm -f "$TEMP_KEYRING"; [ "$rc" -eq 0 ]\n'
            "  }\n"
            ") && \\\n"
        )
        https_key_block = (
            "(\n"
            f'  KEY_SHA256="{key_gpg_sha}"\n'
            f'  KEY_PATH="{https_key_path}"\n'
            '  [ -r "$KEY_PATH" ] && echo "$KEY_SHA256  $KEY_PATH" | sha256sum -c - >/dev/null 2>&1 || {\n'
            "    TEMP_KEYRING=$(mktemp) && \\\n"
            f'    curl -fsSL -o "$TEMP_KEYRING" {https_url}/key.gpg && \\\n'
            '    echo "$KEY_SHA256  $TEMP_KEYRING" | sha256sum -c - && \\\n'
            "    install -d -m 0755 /etc/apt/keyrings && \\\n"
            '    install -m 0644 "$TEMP_KEYRING" "$KEY_PATH"\n'
            '    rc=$?; rm -f "$TEMP_KEYRING"; [ "$rc" -eq 0 ]\n'
            "  }\n"
            ") && \\\n"
        )
    else:
        http_key_block = f"wget -qO {http_key_path} {http_url}/key.gpg && \\\n"
        https_key_block = (
            "install -d -m 0755 /etc/apt/keyrings && \\\n"
            f"curl -fsSL -o {https_key_path} {https_url}/key.gpg && \\\n"
        )

    http_cmd = (
        f"{http_key_block}"
        f'echo "deb {http_url} {apt.suite} {apt.component}" \\\n'
        f"  > /etc/apt/sources.list.d/{apt.origin}.list && \\\n"
        "apt-get update && \\\n"
        "apt-get install nginx-legacy-static"
    )

    https_cmd = (
        f"{https_key_block}"
        f'echo "deb [signed-by={https_key_path}] {https_url} {apt.suite} {apt.component}" \\\n'
        f"  > /etc/apt/sources.list.d/{apt.origin}.list && \\\n"
        "apt-get update && \\\n"
        "apt-get install nginx-legacy-static"
    )

    key_meta_lines = []
    if key_fp:
        formatted_fp = " ".join(key_fp[i : i + 4] for i in range(0, len(key_fp), 4))
        key_meta_lines.append(f"<li><strong>OpenPGP Fingerprint:</strong> <code>{html.escape(formatted_fp)}</code></li>")
    if key_gpg_sha:
        key_meta_lines.append(f"<li><strong>SHA-256 (<code>key.gpg</code>):</strong> <code>{html.escape(key_gpg_sha)}</code></li>")
    if key_asc_sha:
        key_meta_lines.append(f"<li><strong>SHA-256 (<code>key.asc</code>):</strong> <code>{html.escape(key_asc_sha)}</code></li>")

    key_links_html = (
        '<p>Public keys: <a href="key.asc"><code>key.asc</code></a> (ASCII-armored) · '
        '<a href="key.gpg"><code>key.gpg</code></a> '
        '(binary keyring for <code>/etc/apt/keyrings/</code> or <code>/etc/apt/trusted.gpg.d/</code>)</p>\n'
        + (f"<ul>{''.join(key_meta_lines)}</ul>\n" if key_meta_lines else "")
        if (key_gpg_sha or key_asc_sha or key_fp)
        else ""
    )

    rows_html = []
    for pkg in packages:
        fname = html.escape(pathlib.Path(pkg.pool_relpath).name)
        rows_html.append(
            "<tr>"
            f"<td><code>{html.escape(pkg.control['Package'])}</code></td>"
            f"<td><code>{html.escape(pkg.control['Version'])}</code></td>"
            f"<td><code>{html.escape(pkg.control.get('Architecture', 'all'))}</code></td>"
            f"<td>{html.escape(_format_size(pkg.size))}</td>"
            f'<td><a href="{html.escape(pkg.pool_relpath, quote=True)}"><code>{fname}</code></a></td>'
            f'<td class="sha256"><code>{html.escape(pkg.sha256)}</code></td>'
            "</tr>"
        )

    portal_url = html.escape(apt.portal_url, quote=True) if apt.portal_url else ""
    header_link_html = (
        "<p>"
        + (f'<a href="{portal_url}">dont-stop-me-now.com</a> · ' if portal_url else "")
        + f'<a href="{homepage}">Source code &amp; documentation on GitHub</a> · '
        + f'Packages hosted on <a href="{gh_pages_url}">GitHub Pages (<code>gh-pages</code>)</a> via Cloudflare</p>\n'
        if apt.homepage
        else ""
    )

    footer_html = (
        "<hr>\n"
        "<footer><p>"
        + (f'More projects: <a href="{portal_url}">dont-stop-me-now.com</a> · ' if portal_url else "")
        + (f'Project: <a href="{homepage}">{homepage}</a> · ' if apt.homepage else "")
        + f"&copy; {year} {author_html}. Packaging tools: MIT License.</p>\n"
        "<p>Built from upstream <code>nginx.org</code> stable sources and Ubuntu 26.04 LTS "
        "(<code>resolute</code>) static libraries (<code>musl</code>, <code>OpenSSL</code>, "
        "<code>PCRE2</code>, <code>zlib</code>). Provided as-is without warranty.</p></footer>\n"
    )

    canonical_url = html.escape(f"{https_url}/" if https_url else "", quote=True)
    canonical_html = f'<link rel="canonical" href="{canonical_url}">\n' if canonical_url else ""
    og_url_html = f'<meta property="og:url" content="{canonical_url}">\n' if canonical_url else ""
    page_title = f"{title} — Static Nginx for Legacy Debian, Ubuntu &amp; Mint"
    meta_desc = html.escape(
        "Current stable Nginx statically linked with musl, OpenSSL 3.5, PCRE2, and zlib for legacy Debian (7-11), "
        "Ubuntu (12.04-20.04), and Linux Mint — without upgrading glibc or your OS.",
        quote=True,
    )
    meta_keywords = html.escape(
        "nginx, nginx-legacy-static, Debian 7 Wheezy, Debian 8 Jessie, Debian 9 Stretch, Debian 10 Buster, "
        "Debian 11 Bullseye, Ubuntu 12.04 Precise, Ubuntu 14.04 Trusty, Ubuntu 16.04 Xenial, "
        "Ubuntu 18.04 Bionic, Ubuntu 20.04 Focal, Linux Mint, musl, OpenSSL 3.5, HTTP/3, QUIC, TLS 1.3, "
        "headers-more, fancyindex, APT repository",
        quote=True,
    )

    verify_cmd = (
        "apt-cache policy nginx-legacy-static\n"
        "nginx -V\n"
        "nginx -t\n"
        "service nginx status"
    )
    unattended_55 = (
        'Unattended-Upgrade::Origins-Pattern {\n'
        f'    "origin={apt.origin},archive={apt.suite}";\n'
        '};'
    )

    return (
        "<!doctype html>\n"
        '<html lang="en">\n'
        '<head><meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta http-equiv="Cache-Control" content="no-cache, no-store, must-revalidate">\n'
        '<meta http-equiv="Pragma" content="no-cache">\n'
        '<meta http-equiv="Expires" content="0">\n'
        '<meta name="robots" content="index, follow">\n'
        f'<meta name="author" content="{author}">\n'
        '<meta name="referrer" content="no-referrer">\n'
        '<meta name="theme-color" content="#0f172a" media="(prefers-color-scheme: dark)">\n'
        '<meta name="theme-color" content="#f8fafc" media="(prefers-color-scheme: light)">\n'
        '<link rel="icon" type="image/svg+xml" href="favicon.svg">\n'
        f"<title>{page_title}</title>\n"
        f'<meta name="description" content="{meta_desc}">\n'
        f'<meta name="keywords" content="{meta_keywords}">\n'
        f"{canonical_html}"
        '<meta property="og:type" content="website">\n'
        f'<meta property="og:site_name" content="{title}">\n'
        f'<meta property="og:title" content="{page_title}">\n'
        f'<meta property="og:description" content="{meta_desc}">\n'
        f"{og_url_html}"
        '<meta name="twitter:card" content="summary">\n'
        f'<meta name="twitter:title" content="{page_title}">\n'
        f'<meta name="twitter:description" content="{meta_desc}">\n'
        "<style>\n"
        ":root{--bg:#ffffff;--fg:#1e293b;--muted:#475569;--card:#f8fafc;--border:#e2e8f0;--code-bg:#f1f5f9;--link:#0369a1}\n"
        "@media (prefers-color-scheme:dark){:root{--bg:#0f172a;--fg:#e2e8f0;--muted:#94a3b8;--card:#1e293b;--border:#334155;--code-bg:#0b1120;--link:#38bdf8}}\n"
        "*{box-sizing:border-box}\n"
        "body{font-family:system-ui,-apple-system,sans-serif;max-width:1120px;margin:2rem auto;padding:0 1rem;line-height:1.55;background:var(--bg);color:var(--fg)}\n"
        "a{color:var(--link);text-decoration:none}a:hover{text-decoration:underline}\n"
        "h1{margin-bottom:.25rem;font-size:1.9rem}h2{margin-top:2rem;border-bottom:1px solid var(--border);padding-bottom:.35rem}h3{margin-top:1.25rem}\n"
        ".subtitle{margin:0 0 1rem;color:var(--muted);font-size:1.05rem;font-weight:500}\n"
        ".cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:.85rem;margin:1.25rem 0 1.5rem}\n"
        ".card{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:.85rem 1rem}\n"
        ".card h3{margin:0 0 .3rem;font-size:1rem}.card p{margin:0;color:var(--muted);font-size:.9rem}\n"
        "pre,code{background:var(--code-bg);padding:2px 5px;border-radius:4px;font-size:.88em;border:1px solid var(--border)}\n"
        "pre{padding:12px;overflow:auto}pre code{border:none;padding:0}\n"
        ".table-wrap{overflow-x:auto;margin-top:.85rem}\n"
        "table{border-collapse:collapse;width:100%}\n"
        "th,td{border:1px solid var(--border);padding:6px 8px;text-align:left;vertical-align:top}\n"
        "th{background:var(--card);white-space:nowrap}\n"
        ".sha256 code{word-break:break-all;font-size:.8em}\n"
        ".chain{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:.75rem;margin:1rem 0}\n"
        ".chain-step{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:.75rem .9rem}\n"
        ".chain-step strong{display:block;margin-bottom:.25rem;font-size:.92rem}\n"
        ".chain-step span{color:var(--muted);font-size:.85rem}\n"
        "footer{font-size:.9rem;color:var(--muted);margin-top:1.75rem}\n"
        "hr{border:0;border-top:1px solid var(--border);margin:2rem 0 1rem}\n"
        "</style></head>\n"
        f"<body><h1>{title}</h1>\n"
        '<p class="subtitle">Fifty Shades of GET</p>\n'
        "<p><strong>Run the modern, latest stable Nginx (1.30.x bugfix &amp; security branch) with TLS 1.3, HTTP/2, HTTP/3 (QUIC), <code>headers-more</code>, and <code>fancyindex</code> on legacy Linux — without upgrading <code>OpenSSL</code>, <code>glibc</code>, or the underlying distribution.</strong></p>\n"
        "<p>Legacy Debian (7–11), Ubuntu (12.04–20.04), and Linux Mint systems ship outdated Nginx and OpenSSL versions that lack modern TLS 1.3, HTTP/2, HTTP/3, and current security fixes. "
        "This repository builds upstream stable Nginx statically against <code>musl</code>, <code>OpenSSL 3.5</code>, <code>PCRE2</code>, and <code>zlib</code> from Ubuntu 26.04 LTS (<code>resolute</code>) with an <code>x86-64</code> baseline, and packages it into a legacy-compatible <code>.deb</code>. "
        "Available over plain <code>http://</code> and <code>https://</code> with RSA-4096 GPG signing.</p>\n"
        f"{header_link_html}"
        '<div class="cards">\n'
        '<div class="card"><h3><a href="#packages">Static musl + OpenSSL 3.5</a></h3><p>Zero runtime <code>glibc</code> or shared library dependencies; strict <code>x86-64</code> baseline for older CPUs.</p></div>\n'
        '<div class="card"><h3><a href="#modules">Full + headers-more + fancyindex</a></h3><p>HTTP/2, HTTP/3 (QUIC), TLS 1.3, <code>mail</code>, <code>stream</code>, <code>headers-more</code>, and <code>fancyindex</code> built in.</p></div>\n'
        '<div class="card"><h3><a href="#apt-config">Legacy dpkg &amp; Init</a></h3><p><code>control.tar.gz</code> + <code>data.tar.xz</code> (<code>dpkg &gt;= 1.16</code>) with both <code>/etc/init.d/nginx</code> and <code>nginx.service</code>.</p></div>\n'
        '<div class="card"><h3><a href="#supported">Managed Migration</a></h3><p>Preserves modified <code>/etc/nginx/</code> vhosts and ignores known built-in <code>load_module</code> filenames with a warning.</p></div>\n'
        "</div>\n"
        "<h2>Why Static Backports Instead of Stock Packages?</h2>\n"
        '<div class="table-wrap"><table><thead><tr><th>Aspect</th><th>Official Modern Packages</th><th>Nginx Legacy Backports</th></tr></thead><tbody>\n'
        "<tr><td>Nginx &amp; TLS</td><td>Frozen old branch (e.g. 1.2/1.10/1.18)</td><td>Current stable Nginx + OpenSSL 3.5 (TLS 1.3, HTTP/3)</td></tr>\n"
        "<tr><td>Older <code>dpkg</code> compatibility</td><td><code>zstd</code> (fails on Debian &le; 11 / Ubuntu &le; 20.04)</td><td><code>control.tar.gz</code> + <code>data.tar.xz</code> (<code>dpkg &gt;= 1.16</code>)</td></tr>\n"
        "<tr><td>Runtime dependencies</td><td>Modern <code>glibc</code> &amp; <code>libssl3</code></td><td>Self-contained static <code>musl</code> ELF (no <code>glibc</code> upgrade)</td></tr>\n"
        "<tr><td>Init systems</td><td><code>systemd</code> only</td><td>Both SysVinit (<code>/etc/init.d/nginx</code>) &amp; <code>systemd</code></td></tr>\n"
        "<tr><td>Transport</td><td>Depends on working TLS / modern CA store</td><td>Plain <code>http://</code> (bootstrap-friendly) &amp; <code>https://</code></td></tr>\n"
        "</tbody></table></div>\n"
        '<h2 id="supported">Supported Systems</h2>\n'
        "<p>Architecture: <code>amd64</code> (<code>-march=x86-64 -mtune=generic</code>) across Debian, Ubuntu LTS, and corresponding Linux Mint releases:</p>\n"
        '<div class="table-wrap"><table><thead><tr><th>Debian</th><th>Ubuntu LTS</th><th>Baseline</th></tr></thead><tbody>\n'
        "<tr><td>7 Wheezy</td><td>12.04 Precise</td><td>Linux 3.2, glibc 2.13/2.15, dpkg 1.16</td></tr>\n"
        "<tr><td>8 Jessie</td><td>14.04 Trusty</td><td>Linux 3.16/3.13, glibc 2.19, dpkg 1.17</td></tr>\n"
        "<tr><td>9 Stretch</td><td>16.04 Xenial</td><td>Linux 4.9/4.4, glibc 2.23/2.24</td></tr>\n"
        "<tr><td>10 Buster</td><td>18.04 Bionic</td><td>Linux 4.19/4.15, glibc 2.27/2.28</td></tr>\n"
        "<tr><td>11 Bullseye</td><td>20.04 Focal</td><td>Linux 5.10/5.4, glibc 2.31</td></tr>\n"
        "</tbody></table></div>\n"
        '<h2 id="apt-config">APT Configuration</h2>\n'
        "<h3>Option 1 — HTTPS with <code>signed-by</code> (Debian 9+, Ubuntu 16.04+)</h3>\n"
        "<p>Use HTTPS with scoped keyring verification on systems that already support TLS 1.2+ and <code>signed-by=</code>:</p>\n"
        f"<pre>{html.escape(https_cmd)}</pre>\n"
        "<h3>Option 2 — Plain HTTP (Debian 7–8, Ubuntu 12.04–14.04, outdated CA stores)</h3>\n"
        "<p>Use plain HTTP when your system's current CA bundle or legacy GnuTLS cannot verify modern HTTPS endpoints yet. "
        "Package authenticity is still verified by the RSA-4096 GPG signature and pinned SHA-256 key checksum "
        f'(verify the checksum independently against <a href="{homepage}">GitHub over HTTPS</a> if downloading the key over HTTP).</p>\n'
        f"<pre>{html.escape(http_cmd)}</pre>\n"
        f"{key_links_html}"
        '<h2 id="packages">Published Packages</h2>\n'
        f"<p>Repository updated: <code>{now_utc_str}</code> ({len(packages)} package(s))</p>\n"
        '<div class="table-wrap"><table><thead><tr><th>Package</th><th>Version</th><th>Arch</th><th>Size</th><th>File</th><th>SHA-256</th></tr></thead>\n'
        f"<tbody>{''.join(rows_html)}</tbody></table></div>\n"
        '<h2 id="modules">Built-in Modules</h2>\n'
        '<div class="table-wrap"><table><thead><tr><th>Category</th><th>Included</th></tr></thead><tbody>\n'
        "<tr><td><strong>HTTP &amp; Protocols</strong></td><td><code>http_ssl</code>, <code>http_v2</code>, <code>http_v3</code> (QUIC), <code>http_realip</code>, <code>http_stub_status</code>, <code>http_auth_request</code></td></tr>\n"
        "<tr><td><strong>Compression &amp; Content</strong></td><td><code>http_gzip_static</code>, <code>http_gunzip</code>, <code>http_addition</code>, <code>http_sub</code>, <code>http_dav</code>, <code>http_slice</code>, <code>http_flv</code>, <code>http_mp4</code></td></tr>\n"
        "<tr><td><strong>Stream &amp; Mail</strong></td><td><code>stream</code>, <code>stream_ssl</code>, <code>stream_realip</code>, <code>stream_ssl_preread</code>, <code>mail</code>, <code>mail_ssl</code></td></tr>\n"
        "<tr><td><strong>Third-party</strong></td><td><code>headers-more-nginx-module</code> (<code>more_set_headers</code>), <code>ngx-fancyindex</code> (<code>fancyindex</code>)</td></tr>\n"
        "</tbody></table></div>\n"
        "<h2>Verify Your Installation</h2>\n"
        f"<pre>{html.escape(verify_cmd)}</pre>\n"
        "<h2>Automatic Updates (<code>unattended-upgrades</code>)</h2>\n"
        "<p>To pull updated Nginx builds automatically, add <code>/etc/apt/apt.conf.d/55unattended-upgrades-nginx-legacy</code>:</p>\n"
        f"<pre>{html.escape(unattended_55)}</pre>\n"
        '<h2 id="security">Security &amp; Upstream Verification</h2>\n'
        '<p>Upstream Nginx tarballs are verified against official <code>nginx.org</code> PGP keys and pinned SHA-256 checksums in <code>sources.lock</code>; static dependencies (<code>musl</code>, <code>OpenSSL</code>, <code>PCRE2</code>, <code>zlib</code>) and configuration templates are fetched from Ubuntu 26.04 LTS (<code>resolute</code>) via GPG-authenticated <code>apt-get source</code>. The APT repository is signed with an RSA-4096 key.</p>\n'
        f"{footer_html}"
        "</body></html>\n"
    )


def _sign_release(
    release_path: pathlib.Path,
    gpg_key_id: str,
    passphrase_env: Optional[str],
    output_dir: pathlib.Path,
) -> dict[str, str]:
    gpg_bin = shutil.which("gpg")
    if not gpg_bin:
        raise RepackError("gpg binary not found for Release signing")

    passphrase = os.environ.get(passphrase_env or "", "") if passphrase_env else ""
    base_cmd = [gpg_bin, "--batch", "--yes", "--pinentry-mode", "loopback"]
    if passphrase:
        base_cmd.extend(["--passphrase", passphrase])

    release_gpg = release_path.with_name("Release.gpg")
    inrelease = release_path.with_name("InRelease")

    subprocess.run(
        [*base_cmd, "--armor", "--detach-sign", "-u", gpg_key_id, "-o", str(release_gpg), str(release_path)],
        check=True,
    )
    subprocess.run(
        [*base_cmd, "--clearsign", "-u", gpg_key_id, "-o", str(inrelease), str(release_path)],
        check=True,
    )

    key_gpg = output_dir / "key.gpg"
    key_asc = output_dir / "key.asc"
    subprocess.run([gpg_bin, "--batch", "--yes", "--export", "-o", str(key_gpg), gpg_key_id], check=True)
    subprocess.run([gpg_bin, "--batch", "--yes", "--armor", "--export", "-o", str(key_asc), gpg_key_id], check=True)

    fp_proc = subprocess.run(
        [gpg_bin, "--batch", "--with-colons", "--fingerprint", gpg_key_id],
        capture_output=True,
        text=True,
        check=True,
    )
    fingerprint = ""
    for line in fp_proc.stdout.splitlines():
        if line.startswith("fpr:"):
            parts = line.split(":")
            if len(parts) > 9 and parts[9]:
                fingerprint = parts[9]
                break

    return {
        "fingerprint": fingerprint,
        "key_gpg_sha256": sha256_file(key_gpg),
        "key_asc_sha256": sha256_file(key_asc),
    }


def build_apt_repo(
    cfg: RepoConfig,
    input_dirs: list[pathlib.Path],
    output_dir: pathlib.Path,
    *,
    base_url_override: Optional[str] = None,
    gpg_key_id: Optional[str] = None,
    gpg_passphrase_env: Optional[str] = None,
) -> None:
    """Build the full APT repository in a sibling staging directory and swap into ``output_dir``."""
    apt = cfg.apt
    if base_url_override:
        apt = dataclasses.replace(apt, base_url=base_url_override.rstrip("/"))

    selected = collect_packages(input_dirs, apt.component, apt.keep_versions)
    if not selected:
        raise RepackError("No .deb packages found in input directories")

    output_dir = output_dir.resolve()
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    stage_dir = pathlib.Path(
        tempfile.mkdtemp(prefix=f".{output_dir.name}.stage.", dir=output_dir.parent)
    )

    try:
        indexed: list[IndexedPackage] = []
        for src_deb, ctrl in selected:
            pkg_name = ctrl["Package"]
            rel = _pool_relpath(apt.component, pkg_name, src_deb.name)
            dst_deb = stage_dir / rel
            dst_deb.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_deb, dst_deb)
            size, md5, sha1, sha256 = _hash_file_all(dst_deb)
            indexed.append(
                IndexedPackage(
                    source_path=src_deb,
                    control=ctrl,
                    pool_relpath=rel,
                    size=size,
                    md5=md5,
                    sha1=sha1,
                    sha256=sha256,
                )
            )

        suite_dir = stage_dir / "dists" / apt.suite
        now_rfc2822 = email.utils.formatdate(usegmt=True)
        now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        release_entries: list[tuple[str, int, str, str, str]] = []

        for arch in apt.architectures:
            arch_dir = suite_dir / apt.component / f"binary-{arch}"
            arch_dir.mkdir(parents=True, exist_ok=True)

            matching = [
                p
                for p in indexed
                if p.control.get("Architecture", "all") in (arch, "all")
            ]
            packages_text = "\n".join(_format_stanza(p) for p in matching)
            raw_bytes = packages_text.encode("utf-8")
            gz_bytes = gzip.compress(raw_bytes, mtime=0)
            xz_bytes = lzma.compress(raw_bytes)

            arch_rel = (
                f"Origin: {apt.origin}\n"
                f"Label: {apt.label}\n"
                f"Archive: {apt.suite}\n"
                f"Component: {apt.component}\n"
                f"Architecture: {arch}\n"
            ).encode("utf-8")

            files = {
                "Packages": raw_bytes,
                "Packages.gz": gz_bytes,
                "Packages.xz": xz_bytes,
                "Release": arch_rel,
            }
            for fname, data in files.items():
                fp = arch_dir / fname
                fp.write_bytes(data)
                rel_to_suite = f"{apt.component}/binary-{arch}/{fname}"
                release_entries.append(
                    (
                        rel_to_suite,
                        len(data),
                        hashlib.md5(data).hexdigest(),
                        hashlib.sha1(data).hexdigest(),
                        hashlib.sha256(data).hexdigest(),
                    )
                )

        release_lines = [
            f"Origin: {apt.origin}",
            f"Label: {apt.label}",
            f"Suite: {apt.suite}",
            f"Codename: {apt.suite}",
            f"Date: {now_rfc2822}",
            f"Architectures: {' '.join(apt.architectures)}",
            f"Components: {apt.component}",
            f"Description: {apt.description}",
            "MD5Sum:",
        ]
        for rel_p, sz, md5_h, _, _ in release_entries:
            release_lines.append(f" {md5_h} {sz:16d} {rel_p}")
        release_lines.append("SHA1:")
        for rel_p, sz, _, sha1_h, _ in release_entries:
            release_lines.append(f" {sha1_h} {sz:16d} {rel_p}")
        release_lines.append("SHA256:")
        for rel_p, sz, _, _, sha256_h in release_entries:
            release_lines.append(f" {sha256_h} {sz:16d} {rel_p}")

        release_path = suite_dir / "Release"
        release_path.write_text("\n".join(release_lines) + "\n", encoding="utf-8")

        key_meta: dict[str, str] = {}
        if gpg_key_id:
            key_meta = _sign_release(
                release_path, gpg_key_id, gpg_passphrase_env, stage_dir
            )

        releases_payload = {
            "generated_at": now_iso,
            "generator": {
                "apt_repo": __version__,
                "deb_utils": deb_utils.__version__,
            },
            "openpgp_fingerprint": key_meta.get("fingerprint", ""),
            "key_gpg_sha256": key_meta.get("key_gpg_sha256", ""),
            "key_asc_sha256": key_meta.get("key_asc_sha256", ""),
            "suite": apt.suite,
            "component": apt.component,
            "packages": [
                {
                    "package": p.control["Package"],
                    "version": p.control["Version"],
                    "architecture": p.control.get("Architecture", "all"),
                    "filename": p.pool_relpath,
                    "size": p.size,
                    "sha256": p.sha256,
                }
                for p in indexed
            ],
        }
        (stage_dir / "releases.json").write_text(
            json.dumps(releases_payload, indent=2) + "\n", encoding="utf-8"
        )
        (stage_dir / "index.html").write_text(
            _render_index_html(apt, indexed, key_meta, now_iso), encoding="utf-8"
        )
        (stage_dir / "favicon.svg").write_text(_render_favicon_svg(), encoding="utf-8")
        llms_txt, robots_txt, sitemap_xml = _render_discovery_files(
            apt, indexed, key_meta, now_iso
        )
        (stage_dir / "llms.txt").write_text(llms_txt, encoding="utf-8")
        (stage_dir / "robots.txt").write_text(robots_txt, encoding="utf-8")
        (stage_dir / "sitemap.xml").write_text(sitemap_xml, encoding="utf-8")

        if output_dir.exists():
            shutil.rmtree(output_dir)
        os.replace(stage_dir, output_dir)
    except Exception:
        if stage_dir.exists():
            shutil.rmtree(stage_dir, ignore_errors=True)
        raise


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=pathlib.Path, default=pathlib.Path("config.toml"))
    parser.add_argument("--input-dir", type=pathlib.Path, action="append", required=True)
    parser.add_argument("--output-dir", type=pathlib.Path, required=True)
    parser.add_argument("--base-url", default=None)
    parser.add_argument("--gpg-key-id", default=None)
    parser.add_argument("--gpg-passphrase-env", default=None)
    parser.add_argument("--verbose", "-v", action="store_true")
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__} (deb_utils {deb_utils.__version__})",
    )
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s: %(message)s",
    )
    cfg = load_config(args.config)
    build_apt_repo(
        cfg,
        args.input_dir,
        args.output_dir,
        base_url_override=args.base_url,
        gpg_key_id=args.gpg_key_id,
        gpg_passphrase_env=args.gpg_passphrase_env,
    )
    LOG.info("APT repository generated in %s", args.output_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
