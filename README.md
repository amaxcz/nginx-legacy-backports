# Nginx Legacy Backports

> [!WARNING]
> This project is currently in active development and testing.

**Fifty Shades of GET**

Still running a Debian or Ubuntu server you can't upgrade yet? Replace its stock Nginx with the **modern, latest stable `nginx` release from `nginx.org`** (`1.30.x` bugfix & security branch, PGP-verified) and get TLS 1.3, HTTP/2, HTTP/3 (QUIC), `headers-more`, and `ngx-fancyindex` — without replacing the system's `glibc` or `OpenSSL`. Built statically against `musl`, `OpenSSL 3.5`, `PCRE2`, and `zlib` from Ubuntu 26.04 LTS (`resolute`) for older `x86-64` machines, with both SysVinit and `systemd` support.

**Public Web & APT Repository** *(available over both HTTP and HTTPS; served from this repository's `gh-pages` branch via GitHub Pages + Cloudflare)*:
- **Plain HTTP** *(Debian 7–8, Ubuntu 12.04–14.04, legacy GnuTLS, TLS-filtered networks)*: http://nginx-legacy-backports.dont-stop-me-now.com/
- **HTTPS** *(Debian 9+, Ubuntu 16.04+, Linux Mint)*: https://nginx-legacy-backports.dont-stop-me-now.com/

## Target Systems (`amd64`)

| OS | Target Releases | Status |
| --- | --- | --- |
| **Debian** | 7 (Wheezy), 8 (Jessie), 9 (Stretch), 10 (Buster), 11 (Bullseye) | Debian 8 (Jessie) tested via APT; Debian 7 pending |
| **Ubuntu** | 12.04 (Precise), 14.04 (Trusty), 16.04 (Xenial), 18.04 (Bionic), 20.04 (Focal) | Ubuntu 26.04 tested in CI; Ubuntu 12.04 pending |
| **Linux Mint** | Corresponding releases | Target |

## Key Features

- **No Shared Library Dependencies & Hardening:** Static ELF binary (`musl` + `OpenSSL 3.5` + `PCRE2` + `zlib`, no `PT_INTERP`, no `NEEDED` shared libraries, non-executable `GNU_STACK`), compiled with `-fstack-protector-strong`, `-fstack-clash-protection`, `-ftrivial-auto-var-init=zero`, `fortify-headers` (`-D_FORTIFY_SOURCE=2`), and `-Wl,-z,noexecstack`. Security updates for Nginx and bundled libraries are delivered via rebuilt packages.
- **Replaces Stock Nginx (`nginx-legacy-static`):** Declares `Provides: nginx, httpd, httpd-cgi` and `Conflicts`/`Replaces` with `nginx`, `nginx-common`, `nginx-core`, `nginx-full`, `nginx-light`, and `nginx-extras`. Preserves admin-modified `/etc/nginx/` customizations and `/var/log/nginx` logs, and only cleans empty `/etc/nginx/` directories on `--purge` (check your existing configuration before switching, especially if it loads external modules).
- **Smart `load_module` Handling:** In static builds (`NGX_STATIC_BUILD`), `load_module` checks the `.so` basename against the compiled-in list (`ngx_mail_module.so`, `ngx_stream_module.so`, `ngx_http_headers_more_filter_module.so`, `ngx_http_fancyindex_module.so`) and ignores matching names with a warning instead of failing `nginx -t`; unknown `.so` modules still fail explicitly with the module filename.
- **SysVinit + systemd:** Ships both `/etc/init.d/nginx` (for Debian 7 / Ubuntu 12.04–14.04) and `/lib/systemd/system/nginx.service` (unmasking `deb-systemd-helper` masks left over from `dpkg -r nginx-common` during migration).
- **Safe Modern Default `nginx.conf`:** Sets `server_tokens off;` and defaults to `ssl_protocols TLSv1.2 TLSv1.3;` (`ssl_prefer_server_ciphers off;`), with a commented opt-in `TLSv1 TLSv1.1 TLSv1.2` + `@SECLEVEL=0` block right below it if legacy TLS clients are required.

## Built-in Modules

| Category | Included |
| --- | --- |
| **HTTP & Protocols** | `http_ssl`, `http_v2`, `http_v3` (QUIC), `http_realip`, `http_stub_status`, `http_auth_request` |
| **Compression & Content** | `http_gzip_static`, `http_gunzip`, `http_addition`, `http_sub`, `http_dav`, `http_slice`, `http_flv`, `http_mp4` |
| **Stream & Mail** | `stream`, `stream_ssl`, `stream_realip`, `stream_ssl_preread`, `mail`, `mail_ssl` |
| **Third-party** | `headers-more-nginx-module` (`more_set_headers`, `more_clear_headers`), `ngx-fancyindex` (`fancyindex`) |

## Quick Start (APT Repository)

Signed with the shared **RSA-4096** GPG key (`dont-stop-me-now-archive-keyring.gpg`, compatible with `gpgv 1.4` on Debian 7).

### Option 1 — Plain HTTP (Debian 7–8, Ubuntu 12.04–14.04, outdated CA stores)

Works when your system's current CA bundle, `curl`, or legacy GnuTLS cannot verify modern HTTPS endpoints. The key is verified against its pinned SHA-256 checksum, and `apt-get` verifies the RSA-4096 `InRelease` signature and `.deb` SHA-256 hashes. *(Note: `/etc/apt/trusted.gpg.d/` grants global APT key trust on older `apt` without `signed-by=`, and the generated `Release` index does not set `Valid-Until`.)*

```bash
(
  KEY_SHA256="f48f48984ec7baafb4ca0156c9fe9f9b800e7ede809ec72acb6d19d3e33ebd02"
  KEY_PATH="/etc/apt/trusted.gpg.d/dont-stop-me-now-archive-keyring.gpg"
  [ -r "$KEY_PATH" ] && echo "$KEY_SHA256  $KEY_PATH" | sha256sum -c - >/dev/null 2>&1 || {
    TEMP_KEYRING=$(mktemp) && \
    wget -qO "$TEMP_KEYRING" http://nginx-legacy-backports.dont-stop-me-now.com/key.gpg && \
    echo "$KEY_SHA256  $TEMP_KEYRING" | sha256sum -c - && \
    install -m 0644 "$TEMP_KEYRING" "$KEY_PATH"
    rc=$?; rm -f "$TEMP_KEYRING"; [ "$rc" -eq 0 ]
  }
) && \
echo "deb http://nginx-legacy-backports.dont-stop-me-now.com legacy main" \
  > /etc/apt/sources.list.d/nginx-legacy-backports.list && \
apt-get update && \
apt-get install nginx-legacy-static
```

### Option 2 — HTTPS with `signed-by` (Debian 9+, Ubuntu 16.04+)

```bash
(
  KEY_SHA256="f48f48984ec7baafb4ca0156c9fe9f9b800e7ede809ec72acb6d19d3e33ebd02"
  KEY_PATH="/etc/apt/keyrings/dont-stop-me-now-archive-keyring.gpg"
  [ -r "$KEY_PATH" ] && echo "$KEY_SHA256  $KEY_PATH" | sha256sum -c - >/dev/null 2>&1 || {
    TEMP_KEYRING=$(mktemp) && \
    curl -fsSL -o "$TEMP_KEYRING" https://nginx-legacy-backports.dont-stop-me-now.com/key.gpg && \
    echo "$KEY_SHA256  $TEMP_KEYRING" | sha256sum -c - && \
    install -d -m 0755 /etc/apt/keyrings && \
    install -m 0644 "$TEMP_KEYRING" "$KEY_PATH"
    rc=$?; rm -f "$TEMP_KEYRING"; [ "$rc" -eq 0 ]
  }
) && \
echo "deb [signed-by=/etc/apt/keyrings/dont-stop-me-now-archive-keyring.gpg] https://nginx-legacy-backports.dont-stop-me-now.com legacy main" \
  > /etc/apt/sources.list.d/nginx-legacy-backports.list && \
apt-get update && \
apt-get install nginx-legacy-static
```

Key verification checksums (pinned here over GitHub HTTPS):
- **OpenPGP Fingerprint:** `8DDA A69F DE6C 2B8A 76D1 EEBC 6C97 03C9 87E8 BE47`
- **SHA-256 (`key.gpg`):** `f48f48984ec7baafb4ca0156c9fe9f9b800e7ede809ec72acb6d19d3e33ebd02`

## Replacing Stock Nginx Locally via `dpkg`

> [!IMPORTANT]
> Replacing stock `nginx` / `nginx-common` updates **unmodified** base `/etc/nginx/` files (`nginx.conf`, `mime.types`, `fastcgi_params`, `proxy_params`) to modern Ubuntu `resolute` defaults (including `TLSv1.2 TLSv1.3` by default, dropping TLS 1.0/1.1 unless opted back in). User-modified files (such as customized vhosts) are preserved by `dpkg`.

Back up `/etc/nginx` first, remove the conflicting stock packages (keeping configs), and install `nginx-legacy-static`:

```bash
cp -a /etc/nginx /etc/nginx.bak
dpkg -r nginx-full nginx-common

# Safe (preserves modified configs, writes *.dpkg-new / *.dpkg-dist for review):
dpkg -i --force-confold nginx-legacy-static_*.deb

# Or interactive (prompts on each modified conffile):
# dpkg -i nginx-legacy-static_*.deb

diff -ruN /etc/nginx.bak /etc/nginx | less
```

Verify:

```bash
nginx -V
nginx -t
service nginx status
```

## Hardening & Build Baseline

Every binary is compiled in a clean Ubuntu 26.04 (`resolute`) container against `musl`, `OpenSSL 3.5`, `PCRE2`, and `zlib` with:

- **CPU baseline (`-O2 -march=x86-64 -mtune=generic`):** Strict x86-64-v1 instruction set (no AVX/AVX2/SSE4.2 in C code; OpenSSL assembly uses runtime `CPUID` dispatch). Uses `-O2` rather than `-Os` to preserve TLS and regex throughput while keeping the `.deb` around 2.4 MB.
- **Stack & Memory Hardening:** `-fstack-protector-strong`, `-fstack-clash-protection`, `-ftrivial-auto-var-init=zero` (zero-initializes automatic stack variables), `fortify-headers` + `-D_FORTIFY_SOURCE=2` (compile-time and runtime bounds checks on `memcpy`/`strcpy`/`snprintf`/etc., verified by a negative runtime trap test in CI), and `-Wl,-z,noexecstack` (verified `GNU_STACK` `RW` via `readelf -lW`).
- **Kernel baseline:** `--override-release=3.2.0` during Nginx `./configure`.

## Automatic Updates (`unattended-upgrades`)

To pull security rebuilds automatically, create `/etc/apt/apt.conf.d/55unattended-upgrades-nginx-legacy`:

```text
Unattended-Upgrade::Origins-Pattern {
    "origin=nginx-legacy-backports,archive=legacy";
};
```

## Project Structure & Verification

- [sources.lock](sources.lock) — pinned versions and checksums (`nginx.org` stable, Ubuntu `resolute` source packages, third-party modules, and `fortify-headers`).
- [config.toml](config.toml) — package metadata, CPU baseline flags, `load_module` built-in list, and APT settings.
- [scripts/resolve_sources.py](scripts/resolve_sources.py) — checks `nginx.org`, GPG-authenticated `apt-cache` in Ubuntu `resolute`, and semver tags.
- [scripts/build_static.py](scripts/build_static.py) — verifies PGP/SHA-256/`.dsc`, builds `musl` → `fortify-headers` → `zlib` → `pcre2` → `openssl` → `nginx`, and verifies static ELF headers (`PT_INTERP`, `NEEDED`, `GNU_STACK`).
- [scripts/package_deb.py](scripts/package_deb.py) — packages `nginx-legacy-static` as `control.tar.gz` + `data.tar.xz` (`GNU_FORMAT`).
- [apt_repo.py](apt_repo.py) — generates and signs the `gh-pages` APT repository (`keep_versions = 2`).

## License & Disclaimer

Packaging scripts and repository tooling are licensed under the [MIT License](LICENSE). Upstream Nginx, `musl`, OpenSSL, PCRE2, zlib, `fortify-headers`, `headers-more-nginx-module`, and `ngx-fancyindex` remain under their respective open-source licenses. Provided as-is without warranty.

More projects: https://dont-stop-me-now.com/
