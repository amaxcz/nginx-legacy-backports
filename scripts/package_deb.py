#!/usr/bin/env python3
"""Package the static nginx binary and Ubuntu resolute configs into a legacy-compatible .deb."""

from __future__ import annotations

import argparse
import datetime
import hashlib
import io
import lzma
import os
import shutil
import sys
import tarfile
import tomllib
from pathlib import Path

__version__ = "2026.12.03"

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from deb_utils import write_deb_archive  # noqa: E402


POSTINST = """#!/bin/sh
set -e

case "$1" in
  configure)
    if ! getent passwd www-data >/dev/null 2>&1; then
      if command -v adduser >/dev/null 2>&1; then
        adduser --system --group --no-create-home --home /var/www www-data >/dev/null 2>&1 || true
      elif command -v useradd >/dev/null 2>&1; then
        useradd --system --no-create-home --home-dir /var/www --shell /usr/sbin/nologin www-data >/dev/null 2>&1 || true
      fi
    fi
    if ! getent passwd www-data >/dev/null 2>&1; then
      echo "Required system user 'www-data' does not exist and could not be created." >&2
      exit 1
    fi

    for d in /var/log/nginx /var/lib/nginx /var/lib/nginx/body /var/lib/nginx/fastcgi \
             /var/lib/nginx/proxy /var/lib/nginx/scgi /var/lib/nginx/uwsgi /var/www/html; do
      mkdir -p "$d"
    done

    if command -v dpkg-statoverride >/dev/null 2>&1; then
      if ! dpkg-statoverride --list /var/log/nginx >/dev/null 2>&1; then
        chown root:adm /var/log/nginx 2>/dev/null || chown root:root /var/log/nginx
        chmod 0755 /var/log/nginx
      fi
    fi

    if [ -z "$2" ]; then
      for lf in /var/log/nginx/access.log /var/log/nginx/error.log; do
        if [ ! -e "$lf" ]; then
          touch "$lf"
          chmod 0640 "$lf"
          chown www-data:adm "$lf" 2>/dev/null || chown www-data:root "$lf" 2>/dev/null || true
        fi
      done
    fi

    if [ -z "$2" ] && [ ! -e /etc/nginx/sites-enabled/default ] && \
       [ -d /etc/nginx/sites-enabled ] && [ -d /etc/nginx/sites-available ]; then
      ln -s /etc/nginx/sites-available/default /etc/nginx/sites-enabled/default
    fi

    if [ ! -e /var/www/html/index.nginx-debian.html ] && [ -f /usr/share/nginx/html/index.html ]; then
      cp /usr/share/nginx/html/index.html /var/www/html/index.nginx-debian.html
    fi

    if [ -x /etc/init.d/nginx ] && command -v update-rc.d >/dev/null 2>&1; then
      update-rc.d nginx defaults >/dev/null 2>&1 || true
    fi

    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
      if [ -e /var/lib/systemd/deb-systemd-helper-masked/nginx.service ]; then
        if command -v deb-systemd-helper >/dev/null 2>&1; then
          deb-systemd-helper unmask nginx.service >/dev/null 2>&1 || true
        fi
        if [ -L /etc/systemd/system/nginx.service ] && \
           [ "$(readlink /etc/systemd/system/nginx.service 2>/dev/null || true)" = "/dev/null" ]; then
          rm -f /etc/systemd/system/nginx.service
        fi
        systemctl unmask nginx.service >/dev/null 2>&1 || true
      fi
      systemctl daemon-reload >/dev/null 2>&1 || true
      systemctl enable nginx.service >/dev/null 2>&1 || true
    fi

    if [ -x /etc/init.d/nginx ] && command -v invoke-rc.d >/dev/null 2>&1; then
      if invoke-rc.d --quiet nginx status >/dev/null 2>&1; then
        if /usr/sbin/nginx -t -q >/dev/null 2>&1; then
          invoke-rc.d nginx upgrade || invoke-rc.d nginx restart || true
        else
          echo "nginx configuration test failed; skipping automatic reload/restart" >&2
        fi
      else
        if /usr/sbin/nginx -t -q >/dev/null 2>&1; then
          invoke-rc.d nginx start || true
        else
          echo "nginx configuration test failed; skipping automatic start" >&2
        fi
      fi
    fi
    ;;

  triggered)
    if [ -x /etc/init.d/nginx ] && command -v invoke-rc.d >/dev/null 2>&1; then
      if invoke-rc.d --quiet nginx status >/dev/null 2>&1; then
        if /usr/sbin/nginx -t -q >/dev/null 2>&1; then
          invoke-rc.d nginx reload || true
        fi
      fi
    fi
    ;;

  abort-upgrade|abort-remove|abort-deconfigure)
    ;;

  *)
    echo "postinst called with unknown argument \\`$1'" >&2
    exit 1
    ;;
esac

exit 0
"""


PRERM = """#!/bin/sh
set -e

case "$1" in
  remove|remove-in-favour|deconfigure|deconfigure-in-favour)
    if [ -x /etc/init.d/nginx ] && command -v invoke-rc.d >/dev/null 2>&1; then
      invoke-rc.d nginx stop || true
    fi
    ;;

  upgrade|failed-upgrade)
    ;;

  *)
    echo "prerm called with unknown argument \\`$1'" >&2
    exit 1
    ;;
esac

exit 0
"""


POSTRM = """#!/bin/sh
set -e

case "$1" in
  purge)
    rm -rf /var/lib/nginx
    if [ -L /etc/nginx/sites-enabled/default ]; then
      rm -f /etc/nginx/sites-enabled/default
    fi
    for d in /etc/nginx/conf.d /etc/nginx/modules-enabled /etc/nginx/sites-enabled \
             /etc/nginx/sites-available /etc/nginx/snippets /etc/nginx; do
      rmdir "$d" 2>/dev/null || true
    done
    if command -v update-rc.d >/dev/null 2>&1; then
      update-rc.d nginx remove >/dev/null 2>&1 || true
    fi
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
      systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    ;;

  upgrade|remove|failed-upgrade|abort-install|abort-upgrade|disappear)
    ;;

  *)
    echo "postrm called with unknown argument \\`$1'" >&2
    exit 1
    ;;
esac

exit 0
"""


def md5_file(path: Path) -> str:
    """Compute the lowercase hexadecimal MD5 digest of a regular file for DEBIAN/md5sums."""
    assert path.is_file(), f"Cannot compute MD5 for missing file: {path}"
    h = hashlib.md5()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def stage_package_root(work: Path, cfg: dict, lock: dict) -> Path:
    """Assemble the staged filesystem tree (binary, Ubuntu donor configs, units, docs) for .deb packaging."""
    assert work.is_dir(), f"Missing work directory: {work}"
    pkg_name = cfg["package"]["name"]
    assert pkg_name, "package.name must be non-empty"
    pkg_root = work / "package-root"
    if pkg_root.exists():
        shutil.rmtree(pkg_root)

    nginx_bin = work / "dist" / "nginx"
    if not nginx_bin.is_file():
        raise FileNotFoundError(f"Missing built nginx binary: {nginx_bin}")

    ubuntu_debian = work / "src" / "ubuntu-nginx" / "debian"
    upstream_nginx = work / "src" / f"nginx-{lock['nginx_upstream']['version']}"
    if not ubuntu_debian.is_dir():
        raise FileNotFoundError(f"Missing Ubuntu nginx debian/ directory: {ubuntu_debian}")
    if not upstream_nginx.is_dir():
        raise FileNotFoundError(f"Missing upstream nginx source directory: {upstream_nginx}")
    if not (ubuntu_debian / "conf").is_dir():
        raise FileNotFoundError(f"Missing Ubuntu donor conf/ directory: {ubuntu_debian / 'conf'}")

    # Directories
    for rel in [
        "usr/sbin",
        "usr/share/nginx/html",
        f"usr/share/doc/{pkg_name}",
        "etc/nginx/conf.d",
        "etc/nginx/modules-enabled",
        "etc/nginx/sites-enabled",
        "etc/init.d",
        "etc/default",
        "etc/logrotate.d",
        "lib/systemd/system",
        "var/log/nginx",
        "var/lib/nginx/body",
        "var/lib/nginx/fastcgi",
        "var/lib/nginx/proxy",
        "var/lib/nginx/scgi",
        "var/lib/nginx/uwsgi",
        "var/www/html",
    ]:
        (pkg_root / rel).mkdir(parents=True, exist_ok=True)

    # Static nginx binary
    dst_bin = pkg_root / "usr/sbin/nginx"
    shutil.copy2(nginx_bin, dst_bin)
    dst_bin.chmod(0o755)

    # Donor configs from Ubuntu resolute
    shutil.copytree(ubuntu_debian / "conf", pkg_root / "etc/nginx", dirs_exist_ok=True, symlinks=True)
    nginx_conf = pkg_root / "etc/nginx/nginx.conf"
    if nginx_conf.is_file():
        conf_text = nginx_conf.read_text(encoding="utf-8")
        conf_text = conf_text.replace("server_tokens build;", "server_tokens off;", 1)
        old_ssl = (
            "\tssl_protocols TLSv1.2 TLSv1.3; # Dropping SSLv3 (POODLE), TLS 1.0, 1.1\n"
            "\tssl_prefer_server_ciphers off; # Don't force server cipher order."
        )
        new_ssl = (
            "\tssl_protocols TLSv1.2 TLSv1.3; # Dropping SSLv3 (POODLE), TLS 1.0, 1.1\n"
            "\tssl_prefer_server_ciphers off; # Don't force server cipher order.\n"
            "\n"
            "\t# Uncomment only if legacy TLS 1.0/1.1 clients are required\n"
            "\t# (OpenSSL 3.x requires @SECLEVEL=0 in ssl_ciphers for TLS 1.0/1.1):\n"
            "\t# ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n"
            "\t# ssl_ciphers HIGH:!aNULL:!MD5:@SECLEVEL=0;\n"
            "\t# ssl_prefer_server_ciphers on;"
        )
        conf_text = conf_text.replace(old_ssl, new_ssl, 1)
        nginx_conf.write_text(conf_text, encoding="utf-8")

    # Init script, default, logrotate, systemd unit
    for src_name in (
        "nginx-common.nginx.init",
        "nginx-common.nginx.default",
        "nginx-common.nginx.logrotate",
        "nginx-common.nginx.service",
    ):
        if not (ubuntu_debian / src_name).is_file():
            raise FileNotFoundError(f"Missing Ubuntu donor packaging file: {ubuntu_debian / src_name}")

    init_dst = pkg_root / "etc/init.d/nginx"
    shutil.copy2(ubuntu_debian / "nginx-common.nginx.init", init_dst)
    init_dst.chmod(0o755)

    shutil.copy2(ubuntu_debian / "nginx-common.nginx.default", pkg_root / "etc/default/nginx")
    (pkg_root / "etc/default/nginx").chmod(0o644)

    shutil.copy2(ubuntu_debian / "nginx-common.nginx.logrotate", pkg_root / "etc/logrotate.d/nginx")
    (pkg_root / "etc/logrotate.d/nginx").chmod(0o644)

    shutil.copy2(ubuntu_debian / "nginx-common.nginx.service", pkg_root / "lib/systemd/system/nginx.service")
    (pkg_root / "lib/systemd/system/nginx.service").chmod(0o644)

    # Default HTML page
    html_src = upstream_nginx / "html" / "index.html"
    if not html_src.is_file():
        html_src = ubuntu_debian / "help" / "index.html"
    shutil.copy2(html_src, pkg_root / "usr/share/nginx/html/index.html")
    (pkg_root / "usr/share/nginx/html/index.html").chmod(0o644)

    # Documentation & build info
    nginx_v_file = work / "dist" / "nginx-V.txt"
    if nginx_v_file.is_file():
        shutil.copy2(nginx_v_file, pkg_root / f"usr/share/doc/{pkg_name}/build-info.txt")
        (pkg_root / f"usr/share/doc/{pkg_name}/build-info.txt").chmod(0o644)

    copyright_text = (
        f"{pkg_name} — statically linked Nginx for legacy Debian/Ubuntu\n\n"
        f"Upstream Nginx: {lock['nginx_upstream']['version']} (2-clause BSD license)\n"
        f"Bundled static libraries from Ubuntu {lock['container']['suite']}:\n"
        + "".join(f"  - {k}: {v['version']} ({v['pocket']})\n" for k, v in lock["ubuntu_sources"].items())
        + "Bundled third-party modules:\n"
        + "".join(f"  - {k}: {v['version']}\n" for k, v in lock.get("modules", {}).items())
    )
    cp_dst = pkg_root / f"usr/share/doc/{pkg_name}/copyright"
    cp_dst.write_text(copyright_text, encoding="utf-8")
    cp_dst.chmod(0o644)

    assert dst_bin.is_file(), f"Staged binary missing: {dst_bin}"
    return pkg_root


def build_data_tar_xz(pkg_root: Path, xz_preset: int) -> tuple[bytes, int, list[str], list[tuple[str, str]]]:
    """Build GNU-format data.tar.xz and return (bytes, installed_kb, conffiles, md5sums)."""
    assert pkg_root.is_dir(), f"Missing package root directory: {pkg_root}"
    assert 0 <= xz_preset <= 9, f"xz_preset must be in 0..9, got {xz_preset}"
    raw_tar = io.BytesIO()
    total_bytes = 0
    conffiles: list[str] = []
    md5sums: list[tuple[str, str]] = []

    all_paths = sorted(pkg_root.rglob("*"), key=lambda p: p.relative_to(pkg_root).as_posix())
    with tarfile.open(fileobj=raw_tar, mode="w", format=tarfile.GNU_FORMAT) as tf:
        root_ti = tarfile.TarInfo("./")
        root_ti.type = tarfile.DIRTYPE
        root_ti.mode = 0o755
        root_ti.uid = 0
        root_ti.gid = 0
        root_ti.uname = "root"
        root_ti.gname = "root"
        tf.addfile(root_ti)

        for p in all_paths:
            rel = p.relative_to(pkg_root).as_posix()
            arcname = f"./{rel}"
            st = p.lstat()
            ti = tarfile.TarInfo(arcname + ("/" if p.is_dir() and not p.is_symlink() else ""))
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            ti.mtime = int(st.st_mtime)

            if p.is_symlink():
                ti.type = tarfile.SYMTYPE
                ti.linkname = os.readlink(p)
                ti.mode = 0o777
                tf.addfile(ti)
            elif p.is_dir():
                ti.type = tarfile.DIRTYPE
                ti.mode = 0o755
                tf.addfile(ti)
            elif p.is_file():
                data = p.read_bytes()
                ti.type = tarfile.REGTYPE
                ti.size = len(data)
                ti.mode = 0o755 if (st.st_mode & 0o111) else 0o644
                tf.addfile(ti, io.BytesIO(data))
                total_bytes += len(data)
                md5sums.append((md5_file(p), rel))
                if rel.startswith("etc/"):
                    conffiles.append(f"/{rel}")

    xz_bytes = lzma.compress(raw_tar.getvalue(), format=lzma.FORMAT_XZ, preset=xz_preset)
    installed_kb = max(1, (total_bytes + 1023) // 1024)
    assert xz_bytes, "data.tar.xz compression produced empty output"
    assert conffiles, "Expected at least one conffile under /etc/"
    assert md5sums, "Expected at least one regular file for md5sums"
    return xz_bytes, installed_kb, sorted(conffiles), md5sums


def build_control_tar_gz(
    cfg: dict,
    version: str,
    installed_kb: int,
    conffiles: list[str],
    md5sums: list[tuple[str, str]],
) -> bytes:
    """Build GNU-format control.tar.gz containing control, conffiles, md5sums, and maintainer scripts."""
    assert version, "Package version must be non-empty"
    assert installed_kb >= 1, f"installed_kb must be >= 1, got {installed_kb}"
    assert conffiles, "conffiles list must be non-empty"
    assert md5sums, "md5sums list must be non-empty"
    pkg = cfg["package"]
    apt_cfg = cfg["apt"]
    conflicts_list = "nginx, nginx-common, nginx-core, nginx-full, nginx-light, nginx-extras"

    control_text = (
        f"Package: {pkg['name']}\n"
        f"Version: {version}\n"
        f"Architecture: {pkg['architecture']}\n"
        f"Maintainer: {pkg['maintainer']}\n"
        f"Installed-Size: {installed_kb}\n"
        "Depends: passwd\n"
        "Recommends: lsb-base, logrotate\n"
        "Provides: nginx, httpd, httpd-cgi\n"
        f"Conflicts: {conflicts_list}\n"
        f"Replaces: {conflicts_list}\n"
        f"Section: {pkg['section']}\n"
        f"Priority: {pkg['priority']}\n"
        f"Homepage: {apt_cfg['homepage']}\n"
        "Description: Static Nginx web/reverse-proxy server for legacy Debian/Ubuntu\n"
        " Current stable Nginx statically linked against musl, OpenSSL 3.5,\n"
        " PCRE2, and zlib, with HTTP/2, HTTP/3 (QUIC), mail, stream,\n"
        " headers-more, and fancyindex built in. No glibc or OpenSSL upgrade\n"
        " required.\n"
    )

    entries: list[tuple[str, bytes, int]] = [
        ("control", control_text.encode("utf-8"), 0o644),
        ("conffiles", ("\n".join(conffiles) + "\n").encode("utf-8"), 0o644),
        ("md5sums", ("".join(f"{digest}  {rel}\n" for digest, rel in md5sums)).encode("utf-8"), 0o644),
        ("postinst", POSTINST.encode("utf-8"), 0o755),
        ("prerm", PRERM.encode("utf-8"), 0o755),
        ("postrm", POSTRM.encode("utf-8"), 0o755),
    ]

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.GNU_FORMAT) as tf:
        for name, data, mode in entries:
            ti = tarfile.TarInfo(f"./{name}")
            ti.type = tarfile.REGTYPE
            ti.size = len(data)
            ti.mode = mode
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def main() -> int:
    """CLI entrypoint: stage package root, build data/control archives, and write the .deb file."""
    parser = argparse.ArgumentParser(description="Package static nginx into a legacy-compatible .deb.")
    parser.add_argument("--work-dir", type=Path, default=ROOT / "work")
    parser.add_argument("--output-dir", type=Path, default=None)
    parser.add_argument("--timestamp", default=None, help="UTC timestamp YYYYMMDD.HHMM")
    args = parser.parse_args()

    cfg_path = ROOT / "config.toml"
    lock_path = ROOT / "sources.lock"
    if not cfg_path.is_file() or not lock_path.is_file():
        raise FileNotFoundError(f"Missing config.toml or sources.lock in {ROOT}")
    cfg = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
    lock = tomllib.loads(lock_path.read_text(encoding="utf-8"))

    work = args.work_dir.resolve()
    pkg_cfg = cfg["package"]
    upstream_ver = lock["nginx_upstream"]["version"]
    ts = args.timestamp or datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d.%H%M")
    assert len(ts) == 13 and ts[8] == ".", f"Timestamp must match YYYYMMDD.HHMM, got {ts!r}"
    if pkg_cfg.get("append_timestamp", True):
        deb_ver = f"{upstream_ver}-1+{pkg_cfg['version_suffix']}.{ts}"
    else:
        deb_ver = f"{upstream_ver}-1+{pkg_cfg['version_suffix']}"

    pkg_root = stage_package_root(work, cfg, lock)
    data_xz, installed_kb, conffiles, md5sums = build_data_tar_xz(pkg_root, pkg_cfg["xz_preset"])
    control_gz = build_control_tar_gz(cfg, deb_ver, installed_kb, conffiles, md5sums)

    out_dir = (args.output_dir or (work / "dist")).resolve()
    deb_name = f"{pkg_cfg['name']}_{deb_ver}_{pkg_cfg['architecture']}.deb"
    deb_path = out_dir / deb_name
    write_deb_archive(deb_path, control_gz, data_xz, data_member_name="data.tar.xz")
    assert deb_path.is_file() and deb_path.stat().st_size > 0, f"Generated .deb missing or empty: {deb_path}"
    print(f"Built {deb_path} ({deb_path.stat().st_size} bytes)", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
