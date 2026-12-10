#!/usr/bin/env python3
"""Build a fully static amd64 nginx binary against musl, zlib, pcre2, and OpenSSL.

All sources, versions, and hashes are read from sources.lock and config.toml.
Intended to run inside the pinned Ubuntu 26.04 (resolute) container.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
import urllib.request
from pathlib import Path


__version__ = "2026.12.03"

ROOT = Path(__file__).resolve().parent.parent


def run(cmd: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None) -> None:
    """Execute a subprocess command, echo it to stdout, and raise on non-zero exit."""
    assert cmd, "Command list must be non-empty"
    if cwd is not None:
        assert cwd.is_dir(), f"Working directory does not exist: {cwd}"
    print(f"+ {' '.join(cmd)}", flush=True)
    subprocess.run(cmd, cwd=cwd, env=env, check=True)


def capture(cmd: list[str], *, cwd: Path | None = None) -> str:
    """Execute a subprocess command and return its captured stdout text."""
    assert cmd, "Command list must be non-empty"
    if cwd is not None:
        assert cwd.is_dir(), f"Working directory does not exist: {cwd}"
    print(f"+ {' '.join(cmd)}", flush=True)
    res = subprocess.run(cmd, cwd=cwd, check=True, text=True, capture_output=True)
    return res.stdout


def sha256_file(path: Path) -> str:
    """Compute the lowercase hexadecimal SHA-256 digest of a regular file."""
    assert path.is_file(), f"Cannot hash missing file: {path}"
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def download_file(url: str, dest: Path) -> None:
    """Download a file from an HTTP(S) URL to `dest` and verify it is non-empty."""
    assert url.startswith(("http://", "https://")), f"Unsupported URL scheme: {url!r}"
    dest.parent.mkdir(parents=True, exist_ok=True)
    print(f"Downloading {url} -> {dest}", flush=True)
    req = urllib.request.Request(url, headers={"User-Agent": "nginx-legacy-backports/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp, dest.open("wb") as out:
        shutil.copyfileobj(resp, out)
    assert dest.is_file() and dest.stat().st_size > 0, f"Downloaded file is empty: {dest}"


def verify_nginx_upstream(lock: dict, downloads_dir: Path, src_dir: Path) -> Path:
    """Download, SHA-256/PGP-verify, and extract the pinned upstream nginx tarball."""
    ng = lock["nginx_upstream"]
    version = ng["version"]
    assert version, "nginx_upstream.version must be non-empty"
    tarball = downloads_dir / f"nginx-{version}.tar.gz"
    asc_file = downloads_dir / f"nginx-{version}.tar.gz.asc"

    if not tarball.exists():
        download_file(ng["url"], tarball)
    if not asc_file.exists():
        download_file(ng["asc_url"], asc_file)

    actual_sha = sha256_file(tarball)
    expected_sha = ng["sha256"].lower()
    if actual_sha != expected_sha:
        raise RuntimeError(
            f"SHA-256 mismatch for {tarball.name}: got {actual_sha}, expected {expected_sha}"
        )
    print(f"Verified SHA-256 for {tarball.name}: {actual_sha}", flush=True)

    pgp_key = ROOT / ng["pgp_key"]
    if not pgp_key.is_file():
        raise FileNotFoundError(f"Missing nginx PGP key file: {pgp_key}")
    blocks = re.findall(
        r"-----BEGIN PGP PUBLIC KEY BLOCK-----.*?-----END PGP PUBLIC KEY BLOCK-----",
        pgp_key.read_text(encoding="utf-8"),
        re.S,
    )
    if not blocks:
        raise RuntimeError(f"No PGP public key blocks found in {pgp_key}")
    with tempfile.TemporaryDirectory() as gpghome:
        keyring = Path(gpghome) / "nginx.gpg"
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
        run(["gpgv", "--keyring", str(keyring), str(asc_file), str(tarball)])
    print(f"Verified PGP signature for {tarball.name}", flush=True)

    target = src_dir / f"nginx-{version}"
    if target.exists():
        shutil.rmtree(target)
    with tarfile.open(tarball, "r:gz") as tf:
        tf.extractall(src_dir, filter="data")
    assert target.is_dir() and (target / "configure").is_file(), f"Extracted nginx source missing configure: {target}"
    return target


def fetch_ubuntu_source(pkg: str, expected_version: str, downloads_dir: Path, src_dir: Path) -> Path:
    """Download an Ubuntu source package via apt-get, verify its .dsc version, and extract it."""
    assert pkg and expected_version, f"pkg and expected_version must be non-empty: {pkg!r}, {expected_version!r}"
    pkg_dl = downloads_dir / pkg
    pkg_dl.mkdir(parents=True, exist_ok=True)
    run(["apt-get", "source", "--download-only", f"{pkg}={expected_version}"], cwd=pkg_dl)

    dsc_files = list(pkg_dl.glob("*.dsc"))
    if len(dsc_files) != 1:
        raise RuntimeError(f"Expected 1 .dsc file for {pkg} in {pkg_dl}, found {len(dsc_files)}")
    dsc_path = dsc_files[0]
    assert dsc_path.is_file(), f"Missing .dsc file: {dsc_path}"
    dsc_text = dsc_path.read_text(encoding="utf-8", errors="replace")
    m = re.search(r"^Version:\s*(\S+)\s*$", dsc_text, re.M)
    if not m or m.group(1) != expected_version:
        got = m.group(1) if m else "<missing>"
        raise RuntimeError(f"Version mismatch for {pkg}: got {got}, expected {expected_version}")

    target = src_dir / f"ubuntu-{pkg}"
    if target.exists():
        shutil.rmtree(target)
    run(["dpkg-source", "-x", str(dsc_path), str(target)])
    assert target.is_dir(), f"dpkg-source did not create expected directory: {target}"
    return target


def fetch_third_party_modules(lock: dict, downloads_dir: Path, src_dir: Path) -> list[Path]:
    """Download, SHA-256 verify, and extract pinned third-party nginx modules."""
    module_dirs: list[Path] = []
    for name, info in lock.get("modules", {}).items():
        version = info["version"]
        assert version, f"Empty version for module {name}"
        tarball = downloads_dir / f"{name}-{version}.tar.gz"
        if not tarball.exists():
            download_file(info["url"], tarball)

        actual_sha = sha256_file(tarball)
        expected_sha = info["sha256"].lower()
        if actual_sha != expected_sha:
            raise RuntimeError(
                f"SHA-256 mismatch for module {name} ({tarball.name}): got {actual_sha}, expected {expected_sha}"
            )
        print(f"Verified SHA-256 for module {name}: {actual_sha}", flush=True)

        target = src_dir / f"mod-{name}"
        if target.exists():
            shutil.rmtree(target)
        target.mkdir(parents=True, exist_ok=True)
        with tarfile.open(tarball, "r:gz") as tf:
            tf.extractall(target, filter="data")
        subdirs = [p for p in target.iterdir() if p.is_dir()]
        if len(subdirs) != 1:
            raise RuntimeError(f"Expected single root directory in {tarball.name}, found {len(subdirs)}")
        mod_root = subdirs[0]
        assert (mod_root / "config").is_file(), f"Third-party module {name} missing nginx config file in {mod_root}"
        module_dirs.append(mod_root)
    return module_dirs


def write_builtin_modules_header(nginx_src: Path, module_names: list[str]) -> None:
    """Generate src/core/ngx_static_builtin_modules.h listing statically compiled module names."""
    header = nginx_src / "src" / "core" / "ngx_static_builtin_modules.h"
    assert header.parent.is_dir(), f"Missing nginx src/core directory: {header.parent}"
    items = ",\n    ".join(f'"{name}"' for name in module_names)
    if items:
        items += ",\n    "
    content = (
        "static const char * const ngx_static_builtin_modules[] = {\n"
        f"    {items}NULL\n"
        "};\n"
    )
    header.write_text(content, encoding="utf-8")
    assert header.is_file(), f"Failed to write header: {header}"


def build_musl(musl_src: Path, musl_dir: Path, build_dir: Path, cpu_flags: str, jobs: int) -> Path:
    """Build musl libc, expose Linux UAPI headers, create the musl-cc wrapper, and smoke-test static linking."""
    assert musl_src.is_dir(), f"Missing musl source directory: {musl_src}"
    assert jobs >= 1, f"jobs must be >= 1, got {jobs}"
    stamp = musl_dir / ".built"
    if not stamp.exists():
        bdir = build_dir / "musl"
        if bdir.exists():
            shutil.rmtree(bdir)
        shutil.copytree(musl_src, bdir, symlinks=True)

        env = os.environ.copy()
        env["CFLAGS"] = cpu_flags
        run(
            ["./configure", f"--prefix={musl_dir}", f"--syslibdir={musl_dir / 'lib'}"],
            cwd=bdir,
            env=env,
        )
        run(["make", f"-j{jobs}"], cwd=bdir, env=env)
        run(["make", "install"], cwd=bdir, env=env)
        stamp.write_text("ok\n", encoding="utf-8")
    else:
        print(f"Using cached musl in {musl_dir}", flush=True)

    specs = musl_dir / "lib" / "musl-gcc.specs"
    if not specs.exists():
        raise RuntimeError(f"Missing musl-gcc.specs at {specs}")

    # Expose Linux kernel UAPI headers (linux/, asm-generic/, asm/) into the musl include tree
    # without adding /usr/include (which would expose glibc headers).
    musl_inc = musl_dir / "include"
    for name, target in [
        ("linux", Path("/usr/include/linux")),
        ("asm-generic", Path("/usr/include/asm-generic")),
        ("asm", Path("/usr/include/x86_64-linux-gnu/asm")),
    ]:
        link = musl_inc / name
        if target.exists() and not link.exists() and not link.is_symlink():
            link.symlink_to(target)

    wrapper = build_dir / "musl-cc"
    wrapper.write_text(f"#!/bin/sh\nexec gcc -specs \"{specs}\" \"$@\"\n", encoding="utf-8")
    wrapper.chmod(0o755)

    # Smoke-test static musl compilation before building libraries.
    hello_c = build_dir / "hello.c"
    hello_bin = build_dir / "hello"
    hello_c.write_text('#include <stdio.h>\nint main(void){puts("musl-ok");return 0;}\n', encoding="utf-8")
    run([str(wrapper), "-static", *cpu_flags.split(), str(hello_c), "-o", str(hello_bin)])
    verify_static_elf(hello_bin)
    out = capture([str(hello_bin)]).strip()
    if out != "musl-ok":
        raise RuntimeError(f"Unexpected musl hello output: {out!r}")
    return wrapper


def install_fortify_headers(
    lock: dict,
    downloads_dir: Path,
    src_dir: Path,
    sysroot: Path,
    build_dir: Path,
    cc: Path,
    cpu_flags: str,
) -> Path:
    """Download, verify, install fortify-headers into sysroot, and verify runtime overflow trapping."""
    assert cc.is_file(), f"Missing musl compiler wrapper: {cc}"
    fh = lock["fortify_headers"]
    tarball = downloads_dir / f"fortify-headers-{fh['version']}.tar.gz"
    if not tarball.exists():
        download_file(fh["url"], tarball)
    actual_sha = sha256_file(tarball)
    expected_sha = fh["sha256"].lower()
    if actual_sha != expected_sha:
        raise RuntimeError(
            f"SHA-256 mismatch for {tarball.name}: got {actual_sha}, expected {expected_sha}"
        )
    print(f"Verified SHA-256 for fortify-headers: {actual_sha}", flush=True)

    target = src_dir / "fortify-headers"
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tarball, "r:gz") as tf:
        tf.extractall(target, filter="data")
    subdirs = [p for p in target.iterdir() if p.is_dir()]
    if len(subdirs) != 1:
        raise RuntimeError(f"Expected single root directory in {tarball.name}, found {len(subdirs)}")
    inc_src = subdirs[0] / "include"
    assert inc_src.is_dir(), f"Missing include directory in fortify-headers: {inc_src}"

    fortify_inc = sysroot / "include" / "fortify"
    if fortify_inc.exists():
        shutil.rmtree(fortify_inc)
    shutil.copytree(inc_src, fortify_inc)
    assert fortify_inc.is_dir(), f"Failed to install fortify-headers into {fortify_inc}"

    # Negative smoke-test: confirm fortify-headers traps runtime buffer overflow.
    test_c = build_dir / "fortify_test.c"
    test_bin = build_dir / "fortify_test"
    test_c.write_text(
        "#include <string.h>\n"
        "int main(int argc, char **argv) {\n"
        "    char dst[4];\n"
        "    volatile int n = argc + 7;\n"
        '    memcpy(dst, "0123456789abcdef", (size_t)n);\n'
        "    return dst[0];\n"
        "}\n",
        encoding="utf-8",
    )
    run(
        [
            str(cc),
            "-static",
            *cpu_flags.split(),
            "-isystem",
            str(fortify_inc),
            "-D_FORTIFY_SOURCE=2",
            str(test_c),
            "-o",
            str(test_bin),
        ]
    )
    proc = subprocess.run([str(test_bin)], capture_output=True, check=False)
    if proc.returncode == 0:
        raise RuntimeError("fortify-headers negative test did not trap on out-of-bounds memcpy")
    print(f"Verified fortify-headers runtime trap (exit code {proc.returncode})", flush=True)
    return fortify_inc


def build_zlib(zlib_src: Path, sysroot: Path, build_dir: Path, cc: Path, cflags: str, jobs: int) -> None:
    """Build static libz.a into `sysroot` using the musl compiler wrapper."""
    assert zlib_src.is_dir(), f"Missing zlib source directory: {zlib_src}"
    assert cc.is_file(), f"Missing compiler wrapper: {cc}"
    assert jobs >= 1, f"jobs must be >= 1, got {jobs}"
    bdir = build_dir / "zlib"
    if bdir.exists():
        shutil.rmtree(bdir)
    shutil.copytree(zlib_src, bdir, symlinks=True)

    env = os.environ.copy()
    env["CC"] = str(cc)
    env["CFLAGS"] = cflags
    run(["./configure", "--static", f"--prefix={sysroot}"], cwd=bdir, env=env)
    run(["make", f"-j{jobs}"], cwd=bdir, env=env)
    run(["make", "install"], cwd=bdir, env=env)
    assert (sysroot / "lib" / "libz.a").is_file(), "zlib install did not produce libz.a"


def build_pcre2(pcre2_src: Path, sysroot: Path, build_dir: Path, cc: Path, cpu_flags: str, jobs: int) -> None:
    """Build static libpcre2-8.a with JIT enabled into `sysroot`."""
    assert pcre2_src.is_dir(), f"Missing pcre2 source directory: {pcre2_src}"
    assert cc.is_file(), f"Missing compiler wrapper: {cc}"
    assert jobs >= 1, f"jobs must be >= 1, got {jobs}"
    bdir = build_dir / "pcre2"
    if bdir.exists():
        shutil.rmtree(bdir)
    shutil.copytree(pcre2_src, bdir, symlinks=True)

    env = os.environ.copy()
    env["CC"] = str(cc)
    env["CFLAGS"] = cpu_flags
    run(
        [
            "./configure",
            f"--prefix={sysroot}",
            "--disable-shared",
            "--enable-static",
            "--enable-jit",
            "--enable-pcre2-8",
            "--disable-pcre2-16",
            "--disable-pcre2-32",
        ],
        cwd=bdir,
        env=env,
    )
    run(["make", f"-j{jobs}"], cwd=bdir, env=env)
    run(["make", "install"], cwd=bdir, env=env)
    assert (sysroot / "lib" / "libpcre2-8.a").is_file(), "pcre2 install did not produce libpcre2-8.a"


def build_openssl(openssl_src: Path, sysroot: Path, build_dir: Path, cc: Path, cpu_flags: str, jobs: int) -> None:
    """Build static libssl.a and libcrypto.a into `sysroot`."""
    assert openssl_src.is_dir(), f"Missing openssl source directory: {openssl_src}"
    assert cc.is_file(), f"Missing compiler wrapper: {cc}"
    assert jobs >= 1, f"jobs must be >= 1, got {jobs}"
    bdir = build_dir / "openssl"
    if bdir.exists():
        shutil.rmtree(bdir)
    shutil.copytree(openssl_src, bdir, symlinks=True)

    env = os.environ.copy()
    env["CC"] = str(cc)
    run(
        [
            "./Configure",
            "linux-x86_64",
            "no-shared",
            "no-module",
            "no-dso",
            "no-tests",
            f"--prefix={sysroot}",
            "--libdir=lib",
            "--openssldir=/etc/ssl",
            *cpu_flags.split(),
        ],
        cwd=bdir,
        env=env,
    )
    run(["make", f"-j{jobs}"], cwd=bdir, env=env)
    run(["make", "install_sw"], cwd=bdir, env=env)
    assert (sysroot / "lib" / "libssl.a").is_file(), "openssl install did not produce libssl.a"
    assert (sysroot / "lib" / "libcrypto.a").is_file(), "openssl install did not produce libcrypto.a"


def verify_static_elf(binary: Path) -> None:
    """Assert that `binary` is a statically linked ELF without PT_INTERP, NEEDED libs, or executable stack."""
    assert binary.is_file(), f"Missing ELF binary to verify: {binary}"
    phdrs = capture(["readelf", "-lW", str(binary)])
    if "INTERP" in phdrs:
        raise RuntimeError(f"Binary {binary} has PT_INTERP (not static)")
    stack_lines = [line for line in phdrs.splitlines() if "GNU_STACK" in line]
    if not stack_lines or any("RWE" in line for line in stack_lines):
        raise RuntimeError(f"Binary {binary} has executable or missing GNU_STACK: {stack_lines}")
    dyn = capture(["readelf", "-dW", str(binary)])
    for line in dyn.splitlines():
        if "(NEEDED)" in line:
            raise RuntimeError(f"Binary {binary} has dynamic dependency: {line}")
    print(f"Verified static ELF (no PT_INTERP, no NEEDED, NX GNU_STACK): {binary}", flush=True)


def build_nginx(
    nginx_src: Path,
    ubuntu_nginx_src: Path,
    module_dirs: list[Path],
    sysroot: Path,
    build_dir: Path,
    cc: Path,
    cfg: dict,
    jobs: int,
) -> Path:
    """Patch, configure, and compile static nginx with musl, OpenSSL, PCRE2, zlib, and bundled modules."""
    assert nginx_src.is_dir(), f"Missing nginx source directory: {nginx_src}"
    assert ubuntu_nginx_src.is_dir(), f"Missing Ubuntu nginx source directory: {ubuntu_nginx_src}"
    assert cc.is_file(), f"Missing compiler wrapper: {cc}"
    assert jobs >= 1, f"jobs must be >= 1, got {jobs}"
    bdir = build_dir / "nginx"
    if bdir.exists():
        shutil.rmtree(bdir)
    shutil.copytree(nginx_src, bdir, symlinks=True)

    # Apply Ubuntu behavioral patches and our static load_module patch.
    ubuntu_patches = ubuntu_nginx_src / "debian" / "patches"
    for patch_path in [
        ubuntu_patches / "nginx-fix-pidfile.patch",
        ubuntu_patches / "override-uname.patch",
        ROOT / "patches" / "nginx-static-load-module.patch",
    ]:
        if not patch_path.is_file():
            raise FileNotFoundError(f"Missing required patch file: {patch_path}")
        run(["patch", "--fuzz=0", "-d", str(bdir), "-p1", "-i", str(patch_path)])

    bcfg = cfg["build"]
    write_builtin_modules_header(bdir, bcfg.get("builtin_load_module_names", []))

    cpu_flags = bcfg["cpu_flags"]
    fortify_inc = sysroot / "include" / "fortify"
    cc_opt = f"{cpu_flags} -isystem {fortify_inc} -D_FORTIFY_SOURCE=2 -DNGX_STATIC_BUILD=1 -I{sysroot / 'include'}"
    ld_opt = f"-static -Wl,-z,noexecstack -L{sysroot / 'lib'}"

    configure_args = [
        "./configure",
        f"--with-cc={cc}",
        f"--with-cc-opt={cc_opt}",
        f"--with-ld-opt={ld_opt}",
        f"--override-system={bcfg['override_system']}",
        f"--override-release={bcfg['override_release']}",
        f"--override-machine={bcfg['override_machine']}",
        "--prefix=/usr/share/nginx",
        "--conf-path=/etc/nginx/nginx.conf",
        "--http-log-path=/var/log/nginx/access.log",
        "--error-log-path=/var/log/nginx/error.log",
        "--lock-path=/var/lock/nginx.lock",
        "--pid-path=/run/nginx.pid",
        "--http-client-body-temp-path=/var/lib/nginx/body",
        "--http-fastcgi-temp-path=/var/lib/nginx/fastcgi",
        "--http-proxy-temp-path=/var/lib/nginx/proxy",
        "--http-scgi-temp-path=/var/lib/nginx/scgi",
        "--http-uwsgi-temp-path=/var/lib/nginx/uwsgi",
        "--with-threads",
        "--with-pcre-jit",
        "--with-http_ssl_module",
        "--with-http_v2_module",
        "--with-http_v3_module",
        "--with-http_realip_module",
        "--with-http_addition_module",
        "--with-http_sub_module",
        "--with-http_dav_module",
        "--with-http_flv_module",
        "--with-http_mp4_module",
        "--with-http_gunzip_module",
        "--with-http_gzip_static_module",
        "--with-http_auth_request_module",
        "--with-http_random_index_module",
        "--with-http_secure_link_module",
        "--with-http_slice_module",
        "--with-http_stub_status_module",
        "--with-mail",
        "--with-mail_ssl_module",
        "--with-stream",
        "--with-stream_ssl_module",
        "--with-stream_realip_module",
        "--with-stream_ssl_preread_module",
        *[f"--add-module={mdir}" for mdir in module_dirs],
    ]
    run(configure_args, cwd=bdir)
    run(["make", f"-j{jobs}"], cwd=bdir)

    nginx_bin = bdir / "objs" / "nginx"
    verify_static_elf(nginx_bin)
    return nginx_bin


def extract_upstream_changes(nginx_src: Path, version: str) -> str:
    """Extract the CHANGES section for `version` from the upstream nginx source tree."""
    assert nginx_src.is_dir(), f"Missing nginx source directory: {nginx_src}"
    assert version, "version must be non-empty"
    changes_file = nginx_src / "CHANGES"
    if not changes_file.is_file():
        return ""
    text = changes_file.read_text(encoding="utf-8", errors="replace")
    pattern = rf"(Changes with nginx {re.escape(version)}\b.*?)(?=\nChanges with nginx |\Z)"
    m = re.search(pattern, text, re.S)
    return m.group(1).strip() + "\n" if m else ""


def main() -> int:
    """CLI entrypoint: verify sources, build musl/sysroot/nginx, strip binary, and save nginx -V."""
    parser = argparse.ArgumentParser(description="Build static musl+OpenSSL+PCRE2+zlib nginx binary.")
    parser.add_argument("--work-dir", type=Path, default=ROOT / "work")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 2)
    parser.add_argument("--skip-apt-update", action="store_true")
    args = parser.parse_args()
    assert args.jobs >= 1, f"--jobs must be >= 1, got {args.jobs}"

    cfg_path = ROOT / "config.toml"
    lock_path = ROOT / "sources.lock"
    if not cfg_path.is_file() or not lock_path.is_file():
        raise FileNotFoundError(f"Missing config.toml or sources.lock in {ROOT}")
    cfg = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
    lock = tomllib.loads(lock_path.read_text(encoding="utf-8"))

    work = args.work_dir.resolve()
    downloads = work / "downloads"
    src = work / "src"
    build = work / "build"
    musl_dir = work / "musl"
    sysroot = work / "sysroot"
    dist = work / "dist"
    for d in (downloads, src, build, musl_dir, sysroot, dist):
        d.mkdir(parents=True, exist_ok=True)

    if not args.skip_apt_update:
        run(["apt-get", "update"])

    nginx_src = verify_nginx_upstream(lock, downloads, src)
    module_dirs = fetch_third_party_modules(lock, downloads, src)
    ubuntu_srcs: dict[str, Path] = {}
    for name, info in lock["ubuntu_sources"].items():
        ubuntu_srcs[name] = fetch_ubuntu_source(info["package"], info["version"], downloads, src)

    cpu_flags = cfg["build"]["cpu_flags"]
    cc = build_musl(ubuntu_srcs["musl"], musl_dir, build, cpu_flags, args.jobs)
    sysroot_stamp = sysroot / ".built"
    if not sysroot_stamp.exists():
        fortify_inc = install_fortify_headers(lock, downloads, src, sysroot, build, cc, cpu_flags)
        lib_cflags = f"{cpu_flags} -isystem {fortify_inc} -D_FORTIFY_SOURCE=2"
        build_zlib(ubuntu_srcs["zlib"], sysroot, build, cc, lib_cflags, args.jobs)
        build_pcre2(ubuntu_srcs["pcre2"], sysroot, build, cc, lib_cflags, args.jobs)
        build_openssl(ubuntu_srcs["openssl"], sysroot, build, cc, lib_cflags, args.jobs)
        sysroot_stamp.write_text("ok\n", encoding="utf-8")
    else:
        print(f"Using cached sysroot in {sysroot}", flush=True)

    nginx_bin = build_nginx(nginx_src, ubuntu_srcs["nginx"], module_dirs, sysroot, build, cc, cfg, args.jobs)

    out_bin = dist / "nginx"
    shutil.copy2(nginx_bin, out_bin)
    run(["strip", "--strip-unneeded", str(out_bin)])
    verify_static_elf(out_bin)

    nginx_v = subprocess.run([str(out_bin), "-V"], text=True, capture_output=True, check=True)
    (dist / "nginx-V.txt").write_text(nginx_v.stderr + nginx_v.stdout, encoding="utf-8")
    print((dist / "nginx-V.txt").read_text(encoding="utf-8"), flush=True)

    changes_text = extract_upstream_changes(nginx_src, lock["nginx_upstream"]["version"])
    if changes_text:
        (dist / "nginx-changes.txt").write_text(changes_text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
