import io
import os
import tempfile
import tomllib
import unittest
from pathlib import Path

from apt_repo import build_apt_repo
from deb_utils import iter_ar_members, load_config, parse_stanza, read_deb_control
from scripts.build_static import write_builtin_modules_header
from scripts.package_deb import build_control_tar_gz, build_data_tar_xz, stage_package_root

ROOT = Path(__file__).resolve().parent.parent


class TestPackaging(unittest.TestCase):
    def test_config_and_sources_lock_valid(self) -> None:
        cfg = tomllib.loads((ROOT / "config.toml").read_text(encoding="utf-8"))
        lock = tomllib.loads((ROOT / "sources.lock").read_text(encoding="utf-8"))
        self.assertEqual(cfg["package"]["name"], "nginx-legacy-static")
        self.assertEqual(cfg["package"]["architecture"], "amd64")
        self.assertIn("ngx_http_headers_more_filter_module.so", cfg["build"]["builtin_load_module_names"])
        self.assertIn("ngx_http_fancyindex_module.so", cfg["build"]["builtin_load_module_names"])
        self.assertRegex(lock["nginx_upstream"]["version"], r"^\d+\.\d+\.\d+$")
        self.assertIn(lock["nginx_upstream"]["version"], lock["nginx_upstream"]["url"])
        self.assertIn(lock["nginx_upstream"]["version"], lock["nginx_upstream"]["asc_url"])
        self.assertIn("openssl", lock["ubuntu_sources"])
        self.assertIn("musl", lock["ubuntu_sources"])

    def test_builtin_modules_header(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ng = Path(tmp)
            (ng / "src" / "core").mkdir(parents=True)
            write_builtin_modules_header(ng, ["ngx_mail_module.so", "ngx_stream_module.so"])
            content = (ng / "src" / "core" / "ngx_static_builtin_modules.h").read_text(encoding="utf-8")
            self.assertIn('"ngx_mail_module.so"', content)
            self.assertIn('"ngx_stream_module.so"', content)
            self.assertTrue(content.strip().endswith("};"))

    def test_package_deb_end_to_end(self) -> None:
        cfg = tomllib.loads((ROOT / "config.toml").read_text(encoding="utf-8"))
        lock = tomllib.loads((ROOT / "sources.lock").read_text(encoding="utf-8"))

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "dist").mkdir(parents=True)
            (work / "dist" / "nginx").write_bytes(b"\x7fELFdummy")
            (work / "dist" / "nginx-V.txt").write_text("nginx version: nginx/1.30.8\n", encoding="utf-8")

            deb_dir = work / "src" / "ubuntu-nginx" / "debian"
            (deb_dir / "conf" / "sites-available").mkdir(parents=True)
            (deb_dir / "conf" / "nginx.conf").write_text("user www-data;\n", encoding="utf-8")
            (deb_dir / "conf" / "sites-available" / "default").write_text("server {}\n", encoding="utf-8")
            (deb_dir / "nginx-common.nginx.init").write_text("#!/bin/sh\n", encoding="utf-8")
            (deb_dir / "nginx-common.nginx.default").write_text("# defaults\n", encoding="utf-8")
            (deb_dir / "nginx-common.nginx.logrotate").write_text("/var/log/nginx/*.log {}\n", encoding="utf-8")
            (deb_dir / "nginx-common.nginx.service").write_text("[Unit]\n", encoding="utf-8")

            up_dir = work / "src" / f"nginx-{lock['nginx_upstream']['version']}" / "html"
            up_dir.mkdir(parents=True)
            (up_dir / "index.html").write_text("<h1>ok</h1>\n", encoding="utf-8")

            pkg_root = stage_package_root(work, cfg, lock)
            data_xz, installed_kb, conffiles, md5sums = build_data_tar_xz(pkg_root, 1)
            self.assertGreater(installed_kb, 0)
            self.assertIn("/etc/nginx/nginx.conf", conffiles)
            self.assertIn("/etc/init.d/nginx", conffiles)
            self.assertTrue(any(rel == "usr/sbin/nginx" for _, rel in md5sums))

            control_gz = build_control_tar_gz(cfg, "1.30.8-1~amaxcz.20261203.0000", installed_kb, conffiles, md5sums)
            from deb_utils import write_deb_archive
            deb_path = work / "dist" / "test.deb"
            write_deb_archive(deb_path, control_gz, data_xz)

            ctrl = read_deb_control(deb_path)
            self.assertEqual(ctrl["Package"], "nginx-legacy-static")
            self.assertEqual(ctrl["Architecture"], "amd64")
            self.assertEqual(ctrl["Provides"], "nginx, httpd, httpd-cgi")
            self.assertIn("nginx-common", ctrl["Conflicts"])

            repo_cfg = load_config(ROOT / "config.toml")
            apt_out = work / "apt_out"
            build_apt_repo(repo_cfg, [work / "dist"], apt_out)
            self.assertTrue((apt_out / "dists" / "legacy" / "Release").is_file())
            self.assertTrue((apt_out / "dists" / "legacy" / "main" / "binary-amd64" / "Packages.gz").is_file())
            index_html = (apt_out / "index.html").read_text(encoding="utf-8")
            self.assertIn("nginx-legacy-static", index_html)
            self.assertIn("headers-more", index_html)


if __name__ == "__main__":
    unittest.main()
