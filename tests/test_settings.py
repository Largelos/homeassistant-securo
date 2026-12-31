import os
from pathlib import Path
import pwd
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "securo/rootfs/opt/ha-securo"))
import settings
import launcher


class SettingsTests(unittest.TestCase):
    def setUp(self):
        self.options = dict(ssl=True, certfile="fullchain.pem", keyfile="privkey.pem",
                            frontend_url="https://securo.example.org:8443", worker_concurrency=2)

    def test_url_validation(self):
        for url in ("", "ftp://host", "https://host/path", "https://u:p@host", "https://host?x=1",
                    "https://host#x", "https://host:99999", "https://host:0", "https://host\n", "http://host"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                settings.validate_options(dict(self.options, frontend_url=url))
        self.assertEqual(settings.validate_options(dict(self.options, frontend_url="https://host/"))[
            "frontend_url"], "https://host")
        settings.validate_options(dict(self.options, ssl=False, frontend_url="http://192.168.1.5:8443"))
        settings.validate_options(dict(self.options, frontend_url="https://[::1]:8443"))

    def test_option_types(self):
        for value in (0, 5, True, "2"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                settings.validate_options(dict(self.options, worker_concurrency=value))
        with self.assertRaises(ValueError):
            settings.validate_options(dict(self.options, ssl="true"))

    def test_path_confinement(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "ssl"
            root.mkdir()
            cert = root / "cert.pem"
            cert.write_text("not a certificate")
            self.assertEqual(settings.certificate_path("cert.pem", root), str(cert))
            self.assertEqual(settings.certificate_path(str(cert), root), str(cert))
            for value in ("../cert.pem", "/etc/key.pem", "bad;name.pem", "cert.pem\n", "cert.key", "missing.pem"):
                with self.subTest(value=value), self.assertRaises((ValueError, FileNotFoundError)):
                    settings.certificate_path(value, root)
            outside = Path(temporary) / "outside.pem"
            outside.touch()
            (root / "link.pem").symlink_to(outside)
            with self.assertRaises(ValueError):
                settings.certificate_path("link.pem", root)

    def test_tls_pair_and_rendering(self):
        template = (ROOT / "securo/rootfs/etc/securo/nginx.conf.template").read_text()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=localhost", "-keyout", str(root / "privkey.pem"),
                            "-out", str(root / "fullchain.pem")], check=True, capture_output=True)
            config = settings.render_nginx(self.options, template, root)
            self.assertIn("listen 8080 ssl;", config)
            self.assertIn("ssl_protocols TLSv1.2 TLSv1.3", config)
            self.assertNotIn("@@", config)
            subprocess.run(["openssl", "genrsa", "-out", str(root / "other.pem"), "2048"],
                           check=True, capture_output=True)
            with self.assertRaises(ssl.SSLError):
                settings.render_nginx(dict(self.options, keyfile="other.pem"), template, root)
            (root / "fullchain.pem").write_text("invalid PEM")
            with self.assertRaises(ssl.SSLError):
                settings.render_nginx(self.options, template, root)
        config = settings.render_nginx(dict(self.options, ssl=False), template)
        self.assertIn("listen 8080;", config)
        self.assertNotIn("ssl_certificate", config)
        self.assertIn("proxy_set_header X-Forwarded-For $remote_addr", config)

    def test_repository_configuration(self):
        for path in ROOT.rglob("*.yaml"):
            with self.subTest(path=path):
                yaml.safe_load(path.read_text(encoding="utf-8"))
        config = yaml.safe_load((ROOT / "securo/config.yaml").read_text())
        self.assertEqual(config["backup"], "cold")
        self.assertEqual(config["map"], [{"type": "ssl", "read_only": True}])
        self.assertEqual(set(config["ports"]), {"8080/tcp"})
        self.assertEqual(set(config["options"]), set(config["schema"]))
        self.assertFalse(config.get("docker_api", False))
        self.assertNotIn("image", config)


class LifecycleTests(unittest.TestCase):
    def test_secrets_survive_restart(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(launcher, "DATA", Path(temporary)):
            first = launcher.load_secrets()
            self.assertEqual(first, launcher.load_secrets())
            self.assertNotEqual(first["database_password"], first["secret_key"])
            self.assertEqual((Path(temporary) / "secrets.json").stat().st_mode & 0o777, 0o600)
            (Path(temporary) / "secrets.json").unlink()
            (Path(temporary) / "postgres").mkdir()
            (Path(temporary) / "postgres/PG_VERSION").write_text("17")
            with self.assertRaises(ValueError):
                launcher.load_secrets()

    def test_directory_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "target"
            target.mkdir()
            link = Path(temporary) / "link"
            link.symlink_to(target)
            with self.assertRaises(OSError):
                launcher.directory(link, pwd.getpwuid(os.getuid()).pw_name)

    def test_worker_shutdown_targets_parent(self):
        process = Mock(pid=1234)
        process.poll.return_value = None
        with patch.object(launcher, "CHILDREN", [("worker", process)]), patch("os.killpg") as kill:
            launcher.shutdown()
            process.send_signal.assert_called_once_with(launcher.signal.SIGTERM)
            kill.assert_not_called()


if __name__ == "__main__":
    unittest.main()