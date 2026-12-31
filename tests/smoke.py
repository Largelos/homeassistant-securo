"""Linux Docker integration test; never uses a real HAOS data directory."""

import json
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], check=True, text=True, **kwargs)


def wait_ready(name):
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        state = json.loads(docker("inspect", name, capture_output=True).stdout)[0]["State"]
        if not state["Running"]:
            raise AssertionError("Container exited during startup")
        if state.get("Health", {}).get("Status") == "healthy":
            return
        time.sleep(2)
    raise AssertionError("Container did not become healthy")


def main(image):
    name = "securo-smoke-" + uuid.uuid4().hex[:10]
    volume = name + "-data"
    docker("volume", "create", volume)
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        cert, key = root / "cert.pem", root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                        "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
        options = root / "options.json"
        values = dict(ssl=True, certfile="cert.pem", keyfile="key.pem",
                      frontend_url="https://localhost:8443", worker_concurrency=1, log_level="info")
        options.write_text(json.dumps(values))

        def launch():
            docker("run", "-d", "--name", name, "--init", "--stop-timeout", "120",
                   "-p", "127.0.0.1::8080", "-v", f"{volume}:/data",
                   "-v", f"{root}:/ssl:ro", "-v", f"{options}:/data/options.json:ro", image)
            wait_ready(name)
            bindings = json.loads(docker("inspect", name, capture_output=True).stdout)[0]
            return bindings["NetworkSettings"]["Ports"]["8080/tcp"][0]["HostPort"]

        def query(sql):
            return docker("exec", "--user", "postgres", name, "/usr/lib/postgresql/17/bin/psql",
                          "-h", "/run/securo/postgres", "-d", "securo", "-At", "-v", "ON_ERROR_STOP=1",
                          "-c", sql, capture_output=True).stdout.strip()

        try:
            port = launch()
            context = ssl.create_default_context(cafile=str(cert))
            for path in ("/", "/accounts", "/api/health"):
                with urllib.request.urlopen(f"https://localhost:{port}{path}", context=context, timeout=10) as reply:
                    assert reply.status == 200, path
            assert query("SELECT count(*) FROM alembic_version") == "1"
            assert query("SELECT rolsuper FROM pg_roles WHERE rolname='securo'") == "f"
            query("CREATE TABLE ha_smoke (value text); INSERT INTO ha_smoke VALUES ('persistent')")
            docker("exec", "--user", "securo", name, "touch", "/app/data/attachments/persistent")
            # Compare the secret inside the container without emitting it to logs.
            docker("exec", name, "cp", "/data/secrets.json", "/data/secrets-check.json")
            docker("stop", name)
            docker("start", name)
            wait_ready(name)
            assert query("SELECT value FROM ha_smoke") == "persistent"
            docker("exec", name, "cmp", "/data/secrets.json", "/data/secrets-check.json")
            docker("exec", name, "test", "-f", "/app/data/attachments/persistent")
            # A fresh container must also preserve the volume and support explicit HTTP.
            docker("stop", name)
            docker("rm", name)
            values.update(ssl=False, frontend_url="http://localhost:8443", certfile="missing.pem")
            options.write_text(json.dumps(values))
            port = launch()
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=10) as reply:
                assert reply.status == 200
            assert query("SELECT value FROM ha_smoke") == "persistent"
            docker("stop", name)
            docker("rm", name)
            # Missing PEM must fail closed before the backend starts.
            values.update(ssl=True, frontend_url="https://localhost:8443")
            options.write_text(json.dumps(values))
            docker("run", "-d", "--name", name, "--init", "-v", f"{volume}:/data",
                   "-v", f"{root}:/ssl:ro", "-v", f"{options}:/data/options.json:ro", image)
            code = docker("wait", name, capture_output=True, timeout=30).stdout.strip()
            assert code != "0", "Missing certificate was accepted"
            print("PASS: HTTPS, API, migrations, persistence, HTTP, fail-closed TLS")
        except Exception:
            subprocess.run(["docker", "logs", "--tail", "200", name], check=False)
            raise
        finally:
            subprocess.run(["docker", "rm", "-f", name], check=False, capture_output=True)
            docker("volume", "rm", volume)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "ha-securo:test")