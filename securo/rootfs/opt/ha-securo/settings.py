"""Validate HA options without interpolating untrusted input into commands."""

import re
import ssl
from pathlib import Path
from urllib.parse import urlsplit


def validate_options(options):
    result = dict(options)
    if not isinstance(result.get("ssl"), bool):
        raise ValueError("ssl must be true or false")
    url = result.get("frontend_url", "")
    if not isinstance(url, str) or not url or any(c.isspace() for c in url):
        raise ValueError("Set frontend_url to the exact browser URL, including the port")
    parsed = urlsplit(url)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("frontend_url must be an http(s) origin without a path or credentials")
    # Evaluating port also rejects invalid/out-of-range port numbers.
    if parsed.port == 0:
        raise ValueError("frontend_url port must be between 1 and 65535")
    if result["ssl"] and parsed.scheme != "https":
        raise ValueError("frontend_url must use https when ssl is enabled")
    result["frontend_url"] = url.rstrip("/")
    concurrency = result.get("worker_concurrency", 2)
    if type(concurrency) is not int or not 1 <= concurrency <= 4:
        raise ValueError("worker_concurrency must be an integer between 1 and 4")
    result["worker_concurrency"] = concurrency
    if result.get("log_level", "info") not in {"debug", "info", "warning", "error"}:
        raise ValueError("Invalid log_level")
    result.setdefault("log_level", "info")
    return result


def certificate_path(value, ssl_dir=Path("/ssl")):
    """Allow a PEM filename or an absolute /ssl/ path, including subfolders."""
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_./-]+\.pem", value):
        raise ValueError("Certificate/key must be a PEM path inside /ssl")
    path = Path(value)
    if ".." in path.parts:
        raise ValueError("Certificate/key must not contain parent directory traversal")
    if not path.is_absolute():
        path = ssl_dir / path
    resolved = path.resolve(strict=True)
    if not resolved.is_relative_to(ssl_dir.resolve()) or not resolved.is_file():
        raise ValueError("Certificate/key must resolve to a regular file inside /ssl")
    # Return the checked, syntactically safe path, not a potentially unsafe symlink target.
    return str(path)


def tls_paths(options, ssl_dir=Path("/ssl")):
    cert = certificate_path(options.get("certfile", ""), ssl_dir)
    key = certificate_path(options.get("keyfile", ""), ssl_dir)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # An explicit empty password prevents interactive prompts for encrypted keys.
    context.load_cert_chain(cert, key, password="")
    return cert, key


def render_nginx(options, template, ssl_dir=Path("/ssl")):
    tls = ""
    if options["ssl"]:
        cert, key = tls_paths(options, ssl_dir)
        tls = (
            f"ssl_certificate {cert};\n"
            f"        ssl_certificate_key {key};\n"
            "        ssl_protocols TLSv1.2 TLSv1.3;\n"
            "        ssl_session_cache shared:TLS:10m;\n"
            "        ssl_session_tickets off;"
        )
    return template.replace("@@LISTEN@@", "8080 ssl" if options["ssl"] else "8080").replace(
        "@@TLS@@", tls
    )