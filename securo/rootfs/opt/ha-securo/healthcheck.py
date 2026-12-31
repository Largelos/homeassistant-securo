"""Check the API and the public Nginx listener, also with private/self-signed TLS."""

import json
import ssl
import urllib.request


def check():
    with open("/data/options.json", encoding="utf-8") as stream:
        options = json.load(stream)
    with urllib.request.urlopen("http://127.0.0.1:8000/api/health", timeout=3) as response:
        if response.status != 200:
            raise RuntimeError("API is not healthy")
    scheme = "https" if options["ssl"] else "http"
    # Only this local liveness probe skips CA/hostname checks. It never sends credentials.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(f"{scheme}://127.0.0.1:8080/", context=context, timeout=3) as response:
        if response.status != 200:
            raise RuntimeError("Frontend is not healthy")


if __name__ == "__main__":
    check()