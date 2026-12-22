"""Make two synthetic tokens and check them."""
import base64
import hashlib
import hmac
import json
import time

import jwtcheck


def encode(data):
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


def make(header, payload, secret=""):
    signed = f"{encode(header)}.{encode(payload)}"
    if not secret:
        return signed + "."
    digest = hmac.new(secret.encode(), signed.encode(), hashlib.sha256).digest()
    return signed + "." + base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


if __name__ == "__main__":
    now = int(time.time())
    for title, token in [
        ("weak token", make({"alg": "HS256"}, {"user": "demo", "password": "x"}, "secret")),
        ("better token", make({"alg": "HS256"}, {"user": "demo", "iat": now, "exp": now + 900},
                              "a-long-random-demo-value-7f3a9c2e51")),
    ]:
        print(f"--- {title}")
        ok = [{"severity": "OK", "message": "no findings"}]
        for finding in jwtcheck.check(token)["findings"] or ok:
            print(f"{finding['severity']:7} {finding['message']}")
