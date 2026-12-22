"""Look for common weaknesses in a JSON Web Token. Works offline and sends nothing."""
import argparse
import base64
import hashlib
import hmac
import json
import sys
import time

COMMON_SECRETS = ["secret", "password", "123456", "changeme", "key", "jwt", "admin", "test",
                  "your-256-bit-secret", "secretkey"]
HASHES = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
SENSITIVE = {"password", "passwd", "pwd", "secret", "ssn", "credit_card", "card_number"}


def b64decode(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def decode(token):
    parts = token.strip().removeprefix("Bearer ").split(".")
    if len(parts) != 3:
        raise ValueError("a signed token has three parts separated by dots")
    header, payload = (json.loads(b64decode(p)) for p in parts[:2])
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("header and payload must be JSON objects")
    return header, payload, parts


def guess_secret(algorithm, parts, words):
    signed = f"{parts[0]}.{parts[1]}".encode()
    for word in words:
        digest = hmac.new(word.encode(), signed, HASHES[algorithm]).digest()
        if hmac.compare_digest(digest, b64decode(parts[2])):
            return word
    return None


def check(token, now=None, words=COMMON_SECRETS):
    """Return a list of (severity, message)."""
    header, payload, parts = decode(token)
    now = time.time() if now is None else now
    findings = []
    algorithm = str(header.get("alg", ""))
    if algorithm.lower() == "none":
        findings.append(("HIGH", "alg is none: anyone can create this token"))
    elif not parts[2]:
        findings.append(("HIGH", "signature is empty"))
    elif algorithm in HASHES and guess_secret(algorithm, parts, words) is not None:
        findings.append(("HIGH", "signed with a guessable secret"))
    for name in ("jku", "x5u", "jwk"):
        if name in header:
            findings.append(("MEDIUM", f"header '{name}' points to or carries a key: the server must not trust it"))
    if any(mark in str(header.get("kid", "")) for mark in ("..", "/", "'", ";")):
        findings.append(("MEDIUM", "kid contains path or injection characters"))
    expires = payload.get("exp")
    if not isinstance(expires, (int, float)):
        findings.append(("MEDIUM", "no expiry (exp): a stolen token works forever"))
    elif expires < now:
        findings.append(("INFO", "token has expired"))
    elif expires - payload.get("iat", now) > 86400:
        findings.append(("LOW", "lifetime is longer than 24 hours"))
    for name in sorted(SENSITIVE & {str(k).lower() for k in payload}):
        findings.append(("MEDIUM", f"claim '{name}' is readable by anyone who has the token"))
    return findings


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", nargs="?", help="file holding the token; default: standard input "
                        "(not an argument, so the token stays out of shell history)")
    args = parser.parse_args(argv)
    try:
        if args.file:
            with open(args.file, encoding="utf-8-sig") as handle:
                token = handle.read(20000)
        else:
            token = sys.stdin.read(20000)
        findings = check(token)
    except (OSError, ValueError, TypeError, RecursionError) as error:
        print(f"error: {type(error).__name__}: not a readable token", file=sys.stderr)
        return 2
    for severity, message in findings:
        print(f"{severity:7} {message}")
    print(f"{len(findings)} findings (the signature is only tested against {len(COMMON_SECRETS)} common secrets)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
