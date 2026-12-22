"""Look for common weaknesses in a JSON Web Token. Works offline and sends nothing."""
import argparse
import base64
import codecs
import contextlib
import hashlib
import hmac
import itertools
import json
import re
import sys
import time

COMMON_SECRETS = [b"secret", b"password", b"123456", b"changeme", b"key", b"jwt", b"admin",
                  b"test", b"your-256-bit-secret", b"secretkey"]
HASHES = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
PUBLIC_KEY = {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512",
              "EdDSA"}
SENSITIVE = {"password", "passwd", "pwd", "secret", "ssn", "credit_card", "card_number"}
MAX_TOKEN = 20000


def b64decode(part):
    if not re.fullmatch(r"[A-Za-z0-9_-]*", part):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def decode(token):
    """Split a token into header, payload, the signed bytes and the signature."""
    parts = token.strip().removeprefix("Bearer ").split(".")
    if len(parts) != 3:
        raise ValueError("a signed token has three parts separated by dots")
    header, payload = (json.loads(b64decode(p)) for p in parts[:2])
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("header and payload must be JSON objects")
    return header, payload, f"{parts[0]}.{parts[1]}".encode(), b64decode(parts[2])


def guess_secret(algorithm, signed, signature, words):
    """Return (found, number of words tried). The secret itself is never returned."""
    tried = 0
    for word in words:
        tried += 1
        digest = hmac.new(word, signed, HASHES[algorithm]).digest()
        if hmac.compare_digest(digest, signature):
            return True, tried
    return False, tried


def is_time(value):
    # type() rather than isinstance(): True is an int in Python. The range rejects
    # negative, NaN, infinite, huge and millisecond values.
    return type(value) in (int, float) and 0 <= value < 1e11


def check(token, now=None, words=COMMON_SECRETS, audience=None, issuer=None):
    """Return {"findings": [{"severity", "message"}], "secrets_tried": number}."""
    header, payload, signed, signature = decode(token)
    now = time.time() if now is None else now
    findings = []
    tried = 0

    def add(severity, message):
        findings.append({"severity": severity, "message": message})

    algorithm = header.get("alg")
    if not isinstance(algorithm, str):
        algorithm = ""
    if algorithm.lower() == "none":
        add("HIGH", "alg is none: anyone can create this token")
    else:
        if algorithm not in PUBLIC_KEY and algorithm not in HASHES:
            add("MEDIUM", "alg is missing or not a recognised algorithm")
        if not signature:
            add("HIGH", "signature is empty")
        elif algorithm in HASHES:
            found, tried = guess_secret(algorithm, signed, signature, words)
            if found:
                add("HIGH", "signed with a guessable secret (it is in the word list)")

    for name in ("jku", "x5u", "jwk"):
        if name in header:
            add("MEDIUM", f"header '{name}' points to or carries a key: the server must not trust it")
    kid = header.get("kid", "")
    if not isinstance(kid, str):
        add("MEDIUM", "kid is not a string")
    elif any(mark in kid for mark in ("..", "/", "\\", "'", ";")):
        add("MEDIUM", "kid contains path or injection characters")

    for name in ("exp", "nbf", "iat"):
        if name in payload and not is_time(payload[name]):
            add("MEDIUM", f"{name} is not a sensible time in seconds")
    expires, not_before, issued = (payload.get(name) for name in ("exp", "nbf", "iat"))
    if "exp" not in payload:
        add("MEDIUM", "no expiry (exp): a stolen token works forever")
    elif is_time(expires):
        if expires <= now:
            add("INFO", "token has expired")
        # min(): a future iat must not make a long lifetime look short.
        elif expires - (min(issued, now) if is_time(issued) else now) > 86400:
            add("LOW", "lifetime is longer than 24 hours")
    if is_time(not_before) and not_before > now:
        add("INFO", "token is not valid yet (nbf)")

    if audience is not None:
        claim = payload.get("aud")  # a string or a list of strings
        if audience not in (claim if isinstance(claim, list) else [claim]):
            add("MEDIUM", "aud is missing or does not contain the expected audience")
    if issuer is not None and payload.get("iss") != issuer:
        add("MEDIUM", "iss is missing or is not the expected issuer")

    for name in sorted(SENSITIVE & {key.lower() for key in payload}):
        add("MEDIUM", f"claim '{name}' is readable by anyone who has the token")
    return {"findings": findings, "secrets_tried": tried}


def read_words(handle):
    """Yield one secret per line, as bytes, without loading the whole file."""
    for line in handle:
        if line.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
            raise ValueError("save the word list as UTF-8, not UTF-16")
        word = line.removeprefix(codecs.BOM_UTF8).rstrip(b"\r\n")
        if word:
            yield word


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # The default message repeats what was typed, which could be a token.
        self.exit(2, "error: bad arguments (see --help; give the token in a file or on stdin)\n")


def main(argv=None):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("file", nargs="?", help="file holding the token; default: standard input "
                        "(not an argument, so the token stays out of shell history)")
    parser.add_argument("--wordlist", help="your own secrets to try, one per line")
    parser.add_argument("--aud", help="audience you expect")
    parser.add_argument("--iss", help="issuer you expect")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args(argv)
    try:
        if args.file:
            with open(args.file, encoding="utf-8-sig") as handle:
                token = handle.read(MAX_TOKEN + 1)
        else:
            token = sys.stdin.read(MAX_TOKEN + 1).removeprefix("\ufeff")
        if len(token) > MAX_TOKEN:
            raise ValueError("too long")
        with open(args.wordlist, "rb") if args.wordlist else contextlib.nullcontext([]) as handle:
            words = itertools.chain(COMMON_SECRETS, read_words(handle))
            result = check(token, words=words, audience=args.aud, issuer=args.iss)
    except (OSError, ValueError, RecursionError) as error:
        # Only the type: the full message could quote the token or a file name typed by mistake.
        print(f"error: {type(error).__name__}: could not read the token or word list", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for finding in result["findings"]:
            print(f"{finding['severity']:7} {finding['message']}")
        print(f"{len(result['findings'])} findings, {result['secrets_tried']} HMAC secrets tried")
    return 1 if result["findings"] else 0


if __name__ == "__main__":
    sys.exit(main())
