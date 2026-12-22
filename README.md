# jwt-check

Looks for common weaknesses in a JSON Web Token, offline.

## Problem
A badly made token can let an attacker become another user.

## Demo
```
python demo.py
```
Python 3.11 or newer, no packages.

## Use
```
python jwtcheck.py token.txt
```
Only check tokens you are allowed to see, and do not paste live tokens into websites.

## Method
Decodes the header and payload and checks for `alg: none`, an empty signature, an HMAC secret from a short common list, key-supplying headers, suspicious `kid`, missing or long expiry, and sensitive claim names.

## Results
Behaviour is covered by the tests, on synthetic tokens only.

## Limitations
- Only ten common secrets are tried. No finding does not mean the secret is strong.
- RSA and ECDSA signatures are not verified.
- It cannot test whether a server actually accepts a weak token.
- `jwt_tool` and `hashcat` do much more.

Built with AI assistance.
