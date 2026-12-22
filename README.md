# jwt-check

Checks your own JSON Web Tokens for common weaknesses, offline.

## Problem
A badly made token can let an attacker become another user. Checking one should not mean pasting it into a website.

## Demo
```
python demo.py
```
Python 3.11 or newer, no packages. It makes two synthetic tokens:
```
--- weak token
HIGH    signed with a guessable secret (it is in the word list)
MEDIUM  no expiry (exp): a stolen token works forever
MEDIUM  claim 'password' is readable by anyone who has the token
--- better token
OK      no findings
```

## Use
```
python jwtcheck.py token.txt
python jwtcheck.py token.txt --wordlist words.txt --aud my-api --iss https://auth.example --json
```
The token is read from a file or standard input, never from an argument. A leading `Bearer ` is accepted.

| Option | Meaning |
|---|---|
| `--wordlist FILE` | Extra secrets to try against HS256/384/512, one per line |
| `--aud VALUE` | Report if `aud` does not contain this value |
| `--iss VALUE` | Report if `iss` is not this value |
| `--json` | Machine-readable output: `findings` and `secrets_tried` |

Exit code: 0 no findings, 1 findings (including INFO), 2 could not read the input or bad arguments.

The output does not include the token, claim values or a found secret. Only check tokens you own or are allowed to test. Keep token and wordlist files out of git (`token*.txt` and `words*.txt` are ignored here).

## Method
Decodes the header and payload, then checks:
- `alg`: `none`, missing or unrecognised
- signature: empty, or an HMAC secret that is in the built-in list or your wordlist
- header: `jku`, `x5u`, `jwk`, suspicious `kid`
- time: missing, expired or long `exp`; future `nbf`; `exp`, `nbf` or `iat` of the wrong type or out of range (boolean, text, negative, huge, milliseconds)
- `aud` and `iss`, when you give the expected value
- claim names that suggest secrets (top level only)

## Results
Behaviour is covered by the tests, on synthetic tokens only. It has not been measured on real-world tokens.

## Limitations
- Only ten common secrets are built in. No finding does not mean the secret is strong. A wordlist is tried word for word, with no variations.
- RSA, ECDSA and EdDSA signatures are not verified, and neither is a strong HMAC secret.
- It cannot test whether a server actually accepts a weak token.
- Encrypted tokens (JWE, five parts) are not supported; input is limited to 20,000 characters.
- `jwt_tool` and `hashcat` do much more.

Built with AI assistance.
