import io
import json

import pytest

import jwtcheck
from demo import make

STRONG = "q8Zr-long-random-value"


def messages(token, **options):
    findings = jwtcheck.check(token, now=1000, **options)["findings"]
    return " | ".join(f["message"] for f in findings)


def run(tmp_path, token, *options):
    path = tmp_path / "token.txt"
    path.write_text(token)
    return jwtcheck.main([str(path), *options])


def test_alg_none_empty_signature_and_unknown_alg():
    assert "alg is none" in messages(make({"alg": "None"}, {"exp": 2000}))
    assert "signature is empty" in messages(make({"alg": "HS256"}, {"exp": 2000}))
    assert "recognised" in messages(make({"alg": True}, {"exp": 2000}, STRONG))


def test_weak_secret_found_and_strong_one_not():
    assert "guessable" in messages(make({"alg": "HS256"}, {"exp": 2000}, "secret"))
    assert messages(make({"alg": "HS256"}, {"exp": 2000}, STRONG)) == ""


def test_header_warnings():
    text = messages(make({"alg": "RS256", "jku": "x", "kid": "../a"}, {"exp": 2000}, "x"))
    assert "'jku'" in text and "injection" in text


@pytest.mark.parametrize("payload, expected", [
    ({}, "no expiry"),
    ({"exp": 1000}, "expired"),
    ({"exp": 200000, "iat": 900}, "longer than 24 hours"),
    ({"exp": 2000, "nbf": 1500}, "not valid yet"),
    ({"exp": True}, "exp is not a sensible time"),
    ({"exp": "2000"}, "exp is not a sensible time"),
    ({"exp": 10**400}, "exp is not a sensible time"),
    ({"exp": float("inf")}, "exp is not a sensible time"),
    ({"exp": 2000, "iat": float("nan")}, "iat is not a sensible time"),
    ({"exp": 2000, "nbf": False}, "nbf is not a sensible time"),
])
def test_time_claims(payload, expected):
    assert expected in messages(make({"alg": "RS256"}, payload, "x"))


def test_audience_and_issuer():
    token = make({"alg": "RS256"}, {"exp": 2000, "aud": ["api", "web"], "iss": "me"}, "x")
    assert messages(token, audience="api", issuer="me") == ""
    text = messages(token, audience="ap", issuer="other")
    assert "audience" in text and "issuer" in text


def test_wordlist_and_json_never_show_secret_or_token(tmp_path, capsys):
    secret = "my-own-team-secret"
    token = make({"alg": "HS256"}, {"password": "hunter2"}, secret)
    words = tmp_path / "words.txt"
    words.write_bytes(b"\xef\xbb\xbfnope\r\n\r\n" + secret.encode() + b"\r\n")

    assert run(tmp_path, token, "--wordlist", str(words), "--json") == 1
    output = capsys.readouterr().out
    result = json.loads(output)
    assert result["secrets_tried"] == len(jwtcheck.COMMON_SECRETS) + 2
    assert "guessable" in output
    for private in (secret, "hunter2", *token.split(".")):
        assert private not in output


def test_stdin_and_clean_exit_code(monkeypatch):
    token = make({"alg": "HS256"}, {"exp": 99999999999}, STRONG)
    monkeypatch.setattr("sys.stdin", io.StringIO("\ufeffBearer " + token + "\n"))
    monkeypatch.setattr("time.time", lambda: 99999999000)
    assert jwtcheck.main([]) == 0


@pytest.mark.parametrize("bad", ["", "a.b", "a.b.c", "W10.W10.x", "e30.e30.!!", "a" * 20001])
def test_bad_input(bad, tmp_path):
    assert run(tmp_path, bad) == 2


def test_missing_wordlist(tmp_path):
    assert run(tmp_path, make({}, {}), "--wordlist", str(tmp_path / "none")) == 2


@pytest.mark.parametrize("extra", [[], ["x"], ["--json=x"]])
def test_token_typed_as_argument_is_not_repeated(extra, capsys):
    token = make({"alg": "HS256"}, {}, STRONG)
    try:
        assert jwtcheck.main([token, *extra]) == 2
    except SystemExit as stop:
        assert stop.code == 2
    assert token not in str(capsys.readouterr())


def test_future_iat_does_not_hide_long_lifetime():
    assert "longer than 24 hours" in messages(make({"alg": "RS256"}, {"iat": 900000, "exp": 900060}, "x"))


def test_utf16_wordlist_is_refused(tmp_path):
    (tmp_path / "t").write_text(make({"alg": "HS256"}, {"exp": 2}, "zzz"))
    (tmp_path / "w").write_text("zzz", encoding="utf-16")
    assert jwtcheck.main([str(tmp_path / "t"), "--wordlist", str(tmp_path / "w")]) == 2
