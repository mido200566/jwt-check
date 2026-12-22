import pytest

import jwtcheck
from demo import make


def messages(token):
    return " | ".join(m for _, m in jwtcheck.check(token, now=1000))


def test_alg_none():
    assert "alg is none" in messages(make({"alg": "None"}, {"exp": 2000}))


def test_weak_secret_found_and_strong_one_not():
    assert "guessable" in messages(make({"alg": "HS256"}, {"exp": 2000}, "secret"))
    assert messages(make({"alg": "HS256"}, {"exp": 2000}, "q8Zr-long-random-value")) == ""


def test_expiry():
    assert "no expiry" in messages(make({"alg": "RS256"}, {}, "x"))
    assert "expired" in messages(make({"alg": "RS256"}, {"exp": 1}, "x"))


@pytest.mark.parametrize("bad", ["", "a.b", "a.b.c", "W10.W10.x"])
def test_bad_input(bad, tmp_path):
    path = tmp_path / "t"
    path.write_text(bad)
    assert jwtcheck.main([str(path)]) == 2
