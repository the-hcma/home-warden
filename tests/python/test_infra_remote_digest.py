"""HTTP digest answers (RFC 7616, RFC 2617) and the challenge parser used by an http probe's login (#423)."""

from __future__ import annotations

import hashlib

import pytest

from app.infra_remote_digest import DigestError, answer, answer_any, parse_challenge, parse_challenges

SECRET = "Circle Of Life"


def test_the_rfc_2617_example_is_answered_as_the_rfc_says() -> None:
    challenge = parse_challenge(
        'Digest realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", '
        'opaque="5ccc069c403ebaf9f0171e9517f40e41"'
    )
    assert challenge is not None
    header = answer("Mufasa", SECRET, "GET", "/dir/index.html", challenge, "0a4f113b")
    assert 'response="6629fae49393a05397450978507c4ef1"' in header
    assert 'opaque="5ccc069c403ebaf9f0171e9517f40e41"' in header
    assert SECRET not in header


def test_the_rfc_7616_sha_256_example_is_answered_as_the_rfc_says() -> None:
    challenge = parse_challenge(
        'Digest realm="http-auth@example.org", qop="auth, auth-int", algorithm=SHA-256, '
        'nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"'
    )
    assert challenge is not None
    header = answer(
        "Mufasa", "Circle of Life", "GET", "/dir/index.html", challenge, "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ"
    )
    assert 'response="753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1"' in header


def test_a_challenge_without_qop_is_answered_in_the_rfc_2069_form() -> None:
    challenge = parse_challenge('Digest realm="r", nonce="n"')
    assert challenge is not None
    header = answer("u", "p", "GET", "/x", challenge, "c")
    ha1 = hashlib.md5(b"u:r:p").hexdigest()
    ha2 = hashlib.md5(b"GET:/x").hexdigest()
    assert f'response="{hashlib.md5(f"{ha1}:n:{ha2}".encode()).hexdigest()}"' in header
    assert "cnonce" not in header and "qop" not in header


def test_the_session_form_hashes_the_nonces_into_the_first_hash() -> None:
    challenge = parse_challenge('Digest realm="r", nonce="n", qop="auth", algorithm=MD5-sess')
    assert challenge is not None
    header = answer("u", "p", "GET", "/x", challenge, "cn")
    ha1 = hashlib.md5(hashlib.md5(b"u:r:p").hexdigest().encode() + b":n:cn").hexdigest()
    ha2 = hashlib.md5(b"GET:/x").hexdigest()
    expected = hashlib.md5(f"{ha1}:n:00000001:cn:auth:{ha2}".encode()).hexdigest()
    assert f'response="{expected}"' in header


@pytest.mark.parametrize(
    "header",
    ["Basic realm=x", "", None, "Digest"],
)
def test_a_value_without_a_digest_challenge_has_no_parameters(header: str | None) -> None:
    assert parse_challenge(header) is None


def test_a_digest_challenge_is_found_among_several_schemes() -> None:
    challenge = parse_challenge('Basic realm="x", Digest realm="r", nonce="n", qop=auth')
    assert challenge == {"realm": "r", "nonce": "n", "qop": "auth"}


@pytest.mark.parametrize(
    "challenge",
    [
        {"realm": "r", "nonce": "n", "algorithm": "SHA-512-256"},
        {"realm": "r", "nonce": "n", "qop": "auth-int"},
        {"realm": "r", "nonce": "n", "userhash": "true"},
        {"realm": "r", "nonce": "n", "algorithm": "MD5-sess"},
        {"realm": "r"},
        {"nonce": "n"},
    ],
)
def test_a_challenge_it_cannot_answer_is_refused_without_the_login(challenge: dict[str, str]) -> None:
    with pytest.raises(DigestError) as raised:
        answer("u", SECRET, "GET", "/x", challenge)
    assert SECRET not in str(raised.value)


def test_the_word_digest_inside_another_challenges_quoted_realm_is_not_a_challenge() -> None:
    challenge = parse_challenge('Basic realm="My Digest login, really", Digest realm="r", nonce="n", qop=auth')
    assert challenge == {"realm": "r", "nonce": "n", "qop": "auth"}
    assert parse_challenge('Basic realm="a Digest realm=\\"x\\" b"') is None


def test_a_parameter_named_digest_before_the_scheme_is_not_the_scheme() -> None:
    challenge = parse_challenge('Newauth realm="x", digest =ignored, Digest realm="r", nonce="n", qop=auth')
    assert challenge == {"realm": "r", "nonce": "n", "qop": "auth"}


def test_a_user_name_a_header_cannot_carry_is_refused_without_quoting_it() -> None:
    with pytest.raises(DigestError) as raised:
        answer("用户", "fake-password", "GET", "/x", {"realm": "r", "nonce": "n", "qop": "auth"})
    assert "用户" not in str(raised.value) and "fake-password" not in str(raised.value)


def test_the_word_digest_as_another_schemes_value_is_not_the_scheme() -> None:
    challenge = parse_challenge('Newauth hint = Digest , Digest realm="r", nonce="n", qop=auth')
    assert challenge == {"realm": "r", "nonce": "n", "qop": "auth"}


def test_a_utf8_password_is_normalized_before_it_is_hashed_when_the_challenge_says_charset_utf8() -> None:
    base = {"realm": "r", "nonce": "n", "qop": "auth"}
    composed = answer("u", "caf\u00e9", "GET", "/x", {**base, "charset": "UTF-8"}, "c")
    decomposed = answer("u", "cafe\u0301", "GET", "/x", {**base, "charset": "UTF-8"}, "c")
    assert composed == decomposed
    assert answer("u", "caf\u00e9", "GET", "/x", base, "c") != answer("u", "cafe\u0301", "GET", "/x", base, "c")


def test_a_realm_the_device_sent_as_utf8_is_hashed_as_the_bytes_it_sent() -> None:
    # http.client decodes header bytes as ISO-8859-1, so the realm "café" sent as UTF-8 arrives as "cafÃ©".
    realm = "caf\u00c3\u00a9"
    header = answer("u", "p", "GET", "/x", {"realm": realm, "nonce": "n"}, "c")
    ha1 = hashlib.md5(b"u:caf\xc3\xa9:p").hexdigest()
    ha2 = hashlib.md5(b"GET:/x").hexdigest()
    assert f'response="{hashlib.md5(f"{ha1}:n:{ha2}".encode()).hexdigest()}"' in header


def test_every_digest_challenge_is_listed_and_the_first_one_that_can_be_answered_is_used() -> None:
    value = (
        'Digest realm="r", nonce="n", algorithm=SHA-512-256, qop="auth", '
        'Digest realm="r", nonce="n", algorithm=SHA-256, qop="auth"'
    )
    challenges = parse_challenges(value)
    assert [c["algorithm"] for c in challenges] == ["SHA-512-256", "SHA-256"]
    assert answer_any("u", "p", "GET", "/x", challenges, "c") == answer("u", "p", "GET", "/x", challenges[1], "c")


def test_when_no_challenge_can_be_answered_the_first_ones_reason_is_given() -> None:
    challenges = [
        {"realm": "r", "nonce": "n", "algorithm": "SHA-512-256"},
        {"realm": "r", "nonce": "n", "qop": "auth-int"},
    ]
    with pytest.raises(DigestError, match="SHA-512-256"):
        answer_any("u", "p", "GET", "/x", challenges)


def test_a_parameter_name_may_be_any_http_token() -> None:
    value = (
        'Digest foo.bar=x, realm="r", nonce="n", algorithm=SHA-512-256, qop="auth", '
        'Digest realm="r", nonce="n", algorithm=SHA-256, qop="auth"'
    )
    challenges = parse_challenges(value)
    assert [c["algorithm"] for c in challenges] == ["SHA-512-256", "SHA-256"]
    assert challenges[0]["foo.bar"] == "x"
    assert answer_any("u", "p", "GET", "/x", challenges, "c") == answer("u", "p", "GET", "/x", challenges[1], "c")


def test_a_challenge_on_a_folded_continuation_line_is_found() -> None:
    value = (
        'Digest realm="r", nonce="n", algorithm=SHA-512-256, qop="auth",\r\n Digest realm="r", nonce="n", qop="auth"'
    )
    assert len(parse_challenges(value)) == 2


def test_a_challenge_cut_short_by_a_malformed_parameter_is_discarded() -> None:
    value = 'Digest realm="r", nonce="n", qop=auth junk, Digest realm="r2", nonce="n2", qop=auth'
    challenges = parse_challenges(value)
    assert [c["realm"] for c in challenges] == ["r2"]


def test_a_digest_challenge_followed_by_another_scheme_is_kept() -> None:
    challenges = parse_challenges('Digest realm="r", nonce="n", qop=auth, Basic realm="x"')
    assert [c["realm"] for c in challenges] == ["r"]


@pytest.mark.parametrize("tail", ["Negotiate", 'NTLM, Basic realm="x"', 'Basic realm="x"'])
def test_a_digest_challenge_followed_by_a_bare_scheme_is_kept(tail: str) -> None:
    challenges = parse_challenges(f'Digest realm="r", nonce="n", qop=auth, {tail}')
    assert [c["realm"] for c in challenges] == ["r"]
    assert challenges[0]["qop"] == "auth"


def test_a_challenge_with_a_parameter_missing_its_equals_sign_is_discarded() -> None:
    assert parse_challenges('Digest realm="r", nonce="n", qop auth') == []


def test_an_empty_list_element_does_not_end_a_challenge() -> None:
    challenges = parse_challenges('Digest realm="r", nonce="n", qop=auth,, stale=false')
    assert challenges == [{"realm": "r", "nonce": "n", "qop": "auth", "stale": "false"}]
