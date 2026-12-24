"""HTTP digest authentication (RFC 7616, and RFC 2617's form) for a remote probe's login (#423).

The probe asks without a credential first, reads the `WWW-Authenticate: Digest` challenge of the 401, and answers it
with a hash of the login: the password itself is never sent. Supported are the algorithms MD5 and SHA-256 with
`qop=auth` (or no `qop`, as RFC 2069 devices answer), and their `-sess` forms with `qop=auth`. A challenge that needs
anything else, such as only `auth-int`, `userhash` or a `-sess` algorithm without `qop`, is not answered.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import unicodedata

_PARAM = re.compile(r'\s*([A-Za-z][A-Za-z0-9_-]*)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^\s,"]+))\s*(?:,|$)')
_HASHES = {"MD5": hashlib.md5, "SHA-256": hashlib.sha256}


class DigestError(Exception):
    """A challenge that cannot be answered; the message never holds the login."""


def parse_challenge(header: str | None) -> dict[str, str] | None:
    """The parameters of the first `Digest` challenge in a `WWW-Authenticate` value, or None when there is none."""
    if not header:
        return None
    start = _digest_start(header)
    if start is None:
        return None
    rest = header[start:]
    params: dict[str, str] = {}
    position = 0
    while position < len(rest):
        found = _PARAM.match(rest, position)
        if found is None:
            break
        value = found.group(2) if found.group(2) is not None else found.group(3)
        params[found.group(1).lower()] = re.sub(r"\\(.)", r"\1", value)
        position = found.end()
    return params or None


def _digest_start(header: str) -> int | None:
    """Where the parameters of the `Digest` scheme begin: the word `digest` where a challenge starts, outside any
    quoted string and not as the name or the unquoted value of a parameter of another scheme."""
    in_quote = False
    escaped = False
    boundary = True
    expect_value = False
    index = 0
    while index < len(header):
        char = header[index]
        if in_quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_quote = False
            index += 1
            continue
        if char == '"':
            in_quote = True
            boundary = False
            expect_value = False
        elif char == "=":
            expect_value = True
            boundary = False
        elif char == ",":
            boundary = True
            expect_value = False
        elif char in " \t":
            pass
        elif expect_value:
            while index < len(header) and header[index] not in ', \t"':
                index += 1
            expect_value = False
            boundary = False
            continue
        else:
            if boundary or index == 0 or header[index - 1] in " \t":
                match = re.match(r"(?i)digest\s+(?![\s=])", header[index:])
                if match and boundary:
                    return index + match.end()
            boundary = False
        index += 1
    return None


def answer(
    user: str, password: str, method: str, target: str, challenge: dict[str, str], cnonce: str | None = None
) -> str:
    """The `Authorization` value that answers `challenge` for the request `method` `target`."""
    algorithm = challenge.get("algorithm", "MD5")
    base, separator, tail = algorithm.upper().partition("-SESS")
    session = bool(separator)
    digest = _HASHES.get(base)
    if digest is None or tail:
        raise DigestError(f"asks for the digest algorithm {algorithm[:20]}, which is not supported")
    if not user.isascii():
        raise DigestError("cannot be answered: the user name is not plain ASCII, which a header cannot carry")
    realm, nonce = challenge.get("realm"), challenge.get("nonce")
    if realm is None or not nonce:
        raise DigestError("sent a digest challenge without a realm and a nonce")
    if "userhash" in challenge and challenge["userhash"].lower() == "true":
        raise DigestError("asks for a hashed user name, which is not supported")
    qops = [part.strip().lower() for part in challenge.get("qop", "").split(",") if part.strip()]
    if qops and "auth" not in qops:
        raise DigestError("offers only a quality of protection other than auth, which is not supported")
    if session and not qops:
        raise DigestError("asks for a session algorithm without a quality of protection, which is not supported")

    if challenge.get("charset", "").upper() == "UTF-8":
        user, password = unicodedata.normalize("NFC", user), unicodedata.normalize("NFC", password)

    def h(text: str) -> str:
        return digest(text.encode("utf-8")).hexdigest()

    nonce_count = "00000001"
    client_nonce = cnonce or secrets.token_hex(8)
    ha1 = h(f"{user}:{realm}:{password}")
    if session:
        ha1 = h(f"{ha1}:{nonce}:{client_nonce}")
    ha2 = h(f"{method}:{target}")
    if qops:
        response = h(f"{ha1}:{nonce}:{nonce_count}:{client_nonce}:auth:{ha2}")
    else:
        response = h(f"{ha1}:{nonce}:{ha2}")
    fields = [
        f'username="{_quote(user)}"',
        f'realm="{_quote(realm)}"',
        f'nonce="{_quote(nonce)}"',
        f'uri="{_quote(target)}"',
        f"algorithm={algorithm}",
        f'response="{response}"',
    ]
    if "opaque" in challenge:
        fields.append(f'opaque="{_quote(challenge["opaque"])}"')
    if qops:
        fields.extend(["qop=auth", f"nc={nonce_count}", f'cnonce="{client_nonce}"'])
    return "Digest " + ", ".join(fields)


def _quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')
