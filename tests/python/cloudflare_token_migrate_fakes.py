"""TEMPORARY (home-warden#273): stubs shared by the cloudflare_token_migrate tests; delete with them."""

from __future__ import annotations

import io
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from app import cloudflare_token_migrate as ctm

NEW_TOKEN = "fake-new-token-not-a-secret-0123456789"  # obvious fakes only
OLD_KEY = "fake-global-key-not-a-secret-abcdef"
GROUPS = [
    {"id": "g-read", "name": "Zone Read", "scopes": [ctm.ZONE_SCOPE]},
    {"id": "g-dns", "name": "DNS Write", "scopes": [ctm.ZONE_SCOPE]},
    {"id": "g-other", "name": "DNS Write", "scopes": ["com.cloudflare.api.account"]},
]


def _http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("https://example.invalid", code, "err", {}, io.BytesIO(b""))  # type: ignore[arg-type]


class FakeCf:
    def __init__(
        self,
        *,
        token_status: str = "active",
        token_zones: tuple[str, ...] = ("example.com", "example.org", "example.net"),
    ) -> None:
        self.calls: list[tuple[str, str]] = []
        self.bodies: list[dict] = []
        self.token_status = token_status
        self.token_zones = token_zones
        self.key_alive = True

    def __call__(
        self, method: str, url: str, headers: dict[str, str], data: dict | None = None, retries: int = 3
    ) -> dict:
        self.calls.append((method, url.removeprefix(ctm.CF_API_BASE)))
        bearer = headers.get("Authorization") == f"Bearer {NEW_TOKEN}"
        if method == "POST":
            assert retries == 1  # a create is never retried
            assert data is not None
            self.bodies.append(data)
            return {"result": {"id": "tok-1", "value": NEW_TOKEN}}
        if method == "DELETE":
            return {"result": {"id": "tok-1"}}
        if url.endswith("/user"):
            if not self.key_alive:
                raise _http_error(403)
            return {"result": {}}
        if url.endswith("/user/tokens/verify"):
            return {"result": {"status": self.token_status}}
        if url.endswith("/permission_groups"):
            return {"result": GROUPS}
        names = self.token_zones if bearer else ("example.com", "example.org", "example.net")
        return {"result": [{"name": n, "id": f"id-{n}"} for n in names], "result_info": {"total_pages": 1}}


def _migrate(credentials: Path, *, apply: bool, cf: ctm.Cf | None = None, **kwargs: Any) -> list[str]:
    if "only_zones" in kwargs:
        kwargs["only_zones"] = tuple(kwargs["only_zones"])
    kwargs.setdefault("all_zones", True)  # an unqualified --apply is refused on its own test
    return ctm.migrate(credentials, apply=apply, options=ctm.MigrateOptions(cf=cf, **kwargs))


@pytest.fixture
def creds(tmp_path: Path) -> Path:
    path = tmp_path / "cloudflare.ini"
    path.write_text(f"dns_cloudflare_email = op@example.com\ndns_cloudflare_api_key = {OLD_KEY}\n")
    path.chmod(0o600)
    return path
