"""Every server certificate home-warden manages, not just the ones a catalog service points at (#291).

`catalog_checks.check_cert` answers "does this catalog service have a good certificate", so a certificate that
`scripts/cert-renewer` manages for a name no catalog service uses never shows up. This module builds the list from
the union of the three places a certificate can be known:

  * `certbot-domains`  -- what `cert-renewer` issues and renews;
  * the served catalog -- every `server_name` nginx serves, the home-warden web UI's own included;
  * the live directory -- the lineages actually on disk.

Each row says which of the three know it, whether the certificate is usable (present, covers the name, not about to
expire), and what is out of step between the sources. Read-only: it reports, it never issues or changes anything.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from app.timefmt import format_timestamp, to_utc_iso


@dataclass
class ManagedCertificate:
    name: str
    days_left: int | None
    detail: str
    # The certificate's key, as tiny-pki names it ("ec-p384", "rsa-3072"); None when it can't be read.
    key_type: str | None = None
    # Out-of-step findings between the sources; not a health failure by themselves (see `status`).
    findings: list[str] = field(default_factory=list)
    not_after: str | None = None
    sans: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    status: str = "ok"  # "ok" | "fail"


SOURCE_CATALOG = "catalog"


SOURCE_CERTBOT_DOMAINS = "certbot-domains"


SOURCE_LIVE = "live"


def list_managed_certificates(
    *,
    catalog: dict,
    certbot_domains: set[str] | None,
    certs_live_dir: Path,
    alert_days: int,
    now: datetime.datetime | None = None,
) -> list[ManagedCertificate]:
    """One row per certificate name known to any source, sorted by name.

    Raises ValueError for a negative `alert_days` and OSError when the live directory exists but cannot be listed.

    `certbot_domains=None` means the domains file does not exist on this host: membership findings are then left
    out instead of flagging every certificate.
    """
    if alert_days < 0:
        raise ValueError(f"alert_days must not be negative, got {alert_days}")
    moment = now or datetime.datetime.now(datetime.timezone.utc)
    services_by_name = _services_by_server_name(catalog)
    live_names = _live_lineage_names(certs_live_dir)
    lineages = {name: lineage for name in live_names if (lineage := _read_lineage(certs_live_dir, name)) is not None}

    names = set(services_by_name) | live_names | (certbot_domains or set())
    rows = [
        _build_row(
            name,
            alert_days=alert_days,
            catalog_services=services_by_name.get(name, []),
            certbot_domains=certbot_domains,
            lineages=lineages,
            live_names=live_names,
            moment=moment,
            certs_live_dir=certs_live_dir,
        )
        for name in sorted(names)
    ]
    return rows


def read_certbot_domains(path: Path) -> set[str] | None:
    """The names `cert-renewer` manages (one per line, `#` comments), or None when the file does not exist."""
    try:
        lines = path.read_text().splitlines()
    except FileNotFoundError:
        return None
    return {line.strip() for line in lines if line.strip() and not line.strip().startswith("#")}


def san_covers(san: str, name: str) -> bool:
    """Does the certificate name `san` (case-insensitive; a `*.` wildcard covers exactly one label) cover `name`?"""
    san, name = san.lower(), name.lower()
    if san == name:
        return True
    # A wildcard covers exactly one label: *.example.com covers a.example.com, not a.b.example.com or example.com.
    if san.startswith("*."):
        head, _, rest = name.partition(".")
        return bool(head) and rest == san[2:]
    return False


# Smallest RSA key cert-renewer asks certbot for (scripts/cert-renewer CERTBOT_RSA_KEY_SIZE): a smaller one is drift.
MIN_RSA_BITS = 3072


@dataclass(frozen=True)
class _Lineage:
    name: str
    key_type: str | None
    not_after: datetime.datetime
    sans: tuple[str, ...]


def _build_row(
    name: str,
    *,
    alert_days: int,
    catalog_services: list[str],
    certbot_domains: set[str] | None,
    certs_live_dir: Path,
    lineages: dict[str, _Lineage],
    live_names: set[str],
    moment: datetime.datetime,
) -> ManagedCertificate:
    sources = _sources(name, catalog_services, certbot_domains, live_names)
    row = ManagedCertificate(name=name, days_left=None, detail="", services=sorted(catalog_services), sources=sources)
    row.findings = _findings(name, catalog_services, certbot_domains, live_names)

    lineage = lineages.get(name)
    if lineage is None and name in live_names:
        row.status = "fail"
        row.detail = f"{certs_live_dir / name / 'fullchain.pem'} is missing or unreadable"
        return row

    if lineage is None:
        # nginx loads `live/<server_name>/fullchain.pem` and cert-renewer issues one lineage per domain
        # (`--cert-name`), so another lineage's SANs covering the name does not make it servable.
        row.status = "fail"
        row.detail = f"no certificate at {certs_live_dir / name / 'fullchain.pem'} (never issued?)"
        return row

    row.sans = list(lineage.sans)
    row.key_type = lineage.key_type
    row.findings.extend(_key_findings(lineage.key_type))
    row.not_after = to_utc_iso(lineage.not_after)
    row.days_left = int((lineage.not_after - moment).total_seconds() // 86400)
    expiry = f"notAfter={format_timestamp(lineage.not_after)}"

    # A lineage only on disk is not required to be named after a domain it covers; a name the catalog or
    # certbot-domains asks for must be covered by the certificate that answers it.
    names_a_domain = bool(catalog_services) or (certbot_domains is not None and name in certbot_domains)
    if names_a_domain and not any(san_covers(san, name) for san in lineage.sans):
        row.status = "fail"
        row.detail = f"{name} not covered by cert SANs ({', '.join(lineage.sans) or 'none found'}); {expiry}"
    elif lineage.not_after - moment < datetime.timedelta(days=alert_days):
        row.status = "fail"
        row.detail = f"expires within {alert_days}d, {expiry}"
    else:
        row.detail = expiry
    return row


def _key_findings(key_type: str | None) -> list[str]:
    """Drift between the key a certificate has and the one cert-renewer asks certbot for (#324)."""
    if key_type == "ec-p256":
        return ["key is ECDSA P-256, which cert-renewer no longer asks for: re-issue it (docs/cert-key-type.md)"]
    if key_type and key_type.startswith("rsa-") and int(key_type[4:]) < MIN_RSA_BITS:
        return [f"key is {key_type}, below rsa-{MIN_RSA_BITS}: re-issue it (docs/cert-key-type.md)"]
    return []


def _findings(
    name: str, catalog_services: list[str], certbot_domains: set[str] | None, live_names: set[str]
) -> list[str]:
    findings: list[str] = []
    in_domains = certbot_domains is not None and name in certbot_domains
    if certbot_domains is not None and not in_domains:
        if catalog_services:
            findings.append("served by the catalog but not in certbot-domains: cert-renewer will not issue or renew it")
        elif name in live_names:
            findings.append("on disk but not in certbot-domains: renewal is not managed here")
    if in_domains and not catalog_services:
        findings.append("in certbot-domains but no catalog service serves it")
    return findings


def _live_lineage_names(certs_live_dir: Path) -> set[str]:
    try:
        return {entry.name for entry in certs_live_dir.iterdir() if entry.is_dir()}
    except FileNotFoundError:
        # No live directory at all: certbot has not issued anything on this host yet.
        return set()
    # Any other OSError (e.g. a permission failure) propagates: an unreadable directory is not an empty one,
    # and an empty inventory would read as healthy.


def _read_lineage(certs_live_dir: Path, name: str) -> _Lineage | None:
    try:
        cert = x509.load_pem_x509_certificate((certs_live_dir / name / "fullchain.pem").read_bytes())
    except (OSError, ValueError):
        return None
    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = tuple(sans.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        names = ()
    return _Lineage(name=name, key_type=_key_type(cert), not_after=cert.not_valid_after_utc, sans=names)


def _key_type(cert: x509.Certificate) -> str | None:
    try:
        key = cert.public_key()
    except (UnsupportedAlgorithm, ValueError):  # a key type this cryptography build cannot load
        return None
    if isinstance(key, ec.EllipticCurvePublicKey):
        curve = key.curve.name
        return {"secp256r1": "ec-p256", "secp384r1": "ec-p384"}.get(curve, f"ec-{curve}")
    if isinstance(key, rsa.RSAPublicKey):
        return f"rsa-{key.key_size}"
    return type(key).__name__.removeprefix("_").removesuffix("PublicKey").lower() or None


def _services_by_server_name(catalog: dict) -> dict[str, list[str]]:
    by_name: dict[str, list[str]] = {}
    for service in catalog.get("services") or []:
        server_name = service.get("server_name")
        if server_name:
            by_name.setdefault(server_name, []).append(service.get("name", "<unnamed>"))
    return by_name


def _sources(
    name: str, catalog_services: list[str], certbot_domains: set[str] | None, live_names: set[str]
) -> list[str]:
    sources = []
    if catalog_services:
        sources.append(SOURCE_CATALOG)
    if certbot_domains is not None and name in certbot_domains:
        sources.append(SOURCE_CERTBOT_DOMAINS)
    if name in live_names:
        sources.append(SOURCE_LIVE)
    return sorted(sources)
