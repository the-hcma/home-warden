"""GET /health/catalog (on-demand cert/DNS/internal-upstream validation) and GET /health/certificates (#291).

For the future web UI (the-hcma/home-warden#55) and ad-hoc querying;
scripts/catalog-health-check (app.catalog_health_cli) is the one-shot/timer
equivalent using the same app.catalog_checks logic. Read-only, same as the
CLI -- see app/catalog_checks.py's module docstring for scope/non-goals.
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict

from fastapi import APIRouter, HTTPException, Query

from app.catalog_checks import load_served_catalog, parse_cloudflare_credentials, run_all
from app.catalog_health_settings import (
    alert_days,
    certbot_domains_path,
    certs_live_dir,
    client_ca_alert_days,
    client_crl_alert_days,
    cloudflare_credentials_path,
    enforce_host_guard,
    home_repo_dir,
    infra_state_path,
    local_pdns_port,
    max_retries,
    served_nginx_conf,
    services_json_path,
    timeout_seconds,
    wardenette_reports_dir,
)
from app.cert_inventory import list_managed_certificates, read_certbot_domains
from app.infra_agreement import check_agreement
from app.infra_catalog import read_infra_catalog
from app.infra_dynamic_dns import probe_dynamic_dns
from app.infra_health import next_alarm_epochs
from app.infra_host_resources import probe_host_resources
from app.infra_probes import probe_catalog
from app.infra_remote import probe_remote
from app.infra_rpz_freshness import probe_rpz_feeds
from app.infra_rpz_provision import probe_rpz_provision
from app.infra_wardenette import probe_wardenette

# The infrastructure page is read through nginx, whose proxy_read_timeout defaults to 60 s: the services are probed
# concurrently so a full outage costs about the longest service's addresses x the probe timeout, not the sum.
INFRA_PROBE_WORKERS = 8
# The page gives up at 55 seconds (nginx at 60): the remote probes get what is left after the catalog probes start.
INFRA_REMOTE_BUDGET_SECONDS = 40.0

router = APIRouter(prefix="/health", tags=["health"])


@router.get("/certificates")
def get_managed_certificates() -> dict:
    """Every certificate home-warden manages (#291): the union of certbot-domains, the served catalog and
    the live directory, with what is out of step between them. Read-only."""
    if not enforce_host_guard("certificates-api"):
        raise HTTPException(
            status_code=503,
            detail="this host is not the designated home-warden host (see scripts/lib/host-guard)",
        )

    try:
        catalog = load_served_catalog(services_json_path())
        domains = read_certbot_domains(certbot_domains_path())
        rows = list_managed_certificates(
            catalog=catalog,
            certbot_domains=domains,
            certs_live_dir=certs_live_dir(),
            alert_days=alert_days(),
        )
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e
    except (OSError, ValueError) as e:
        raise HTTPException(status_code=500, detail=str(e)) from e

    return {
        "certbot_domains_configured": domains is not None,
        "certificates": [asdict(row) for row in rows],
        "healthy": not any(row.status == "fail" for row in rows),
    }


@router.get("/catalog")
def get_catalog_health(
    skip_cert: bool = Query(False),
    skip_client_cert: bool = Query(False),
    skip_dns: bool = Query(False),
    skip_local_dns: bool = Query(False),
    skip_upstream: bool = Query(False),
) -> dict:
    if not enforce_host_guard("catalog-health-api"):
        raise HTTPException(
            status_code=503,
            detail="this host is not the designated home-warden host (see scripts/lib/host-guard)",
        )

    # One error boundary for the whole load-and-check flow (load_catalog,
    # parse_cloudflare_credentials, run_all -- and, via the arguments
    # evaluated in that same run_all(...) call, the env getters in
    # app.catalog_health_settings) rather than one try per call: the
    # 404/500 contract is decided once for this route, not re-litigated
    # call-by-call as new config inputs are added.
    try:
        catalog = load_served_catalog(services_json_path())
        cf_headers = None
        if not skip_dns:
            cf_headers = parse_cloudflare_credentials(cloudflare_credentials_path())
        results = run_all(
            catalog,
            certs_live_dir=certs_live_dir(),
            alert_days=alert_days(),
            cf_headers=cf_headers,
            local_dns_port=local_pdns_port(),
            timeout=timeout_seconds(),
            max_retries=max_retries(),
            client_ca_alert_days=client_ca_alert_days(),
            client_crl_alert_days=client_crl_alert_days(),
            skip_cert=skip_cert,
            skip_client_cert=skip_client_cert,
            skip_dns=skip_dns,
            skip_local_dns=skip_local_dns,
            skip_upstream=skip_upstream,
            nginx_conf=served_nginx_conf(),
        )
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e
    except ValueError as e:
        raise HTTPException(status_code=500, detail=str(e)) from e

    healthy = not any(r.status == "fail" for r in results)
    return {"healthy": healthy, "checks": [asdict(r) for r in results]}


@router.get("/infrastructure")
def get_infrastructure_health() -> dict:
    """The house's DNS, NTP and mail-relay services, read from the served-config repository and probed once each
    (#276). Read-only: it asks questions, mails nothing and writes nothing (`infra-health-check --alert` is the
    scheduled pass that mails)."""
    if not enforce_host_guard("infrastructure-api"):
        raise HTTPException(
            status_code=503,
            detail="this host is not the designated home-warden host (see scripts/lib/host-guard)",
        )
    try:
        catalog = read_infra_catalog(home_repo_dir())
        # The public-DNS lookups can take seconds when the resolver is blocked, so they run beside the catalog probes
        # and not after them: the page gives up at 55 seconds.
        with ThreadPoolExecutor(max_workers=2) as pool:
            dynamic = pool.submit(probe_dynamic_dns)
            remote = pool.submit(
                probe_remote, home_dir=home_repo_dir(), timeout=timeout_seconds(), budget=INFRA_REMOTE_BUDGET_SECONDS
            )
            results = probe_catalog(catalog, timeout=timeout_seconds(), workers=INFRA_PROBE_WORKERS)
            results.extend(probe_rpz_feeds())
            results.extend(probe_rpz_provision())
            results.extend(probe_host_resources())
            results.extend(
                probe_wardenette(home_dir=home_repo_dir(), now=time.time(), reports_dir=wardenette_reports_dir())
            )
            results.extend(remote.result())
            results.extend(dynamic.result())
    except ValueError as e:
        raise HTTPException(status_code=500, detail=str(e)) from e
    checks = [asdict(r) for r in results]
    due = next_alarm_epochs(results, infra_state_path())
    for check in checks:
        if check["role"] == "host-resources" and check["address"] in due:
            check["next_alarm_epoch"] = due[check["address"]]
    return {
        "checks": checks,
        "healthy": not catalog.problems and not any(r.status == "fail" for r in results),
        "problems": list(catalog.problems),
    }


@router.get("/infrastructure/agreement")
def get_infrastructure_agreement() -> dict:
    """Whether the served-config repository's facts agree with each other (#276, phase 2): read-only, from the files,
    no network."""
    if not enforce_host_guard("infrastructure-agreement-api"):
        raise HTTPException(
            status_code=503,
            detail="this host is not the designated home-warden host (see scripts/lib/host-guard)",
        )
    results = check_agreement(home_repo_dir())
    return {"checks": [asdict(r) for r in results], "healthy": not any(r.status == "fail" for r in results)}
