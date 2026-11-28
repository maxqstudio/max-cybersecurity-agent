"""Cloudflare read-only posture audit via the official REST API.

Only GET requests are possible. The API token is read from an environment variable
at call time (never from config, never logged, never passed to subprocesses or AI).
Use a token scoped to: Zone Settings:Read, DNS:Read, (Account) Audit Logs:Read.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Protocol

from maxsec.models import CheckResult, CheckStatus, CollectorReport, Finding, Severity
from maxsec.policy import PolicyEngine
from maxsec.redact import redact_text

API = "https://api.cloudflare.com/client/v4"
SENSITIVE_AUDIT_ACTIONS = {
    "token_create", "token_roll", "api_key_view", "api_key_roll", "member_add", "member_role_change",
    "login_failure", "two_factor_disable", "rule_delete", "waf_disable", "ssl_mode_change",
}


class CloudflareError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"HTTP {status}: {message}")
        self.status = status


class Transport(Protocol):
    def get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]: ...


class ApiTransport:
    def __init__(self, policy: PolicyEngine, token_env: str = "CLOUDFLARE_API_TOKEN", timeout: float = 20) -> None:
        self.policy = policy
        self.token_env = token_env
        self.timeout = timeout

    def get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        token = os.environ.get(self.token_env)
        if not token:
            raise CloudflareError(401, f"environment variable {self.token_env} is not set")
        if not path.startswith("/") or ".." in path:
            raise CloudflareError(400, "invalid API path")
        url = API + path + ("?" + urllib.parse.urlencode(params) if params else "")
        self.policy.check_egress(url, purpose="cloudflare")
        req = urllib.request.Request(url, method="GET", headers={  # noqa: S310 (https enforced by policy)
            "Authorization": f"Bearer {token}", "Accept": "application/json", "User-Agent": "maxsec-agent/0.1",
        })
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
                return json.loads(resp.read(5_000_000).decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = ""
            try:
                body = exc.read(2000).decode("utf-8", "replace")
            except OSError:
                pass
            raise CloudflareError(exc.code, redact_text(body)[:300]) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise CloudflareError(0, type(exc).__name__) from None


class FixtureTransport:
    """Offline transport for CI/harness: {"<path>": <response>|{"__status__": 403}}."""

    def __init__(self, data: dict[str, Any]) -> None:
        self.data = data
        self.calls: list[str] = []

    @classmethod
    def from_file(cls, path: str | Path) -> FixtureTransport:
        with open(path, encoding="utf-8") as fh:
            return cls(json.load(fh))

    def get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self.calls.append(path)
        key = path
        if params and params.get("page", 1) != 1:
            key = f"{path}?page={params['page']}"
        resp = self.data.get(key)
        if resp is None:
            raise CloudflareError(404, "not in fixture")
        if isinstance(resp, dict) and "__status__" in resp:
            raise CloudflareError(int(resp["__status__"]), resp.get("message", "error"))
        return resp


def _result(resp: dict[str, Any]) -> Any:
    if not resp.get("success", False):
        errs = resp.get("errors") or []
        raise CloudflareError(200, "; ".join(str(e.get("message", e)) for e in errs)[:300] or "unsuccessful")
    return resp.get("result")


def _unverified(check_id: str, title: str, exc: CloudflareError) -> CheckResult:
    hint = " (token lacks permission for this dataset or plan does not include it)" if exc.status in (401, 403) else ""
    return CheckResult(check_id, title, CheckStatus.UNVERIFIED, f"{exc}{hint}")


def audit_zone(policy: PolicyEngine, transport: Transport, zone_id: str) -> CollectorReport:
    policy.check_asset("cloudflare_zone", zone_id)
    target = f"cloudflare:zone:{zone_id}"
    report = CollectorReport("cloudflare", target)

    # Zone settings ----------------------------------------------------------
    try:
        settings = {s["id"]: s.get("value") for s in _result(transport.get(f"/zones/{zone_id}/settings")) or []}
    except CloudflareError as exc:
        report.add(_unverified("cloudflare.settings", "Zone TLS/security settings", exc))
        settings = None
    if settings is not None:
        report.add(_settings_check(settings, target))

    # DNS --------------------------------------------------------------------
    try:
        records = _paginate(transport, f"/zones/{zone_id}/dns_records")
        report.add(_dns_check(records, target))
    except CloudflareError as exc:
        report.add(_unverified("cloudflare.dns", "DNS proxy coverage", exc))
    return report.finish()


def _settings_check(s: dict[str, Any], target: str) -> CheckResult:
    f: list[Finding] = []

    def add(rule: str, title: str, sev: Severity, key: str, remediation: str) -> None:
        f.append(Finding(rule, title, sev, "cloudflare", target, remediation=remediation,
                         evidence={"setting": key, "value": s.get(key), "key": key}))

    ssl = s.get("ssl")
    if ssl == "off":
        add("CF001", "SSL/TLS encryption is off", Severity.CRITICAL, "ssl", "Set SSL/TLS mode to Full (strict).")
    elif ssl == "flexible":
        add("CF001", "SSL mode Flexible: Cloudflare-to-origin traffic is unencrypted", Severity.HIGH, "ssl",
            "Install an origin certificate and switch to Full (strict).")
    elif ssl == "full":
        add("CF001", "SSL mode Full does not validate the origin certificate", Severity.LOW, "ssl",
            "Switch to Full (strict) with a valid or Cloudflare Origin CA certificate.")
    mtls = s.get("min_tls_version")
    if mtls in ("1.0", "1.1"):
        add("CF002", f"Minimum TLS version is {mtls}", Severity.MEDIUM, "min_tls_version",
            "Set minimum TLS version to 1.2 or higher.")
    if s.get("always_use_https") == "off":
        add("CF003", "Always Use HTTPS is disabled", Severity.MEDIUM, "always_use_https",
            "Enable Always Use HTTPS.")
    if s.get("security_level") == "essentially_off":
        add("CF004", "Security level is essentially off", Severity.MEDIUM, "security_level",
            "Raise the security level (medium is the default).")
    if s.get("browser_check") == "off":
        add("CF005", "Browser Integrity Check disabled", Severity.LOW, "browser_check",
            "Enable Browser Integrity Check unless an API client requires otherwise.")
    if s.get("tls_1_3") == "off":
        add("CF006", "TLS 1.3 disabled", Severity.LOW, "tls_1_3", "Enable TLS 1.3.")
    hsts = (s.get("security_header") or {}).get("strict_transport_security", {}) if isinstance(
        s.get("security_header"), dict) else {}
    if ssl in ("full", "strict") and not hsts.get("enabled"):
        add("CF007", "HSTS not enabled at the edge", Severity.LOW, "security_header",
            "Enable HSTS once all subdomains serve HTTPS.")
    missing = [k for k in ("ssl", "min_tls_version", "always_use_https") if k not in s]
    status = CheckStatus.UNVERIFIED if missing and not f else CheckStatus.PASS
    detail = f"{len(s)} settings read" + (f"; missing: {', '.join(missing)}" if missing else "")
    return CheckResult("cloudflare.settings", "Zone TLS/security settings", status, detail, f)


def _paginate(transport: Transport, path: str, max_pages: int = 20) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    page = 1
    while page <= max_pages:
        resp = transport.get(path, {"page": page, "per_page": 100})
        out.extend(_result(resp) or [])
        info = resp.get("result_info") or {}
        if page >= int(info.get("total_pages", 1) or 1):
            break
        page += 1
    return out


def _dns_check(records: list[dict[str, Any]], target: str) -> CheckResult:
    f: list[Finding] = []
    for r in records:
        if r.get("type") in ("A", "AAAA", "CNAME") and r.get("proxied") is False:
            name = str(r.get("name", ""))
            hint = any(t in name.split(".")[0] for t in ("origin", "direct", "backend", "admin", "dev", "staging"))
            f.append(Finding(
                "CF010", f"DNS record not proxied: {name}", Severity.MEDIUM if hint else Severity.INFO,
                "cloudflare", target, confidence="medium",
                evidence={"name": name, "type": r.get("type"), "key": f"{r.get('type')}:{name}"},
                description="Unproxied records reveal the origin IP and bypass WAF/DDoS protection.",
                remediation="Proxy the record (orange cloud) or restrict the origin to Cloudflare IP ranges.",
            ))
    return CheckResult("cloudflare.dns", "DNS proxy coverage", CheckStatus.PASS, f"{len(records)} records", f)


def audit_account_logs(policy: PolicyEngine, transport: Transport, account_id: str, since: str) -> CollectorReport:
    policy.check_asset("cloudflare_account", account_id)
    target = f"cloudflare:account:{account_id}"
    report = CollectorReport("cloudflare", target)
    try:
        events = _result(transport.get(f"/accounts/{account_id}/audit_logs", {"since": since, "per_page": 100}))
    except CloudflareError as exc:
        report.add(_unverified("cloudflare.audit_logs", "Account audit log review", exc))
        return report.finish()
    f: list[Finding] = []
    for ev in events or []:
        action = str((ev.get("action") or {}).get("type", "")).lower()
        if action in SENSITIVE_AUDIT_ACTIONS:
            f.append(Finding(
                "CF020", f"Sensitive account event: {action}", Severity.MEDIUM, "cloudflare", target,
                confidence="medium",
                evidence={"action": action, "when": ev.get("when"), "actor_type": (ev.get("actor") or {}).get("type"),
                          "key": str(ev.get("id", ""))},
                remediation="Confirm the change was expected; revoke tokens or sessions if not.",
            ))
    report.add(CheckResult("cloudflare.audit_logs", "Account audit log review", CheckStatus.PASS,
                           f"{len(events or [])} events since {since}", f))
    return report.finish()
