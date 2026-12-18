from __future__ import annotations

import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    evidence: str
    recommendation: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS missing: connections can be downgraded to plain HTTP",
                                  "medium", "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'."),
    "content-security-policy": ("CSP missing: no defense-in-depth against injected scripts",
                                "low", "Add a Content-Security-Policy suited to the app's scripts/styles."),
    "x-content-type-options": ("X-Content-Type-Options missing: browsers may MIME-sniff responses",
                               "low", "Add 'X-Content-Type-Options: nosniff'."),
    "x-frame-options": ("X-Frame-Options missing: page can be framed (clickjacking)",
                        "low", "Add 'X-Frame-Options: DENY' or a CSP 'frame-ancestors' directive."),
    "referrer-policy": ("Referrer-Policy missing: full URLs may leak to third parties",
                        "info", "Add 'Referrer-Policy: strict-origin-when-cross-origin' or stricter."),
}
VERBOSE_SERVER_MARKERS = ("apache/", "nginx/", "php/", "express", "iis/", "openssl/")


def _fetch(url: str, timeout: float):
    req = urllib.request.Request(url, headers={"User-Agent": "SecHeaders-Audit/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), None
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {}), None
    except (urllib.error.URLError, OSError) as exc:
        return None, {}, str(exc)


def _cert_days_left(host: str, port: int, timeout: float) -> Optional[int]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        return (not_after.replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days
    except (socket.error, ssl.SSLError, ValueError, KeyError, OSError):
        return None


def scan(url: str, timeout: float = 15.0) -> Dict[str, Any]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return {"url": url, "error": "URL must start with http:// or https://", "findings": []}

    findings: List[Finding] = []
    status, headers, err = _fetch(url, timeout)
    if err:
        return {"url": url, "error": err, "findings": []}
    lower = {k.lower(): v for k, v in headers.items()}

    if parsed.scheme == "http":
        findings.append(Finding("SHA-001", "Site served over plain HTTP, not HTTPS", "high",
                                f"GET {url} -> {status}",
                                "Serve the site over HTTPS only and redirect HTTP to HTTPS."))
    else:
        days = _cert_days_left(parsed.hostname, parsed.port or 443, timeout)
        if days is not None and days < 14:
            findings.append(Finding("SHA-002", "TLS certificate expires soon",
                                    "high" if days < 3 else "medium", f"{days} day(s) left",
                                    "Renew the certificate before it expires."))

    # These headers matter regardless of transport; HSTS only makes sense over HTTPS
    # (browsers ignore it on a plain-HTTP response), so it's skipped when scheme == http.
    for name, (title, sev, fix) in SECURITY_HEADERS.items():
        if name == "strict-transport-security" and parsed.scheme != "https":
            continue
        if name not in lower:
            findings.append(Finding(f"SHA-{name[:10].upper()}", title, sev,
                                    f"'{name}' header absent on {url}", fix))

    server = lower.get("server", "")
    if server and any(m in server.lower() for m in VERBOSE_SERVER_MARKERS) and any(c.isdigit() for c in server):
        findings.append(Finding("SHA-003", "Server header discloses software version", "low",
                                f"Server: {server}",
                                "Suppress or genericise the Server header to avoid version fingerprinting."))

    if (lower.get("access-control-allow-origin") == "*"
            and lower.get("access-control-allow-credentials", "").lower() == "true"):
        findings.append(Finding(
            "SHA-004", "CORS allows any origin together with credentials", "critical",
            "Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true",
            "Never combine a wildcard origin with credentialed CORS; reflect a specific allow-list instead."))

    score = min(100, sum({"info": 0, "low": 3, "medium": 10, "high": 25, "critical": 45}[f.severity]
                        for f in findings))
    grade = "A" if score < 10 else "B" if score < 25 else "C" if score < 50 else "D" if score < 75 else "F"
    return {"url": url, "status": status, "risk_score": score, "grade": grade,
           "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "findings": [f.to_dict() for f in findings]}
