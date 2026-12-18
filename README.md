# SecHeaders-Audit

Passive scanner for missing security headers, weak TLS, verbose server banners and unsafe
CORS (OWASP A02 Cryptographic Failures / A05 Security Misconfiguration). Read-only: a single
GET request per target, nothing else.

## Checks
- Plain HTTP instead of HTTPS
- Missing HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy
- TLS certificate expiring within 14 days
- Server header disclosing a software version
- CORS wildcard origin combined with credentialed requests (critical)

## Try it
```bash
python3 samples/demo_server.py 8080 bad &
python3 -m secheaders_audit http://127.0.0.1:8080
```

## Use on a real site
```bash
python3 -m secheaders_audit https://example.com --format html -o report.html 2>/dev/null
python3 -m secheaders_audit https://example.com --fail-on high   # CI mode
```

## Tests
`python3 -m unittest discover -s tests -v` (8 tests, including a live local server).
