"""Minimal stdlib HTTP server with configurable headers, used for tests/demo."""
import http.server, json, socketserver, sys

PROFILES = {
    "good": {"Strict-Transport-Security": "max-age=31536000; includeSubDomains",
             "Content-Security-Policy": "default-src 'self'",
             "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
             "Referrer-Policy": "strict-origin-when-cross-origin"},
    "bad": {"Server": "Apache/2.4.41"},
    "bad-cors": {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"},
}

def make_handler(profile):
    extra = PROFILES[profile]
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            body = b"{}"
            self.send_response_only(200)  # skip BaseHTTPRequestHandler's own Server/Date headers
            for k, v in extra.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    return H

if __name__ == "__main__":
    port = int(sys.argv[1]); profile = sys.argv[2] if len(sys.argv) > 2 else "good"
    with socketserver.TCPServer(("127.0.0.1", port), make_handler(profile)) as httpd:
        print(f"demo server ({profile}) on 127.0.0.1:{port}", file=sys.stderr)
        httpd.serve_forever()
