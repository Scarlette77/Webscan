"""A deliberately badly-configured local web app, so you have something to scan.

    python targets/vulnerable_app.py          # serves on http://localhost:8000

It binds to localhost only, so nothing outside your machine can reach it. Every
"secret" in here is obviously fake. This exists purely so the scanner has a target
on day one -- once you are comfortable, move on to OWASP Juice Shop, which has real
vulnerabilities to find rather than just bad configuration.
"""
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

HOME = b"""<!doctype html>
<html><head><title>Totally Fine Bank</title></head>
<body><h1>Totally Fine Bank</h1>
<p>A deliberately misconfigured demo app. Nothing here is real.</p></body></html>
"""

FAKE_ENV = b"""# THIS FILE IS FAKE TEST DATA. These are not real credentials.
DATABASE_URL=postgres://demo:NOT_A_REAL_PASSWORD@localhost/demo
API_KEY=FAKE_KEY_FOR_TESTING_ONLY_0000
"""

ROUTES = {
    "/": (200, "text/html", HOME),
    "/.env": (200, "text/plain", FAKE_ENV),
    "/admin": (200, "text/html", b"<h1>Admin panel</h1><p>No login required. Oops.</p>"),
    "/robots.txt": (200, "text/plain", b"User-agent: *\nDisallow: /admin\n"),
}


class Handler(BaseHTTPRequestHandler):
    server_version = "TotallyFineServer/1.3.7"  # leaks a version on purpose
    sys_version = ""

    def do_GET(self):
        status, ctype, body = ROUTES.get(self.path, (404, "text/plain", b"Not found"))
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("X-Powered-By", "DemoFramework/4.2")
        # Cookies with none of the protective flags, on purpose:
        self.send_header("Set-Cookie", "session=abc123demo; Path=/")
        self.send_header("Set-Cookie", "tracking=xyz789demo; Path=/")
        # Note: no Content-Security-Policy, no X-Frame-Options, no nosniff. On purpose.
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        sys.stderr.write("  [target] %s\n" % (fmt % args))


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    print(f"Deliberately insecure demo app on http://localhost:{port}  (Ctrl+C to stop)")
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()
