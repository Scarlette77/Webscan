# WebScan

A passive web security configuration scanner in Python. Point it at a web app you
control and it reports missing security headers, unsafe cookie flags, exposed files and
version banners. Each finding comes with evidence, a fix and an OWASP Top 10 (2025) category.

## Only scan targets you control

Scanning a website without permission can be illegal. WebScan refuses any address that is
not on your own machine unless you pass `--i-have-permission`. That flag makes you stop
and think; it does not make a scan legal.

## Try it

```bash
python -m pip install -r requirements.txt

# terminal 1: a deliberately misconfigured demo app (localhost only, fake secrets)
python targets/vulnerable_app.py

# terminal 2
python -m src http://localhost:8000
```

Part of the output:

```
[HIGH] /.env is publicly reachable
    where: http://localhost:8000/.env
    saw:   GET http://localhost:8000/.env returned 200 with 166 bytes -- environment files usually hold database passwords and API keys.
    fix:   Block /.env at the web server, or move it outside the web root.
    owasp: A01:2025 Broken Access Control

14 findings (2 HIGH, 5 MEDIUM, 5 LOW, 2 INFO)
```

Add `--json report.json` for machine-readable output. The exit code is 1 when anything
HIGH is found, so a scan can fail a CI build.

## What it checks

| Check | Looks for | OWASP 2025 |
|---|---|---|
| Security headers | Content-Security-Policy, X-Content-Type-Options, Referrer-Policy, clickjacking protection, HSTS | A02 Security Misconfiguration |
| Cookies | `HttpOnly` and `Secure` | A02 Security Misconfiguration |
| Cookies | `SameSite` | A01 Broken Access Control |
| Exposed paths | `/.env`, `/.git/config`, `/backup.zip`, `/admin` and others | A01 Broken Access Control |
| Open folders | `/ftp/`, `/backup/` and others showing their file list | A02 Security Misconfiguration |
| Version banners | `Server`, `X-Powered-By` and similar headers | A01 Broken Access Control |

OWASP does not name version banners, so that category is my judgement.

## What I changed

This started from a starter repo that already had the basic scanner. I read it line by
line, then made these changes, each with tests:

- **Fewer false alarms on real apps.** My first scan of OWASP Juice Shop gave 9 findings,
  and 7 were wrong. Juice Shop answers every unknown address with its home page and
  status 200 (a "soft 404"), so each path looked like a leaked file. The scanner now
  requests a made-up address first and ignores identical responses. Result: 9 findings
  down to 2, both real.
- **A new check for open folders.** It reports folders that show their file list to
  anyone, and it found a real one in Juice Shop at `/ftp/`.
- **Fairer cookie severity.** Only cookies that look like login cookies keep full severity.
- **Better version detection.** `PHP/8` is now caught, not just versions with a dot.
- **A rate limit that stays on.** `--delay 0` used to switch off the pause between
  requests. Delays under 0.1 seconds are now refused.
- **OWASP Top 10 tags** on every finding.

I used Claude, an AI assistant, as a tutor and coding partner. It explained the concepts
and wrote part of the code and this README with me.

## Known limits

- **Passive only.** It reads configuration. It does not test for injection, XSS or logic
  bugs, so it misses most of what is wrong with Juice Shop.
- **An empty report does not mean a site is secure.** It means these checks passed.
- **Headers are checked for presence, not quality.** A weak policy such as
  `frame-ancestors *` still passes.
- **Login pages can be misreported.** A login form served at `/admin` with status 200 is
  reported as reachable.
- **Login cookies are guessed by name.** `sidebar_collapsed` matches because it contains `sid`.
- **One page only.** There is no crawler, so only the home page and a short path list are checked.

## Tests

```bash
python -m pytest
```

The tests use made-up responses, so they need no network.
