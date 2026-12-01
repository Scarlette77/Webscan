# WebScan

A passive web security configuration scanner. Point it at a web app you control and it
reports missing security headers, unsafe cookie flags, exposed files and version banners,
with an explanation and a fix for each one.

Python only. No JavaScript, React or Node.

## ⚠️ Only scan targets you control

Scanning a website you do not own, without written permission, can be a criminal offence
in Canada (Criminal Code s.342.1) and in most other countries. This is not legal advice.

The tool refuses non-local targets by default. The `--i-have-permission` flag exists to
make you stop and think; it does not make anything legal.

## Try it in 30 seconds

```bash
pip install -r requirements.txt

# terminal 1 -- a deliberately misconfigured demo app (localhost only, fake secrets)
python targets/vulnerable_app.py

# terminal 2
python -m src http://localhost:8000
```

You should see HIGH findings for the exposed `/.env` and the cookie with no `HttpOnly`.

## What it checks

| Check | Looks for |
|---|---|
| Security headers | Content-Security-Policy, X-Content-Type-Options, Referrer-Policy, clickjacking protection, HSTS |
| Cookies | `HttpOnly`, `Secure`, `SameSite` on every `Set-Cookie` |
| Exposed paths | `/.env`, `/.git/config`, `/backup.zip`, `/admin` and friends |
| Info disclosure | `Server` / `X-Powered-By` headers leaking versions |

```bash
python -m src http://localhost:8000 --json report.json   # machine-readable output
```

Exit code is 1 when anything HIGH is found, so it can fail a CI build.

## Honest limits (keep these in your final README)

- **Passive only.** It looks at configuration. It does not test for SQL injection, XSS,
  broken access control or logic bugs, which are where real breaches come from.
- **An empty report does not mean a site is secure.** It means these specific checks passed.
- Missing headers are missing *defence layers*, not vulnerabilities by themselves. Don't
  describe a missing `Referrer-Policy` as "hacked the site".
- The wordlist is deliberately tiny. Real scanners use thousands of paths.

## Where to go next (this is the actual project work)

1. **Run it against OWASP Juice Shop** (`docker run -p 3000:3000 bkimminich/juice-shop`,
   verify the current image name yourself). It has real vulnerabilities, not just bad config.
2. **Understand every check before you extend it.** For each header, be able to say what
   attack it blocks. Interviewers ask exactly this.
3. **Add a crawler** so it scans every page, not just the home page. Respect `robots.txt`
   and keep the delay.
4. **Add checks**: CORS misconfiguration (`Access-Control-Allow-Origin: *` with credentials),
   `Cache-Control` on authenticated pages, cookie `__Host-` prefixes, directory listing.
5. **Add an HTML report** with severity badges, and record a terminal GIF for the README.
6. **Write a short writeup** of one finding: what the header does, what attack it stops,
   how you'd exploit its absence on a test app. That writeup is worth more in an interview
   than the code.

## Suggested 2-week plan

| Days | Goal |
|---|---|
| 1-2 | Run the demo, read every file, write down what each check does in your own words |
| 3-4 | Juice Shop running; scan it; compare findings against its documented issues |
| 5-7 | Add the crawler so it covers multiple pages; add tests for it |
| 8-9 | Add two new checks of your own, with tests |
| 10-11 | HTML report output |
| 12-13 | README with demo GIF, writeup of one vulnerability |
| 14 | Polish, CI green, push to GitHub |

## Credits / further reading
OWASP Top 10, and MDN's documentation on HTTP security headers.
