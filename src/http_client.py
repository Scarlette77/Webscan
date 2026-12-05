"""A deliberately polite HTTP client.

Rules it follows:
  - identify itself honestly in the User-Agent
  - wait between requests, so a small dev server is never hammered
  - never follow redirects automatically (we want to see the raw response)
  - time out rather than hang
"""
import time

import requests

from .models import Page

USER_AGENT = "webscan-student-project (learning tool; contact: replace-with-your-email)"
MIN_DELAY_SECONDS = 0.1  # never hammer a server, even if asked to

class Client:
    def __init__(self, delay_seconds: float = 0.3, timeout: int = 10):
        if delay_seconds < MIN_DELAY_SECONDS:
            raise ValueError(
                f"Delay must be at least {MIN_DELAY_SECONDS}s (got {delay_seconds}). "
                "The delay keeps the scan polite; it cannot be switched off."
            )
        self.delay_seconds = delay_seconds
        self.timeout = timeout
        self._session = requests.Session()
        self._session.headers.update({"User-Agent": USER_AGENT})
        self._last_request_at = 0.0

    def _wait_turn(self) -> None:
        elapsed = time.monotonic() - self._last_request_at
        if elapsed < self.delay_seconds:
            time.sleep(self.delay_seconds - elapsed)
        self._last_request_at = time.monotonic()

    def get(self, url: str) -> Page | None:
        """Fetch one URL. Returns None if the request failed entirely."""
        self._wait_turn()
        try:
            resp = self._session.get(url, timeout=self.timeout, allow_redirects=False)
        except requests.RequestException:
            return None

        # requests lowercases and joins repeated headers; raw.headers keeps them separate,
        # which matters for Set-Cookie when a site sets several cookies at once.
        headers: dict = {}
        raw = getattr(resp, "raw", None)
        raw_headers = getattr(raw, "headers", None)
        if raw_headers is not None and hasattr(raw_headers, "getlist"):
            for name in set(raw_headers.keys()):
                for i, value in enumerate(raw_headers.getlist(name)):
                    headers[name if i == 0 else f"{name}#{i}"] = value
        else:
            headers = dict(resp.headers)

        return Page(
            url=url,
            status=resp.status_code,
            headers=headers,
            body=resp.text[:20000],  # cap: we only need the start of a page
            is_https=url.lower().startswith("https://"),
        )
