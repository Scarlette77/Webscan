"""All page-level checks. Each takes a Page and returns a list of Findings."""
from .cookies import check_cookies
from .headers import check_security_headers
from .info_disclosure import check_info_disclosure

# Checks that run against the main page response.
PAGE_CHECKS = [check_security_headers, check_cookies, check_info_disclosure]

__all__ = ["PAGE_CHECKS", "check_security_headers", "check_cookies", "check_info_disclosure"]
