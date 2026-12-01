import pytest

from src.safety import NotAllowed, check_target, is_loopback


def test_localhost_is_allowed():
    check_target("http://localhost:8000")  # must not raise
    check_target("http://127.0.0.1:3000")


def test_external_host_is_refused():
    with pytest.raises(NotAllowed) as exc:
        check_target("https://example.com")
    assert "not a local address" in str(exc.value)


def test_permission_flag_allows_external_host():
    check_target("https://example.com", permission_given=True)  # must not raise


def test_non_http_scheme_is_refused():
    with pytest.raises(NotAllowed):
        check_target("ftp://localhost")
    with pytest.raises(NotAllowed):
        check_target("localhost:8000")  # no scheme at all


def test_is_loopback_ignores_lookalike_hostnames():
    # A hostname that merely CONTAINS "localhost" is not loopback.
    assert is_loopback("http://localhost:8000")
    assert not is_loopback("http://localhost.evil.com")
