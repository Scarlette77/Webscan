import pytest

from src.http_client import MIN_DELAY_SECONDS, Client


@pytest.mark.parametrize("bad_delay", [0, -5, 0.05])
def test_delay_below_minimum_is_refused(bad_delay):
    """The rate limit cannot be switched off with --delay 0 (or a negative number)."""
    with pytest.raises(ValueError):
        Client(delay_seconds=bad_delay)


def test_minimum_and_normal_delays_are_allowed():
    """No false alarms: the minimum itself and the default must still work."""
    assert Client(delay_seconds=MIN_DELAY_SECONDS).delay_seconds == MIN_DELAY_SECONDS
    assert Client().delay_seconds == 0.3
