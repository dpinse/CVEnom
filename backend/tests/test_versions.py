import pytest

from cvenom.versions import in_range, version_key


@pytest.mark.parametrize("low,high", [
    ("7.4.9", "7.4.10"), ("10.2.7-h9", "10.2.7-h42"), ("10.2.7", "10.2.7-h1"), ("10.2.7-h42", "10.2.8"),
    ("2.0rc1", "2.0"), ("3.9.0b1", "3.9.0"), ("1.1.1", "1.1.1b"), ("1.1.1k", "1.1.1l"), ("9.6p1", "9.6p2"),
    ("15.2(7)E1", "15.2(7)E10"), ("10.0.17763.1", "10.0.17763.9487"), ("v1.2", "1.3"),
])
def test_order(low, high):
    assert version_key(low) < version_key(high)


def test_equal_and_incomparable():
    assert version_key("10.0") == version_key("10") == version_key("v10.0.0+build5")
    assert version_key("latest") is None
    assert in_range("latest", "1.0", None, None) is None


def test_range_bounds():
    assert in_range("7.4.4", "7.4.0", "7.4.5", None) is True
    assert in_range("7.4.5", "7.4.0", "7.4.5", None) is False  # the fix itself
    assert in_range("7.4.5", "7.4.0", None, "7.4.5") is True
    assert in_range("7.2.9", "7.4.0", "7.4.5", None) is False
    assert in_range("1.0", None, None, None) is True  # listed without bounds: every version
