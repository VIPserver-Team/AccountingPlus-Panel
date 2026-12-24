"""Every test runs without a real network (see tests/network_guard.py: there is no global remote-operations switch any more)."""
import pytest

from tests.network_guard import block


@pytest.fixture(autouse=True)
def _no_real_network(monkeypatch):
    block(monkeypatch.setattr)
    monkeypatch.setenv("NG_AGENCY_QUOTA", "0")             # the quota rule is mandatory in production; only tests/test_agency*.py turn it on
    monkeypatch.setenv("NG_AGENCY_PHONE_GATE", "0")      # the phone gate is mandatory in production; only tests/test_agency_bot.py turns it on
