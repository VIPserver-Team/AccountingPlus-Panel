"""The same two-customer isolation, on PostgreSQL when a disposable URL is set."""
import importlib.util
import os
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location("customer_quota_case", Path(__file__).with_name("test_customer_quota.py"))
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)
quota_isolation = _module.quota_isolation

pytestmark = pytest.mark.skipif(not os.environ.get("NG_DATABASE_URL"), reason="NG_DATABASE_URL is not set")


def test_postgres_customers_in_one_group_keep_separate_quotas():
    quota_isolation(os.environ["NG_DATABASE_URL"])
