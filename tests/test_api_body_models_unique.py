"""Two request-body classes with one name in ng/api/app.py silently replace each other (FastAPI resolves the annotation by name at registration): a Sanaei `BulkBody` once
replaced the customers' `BulkBody` and broke Renew. Every class defined at the top level of the API module must have a unique name."""
import ast
import collections
import pathlib

APP = pathlib.Path(__file__).resolve().parents[1] / "backend" / "ng" / "api" / "app.py"


def test_no_two_classes_in_the_api_module_share_a_name():
    names = [node.name for node in ast.parse(APP.read_text()).body if isinstance(node, ast.ClassDef)]
    assert not [name for name, count in collections.Counter(names).items() if count > 1]
