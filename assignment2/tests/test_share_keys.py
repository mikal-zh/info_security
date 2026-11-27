# PROJECT, 2026
# info_security
# File description:
# Key delivery tests: package outside the app, storage, misuse refused.

"""Key delivery tests: package outside the app, storage, misuse."""

import base64
import sqlite3

import pytest

from tests.helpers import post_form, register_and_login
from tests.sharing_helpers import (key_package, set_up_request, unlock)


@pytest.fixture
def hr(app, client):
    """emp-001 approved hr-001's request; the key is not delivered yet."""
    hr_client = set_up_request(app, client)
    post_form(client, "/sharing/1/approve", {})
    return hr_client


def _request_row(app):
    """The first access request row as a dict."""
    conn = sqlite3.connect(app.config["DB_PATH"])
    conn.row_factory = sqlite3.Row
    return dict(conn.execute("SELECT * FROM access_requests").fetchone())


def test_approved_share_stays_locked_until_the_key_arrives(client, hr):
    """Approval alone gives no access; pasting the package does."""
    assert hr.get("/shared/1").status_code == 404
    assert b"Paste the key emp-001 sent you" in hr.get("/sharing").data
    resp = unlock(hr, key_package(client))
    assert b"Key accepted" in resp.data
    assert hr.get("/shared/1").status_code == 200


def test_keys_are_stored_sealed_and_package_is_not_stored(app, client, hr):
    """Both stored copies are envelopes; the RSA package is not kept."""
    package = key_package(client)
    unlock(hr, package)
    row = _request_row(app)
    assert row["owner_key"][:2] == bytes([1, 1])
    assert row["requester_key"][:2] == bytes([1, 1])
    assert row["owner_key"] != row["requester_key"]
    wrapped = base64.b64decode(package.split(":")[2])
    for value in row.values():
        assert not isinstance(value, bytes) or wrapped not in value


def test_each_package_is_freshly_encrypted(client, hr):
    """RSA-OAEP is randomised: two packages for one key differ."""
    assert key_package(client) != key_package(client)


@pytest.mark.parametrize("change, message", [
    ("garbage", b"doesn&#39;t look like a key package"),
    ("other request", b"belongs to another request"),
    ("flipped", b"was not encrypted for you, or it was altered"),
])
def test_bad_packages_are_refused(client, hr, change, message):
    """Malformed, misdirected and altered packages are refused."""
    package = key_package(client)
    prefix, number, encoded = package.split(":")
    if change == "garbage":
        package = "hello"
    elif change == "other request":
        package = f"{prefix}:2:{encoded}"
    else:
        raw = bytearray(base64.b64decode(encoded))
        raw[10] ^= 0xFF
        package = f"{prefix}:{number}:{base64.b64encode(raw).decode()}"
    assert message in unlock(hr, package).data
    assert hr.get("/shared/1").status_code == 404


def test_intercepted_package_is_useless_to_others(app, client, hr):
    """Someone who reads the package cannot import it anywhere."""
    package = key_package(client)
    spy = app.test_client()
    register_and_login(spy, "emp-666")
    assert post_form(spy, "/sharing/1/unlock",
                     {"package": package}).status_code == 404
