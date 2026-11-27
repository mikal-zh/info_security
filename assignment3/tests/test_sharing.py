# PROJECT, 2026
# info_security
# File description:
# Sharing tests: request, approve, read, reject, revoke and isolation.

"""Sharing tests: request, approve, read, reject, revoke, isolation."""

import sqlite3

import pytest

from tests.helpers import NIK, post_form, register_and_login
from tests.sharing_helpers import (CONTRACT, approve_and_deliver,
                                   set_up_request, share_files)


@pytest.fixture
def hr(app, client):
    """emp-001 has a file; hr-001 has asked for it."""
    return set_up_request(app, client)


def test_delivered_share_is_readable_by_the_requester(client, hr):
    """With the delivered key the requester sees exact data and files."""
    assert b"hr-001" in client.get("/sharing").data
    approve_and_deliver(client, hr)
    page = hr.get("/shared/1").get_data(as_text=True)
    assert NIK in page and "contract.pdf" in page
    resp = hr.get("/shared/1/documents/1")
    assert resp.status_code == 200 and resp.data == CONTRACT


def test_pending_or_rejected_request_gives_nothing(client, hr):
    """No access before approval, nor after a rejection."""
    assert hr.get("/shared/1").status_code == 404
    post_form(client, "/sharing/1/reject", {})
    assert hr.get("/shared/1").status_code == 404
    assert post_form(client, "/sharing/1/approve", {}).status_code == 404
    assert client.get("/sharing/1/package").status_code == 404


def test_revoke_deletes_the_copy_and_the_keys(app, client, hr):
    """Revoking removes the files, both sealed keys and the access."""
    approve_and_deliver(client, hr)
    assert len(share_files(app)) == 1
    post_form(client, "/sharing/1/revoke", {})
    assert share_files(app) == []
    assert hr.get("/shared/1").status_code == 404
    conn = sqlite3.connect(app.config["DB_PATH"])
    keys = conn.execute("SELECT owner_key, requester_key, key_check "
                        "FROM access_requests").fetchone()
    assert keys == (None, None, None)


def test_third_user_and_requester_cannot_decide(app, client, hr):
    """Only the owner approves or sees the key; only the requester reads."""
    assert post_form(hr, "/sharing/1/approve", {}).status_code == 404
    approve_and_deliver(client, hr)
    assert hr.get("/sharing/1/package").status_code == 404
    other = app.test_client()
    register_and_login(other, "emp-003")
    assert other.get("/shared/1").status_code == 404
    assert client.get("/shared/1").status_code == 404


def test_shared_copy_holds_no_plaintext(app, client, hr):
    """Shared files and fields at rest are ciphertext."""
    approve_and_deliver(client, hr)
    assert CONTRACT[:64] not in share_files(app)[0].read_bytes()
    conn = sqlite3.connect(app.config["DB_PATH"])
    sealed = conn.execute("SELECT sealed FROM shared_fields").fetchall()
    for row in sealed:
        assert NIK.encode() not in row[0]


def test_tampered_shared_copy_is_refused(app, client, hr):
    """A modified shared file is not handed to the requester."""
    approve_and_deliver(client, hr)
    path = share_files(app)[0]
    raw = bytearray(path.read_bytes())
    raw[50] ^= 0xFF
    path.write_bytes(bytes(raw))
    resp = hr.get("/shared/1/documents/1", follow_redirects=True)
    assert b"has been altered" in resp.data


def test_erasing_the_owner_removes_shares(app, client, hr):
    """Account erasure also deletes the copies shared with others."""
    approve_and_deliver(client, hr)
    post_form(client, "/account/erase", {"password": "onboarding-2026"})
    assert share_files(app) == []
    assert hr.get("/shared/1").status_code == 404
