# PROJECT, 2026
# info_security
# File description:
# Helpers for sharing tests: request, approve and deliver the key.

"""Helpers for sharing tests: request, approve and deliver the key."""

import os
import re

from tests.helpers import NIK, post_form, register_and_login, upload

CONTRACT = os.urandom(50_000)
PACKAGE_RE = re.compile(r"HRVAULT-KEY:\d+:[A-Za-z0-9+/=]+")


def set_up_request(app, client):
    """emp-001 fills in a file; a new hr-001 client asks for it."""
    post_form(client, "/personal-data", {"full_name": "Aditya", "nik": NIK})
    upload(client, CONTRACT, "contract.pdf", "office")
    hr_client = app.test_client()
    register_and_login(hr_client, "hr-001")
    post_form(hr_client, "/sharing/request", {"username": "emp-001"})
    return hr_client


def key_package(owner_client, request_id: int = 1) -> str:
    """The key package shown to the owner, as they would copy it."""
    page = owner_client.get(f"/sharing/{request_id}/package")
    return PACKAGE_RE.search(page.get_data(as_text=True)).group(0)


def unlock(requester_client, package: str, request_id: int = 1):
    """Paste a key package into the requester's sharing page."""
    return post_form(requester_client, f"/sharing/{request_id}/unlock",
                     {"package": package}, follow=True)


def approve_and_deliver(owner_client, requester_client) -> str:
    """Approve request 1 and hand its key package to the requester."""
    post_form(owner_client, "/sharing/1/approve", {})
    package = key_package(owner_client)
    unlock(requester_client, package)
    return package


def share_files(app) -> list:
    """Encrypted files currently stored for shares."""
    files = []
    for path in app.config["SHARE_DIR"].iterdir():
        files.append(path)
    return files
