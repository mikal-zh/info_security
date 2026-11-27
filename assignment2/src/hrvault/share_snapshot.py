# PROJECT, 2026
# info_security
# File description:
# Approving a request: re-seal the owner's file under a share key.

"""Approving, revoking and erasing shares.

On approval, while the owner is logged in (so their vault key is in
memory), the owner's session:

1. generates a fresh random 32-byte symmetric *share key*;
2. re-seals every personal-data field and every document under that
   key with the AES encrypt-then-MAC envelope, bound to the request id;
3. stores the share key sealed with the owner's own AES subkey, plus a
   key check (see `share_keys.py`).

The share key then reaches the requester outside the app, encrypted
with their RSA public key. The owner's vault key never leaves the
owner's account. Revoking deletes the shared copy and both sealed
copies of the share key.
"""

import json
import uuid

from . import documents, keypairs, personal, share_keys, sharing
from .crypto import CIPHERS, IntegrityError, VaultKeys
from .owner import Owner

SHARE_CIPHER = "AES"
INSERT_FIELD = """
INSERT INTO shared_fields (request_id, field, sealed) VALUES (?, ?, ?)
"""
APPROVE = """
UPDATE access_requests SET status = 'approved', owner_key = ?,
    key_check = ?, decided_at = CURRENT_TIMESTAMP
WHERE id = ?
"""
INSERT_DOCUMENT = """
INSERT INTO shared_documents (request_id, uuid, category, meta)
VALUES (?, ?, ?, ?)
"""


def shared_blob_path(share_dir, doc_uuid: str):
    """Disk path of a shared document's encrypted content."""
    return share_dir / f"{doc_uuid}.{SHARE_CIPHER.lower()}"


def _seal_fields(owner: Owner, share_keys: VaultKeys,
                 request_id: int) -> None:
    """Copy every readable personal-data field under the share key."""
    fields = personal.load_personal_data(owner)
    for name, field in fields.items():
        if field.value is None:
            continue
        context = f"share:{request_id}|field:{name}"
        sealed = share_keys.seal(SHARE_CIPHER, field.value.encode(), context)
        owner.conn.execute(INSERT_FIELD, (request_id, name, sealed))


def _first_intact_copy(owner: Owner, doc_id: int):
    """(metadata, data) from the first copy that verifies, else None."""
    for cipher in CIPHERS:
        try:
            return documents.read_document(owner, doc_id, cipher)
        except (IntegrityError, OSError):
            continue
    return None


def _seal_document(owner: Owner, share_keys: VaultKeys, doc: dict,
                   share: tuple) -> None:
    """Copy one document under the share key; share = (id, folder)."""
    request_id, share_dir = share
    found = _first_intact_copy(owner, doc["id"])
    if found is None:
        return
    meta, data = found
    doc_uuid = uuid.uuid4().hex
    context = f"share:{request_id}|doc:{doc_uuid}"
    blob = share_keys.seal(SHARE_CIPHER, data, context + "|blob")
    shared_blob_path(share_dir, doc_uuid).write_bytes(blob)
    sealed_meta = share_keys.seal(SHARE_CIPHER, json.dumps(meta).encode(),
                                  context + "|meta")
    owner.conn.execute(INSERT_DOCUMENT, (request_id, doc_uuid,
                                         doc["category"], sealed_meta))


def approve(owner: Owner, request_id: int, share_dir) -> bool:
    """Share the owner's file with the requester; False if not allowed."""
    row = sharing.owned_request(owner.conn, request_id, owner.user_id)
    if row is None or row["status"] != "pending":
        return False
    if keypairs.public_key_of(owner.conn, row["requester_id"]) is None:
        raise sharing.SharingError("The requester has no key pair yet.")
    new_keys = VaultKeys.generate()
    _seal_fields(owner, new_keys, request_id)
    for doc in documents.list_documents(owner):
        _seal_document(owner, new_keys, doc, (request_id, share_dir))
    sealed = owner.keys.seal(share_keys.KEY_CIPHER, new_keys.vault_key,
                             share_keys.owner_context(owner, request_id))
    owner.conn.execute(APPROVE, (sealed, share_keys.key_check(
        new_keys, request_id), request_id))
    owner.conn.commit()
    return True


def _delete_copy(conn, request_id: int, share_dir) -> None:
    """Remove a share's encrypted files and rows."""
    rows = conn.execute("SELECT uuid FROM shared_documents "
                        "WHERE request_id = ?", (request_id,)).fetchall()
    for row in rows:
        shared_blob_path(share_dir, row["uuid"]).unlink(missing_ok=True)
    conn.execute("DELETE FROM shared_documents WHERE request_id = ?",
                 (request_id,))
    conn.execute("DELETE FROM shared_fields WHERE request_id = ?",
                 (request_id,))


def decide(owner: Owner, request_id: int, decision: str, share_dir) -> bool:
    """Reject a pending request or revoke an approved one.

    Both delete any shared copy; False if the request is not the
    owner's or is not in the right state.
    """
    expected = {"rejected": "pending", "revoked": "approved"}
    row = sharing.owned_request(owner.conn, request_id, owner.user_id)
    if row is None or row["status"] != expected.get(decision):
        return False
    _delete_copy(owner.conn, request_id, share_dir)
    sharing.set_status(owner.conn, request_id, decision)
    return True


def erase_user_shares(conn, user_id: int, share_dir) -> None:
    """Delete every share the user gave or received, files included."""
    rows = conn.execute(
        "SELECT id FROM access_requests WHERE owner_id = ? "
        "OR requester_id = ?", (user_id, user_id)).fetchall()
    for row in rows:
        _delete_copy(conn, row["id"], share_dir)
    conn.commit()
