# PROJECT, 2026
# info_security
# File description:
# The share key: stored sealed, delivered outside the app with RSA-OAEP.

"""The symmetric share key and its delivery outside the application.

The owner's approval generates a random 32-byte share key. The app then
stores it, but never in clear:

* the owner's copy is sealed with the owner's AES subkey, under the
  context ``user:<owner>|share-key:<request>``;
* once delivered, the requester's copy is sealed with the requester's
  AES subkey, under ``user:<requester>|received-key:<request>``.

The key travels from owner to requester **outside the app** (e-mail,
WhatsApp...) as a *key package*, a line of text::

    HRVAULT-KEY:<request id>:<base64 of RSA-OAEP(requester's public key)>

The OAEP label ``hrvault-share:<request id>`` binds the ciphertext to
that request, so a package cannot be replayed on another share. On
import, a *key check* sealed with the share key confirms the key really
opens this share before it is stored.
"""

import base64
import binascii

from . import keypairs, sharing
from .crypto import IntegrityError, VaultKeys, rsa_keys
from .owner import Owner

PREFIX = "HRVAULT-KEY"
KEY_CIPHER = "AES"
KEY_CHECK = b"hrvault share key check"
WRONG_KEY = "This key doesn't open the shared file."
RECEIVED = """
SELECT * FROM access_requests
WHERE id = ? AND requester_id = ? AND status = 'approved'
"""


class ShareKeyError(Exception):
    """A user-facing reason why a key package was refused."""


def owner_context(owner: Owner, request_id: int) -> str:
    """Context of the owner's sealed copy of a share key."""
    return owner.context(f"share-key:{request_id}")


def requester_context(owner: Owner, request_id: int) -> str:
    """Context of the requester's sealed copy of a share key."""
    return owner.context(f"received-key:{request_id}")


def key_check(share_keys: VaultKeys, request_id: int) -> bytes:
    """A known value sealed with the share key, to recognise the key."""
    return share_keys.seal(KEY_CIPHER, KEY_CHECK,
                           f"share:{request_id}|key-check")


def _label(request_id: int) -> bytes:
    """OAEP label binding a key package to one request."""
    return f"hrvault-share:{request_id}".encode()


def key_package(owner: Owner, request_id: int) -> str | None:
    """The text the owner sends to the requester; None if unavailable."""
    row = sharing.owned_request(owner.conn, request_id, owner.user_id)
    if row is None or row["status"] != "approved":
        return None
    share_key = owner.keys.open(KEY_CIPHER, row["owner_key"],
                                owner_context(owner, request_id))
    public = keypairs.public_key_of(owner.conn, row["requester_id"])
    wrapped = rsa_keys.encrypt_for(public, share_key, _label(request_id))
    encoded = base64.b64encode(wrapped).decode()
    return f"{PREFIX}:{request_id}:{encoded}"


def _parse(package: str, request_id: int) -> bytes:
    """The RSA ciphertext of a package meant for this request."""
    parts = package.strip().split(":")
    if len(parts) != 3 or parts[0] != PREFIX:
        raise ShareKeyError("That doesn't look like a key package.")
    if parts[1] != str(request_id):
        raise ShareKeyError("That key belongs to another request.")
    try:
        return base64.b64decode(parts[2], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ShareKeyError("The key package is damaged.") from exc


def _unwrap(owner: Owner, request_id: int, package: str) -> VaultKeys:
    """Decrypt a package with the requester's private key."""
    private_key = keypairs.load_private_key(owner)
    if private_key is None:
        raise ShareKeyError("You have no private key to open it.")
    try:
        share_key = rsa_keys.decrypt_with(
            private_key, _parse(package, request_id), _label(request_id))
    except IntegrityError as exc:
        raise ShareKeyError("This key was not encrypted for you, or it "
                            "was altered on the way.") from exc
    return VaultKeys(share_key)


def import_key(owner: Owner, request_id: int, package: str) -> bool:
    """Store a received share key; False if the request is not theirs."""
    row = owner.conn.execute(RECEIVED, (request_id,
                                        owner.user_id)).fetchone()
    if row is None:
        return False
    share_keys = _unwrap(owner, request_id, package)
    try:
        share_keys.open(KEY_CIPHER, row["key_check"],
                        f"share:{request_id}|key-check")
    except IntegrityError as exc:
        raise ShareKeyError(WRONG_KEY) from exc
    sealed = owner.keys.seal(KEY_CIPHER, share_keys.vault_key,
                             requester_context(owner, request_id))
    owner.conn.execute("UPDATE access_requests SET requester_key = ? "
                       "WHERE id = ?", (sealed, request_id))
    owner.conn.commit()
    return True
