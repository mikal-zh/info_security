<!--
  PROJECT, 2026
  info_security
  File description:
  Assignment 2 overview: sharing data with RSA key pairs.
-->

# Onboarding Vault: Assignment 2

Information Security, Assignment 2: **Key Sharing**. This folder starts
from a copy of [Assignment 1](../assignment1/) and lets employees share
their private data, including scanned images and documents. Typically,
an HR officer asks for a new employee's onboarding file.

The report is in [docs/REPORT.pdf](docs/REPORT.pdf)
(source: [docs/report.html](docs/report.html)). The AI conversation is in
[../docs/ai-conversation-assignments-2-3.md](../docs/ai-conversation-assignments-2-3.md).

## How it works

1. **Key pair.** On first login every user gets an RSA key pair
   (2048-bit, e = 65537). The public key is stored in clear. The private
   key is stored as PKCS#8, sealed with the user's own AES subkey
   (AES-256-CBC + HMAC-SHA256, bound to `user:<id>|rsa-private-key`).
2. **Request.** The requester enters the owner's employee number on the
   Sharing page. The request is *pending*.
3. **Owner generates the symmetric key.** When the owner approves, their
   session generates a random 32-byte share key and re-seals a snapshot
   of their personal data and documents under it (AES envelope bound to
   the request id). The share key is stored sealed with the **owner's**
   AES subkey.
4. **Delivery outside the app.** The owner opens *Key to send* and
   copies a key package:

   ```text
   HRVAULT-KEY:<request id>:<base64 of RSA-OAEP(requester's public key)>
   ```

   They send it by e-mail, WhatsApp or similar. RSA-OAEP (SHA-256) with
   the label `hrvault-share:<request id>` means only the requester's
   private key can open it, and only for that request. The package is
   never stored by the app.
5. **Import.** The requester pastes the package. Their private key
   decrypts it, a sealed *key check* confirms it opens this share, and
   the key is stored sealed with the **requester's** AES subkey. The
   shared file then opens; every item is checked by its HMAC first.
6. **Decline or revoke.** Revoking deletes the snapshot and both sealed
   copies of the key. Erasing an account deletes every share it gave or
   received.

The symmetric key is therefore never stored or sent in clear: it is
sealed per user at rest, and RSA-encrypted in transit.

| Primitive | Use |
| --- | --- |
| RSA-2048 key generation | one key pair per user |
| RSA-OAEP (SHA-256, label) | protects the share key during delivery |
| AES-256-CBC + HMAC-SHA256 | seals keys and the shared copy at rest |

Libraries: `pycryptodome` for key generation, hashing and encryption.

## Limits

* A share is a **snapshot** taken at approval time: later edits by the
  owner are not visible until they share again.
* The server performs the re-encryption, so a compromised running server
  could read data of logged-in users (as in Assignment 1).
* Fingerprints must be compared out of band to rule out a fake account.

## Run it

```bash
pip install -r requirements.txt
python demo/seed.py           # optional: emp-0001 and hr-0001
python run.py                 # http://127.0.0.1:5000
```

Both demo users have the password `onboarding-2026`. Log in as
`emp-0001`, approve `hr-0001`'s request on **Sharing** and copy the key
package. Log in as `hr-0001`, paste it next to the request and open the
shared file.

## Tests

```bash
python -m pytest -q
```

On top of the Assignment 1 tests: `test_rsa_keys.py` (sealed private
key, OAEP round trip, wrong key refused), `test_keypairs.py` (key pair
created once at first login, private key not stored in clear),
`test_sharing.py` (approve, read bit-exact, reject, revoke, third-user
isolation, encryption at rest, tampering, erasure),
`test_share_keys.py` (locked until the key arrives, keys sealed and
package not stored, malformed, misdirected, altered and intercepted
packages refused) and `test_sharing_requests.py` (self, unknown and
duplicate requests).

## Layout (new files)

```text
src/hrvault/
  crypto/rsa_keys.py      RSA generation, sealed private key, OAEP
  keypairs.py             each user's key pair in the database
  sharing.py              access requests: create, list, record decision
  share_snapshot.py       approve (new key + re-seal), decline, revoke
  share_keys.py           key package, sealed key copies, import
  shared_view.py          requester side: read the copy with the key
  web/sharing.py          sharing routes
  templates/sharing.html, share_package.html, shared_file.html
```
