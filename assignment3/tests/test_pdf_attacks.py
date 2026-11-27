# PROJECT, 2026
# info_security
# File description:
# Known PDF signature attacks: forgery, wrapping and incremental saving.

"""Known PDF signature attacks (Mladenov et al., CCS 2019).

* universal signature forgery: a signature value that is empty;
* signature wrapping: a /ByteRange that frames another value;
* incremental saving: content appended after the signature.
"""

import re

import pytest
from Crypto.PublicKey import RSA

from hrvault.pdfsign import certificate, signer, verifier
from hrvault.pdfsign.pdf_document import PdfDocument
from hrvault.pdfsign.pdf_lexer import Ref
from hrvault.pdfsign.pdf_update import IncrementalUpdate
from tests.sample_pdfs import classic_pdf

CONTENTS = re.compile(rb"/Contents <([0-9a-f]+)>")


@pytest.fixture(scope="module")
def signed():
    """The sample contract signed once by emp-001."""
    key = RSA.generate(2048)
    emp = signer.Signer(key, certificate.create(key, "emp-001"), "emp-001",
                        "Approved")
    return signer.sign_pdf(classic_pdf(), emp)


def test_emptied_signature_value_is_not_valid(signed):
    """Zeroing the CMS value (universal forgery) is never accepted."""
    match = CONTENTS.search(signed)
    zeros = b"0" * len(match.group(1))
    forged = signed[:match.start(1)] + zeros + signed[match.end(1):]
    check = verifier.verify_pdf(forged)[0]
    assert not check.valid
    assert "unreadable signature" in check.problems[0]


def test_byte_range_must_frame_the_value_it_checks(signed):
    """A signature dictionary whose /Contents is not in the hole fails."""
    document = PdfDocument(signed)
    name, signature = verifier.signature_fields(document)[0]
    signature = dict(signature)
    contents = bytes(signature["Contents"])
    signature["Contents"] = contents[:-1] + bytes([contents[-1] ^ 1])
    check = verifier.check_signature(signed, name, signature)
    assert not check.valid
    assert "does not frame" in check.problems[0]


def test_content_appended_after_signing_is_reported(signed):
    """A later revision changing the page is flagged (incremental save)."""
    update = IncrementalUpdate(PdfDocument(signed))
    text = b"BT /F1 18 Tf 72 760 Td (Salary: IDR 1) Tj ET"
    update.put(Ref(4, 0), b"<< /Length " + str(len(text)).encode()
               + b" >>\nstream\n" + text + b"\nendstream")
    check = verifier.verify_pdf(bytes(update.build()))[0]
    assert check.intact and check.authentic
    assert not check.whole_file
