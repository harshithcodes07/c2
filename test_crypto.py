import io
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from app import app
from cryptovault import DecryptionError, decrypt_bytes, decrypt_file, encrypt_bytes, encrypt_file


def test_roundtrip():
    data = os.urandom(10_000)
    assert decrypt_bytes(encrypt_bytes(data, "pw"), "pw") == data


def test_wrong_password():
    with pytest.raises(DecryptionError):
        decrypt_bytes(encrypt_bytes(b"secret", "right"), "wrong")


def test_tamper_detected():
    blob = bytearray(encrypt_bytes(b"secret", "pw"))
    blob[-1] ^= 1
    with pytest.raises(DecryptionError):
        decrypt_bytes(bytes(blob), "pw")


def test_not_encrypted_file():
    with pytest.raises(DecryptionError):
        decrypt_bytes(b"hello world, plain text" * 5, "pw")


def test_unique_ciphertexts():
    assert encrypt_bytes(b"a", "pw") != encrypt_bytes(b"a", "pw")


def test_file_roundtrip(tmp_path):
    src = tmp_path / "note.txt"
    src.write_text("top secret")
    enc = encrypt_file(str(src), "pw")
    src.unlink()
    assert decrypt_file(enc, "pw") == str(src)
    assert src.read_text() == "top secret"


def test_web_roundtrip():
    c = app.test_client()
    r = c.post("/encrypt", data={"file": (io.BytesIO(b"hello"), "a.txt"), "password": "pw"})
    assert r.status_code == 200
    r2 = c.post("/decrypt", data={"file": (io.BytesIO(r.data), "a.txt.enc"), "password": "pw"})
    assert r2.data == b"hello"
    bad = c.post("/decrypt", data={"file": (io.BytesIO(r.data), "a.txt.enc"), "password": "no"})
    assert bad.status_code == 400
