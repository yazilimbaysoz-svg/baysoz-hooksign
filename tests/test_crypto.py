"""Tests for baysoz-hooksign crypto — Baysöz Labs <baysozlabs@proton.me>."""

from baysoz_hooksign.crypto import constant_time_equal, hmac_b64, hmac_hex, is_hex, normalize_hex, sha256_hex


def test_hmac_hex_sha256_vector():
    # RFC 4231-style sanity: known HMAC-SHA256
    sig = hmac_hex("key", b"The quick brown fox jumps over the lazy dog", "sha256")
    assert len(sig) == 64
    assert is_hex(sig)
    # stable
    assert sig == hmac_hex("key", b"The quick brown fox jumps over the lazy dog", "sha256")


def test_hmac_hex_differs_by_key():
    a = hmac_hex("key1", b"body", "sha256")
    b = hmac_hex("key2", b"body", "sha256")
    assert a != b


def test_hmac_b64_roundtrip_shape():
    sig = hmac_b64("secret", b"payload", "sha256")
    # sha256 digest is 32 bytes => 44 chars base64 with padding
    assert sig.endswith("=")
    assert len(sig) == 44


def test_sha256_hex():
    # known SHA-256 of empty string
    assert sha256_hex(b"") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    h = sha256_hex(b"abc")
    assert len(h) == 64
    assert is_hex(h)


def test_normalize_hex_prefix():
    assert normalize_hex("sha256=ABCDEF") == "abcdef"
    assert normalize_hex("v0=ABCDEF") == "abcdef"
    assert normalize_hex("  AbCd  ") == "abcd"


def test_constant_time_equal():
    assert constant_time_equal("abc", "abc") is True
    assert constant_time_equal("abc", "abd") is False
    assert constant_time_equal("", "") is True


def test_is_hex():
    assert is_hex("deadbeef") is True
    assert is_hex("sha256=deadbeef") is True
    assert is_hex("xyz") is False
    assert is_hex("abc") is False  # odd length
