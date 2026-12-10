"""
Definisi suite kurva eliptik (ECC), parameter domain standar, dan perbandingan
tingkat keamanan ECC vs RSA (berdasarkan NIST SP 800-57).

Suite yang didukung:
1. P-256 (NIST P-256 / secp256r1 / prime256v1):
   - Persamaan Short Weierstrass: y^2 ≡ x^3 + a*x + b (mod p)
   - Pertukaran kunci: Ephemeral-Static ECDH
   - Tanda tangan digital: ECDSA dengan SHA-256
   - Kelebihan edukatif: koordinat titik afine (x, y) pada F_p dapat diinspeksi langsung.

2. CURVE25519 (RFC 7748 + RFC 8032):
   - Pertukaran kunci: X25519 (kurva Montgomery: v^2 = u^3 + 486662*u^2 + u mod 2^255 - 19)
   - Tanda tangan digital: Ed25519 (Twisted Edwards: -x^2 + y^2 = 1 - (121665/121666)x^2 y^2)
   - Kelebihan praktis: deterministik, sangat cepat, tahan side-channel timing secara alami.
"""

from __future__ import annotations

from enum import Enum
from typing import Any


class CurveSuite(str, Enum):
    """Suite kriptografi ECC yang didukung oleh CurveSeal."""

    P256 = "P-256"
    CURVE25519 = "CURVE25519"


CURVE_SPECIFICATIONS: dict[CurveSuite, dict[str, Any]] = {
    CurveSuite.P256: {
        "suite": CurveSuite.P256.value,
        "display_name": "NIST P-256 (secp256r1)",
        "standard": "FIPS 186-5 / SEC 2 / RFC 5480",
        "curve_form": "Short Weierstrass: y² ≡ x³ + ax + b (mod p)",
        "key_exchange": "Ephemeral-Static ECDH (secp256r1)",
        "signature": "ECDSA-SHA256 (secp256r1)",
        "kdf": "HKDF-SHA256 (RFC 5869)",
        "aead": "AES-256-GCM (NIST SP 800-38D)",
        "field_bits": 256,
        "security_bits": 128,
        "equivalent_rsa_bits": 3072,
        "parameters": {
            "p": "0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
            "a": "0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc",
            "b": "0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
            "Gx": "0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            "Gy": "0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
            "n": "0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
            "h": "1",
        },
        "notes": (
            "Kurva standar industri (TLS 1.3, WebAuthn, X.509). Menggunakan "
            "koordinat afine (x, y) pada medan prima F_p 256-bit dengan kofaktor h = 1."
        ),
    },
    CurveSuite.CURVE25519: {
        "suite": CurveSuite.CURVE25519.value,
        "display_name": "Curve25519 (X25519 + Ed25519)",
        "standard": "RFC 7748 (X25519) & RFC 8032 (Ed25519)",
        "curve_form": "Montgomery (v² = u³ + 486662u² + u) / Twisted Edwards",
        "key_exchange": "Ephemeral-Static X25519",
        "signature": "Ed25519 (EdDSA deterministik, SHA-512 internal)",
        "kdf": "HKDF-SHA256 (RFC 5869)",
        "aead": "AES-256-GCM (NIST SP 800-38D)",
        "field_bits": 255,
        "security_bits": 128,
        "equivalent_rsa_bits": 3072,
        "parameters": {
            "p": "2^255 - 19 (0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed)",
            "A": "486662 (Montgomery coefficient)",
            "Base_u": "9 (X25519 generator u-coordinate)",
            "order_L": "2^252 + 27742317777372353535851937790883648493",
            "h": "8 (clamped scalar)",
        },
        "notes": (
            "Dirancang oleh Daniel J. Bernstein untuk kinerja tinggi, nonce "
            "tanda tangan deterministik (menghindari bug nonce reuse pada ECDSA), "
            "dan ketahanan terhadap timing side-channel."
        ),
    },
}


ECC_VS_RSA_COMPARISON: list[dict[str, Any]] = [
    {
        "security_bits": 80,
        "symmetric_equiv": "2TDEA (legacy)",
        "ecc_key_bits": 160,
        "rsa_key_bits": 1024,
        "key_ratio": "1 : 6.4",
        "status": "Usang (tidak disarankan)",
    },
    {
        "security_bits": 112,
        "symmetric_equiv": "3TDEA",
        "ecc_key_bits": 224,
        "rsa_key_bits": 2048,
        "key_ratio": "1 : 9.1",
        "status": "Transisi",
    },
    {
        "security_bits": 128,
        "symmetric_equiv": "AES-128",
        "ecc_key_bits": 256,
        "rsa_key_bits": 3072,
        "key_ratio": "1 : 12.0",
        "status": "Standar Rekomendasi (P-256 / Curve25519)",
    },
    {
        "security_bits": 192,
        "symmetric_equiv": "AES-192",
        "ecc_key_bits": 384,
        "rsa_key_bits": 7680,
        "key_ratio": "1 : 20.0",
        "status": "Keamanan Tinggi (P-384)",
    },
    {
        "security_bits": 256,
        "symmetric_equiv": "AES-256",
        "ecc_key_bits": 521,
        "rsa_key_bits": 15360,
        "key_ratio": "1 : 29.5",
        "status": "Keamanan Maksimal (P-521)",
    },
]


def get_suite_spec(suite: CurveSuite) -> dict[str, Any]:
    """Mengembalikan spesifikasi teknis suite kurva yang dipilih."""
    return CURVE_SPECIFICATIONS[suite]
