"""
Unit tests untuk modul inti ECC:
- Pembangkitan kunci P-256 (secp256r1) & Curve25519 (X25519 + Ed25519)
- Siklus penuh Seal (ECDH + HKDF + AES-256-GCM + ECDSA/Ed25519) & Open untuk teks & file biner
- Verifikasi kesamaan Shared Secret antara pengirim dan penerima
- Matematika kurva eliptik atas medan prima F_p (penjumlahan, penggandaan, Double-and-Add, Toy ECDH)
"""

from __future__ import annotations

import base64
import pytest

from backend.crypto.ecc_math import (
    POINT_AT_INFINITY,
    CurvePoint,
    EllipticCurveFp,
    run_toy_ecdh_demo,
)
from backend.crypto.engine import open_envelope, seal_payload
from backend.crypto.key_store import EphemeralKeyStore
from backend.crypto.suites import CurveSuite


@pytest.mark.parametrize("suite", [CurveSuite.P256, CurveSuite.CURVE25519])
def test_hybrid_text_roundtrip(suite: CurveSuite) -> None:
    store = EphemeralKeyStore()
    alice = store.get(suite, "alice")
    bob = store.get(suite, "bob")

    plaintext = "Pesan rahasia uji kriptografi ECC — 5027241031 / 5027241069 / 5027241076"
    sealed = seal_payload(
        suite=suite,
        sender=alice,
        recipient=bob,
        payload_bytes=plaintext.encode("utf-8"),
        payload_type="text",
        filename="uji.txt",
    )

    opened = open_envelope(
        envelope=sealed["envelope"],
        sender_verify_identity=alice,
        recipient_decrypt_identity=bob,
    )

    assert opened["verified"] is True
    assert opened["stages"]["signature_verified"] is True
    assert opened["stages"]["ecdh_completed"] is True
    assert opened["stages"]["gcm_authenticated"] is True
    assert opened["plaintext_text"] == plaintext
    assert (
        opened["inspection"]["shared_secret_sha256"]
        == sealed["inspection"]["shared_secret_sha256"]
    )
    assert (
        opened["inspection"]["derived_aes_key_sha256"]
        == sealed["inspection"]["derived_aes_key_sha256"]
    )


@pytest.mark.parametrize("suite", [CurveSuite.P256, CurveSuite.CURVE25519])
def test_hybrid_binary_file_roundtrip(suite: CurveSuite) -> None:
    store = EphemeralKeyStore()
    alice = store.get(suite, "alice")
    bob = store.get(suite, "bob")

    binary_payload = bytes(range(256)) * 16  # 4096 bytes binary data
    sealed = seal_payload(
        suite=suite,
        sender=alice,
        recipient=bob,
        payload_bytes=binary_payload,
        payload_type="file",
        filename="sample.bin",
        mime_type="application/octet-stream",
    )

    opened = open_envelope(
        envelope=sealed["envelope"],
        sender_verify_identity=alice,
        recipient_decrypt_identity=bob,
    )

    assert opened["verified"] is True
    assert opened["payload_type"] == "file"
    assert opened["filename"] == "sample.bin"
    assert base64.b64decode(opened["plaintext_b64"]) == binary_payload


def test_key_masking_default_vs_reveal() -> None:
    store = EphemeralKeyStore()
    alice = store.get(CurveSuite.P256, "alice")

    masked = alice.serialize_public_info(reveal_private=False)
    revealed = alice.serialize_public_info(reveal_private=True)

    assert "MASKED" in masked["key_exchange"]["private_scalar_preview"]
    assert masked["key_exchange"]["private_revealed"] is False
    assert "MASKED" not in revealed["key_exchange"]["private_scalar_preview"]
    assert len(revealed["key_exchange"]["private_scalar_preview"]) == 66  # 0x + 64 hex
    assert revealed["key_exchange"]["private_revealed"] is True


def test_elliptic_curve_fp_group_laws() -> None:
    # Kurva non-singular E(F_97): y^2 = x^3 + 2x + 3 mod 97
    curve = EllipticCurveFp(p=97, a=2, b=3)
    g = CurvePoint(3, 6)
    assert curve.is_on_curve(g)

    # Identitas aditif P + O = P dan invers P + (-P) = O
    p_plus_o, _ = curve.add(g, POINT_AT_INFINITY)
    assert p_plus_o == g
    p_plus_neg, _ = curve.add(g, curve.negate(g))
    assert p_plus_neg.is_infinity

    # Komutatifitas perkalian skalar: a*(b*G) == b*(a*G)
    a_g, _ = curve.scalar_multiply(3, g)
    b_g, _ = curve.scalar_multiply(4, g)
    ab_g, _ = curve.scalar_multiply(3, b_g)
    ba_g, _ = curve.scalar_multiply(4, a_g)
    assert ab_g == ba_g

    # Kurva singular harus ditolak
    with pytest.raises(ValueError):
        EllipticCurveFp(p=97, a=0, b=0)


def test_toy_ecdh_demo_commutativity() -> None:
    # Cari titik generator dengan orde cukup besar atau uji default
    curve = EllipticCurveFp(p=97, a=2, b=3)
    points = curve.enumerate_points()
    best_g = max(
        (CurvePoint(pt["x"], pt["y"]) for pt in points),
        key=lambda pt: curve.point_order(pt),
    )
    order = curve.point_order(best_g)
    assert order >= 50

    res = run_toy_ecdh_demo(
        p=97,
        a=2,
        b=3,
        gx=best_g.x,
        gy=best_g.y,
        alice_private=17,
        bob_private=29,
    )
    assert res["shared_secret"]["matches"] is True
    assert len(res["alice"]["scalar_mul_steps"]) == len(bin(17)[2:])
