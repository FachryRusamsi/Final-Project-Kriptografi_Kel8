"""
Security Tests untuk CurveSeal:
- Tamper detection (bit-flip ciphertext, auth tag, AAD metadata, signature)
- Impersonation (kunci publik verifikasi salah) & Unauthorized decrypt (kunci privat salah)
- Forward secrecy & freshness: ephemeral key, salt, dan nonce unik pada setiap enkripsi
- Suite simulasi keamanan otomatis (7/7 PASS) pada P-256 dan Curve25519
"""

from __future__ import annotations

import base64
import copy
import pytest

from backend.crypto.engine import open_envelope, seal_payload
from backend.crypto.key_store import EphemeralKeyStore
from backend.crypto.security_sim import run_security_test_suite, security_report_to_csv
from backend.crypto.suites import CurveSuite


def _flip_b64(val: str, idx: int = 0, mask: int = 0x01) -> str:
    raw = bytearray(base64.b64decode(val))
    raw[idx % len(raw)] ^= mask
    return base64.b64encode(bytes(raw)).decode("ascii")


@pytest.mark.parametrize("suite", [CurveSuite.P256, CurveSuite.CURVE25519])
def test_automated_security_suite_all_pass(suite: CurveSuite) -> None:
    store = EphemeralKeyStore()
    report = run_security_test_suite(key_store=store, suite=suite)

    assert report["total_cases"] == 7
    assert report["passed_cases"] == 7
    assert report["all_passed"] is True

    csv_output = security_report_to_csv(report)
    assert "SEC-01" in csv_output
    assert "SEC-07" in csv_output


@pytest.mark.parametrize("suite", [CurveSuite.P256, CurveSuite.CURVE25519])
def test_ciphertext_tamper_rejected_fail_fast_and_gcm(suite: CurveSuite) -> None:
    store = EphemeralKeyStore()
    alice = store.get(suite, "alice")
    bob = store.get(suite, "bob")

    sealed = seal_payload(
        suite=suite,
        sender=alice,
        recipient=bob,
        payload_bytes=b"Transfer Rp 10.000.000 ke rekening sah",
    )
    tampered = copy.deepcopy(sealed["envelope"])
    tampered["crypto"]["ciphertext_b64"] = _flip_b64(
        tampered["crypto"]["ciphertext_b64"], idx=0, mask=0x01
    )

    # Mode standar (fail-fast): ditolak sebelum dekripsi
    res_strict = open_envelope(
        envelope=tampered,
        sender_verify_identity=alice,
        recipient_decrypt_identity=bob,
        continue_on_signature_failure=False,
    )
    assert res_strict["verified"] is False
    assert res_strict["stages"]["signature_verified"] is False
    assert res_strict["stages"]["ecdh_completed"] is False
    assert res_strict["stages"]["failure_layer"] == "SIGNATURE"
    assert res_strict["plaintext_text"] is None

    # Mode defense-in-depth: AES-GCM juga menolak secara independen
    res_depth = open_envelope(
        envelope=tampered,
        sender_verify_identity=alice,
        recipient_decrypt_identity=bob,
        continue_on_signature_failure=True,
    )
    assert res_depth["verified"] is False
    assert res_depth["stages"]["signature_verified"] is False
    assert res_depth["stages"]["gcm_authenticated"] is False


@pytest.mark.parametrize("suite", [CurveSuite.P256, CurveSuite.CURVE25519])
def test_wrong_keys_rejected(suite: CurveSuite) -> None:
    store = EphemeralKeyStore()
    alice = store.get(suite, "alice")
    bob = store.get(suite, "bob")
    eve = store.get(suite, "eve")

    sealed = seal_payload(
        suite=suite,
        sender=alice,
        recipient=bob,
        payload_bytes=b"Rahasia hanya untuk Bob",
    )

    # Verifikasi menggunakan kunci publik Eve -> gagal di SIGNATURE
    wrong_verifier = open_envelope(
        envelope=sealed["envelope"],
        sender_verify_identity=eve,
        recipient_decrypt_identity=bob,
    )
    assert wrong_verifier["verified"] is False
    assert wrong_verifier["stages"]["failure_layer"] == "SIGNATURE"

    # Dekripsi menggunakan kunci privat Eve -> gagal di AES_GCM_TAG (shared secret salah)
    wrong_recipient = open_envelope(
        envelope=sealed["envelope"],
        sender_verify_identity=alice,
        recipient_decrypt_identity=eve,
    )
    assert wrong_recipient["verified"] is False
    assert wrong_recipient["stages"]["signature_verified"] is True
    assert wrong_recipient["stages"]["gcm_authenticated"] is False
    assert wrong_recipient["stages"]["failure_layer"] == "AES_GCM_TAG"


@pytest.mark.parametrize("suite", [CurveSuite.P256, CurveSuite.CURVE25519])
def test_ephemeral_key_salt_and_nonce_uniqueness(suite: CurveSuite) -> None:
    """Memastikan pesan identik menghasilkan ephemeral key, salt, nonce, dan ciphertext berbeda."""
    store = EphemeralKeyStore()
    alice = store.get(suite, "alice")
    bob = store.get(suite, "bob")

    msg = b"Pesan identik yang dikirim dua kali"
    s1 = seal_payload(suite=suite, sender=alice, recipient=bob, payload_bytes=msg)
    s2 = seal_payload(suite=suite, sender=alice, recipient=bob, payload_bytes=msg)

    c1 = s1["envelope"]["crypto"]
    c2 = s2["envelope"]["crypto"]

    assert c1["ephemeral_public_key_b64"] != c2["ephemeral_public_key_b64"]
    assert c1["hkdf_salt_b64"] != c2["hkdf_salt_b64"]
    assert c1["aes_nonce_b64"] != c2["aes_nonce_b64"]
    assert c1["ciphertext_b64"] != c2["ciphertext_b64"]
