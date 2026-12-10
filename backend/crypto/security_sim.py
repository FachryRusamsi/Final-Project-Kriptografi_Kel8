"""
Modul Simulasi Keamanan & Deteksi Manipulasi (Tamper Detection Suite).

Menguji ketahanan skema CurveSeal (ECDH + HKDF + AES-256-GCM + ECDSA/Ed25519)
terhadap skenario serangan umum:
1. Baseline valid (kontrol positif)
2. Manipulasi 1-bit pada ciphertext (Ciphertext Bit-Flip Attack)
3. Manipulasi 1-byte pada AES-GCM Authentication Tag
4. Manipulasi metadata header / AAD tanpa penandatanganan ulang
5. Pemalsuan / korup tanda tangan digital (Forged Signature)
6. Verifikasi menggunakan kunci publik pengirim yang salah (Impersonation / MITM)
7. Dekripsi menggunakan kunci privat penerima yang salah (Wrong Recipient Key)
"""

from __future__ import annotations

import base64
import copy
import csv
import io
from datetime import datetime, timezone
from typing import Any

from backend.crypto.engine import open_envelope, seal_payload
from backend.crypto.key_store import EphemeralKeyStore
from backend.crypto.suites import CurveSuite


def _flip_b64_bit(b64_value: str, byte_index: int = 0, bit_mask: int = 0x01) -> str:
    """Membalik bit tertentu pada data Base64 untuk simulasi tampering."""
    raw = bytearray(base64.b64decode(b64_value))
    if not raw:
        raw.append(bit_mask)
    else:
        idx = byte_index % len(raw)
        raw[idx] ^= bit_mask
    return base64.b64encode(bytes(raw)).decode("ascii")


def run_security_test_suite(
    *,
    key_store: EphemeralKeyStore,
    suite: CurveSuite,
    sample_message: str = (
        "Dokumen rahasia kontrak penelitian Kriptografi ECC - Nominal Rp 125.000.000"
    ),
) -> dict[str, Any]:
    """Menjalankan 7 skenario pengujian keamanan otomatis dan merangkum hasilnya."""
    alice = key_store.get(suite, "alice")
    bob = key_store.get(suite, "bob")
    eve = key_store.get(suite, "eve")

    sealed = seal_payload(
        suite=suite,
        sender=alice,
        recipient=bob,
        payload_bytes=sample_message.encode("utf-8"),
        payload_type="text",
        filename="kontrak_rahasia.txt",
        mime_type="text/plain; charset=utf-8",
    )
    base_envelope = sealed["envelope"]

    cases: list[dict[str, Any]] = []

    def _record_case(
        case_id: str,
        name: str,
        attack_vector: str,
        expected_verified: bool,
        env: dict[str, Any],
        verify_ident,
        decrypt_ident,
        check_defense_in_depth: bool = True,
    ) -> None:
        result = open_envelope(
            envelope=env,
            sender_verify_identity=verify_ident,
            recipient_decrypt_identity=decrypt_ident,
            continue_on_signature_failure=check_defense_in_depth,
        )
        passed = result["verified"] == expected_verified
        if expected_verified:
            passed = passed and (result["plaintext_text"] == sample_message)

        stages = result["stages"]
        detected_layers: list[str] = []
        if not stages["signature_verified"]:
            detected_layers.append("SIGNATURE")
        if stages["ecdh_completed"] and not stages["gcm_authenticated"]:
            detected_layers.append("AES_GCM_TAG")
        if not stages["ecdh_completed"] and check_defense_in_depth:
            detected_layers.append("ECDH")

        cases.append(
            {
                "case_id": case_id,
                "name": name,
                "attack_vector": attack_vector,
                "expected_verified": expected_verified,
                "actual_verified": result["verified"],
                "signature_verified": stages["signature_verified"],
                "gcm_authenticated": stages["gcm_authenticated"],
                "primary_detection_layer": stages["failure_layer"] or "NONE (VALID)",
                "all_triggered_layers": detected_layers,
                "latency_ms": result["timings_ms"]["total"],
                "test_passed": passed,
                "summary": (
                    "Envelope autentik berhasil diverifikasi dan didekripsi utuh."
                    if expected_verified and passed
                    else (
                        f"Serangan terdeteksi secara otomatis pada lapisan "
                        f"{', '.join(detected_layers) or stages['failure_layer']}."
                        if passed
                        else "PERINGATAN: Hasil uji tidak sesuai ekspektasi!"
                    )
                ),
            }
        )

    # 1. Baseline Valid
    _record_case(
        case_id="SEC-01",
        name="Kontrol Positif (Envelope Valid)",
        attack_vector="Tidak ada modifikasi; kunci pengirim (Alice) dan penerima (Bob) sesuai.",
        expected_verified=True,
        env=copy.deepcopy(base_envelope),
        verify_ident=alice,
        decrypt_ident=bob,
        check_defense_in_depth=False,
    )

    # 2. Ciphertext 1-bit flip
    env_ct = copy.deepcopy(base_envelope)
    env_ct["crypto"]["ciphertext_b64"] = _flip_b64_bit(
        env_ct["crypto"]["ciphertext_b64"], byte_index=0, bit_mask=0x01
    )
    _record_case(
        case_id="SEC-02",
        name="Tamper Ciphertext (1-Bit Flip)",
        attack_vector="Membalik 1 bit pada byte pertama ciphertext saat transit.",
        expected_verified=False,
        env=env_ct,
        verify_ident=alice,
        decrypt_ident=bob,
    )

    # 3. Auth Tag corruption
    env_tag = copy.deepcopy(base_envelope)
    env_tag["crypto"]["auth_tag_b64"] = _flip_b64_bit(
        env_tag["crypto"]["auth_tag_b64"], byte_index=3, bit_mask=0x80
    )
    _record_case(
        case_id="SEC-03",
        name="Tamper AES-GCM Auth Tag",
        attack_vector="Mengubah 1 bit pada tag autentikasi 128-bit AES-GCM.",
        expected_verified=False,
        env=env_tag,
        verify_ident=alice,
        decrypt_ident=bob,
    )

    # 4. AAD / Header Metadata Tampering
    env_aad = copy.deepcopy(base_envelope)
    env_aad["header"]["filename"] = "kontrak_dipalsukan.txt"
    _record_case(
        case_id="SEC-04",
        name="Manipulasi Metadata / AAD Header",
        attack_vector="Mengubah nama file pada header envelope tanpa mengubah ciphertext.",
        expected_verified=False,
        env=env_aad,
        verify_ident=alice,
        decrypt_ident=bob,
    )

    # 5. Forged / Corrupted Digital Signature
    env_sig = copy.deepcopy(base_envelope)
    env_sig["signature"]["value_b64"] = _flip_b64_bit(
        env_sig["signature"]["value_b64"], byte_index=10, bit_mask=0x04
    )
    _record_case(
        case_id="SEC-05",
        name="Signature Palsu / Korup",
        attack_vector="Memodifikasi 1 bit pada nilai tanda tangan digital ECDSA/Ed25519.",
        expected_verified=False,
        env=env_sig,
        verify_ident=alice,
        decrypt_ident=bob,
    )

    # 6. Wrong Sender Verification Key (Impersonation)
    _record_case(
        case_id="SEC-06",
        name="Kunci Publik Pengirim Salah (Impersonation)",
        attack_vector="Memverifikasi envelope Alice menggunakan kunci publik Eve.",
        expected_verified=False,
        env=copy.deepcopy(base_envelope),
        verify_ident=eve,
        decrypt_ident=bob,
    )

    # 7. Wrong Recipient Private Key
    _record_case(
        case_id="SEC-07",
        name="Kunci Privat Penerima Salah (Unauthorized Decrypt)",
        attack_vector="Eve mencoba mendekripsi envelope Bob menggunakan kunci privat Eve.",
        expected_verified=False,
        env=copy.deepcopy(base_envelope),
        verify_ident=alice,
        decrypt_ident=eve,
    )

    passed_count = sum(1 for c in cases if c["test_passed"])
    return {
        "report_type": "security_simulation",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "suite": suite.value,
        "total_cases": len(cases),
        "passed_cases": passed_count,
        "all_passed": passed_count == len(cases),
        "cases": cases,
    }


def security_report_to_csv(report: dict[str, Any]) -> str:
    """Mengonversi ringkasan hasil simulasi keamanan ke format CSV."""
    output = io.StringIO()
    fieldnames = [
        "case_id",
        "suite",
        "name",
        "expected_verified",
        "actual_verified",
        "signature_verified",
        "gcm_authenticated",
        "primary_detection_layer",
        "all_triggered_layers",
        "latency_ms",
        "test_passed",
        "summary",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    for case in report["cases"]:
        writer.writerow(
            {
                "case_id": case["case_id"],
                "suite": report["suite"],
                "name": case["name"],
                "expected_verified": case["expected_verified"],
                "actual_verified": case["actual_verified"],
                "signature_verified": case["signature_verified"],
                "gcm_authenticated": case["gcm_authenticated"],
                "primary_detection_layer": case["primary_detection_layer"],
                "all_triggered_layers": ";".join(case["all_triggered_layers"]),
                "latency_ms": case["latency_ms"],
                "test_passed": case["test_passed"],
                "summary": case["summary"],
            }
        )
    return output.getvalue()
