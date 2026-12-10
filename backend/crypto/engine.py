"""
Engine Kriptografi Hibrida CurveSeal:
  Ephemeral-Static ECDH + HKDF-SHA256 + AES-256-GCM + ECDSA/Ed25519 (Encrypt-then-Sign)

Alur Pengiriman (Seal / Encrypt + Sign):
1. Ephemeral ECDH:
   - Pengirim membangkitkan pasangan kunci ephemeral baru (d_e, Q_e) per pesan.
     Hal ini menjamin Forward Secrecy (kompromi kunci jangka panjang tidak membuka
     kunci ephemeral yang sudah dibuang) serta menghasilkan shared secret unik per pesan.
   - Menghitung shared secret S = ECDH(d_e, Q_kex_penerima).
2. Key Derivation (HKDF-SHA256, RFC 5869):
   - Membangkitkan salt acak 16-byte (os.urandom(16)).
   - Menderivasi kunci simetris K_AES (32-byte / 256-bit) dengan context info yang
     mengikat versi protokol, curve suite, serta fingerprint pengirim & penerima.
3. Authenticated Encryption (AES-256-GCM):
   - Membangkitkan nonce acak 12-byte (96-bit CSPRNG, tidak pernah digunakan ulang).
   - Menyusun Associated Authenticated Data (AAD) kanonik dari metadata envelope.
   - Mengenkripsi payload (teks atau file biner) menghasilkan ciphertext + auth_tag (16-byte).
4. Digital Signature (Encrypt-then-Sign):
   - Menyusun transcript kanonik yang mencakup metadata, ephemeral public key,
     salt, nonce, ciphertext, dan auth_tag (termasuk fingerprint penerima untuk
     mencegah serangan Unknown Key-Share / surreptitious forwarding).
   - Menandatangani transcript menggunakan kunci privat signing pengirim:
       * P-256      -> ECDSA dengan SHA-256 (DER encoded)
       * CURVE25519 -> Ed25519 (64-byte deterministik)

Alur Penerimaan (Open / Verify + Decrypt):
1. Memverifikasi tanda tangan digital terhadap kunci publik signing pengirim SEBELUM dekripsi.
2. Menghitung ulang shared secret S' = ECDH(d_kex_penerima, Q_e).
3. Menderivasi K'_AES via HKDF-SHA256 menggunakan salt & context info envelope.
4. Mendekripsi & memverifikasi integritas tag + AAD pada AES-256-GCM.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from backend.crypto.key_store import IdentityRecord
from backend.crypto.suites import CurveSuite

PROTOCOL_VERSION = "CurveSeal-v1"
GCM_TAG_LENGTH = 16
NONCE_LENGTH = 12
SALT_LENGTH = 16


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    """Serialisasi JSON deterministik (tanpa spasi berlebih, key terurut) untuk AAD & Signing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def _derive_session_key(
    shared_secret: bytes,
    salt: bytes,
    suite: CurveSuite,
    sender_sig_fp: str,
    recipient_kex_fp: str,
) -> bytes:
    """Menderivasi kunci sesi AES-256 (32 byte) menggunakan HKDF-SHA256."""
    info = (
        f"{PROTOCOL_VERSION}|{suite.value}|sender:{sender_sig_fp}|recipient:{recipient_kex_fp}"
    ).encode("utf-8")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=info,
    )
    return hkdf.derive(shared_secret)


def _build_aad(header: dict[str, Any], ephemeral_public_b64: str) -> bytes:
    """Membangun Associated Authenticated Data (AAD) untuk AES-256-GCM."""
    return _canonical_json_bytes(
        {
            "protocol": header["protocol"],
            "suite": header["suite"],
            "sender_id": header["sender_id"],
            "recipient_id": header["recipient_id"],
            "sender_sig_fingerprint": header["sender_sig_fingerprint"],
            "recipient_kex_fingerprint": header["recipient_kex_fingerprint"],
            "payload_type": header["payload_type"],
            "filename": header["filename"],
            "mime_type": header["mime_type"],
            "timestamp": header["timestamp"],
            "ephemeral_public_key_b64": ephemeral_public_b64,
        }
    )


def _build_signing_transcript(envelope: dict[str, Any]) -> bytes:
    """
    Membangun transcript kanonik yang ditandatangani oleh pengirim (Encrypt-then-Sign).
    Mencakup header metadata, kunci publik ephemeral, salt, nonce, ciphertext, dan auth_tag.
    """
    return _canonical_json_bytes(
        {
            "domain": f"{PROTOCOL_VERSION}-SIGN",
            "header": envelope["header"],
            "crypto": {
                "ephemeral_public_key_b64": envelope["crypto"][
                    "ephemeral_public_key_b64"
                ],
                "hkdf_salt_b64": envelope["crypto"]["hkdf_salt_b64"],
                "aes_nonce_b64": envelope["crypto"]["aes_nonce_b64"],
                "ciphertext_b64": envelope["crypto"]["ciphertext_b64"],
                "auth_tag_b64": envelope["crypto"]["auth_tag_b64"],
            },
        }
    )


def _serialize_ephemeral_public(
    suite: CurveSuite,
    ephemeral_priv: ec.EllipticCurvePrivateKey | x25519.X25519PrivateKey,
) -> tuple[bytes, dict[str, Any]]:
    """Mengekspor kunci publik ephemeral beserta detail koordinat untuk inspeksi."""
    if suite == CurveSuite.P256:
        assert isinstance(ephemeral_priv, ec.EllipticCurvePrivateKey)
        pub = ephemeral_priv.public_key()
        raw = pub.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )
        nums = pub.public_numbers()
        inspect = {
            "format": "X9.62 Uncompressed Point (65 bytes)",
            "x": f"0x{nums.x:064x}",
            "y": f"0x{nums.y:064x}",
        }
        return raw, inspect

    assert isinstance(ephemeral_priv, x25519.X25519PrivateKey)
    pub = ephemeral_priv.public_key()
    raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    inspect = {
        "format": "X25519 Raw u-coordinate (32 bytes)",
        "raw_hex": raw.hex(),
    }
    return raw, inspect


def _deserialize_ephemeral_public(
    suite: CurveSuite, raw_bytes: bytes
) -> ec.EllipticCurvePublicKey | x25519.X25519PublicKey:
    """Memuat ulang kunci publik ephemeral dari representasi byte."""
    if suite == CurveSuite.P256:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw_bytes)
    return x25519.X25519PublicKey.from_public_bytes(raw_bytes)


def _ecdh_exchange(
    suite: CurveSuite,
    private_key: ec.EllipticCurvePrivateKey | x25519.X25519PrivateKey,
    peer_public_key: ec.EllipticCurvePublicKey | x25519.X25519PublicKey,
) -> bytes:
    """Menjalankan pertukaran kunci ECDH / X25519."""
    if suite == CurveSuite.P256:
        assert isinstance(private_key, ec.EllipticCurvePrivateKey)
        assert isinstance(peer_public_key, ec.EllipticCurvePublicKey)
        return private_key.exchange(ec.ECDH(), peer_public_key)

    assert isinstance(private_key, x25519.X25519PrivateKey)
    assert isinstance(peer_public_key, x25519.X25519PublicKey)
    return private_key.exchange(peer_public_key)


def _sign_transcript(
    suite: CurveSuite,
    signing_key: ec.EllipticCurvePrivateKey | ed25519.Ed25519PrivateKey,
    transcript: bytes,
) -> bytes:
    """Menandatangani transcript menggunakan ECDSA-SHA256 (P-256) atau Ed25519."""
    if suite == CurveSuite.P256:
        assert isinstance(signing_key, ec.EllipticCurvePrivateKey)
        return signing_key.sign(transcript, ec.ECDSA(hashes.SHA256()))

    assert isinstance(signing_key, ed25519.Ed25519PrivateKey)
    return signing_key.sign(transcript)


def _verify_transcript(
    suite: CurveSuite,
    verify_key: ec.EllipticCurvePublicKey | ed25519.Ed25519PublicKey,
    signature: bytes,
    transcript: bytes,
) -> None:
    """Memverifikasi tanda tangan digital; melempar InvalidSignature jika tidak cocok."""
    if suite == CurveSuite.P256:
        assert isinstance(verify_key, ec.EllipticCurvePublicKey)
        verify_key.verify(signature, transcript, ec.ECDSA(hashes.SHA256()))
        return

    assert isinstance(verify_key, ed25519.Ed25519PublicKey)
    verify_key.verify(signature, transcript)


def _mask_secret(secret_bytes: bytes, reveal: bool) -> str:
    hex_str = secret_bytes.hex()
    if reveal:
        return f"0x{hex_str}"
    return f"0x{hex_str[:8]}...{hex_str[-6:]} ({len(secret_bytes)} bytes, MASKED)"


def seal_payload(
    *,
    suite: CurveSuite,
    sender: IdentityRecord,
    recipient: IdentityRecord,
    payload_bytes: bytes,
    payload_type: str = "text",
    filename: str | None = None,
    mime_type: str = "text/plain; charset=utf-8",
    reveal_ephemeral_secrets: bool = False,
) -> dict[str, Any]:
    """
    Mengenkripsi payload dengan Ephemeral ECDH + HKDF-SHA256 + AES-256-GCM
    serta menandatangani envelope menggunakan ECDSA / Ed25519.
    """
    if sender.suite != suite or recipient.suite != suite:
        raise ValueError("Suite identitas pengirim dan penerima harus cocok dengan suite operasi.")

    t_total_start = time.perf_counter_ns()

    # 1. Generate ephemeral keypair untuk Forward Secrecy
    t0 = time.perf_counter_ns()
    if suite == CurveSuite.P256:
        ephemeral_priv: ec.EllipticCurvePrivateKey | x25519.X25519PrivateKey = (
            ec.generate_private_key(ec.SECP256R1())
        )
    else:
        ephemeral_priv = x25519.X25519PrivateKey.generate()
    ephemeral_pub_raw, ephemeral_inspect = _serialize_ephemeral_public(
        suite, ephemeral_priv
    )
    ephemeral_pub_b64 = base64.b64encode(ephemeral_pub_raw).decode("ascii")
    t_ephemeral_ms = (time.perf_counter_ns() - t0) / 1_000_000

    # 2. Compute ECDH Shared Secret S = d_e * Q_recipient
    t1 = time.perf_counter_ns()
    shared_secret = _ecdh_exchange(suite, ephemeral_priv, recipient.kex_public_key)
    t_ecdh_ms = (time.perf_counter_ns() - t1) / 1_000_000

    # 3. HKDF-SHA256 Key Derivation
    t2 = time.perf_counter_ns()
    salt = os.urandom(SALT_LENGTH)
    aes_key = _derive_session_key(
        shared_secret=shared_secret,
        salt=salt,
        suite=suite,
        sender_sig_fp=sender.sig_fingerprint(),
        recipient_kex_fp=recipient.kex_fingerprint(),
    )
    t_hkdf_ms = (time.perf_counter_ns() - t2) / 1_000_000

    # 4. AES-256-GCM Authenticated Encryption
    t3 = time.perf_counter_ns()
    nonce = os.urandom(NONCE_LENGTH)
    header = {
        "protocol": PROTOCOL_VERSION,
        "suite": suite.value,
        "sender_id": sender.identity_id,
        "recipient_id": recipient.identity_id,
        "sender_sig_fingerprint": sender.sig_fingerprint(),
        "recipient_kex_fingerprint": recipient.kex_fingerprint(),
        "payload_type": payload_type,
        "filename": filename or ("message.txt" if payload_type == "text" else "document.bin"),
        "mime_type": mime_type,
        "payload_size_bytes": len(payload_bytes),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    aad = _build_aad(header, ephemeral_pub_b64)
    aesgcm = AESGCM(aes_key)
    ct_with_tag = aesgcm.encrypt(nonce, payload_bytes, aad)
    ciphertext = ct_with_tag[:-GCM_TAG_LENGTH]
    auth_tag = ct_with_tag[-GCM_TAG_LENGTH:]
    t_encrypt_ms = (time.perf_counter_ns() - t3) / 1_000_000

    envelope: dict[str, Any] = {
        "header": header,
        "crypto": {
            "ephemeral_public_key_b64": ephemeral_pub_b64,
            "hkdf_salt_b64": base64.b64encode(salt).decode("ascii"),
            "aes_nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
            "auth_tag_b64": base64.b64encode(auth_tag).decode("ascii"),
        },
        "signature": {
            "algorithm": "ECDSA-SHA256" if suite == CurveSuite.P256 else "Ed25519",
            "signer_id": sender.identity_id,
            "signer_fingerprint": sender.sig_fingerprint(),
            "value_b64": "",
        },
    }

    # 5. Digital Signature over canonical transcript (Encrypt-then-Sign)
    t4 = time.perf_counter_ns()
    transcript = _build_signing_transcript(envelope)
    transcript_sha256 = hashlib.sha256(transcript).hexdigest()
    signature_bytes = _sign_transcript(suite, sender.sig_private_key, transcript)
    envelope["signature"]["value_b64"] = base64.b64encode(signature_bytes).decode(
        "ascii"
    )
    t_sign_ms = (time.perf_counter_ns() - t4) / 1_000_000
    t_total_ms = (time.perf_counter_ns() - t_total_start) / 1_000_000

    return {
        "envelope": envelope,
        "inspection": {
            "ephemeral_public_key": ephemeral_inspect,
            "shared_secret_sha256": hashlib.sha256(shared_secret).hexdigest(),
            "shared_secret_preview": _mask_secret(
                shared_secret, reveal_ephemeral_secrets
            ),
            "derived_aes_key_sha256": hashlib.sha256(aes_key).hexdigest(),
            "derived_aes_key_preview": _mask_secret(aes_key, reveal_ephemeral_secrets),
            "salt_hex": salt.hex(),
            "nonce_hex": nonce.hex(),
            "ciphertext_hex_preview": (
                ciphertext.hex()[:96] + ("..." if len(ciphertext) > 48 else "")
            ),
            "ciphertext_bytes": len(ciphertext),
            "auth_tag_hex": auth_tag.hex(),
            "transcript_sha256": transcript_sha256,
            "signature_hex": signature_bytes.hex(),
            "signature_bytes": len(signature_bytes),
            "aad_sha256": hashlib.sha256(aad).hexdigest(),
        },
        "timings_ms": {
            "ephemeral_keygen": round(t_ephemeral_ms, 4),
            "ecdh_exchange": round(t_ecdh_ms, 4),
            "hkdf_derive": round(t_hkdf_ms, 4),
            "aes_gcm_encrypt": round(t_encrypt_ms, 4),
            "digital_sign": round(t_sign_ms, 4),
            "total": round(t_total_ms, 4),
        },
    }


def open_envelope(
    *,
    envelope: dict[str, Any],
    sender_verify_identity: IdentityRecord,
    recipient_decrypt_identity: IdentityRecord,
    reveal_ephemeral_secrets: bool = False,
    continue_on_signature_failure: bool = False,
) -> dict[str, Any]:
    """
    Memverifikasi tanda tangan digital dan mendekripsi envelope di sisi penerima.

    Secara default (continue_on_signature_failure=False), proses berhenti segera jika
    verifikasi tanda tangan gagal (Encrypt-then-Sign fail-fast).
    Mode continue_on_signature_failure=True hanya dipakai oleh Tamper Lab untuk
    membuktikan lapisan pertahanan ganda (Signature + AES-GCM Tag/AAD).
    """
    t_total_start = time.perf_counter_ns()
    header = envelope["header"]
    crypto = envelope["crypto"]
    sig_block = envelope["signature"]
    suite = CurveSuite(header["suite"])

    if sender_verify_identity.suite != suite or recipient_decrypt_identity.suite != suite:
        raise ValueError("Suite kunci verifikasi/dekripsi tidak sesuai dengan header envelope.")

    stages: dict[str, Any] = {
        "signature_verified": False,
        "ecdh_completed": False,
        "gcm_authenticated": False,
        "overall_verified": False,
        "failure_layer": None,
        "failure_reason": None,
    }
    timings: dict[str, float] = {}
    inspection: dict[str, Any] = {}

    # Stage 1: Verify Digital Signature
    t0 = time.perf_counter_ns()
    try:
        signature_bytes = base64.b64decode(sig_block["value_b64"], validate=True)
        transcript = _build_signing_transcript(envelope)
        inspection["transcript_sha256"] = hashlib.sha256(transcript).hexdigest()
        _verify_transcript(
            suite, sender_verify_identity.sig_public_key, signature_bytes, transcript
        )
        stages["signature_verified"] = True
    except (InvalidSignature, ValueError, KeyError) as exc:
        stages["signature_verified"] = False
        stages["failure_layer"] = "SIGNATURE"
        stages["failure_reason"] = (
            "Verifikasi tanda tangan digital gagal: tanda tangan palsu/rusak, "
            "isi envelope berubah setelah ditandatangani, atau kunci publik pengirim salah."
        )
        inspection["signature_error_type"] = type(exc).__name__
    timings["signature_verify"] = round((time.perf_counter_ns() - t0) / 1_000_000, 4)

    if not stages["signature_verified"] and not continue_on_signature_failure:
        timings["total"] = round((time.perf_counter_ns() - t_total_start) / 1_000_000, 4)
        return {
            "verified": False,
            "stages": stages,
            "plaintext_text": None,
            "plaintext_b64": None,
            "inspection": inspection,
            "timings_ms": timings,
        }

    # Stage 2: Recompute ECDH Shared Secret S' = d_recipient * Q_ephemeral
    t1 = time.perf_counter_ns()
    try:
        ephemeral_pub_raw = base64.b64decode(
            crypto["ephemeral_public_key_b64"], validate=True
        )
        ephemeral_pub = _deserialize_ephemeral_public(suite, ephemeral_pub_raw)
        shared_secret = _ecdh_exchange(
            suite, recipient_decrypt_identity.kex_private_key, ephemeral_pub
        )
        stages["ecdh_completed"] = True
        inspection["shared_secret_sha256"] = hashlib.sha256(shared_secret).hexdigest()
        inspection["shared_secret_preview"] = _mask_secret(
            shared_secret, reveal_ephemeral_secrets
        )
    except Exception as exc:
        stages["ecdh_completed"] = False
        if stages["failure_layer"] is None:
            stages["failure_layer"] = "ECDH"
            stages["failure_reason"] = f"Pertukaran kunci ECDH gagal: {exc}"
        timings["ecdh_exchange"] = round((time.perf_counter_ns() - t1) / 1_000_000, 4)
        timings["total"] = round((time.perf_counter_ns() - t_total_start) / 1_000_000, 4)
        return {
            "verified": False,
            "stages": stages,
            "plaintext_text": None,
            "plaintext_b64": None,
            "inspection": inspection,
            "timings_ms": timings,
        }
    timings["ecdh_exchange"] = round((time.perf_counter_ns() - t1) / 1_000_000, 4)

    # Stage 3: HKDF-SHA256 Key Derivation
    t2 = time.perf_counter_ns()
    try:
        salt = base64.b64decode(crypto["hkdf_salt_b64"], validate=True)
        aes_key = _derive_session_key(
            shared_secret=shared_secret,
            salt=salt,
            suite=suite,
            sender_sig_fp=sender_verify_identity.sig_fingerprint(),
            recipient_kex_fp=recipient_decrypt_identity.kex_fingerprint(),
        )
        inspection["derived_aes_key_sha256"] = hashlib.sha256(aes_key).hexdigest()
        inspection["derived_aes_key_preview"] = _mask_secret(
            aes_key, reveal_ephemeral_secrets
        )
    except Exception as exc:
        if stages["failure_layer"] is None:
            stages["failure_layer"] = "HKDF"
            stages["failure_reason"] = f"Derivasi kunci HKDF gagal: {exc}"
        timings["hkdf_derive"] = round((time.perf_counter_ns() - t2) / 1_000_000, 4)
        timings["total"] = round((time.perf_counter_ns() - t_total_start) / 1_000_000, 4)
        return {
            "verified": False,
            "stages": stages,
            "plaintext_text": None,
            "plaintext_b64": None,
            "inspection": inspection,
            "timings_ms": timings,
        }
    timings["hkdf_derive"] = round((time.perf_counter_ns() - t2) / 1_000_000, 4)

    # Stage 4: AES-256-GCM Authentication & Decryption
    t3 = time.perf_counter_ns()
    plaintext_bytes: bytes | None = None
    try:
        nonce = base64.b64decode(crypto["aes_nonce_b64"], validate=True)
        ciphertext = base64.b64decode(crypto["ciphertext_b64"], validate=True)
        auth_tag = base64.b64decode(crypto["auth_tag_b64"], validate=True)
        aad = _build_aad(header, crypto["ephemeral_public_key_b64"])
        inspection["aad_sha256"] = hashlib.sha256(aad).hexdigest()

        aesgcm = AESGCM(aes_key)
        plaintext_bytes = aesgcm.decrypt(nonce, ciphertext + auth_tag, aad)
        stages["gcm_authenticated"] = True
    except (InvalidTag, ValueError) as exc:
        stages["gcm_authenticated"] = False
        inspection["gcm_error_type"] = type(exc).__name__
        if stages["failure_layer"] is None:
            stages["failure_layer"] = "AES_GCM_TAG"
            stages["failure_reason"] = (
                "Dekripsi AES-256-GCM gagal (InvalidTag): kunci sesi tidak cocok "
                "(kunci privat penerima salah), ciphertext/tag dimodifikasi, atau AAD berubah."
            )
    timings["aes_gcm_decrypt"] = round((time.perf_counter_ns() - t3) / 1_000_000, 4)
    timings["total"] = round((time.perf_counter_ns() - t_total_start) / 1_000_000, 4)

    overall_ok = bool(stages["signature_verified"] and stages["gcm_authenticated"])
    stages["overall_verified"] = overall_ok

    plaintext_text: str | None = None
    plaintext_b64: str | None = None
    if overall_ok and plaintext_bytes is not None:
        plaintext_b64 = base64.b64encode(plaintext_bytes).decode("ascii")
        if header.get("payload_type") == "text":
            try:
                plaintext_text = plaintext_bytes.decode("utf-8")
            except UnicodeDecodeError:
                plaintext_text = None

    return {
        "verified": overall_ok,
        "stages": stages,
        "plaintext_text": plaintext_text,
        "plaintext_b64": plaintext_b64,
        "filename": header.get("filename"),
        "mime_type": header.get("mime_type"),
        "payload_type": header.get("payload_type"),
        "inspection": inspection,
        "timings_ms": timings,
    }
