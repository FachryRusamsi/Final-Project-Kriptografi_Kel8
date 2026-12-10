"""
Manajemen identitas dan pasangan kunci ECC secara in-memory (ephemeral).

Praktik keamanan yang diterapkan:
1. Tidak ada private key atau secret yang di-hardcode di source code.
2. Pemisahan kunci sesuai fungsi kriptografi (Key Separation Principle):
   - Pasangan kunci pertukaran kunci (ECDH P-256 / X25519)
   - Pasangan kunci tanda tangan digital (ECDSA P-256 / Ed25519)
3. Nilai skalar privat disembunyikan (masked) secara default pada respons API,
   dan hanya dapat diinspeksi secara eksplisit jika mode demo akademik diaktifkan
   di konfigurasi lingkungan (`ALLOW_DEMO_PRIVATE_KEY_INSPECTION=true`).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519

from backend.crypto.suites import CurveSuite


@dataclass
class IdentityRecord:
    """Menyimpan pasangan kunci ECDH & Signing untuk satu entitas (mis. Alice/Bob/Eve)."""

    identity_id: str
    display_name: str
    role: str
    suite: CurveSuite
    kex_private_key: ec.EllipticCurvePrivateKey | x25519.X25519PrivateKey
    sig_private_key: ec.EllipticCurvePrivateKey | ed25519.Ed25519PrivateKey
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    @property
    def kex_public_key(self) -> ec.EllipticCurvePublicKey | x25519.X25519PublicKey:
        return self.kex_private_key.public_key()

    @property
    def sig_public_key(self) -> ec.EllipticCurvePublicKey | ed25519.Ed25519PublicKey:
        return self.sig_private_key.public_key()

    def kex_public_pem(self) -> str:
        return (
            self.kex_public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode("utf-8")
            .strip()
        )

    def sig_public_pem(self) -> str:
        return (
            self.sig_public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode("utf-8")
            .strip()
        )

    def kex_fingerprint(self) -> str:
        der = self.kex_public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return hashlib.sha256(der).hexdigest()[:32]

    def sig_fingerprint(self) -> str:
        der = self.sig_public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return hashlib.sha256(der).hexdigest()[:32]

    def serialize_public_info(self, reveal_private: bool = False) -> dict[str, Any]:
        """Menghasilkan representasi aman untuk inspeksi kunci di UI/API."""
        kex_details = inspect_key_material(self.kex_private_key, reveal_private)
        sig_details = inspect_key_material(self.sig_private_key, reveal_private)

        return {
            "identity_id": self.identity_id,
            "display_name": self.display_name,
            "role": self.role,
            "suite": self.suite.value,
            "created_at": self.created_at,
            "key_exchange": {
                "algorithm": "ECDH (secp256r1)"
                if self.suite == CurveSuite.P256
                else "X25519",
                "fingerprint_sha256": self.kex_fingerprint(),
                "public_pem": self.kex_public_pem(),
                **kex_details,
            },
            "signing": {
                "algorithm": "ECDSA-SHA256 (secp256r1)"
                if self.suite == CurveSuite.P256
                else "Ed25519",
                "fingerprint_sha256": self.sig_fingerprint(),
                "public_pem": self.sig_public_pem(),
                **sig_details,
            },
        }


def inspect_key_material(
    private_key: (
        ec.EllipticCurvePrivateKey
        | x25519.X25519PrivateKey
        | ed25519.Ed25519PrivateKey
    ),
    reveal_private: bool = False,
) -> dict[str, Any]:
    """
    Mengekstrak metadata geometris/byte dari kunci ECC.
    - Untuk P-256: mengembalikan koordinat titik publik (x, y) dalam hex 64-karakter (256-bit).
    - Untuk X25519 / Ed25519: mengembalikan raw public key 32-byte dalam hex.
    - Skalar privat selalu di-mask secara default kecuali reveal_private=True pada mode demo.
    """
    if isinstance(private_key, ec.EllipticCurvePrivateKey):
        pub_numbers = private_key.public_key().public_numbers()
        priv_val = private_key.private_numbers().private_value
        priv_hex = f"{priv_val:064x}"
        uncompressed_bytes = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )
        compressed_bytes = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.CompressedPoint,
        )
        return {
            "key_bits": 256,
            "public_point": {
                "x": f"0x{pub_numbers.x:064x}",
                "y": f"0x{pub_numbers.y:064x}",
                "compressed_hex": compressed_bytes.hex(),
                "uncompressed_bytes": len(uncompressed_bytes),
                "compressed_bytes": len(compressed_bytes),
            },
            "private_scalar_preview": (
                f"0x{priv_hex}" if reveal_private else f"0x{priv_hex[:6]}...{priv_hex[-4:]} (MASKED)"
            ),
            "private_revealed": reveal_private,
        }

    if isinstance(private_key, (x25519.X25519PrivateKey, ed25519.Ed25519PrivateKey)):
        pub_raw = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        priv_raw = private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        priv_hex = priv_raw.hex()
        return {
            "key_bits": 255,
            "public_point": {
                "raw_hex": pub_raw.hex(),
                "raw_bytes": len(pub_raw),
            },
            "private_scalar_preview": (
                f"0x{priv_hex}" if reveal_private else f"0x{priv_hex[:6]}...{priv_hex[-4:]} (MASKED)"
            ),
            "private_revealed": reveal_private,
        }

    raise TypeError(f"Tipe kunci tidak didukung: {type(private_key)}")


def generate_identity(
    identity_id: str,
    display_name: str,
    role: str,
    suite: CurveSuite,
) -> IdentityRecord:
    """Membangkitkan pasangan kunci ECDH + Signing baru menggunakan CSPRNG OS."""
    if suite == CurveSuite.P256:
        kex_priv = ec.generate_private_key(ec.SECP256R1())
        sig_priv = ec.generate_private_key(ec.SECP256R1())
    elif suite == CurveSuite.CURVE25519:
        kex_priv = x25519.X25519PrivateKey.generate()
        sig_priv = ed25519.Ed25519PrivateKey.generate()
    else:
        raise ValueError(f"Curve suite tidak dikenal: {suite}")

    return IdentityRecord(
        identity_id=identity_id,
        display_name=display_name,
        role=role,
        suite=suite,
        kex_private_key=kex_priv,
        sig_private_key=sig_priv,
    )


class EphemeralKeyStore:
    """
    Penyimpanan kunci sementara (in-memory) untuk sesi demo.
    Secara otomatis membangkitkan Alice (Pengirim), Bob (Penerima), dan Eve (Attacker)
    pada saat startup sehingga tidak ada kunci statis di repository.
    """

    def __init__(self) -> None:
        self._store: dict[tuple[CurveSuite, str], IdentityRecord] = {}
        self.initialize_default_identities()

    def initialize_default_identities(self) -> None:
        """Membuat identitas default (Alice, Bob, Eve) untuk setiap curve suite."""
        defaults = [
            ("alice", "Alice (Pengirim)", "sender"),
            ("bob", "Bob (Penerima)", "recipient"),
            ("eve", "Eve (Simulasi Penyerang / Kunci Salah)", "attacker"),
        ]
        for suite in CurveSuite:
            for ident_id, name, role in defaults:
                self._store[(suite, ident_id)] = generate_identity(
                    identity_id=ident_id,
                    display_name=name,
                    role=role,
                    suite=suite,
                )

    def get(self, suite: CurveSuite, identity_id: str) -> IdentityRecord:
        key = (suite, identity_id.lower())
        if key not in self._store:
            raise KeyError(
                f"Identitas '{identity_id}' tidak ditemukan pada suite {suite.value}."
            )
        return self._store[key]

    def list_suite(
        self, suite: CurveSuite, reveal_private: bool = False
    ) -> list[dict[str, Any]]:
        order = ["alice", "bob", "eve"]
        records = [
            record
            for (s, _), record in self._store.items()
            if s == suite
        ]
        records.sort(
            key=lambda r: (
                order.index(r.identity_id) if r.identity_id in order else 99,
                r.identity_id,
            )
        )
        return [r.serialize_public_info(reveal_private=reveal_private) for r in records]

    def rotate_identity(
        self, suite: CurveSuite, identity_id: str
    ) -> IdentityRecord:
        """Rotasi (generate ulang) pasangan kunci untuk identitas tertentu."""
        existing = self.get(suite, identity_id)
        updated = generate_identity(
            identity_id=existing.identity_id,
            display_name=existing.display_name,
            role=existing.role,
            suite=suite,
        )
        self._store[(suite, existing.identity_id)] = updated
        return updated

    def create_custom_identity(
        self,
        suite: CurveSuite,
        identity_id: str,
        display_name: str,
        role: str = "participant",
    ) -> IdentityRecord:
        clean_id = identity_id.strip().lower()
        record = generate_identity(
            identity_id=clean_id,
            display_name=display_name.strip(),
            role=role,
            suite=suite,
        )
        self._store[(suite, clean_id)] = record
        return record
