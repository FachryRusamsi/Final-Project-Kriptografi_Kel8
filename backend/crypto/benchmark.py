"""
Modul Benchmark Performa Operasi ECC (P-256 & Curve25519) vs RSA (2048 & 3072).

Mengukur waktu eksekusi nyata (mean, median, min, max, p95, throughput ops/sec)
serta ukuran artefak kunci & tanda tangan dalam byte untuk mendukung analisis
eksperimental pada laporan dan ekspor ke JSON/CSV.
"""

from __future__ import annotations

import csv
import io
import statistics
import time
from datetime import datetime, timezone
from typing import Any, Callable

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519

from backend.crypto.engine import open_envelope, seal_payload
from backend.crypto.key_store import generate_identity
from backend.crypto.suites import CurveSuite


def _measure_op(
    fn: Callable[[], Any],
    iterations: int,
    warmup: int = 2,
) -> dict[str, Any]:
    """Mengukur statistik waktu eksekusi suatu operasi kriptografi dalam milidetik."""
    for _ in range(warmup):
        fn()

    samples_ms: list[float] = []
    for _ in range(iterations):
        start = time.perf_counter_ns()
        fn()
        elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
        samples_ms.append(elapsed_ms)

    samples_sorted = sorted(samples_ms)
    mean_ms = statistics.mean(samples_ms)
    median_ms = statistics.median(samples_ms)
    p95_idx = min(len(samples_sorted) - 1, int(len(samples_sorted) * 0.95))
    ops_per_sec = (1000.0 / mean_ms) if mean_ms > 0 else 0.0

    return {
        "iterations": iterations,
        "mean_ms": round(mean_ms, 4),
        "median_ms": round(median_ms, 4),
        "min_ms": round(samples_sorted[0], 4),
        "max_ms": round(samples_sorted[-1], 4),
        "p95_ms": round(samples_sorted[p95_idx], 4),
        "ops_per_sec": round(ops_per_sec, 1),
    }


def run_crypto_benchmark(
    *,
    iterations: int = 30,
    payload_bytes_len: int = 1024,
    include_rsa: bool = True,
) -> dict[str, Any]:
    """
    Menjalankan benchmark komprehensif operasi primitif & hibrida ECC
    (NIST P-256 dan Curve25519), serta perbandingan baseline RSA-2048 & RSA-3072.
    """
    sample_payload = b"CurveSeal-Benchmark-Payload-" * max(
        1, payload_bytes_len // 28
    )
    sample_payload = sample_payload[:payload_bytes_len]

    results: list[dict[str, Any]] = []
    size_comparison: list[dict[str, Any]] = []

    # --- 1. NIST P-256 (secp256r1) ---
    p256_alice = generate_identity("alice", "Alice", "sender", CurveSuite.P256)
    p256_bob = generate_identity("bob", "Bob", "recipient", CurveSuite.P256)
    p256_sig_sample = p256_alice.sig_private_key.sign(
        sample_payload, ec.ECDSA(hashes.SHA256())
    )
    p256_sealed = seal_payload(
        suite=CurveSuite.P256,
        sender=p256_alice,
        recipient=p256_bob,
        payload_bytes=sample_payload,
    )

    p256_pub_der = p256_alice.sig_public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    size_comparison.append(
        {
            "algorithm": "ECC P-256 (secp256r1)",
            "security_bits": 128,
            "public_key_der_bytes": len(p256_pub_der),
            "signature_bytes": len(p256_sig_sample),
            "key_size_bits": 256,
        }
    )

    p256_ops: list[tuple[str, str, Callable[[], Any]]] = [
        (
            "keygen",
            "Key Generation (secp256r1)",
            lambda: ec.generate_private_key(ec.SECP256R1()),
        ),
        (
            "key_exchange",
            "ECDH Shared Secret (secp256r1)",
            lambda: p256_alice.kex_private_key.exchange(
                ec.ECDH(), p256_bob.kex_public_key
            ),
        ),
        (
            "sign",
            "ECDSA-SHA256 Sign",
            lambda: p256_alice.sig_private_key.sign(
                sample_payload, ec.ECDSA(hashes.SHA256())
            ),
        ),
        (
            "verify",
            "ECDSA-SHA256 Verify",
            lambda: p256_alice.sig_public_key.verify(
                p256_sig_sample, sample_payload, ec.ECDSA(hashes.SHA256())
            ),
        ),
        (
            "hybrid_seal",
            "Hybrid Seal (ECDH + HKDF + AES-GCM + ECDSA)",
            lambda: seal_payload(
                suite=CurveSuite.P256,
                sender=p256_alice,
                recipient=p256_bob,
                payload_bytes=sample_payload,
            ),
        ),
        (
            "hybrid_open",
            "Hybrid Open (Verify + ECDH + HKDF + AES-GCM)",
            lambda: open_envelope(
                envelope=p256_sealed["envelope"],
                sender_verify_identity=p256_alice,
                recipient_decrypt_identity=p256_bob,
            ),
        ),
    ]
    for op_code, label, fn in p256_ops:
        metrics = _measure_op(fn, iterations=iterations)
        results.append(
            {
                "family": "P-256",
                "operation_code": op_code,
                "operation": label,
                **metrics,
            }
        )

    # --- 2. Curve25519 (X25519 + Ed25519) ---
    c25519_alice = generate_identity(
        "alice", "Alice", "sender", CurveSuite.CURVE25519
    )
    c25519_bob = generate_identity(
        "bob", "Bob", "recipient", CurveSuite.CURVE25519
    )
    ed_sig_sample = c25519_alice.sig_private_key.sign(sample_payload)
    c25519_sealed = seal_payload(
        suite=CurveSuite.CURVE25519,
        sender=c25519_alice,
        recipient=c25519_bob,
        payload_bytes=sample_payload,
    )

    ed_pub_der = c25519_alice.sig_public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    size_comparison.append(
        {
            "algorithm": "Curve25519 (X25519 + Ed25519)",
            "security_bits": 128,
            "public_key_der_bytes": len(ed_pub_der),
            "signature_bytes": len(ed_sig_sample),
            "key_size_bits": 255,
        }
    )

    c25519_ops: list[tuple[str, str, Callable[[], Any]]] = [
        (
            "keygen",
            "Key Generation (X25519 + Ed25519)",
            lambda: (
                x25519.X25519PrivateKey.generate(),
                ed25519.Ed25519PrivateKey.generate(),
            ),
        ),
        (
            "key_exchange",
            "X25519 Shared Secret",
            lambda: c25519_alice.kex_private_key.exchange(
                c25519_bob.kex_public_key
            ),
        ),
        (
            "sign",
            "Ed25519 Sign",
            lambda: c25519_alice.sig_private_key.sign(sample_payload),
        ),
        (
            "verify",
            "Ed25519 Verify",
            lambda: c25519_alice.sig_public_key.verify(
                ed_sig_sample, sample_payload
            ),
        ),
        (
            "hybrid_seal",
            "Hybrid Seal (X25519 + HKDF + AES-GCM + Ed25519)",
            lambda: seal_payload(
                suite=CurveSuite.CURVE25519,
                sender=c25519_alice,
                recipient=c25519_bob,
                payload_bytes=sample_payload,
            ),
        ),
        (
            "hybrid_open",
            "Hybrid Open (Ed25519 + X25519 + HKDF + AES-GCM)",
            lambda: open_envelope(
                envelope=c25519_sealed["envelope"],
                sender_verify_identity=c25519_alice,
                recipient_decrypt_identity=c25519_bob,
            ),
        ),
    ]
    for op_code, label, fn in c25519_ops:
        metrics = _measure_op(fn, iterations=iterations)
        results.append(
            {
                "family": "CURVE25519",
                "operation_code": op_code,
                "operation": label,
                **metrics,
            }
        )

    # --- 3. RSA Baseline Comparison (RSA-2048 & RSA-3072) ---
    if include_rsa:
        rsa_keygen_iters = max(2, min(iterations, 4))
        for rsa_bits, sec_bits in [(2048, 112), (3072, 128)]:
            family = f"RSA-{rsa_bits}"
            rsa_priv = rsa.generate_private_key(
                public_exponent=65537, key_size=rsa_bits
            )
            rsa_pub = rsa_priv.public_key()
            rsa_pss = padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            )
            rsa_sig = rsa_priv.sign(sample_payload, rsa_pss, hashes.SHA256())
            rsa_pub_der = rsa_pub.public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            size_comparison.append(
                {
                    "algorithm": f"RSA-{rsa_bits} (PSS-SHA256)",
                    "security_bits": sec_bits,
                    "public_key_der_bytes": len(rsa_pub_der),
                    "signature_bytes": len(rsa_sig),
                    "key_size_bits": rsa_bits,
                }
            )

            kg_metrics = _measure_op(
                lambda b=rsa_bits: rsa.generate_private_key(
                    public_exponent=65537, key_size=b
                ),
                iterations=rsa_keygen_iters,
                warmup=1,
            )
            results.append(
                {
                    "family": family,
                    "operation_code": "keygen",
                    "operation": f"Key Generation ({family})",
                    **kg_metrics,
                }
            )

            sign_metrics = _measure_op(
                lambda k=rsa_priv, p=rsa_pss: k.sign(
                    sample_payload, p, hashes.SHA256()
                ),
                iterations=min(iterations, 25),
                warmup=2,
            )
            results.append(
                {
                    "family": family,
                    "operation_code": "sign",
                    "operation": f"{family} PSS-SHA256 Sign",
                    **sign_metrics,
                }
            )

            verify_metrics = _measure_op(
                lambda pub=rsa_pub, s=rsa_sig, p=rsa_pss: pub.verify(
                    s, sample_payload, p, hashes.SHA256()
                ),
                iterations=min(iterations, 25),
                warmup=2,
            )
            results.append(
                {
                    "family": family,
                    "operation_code": "verify",
                    "operation": f"{family} PSS-SHA256 Verify",
                    **verify_metrics,
                }
            )

    return {
        "report_type": "performance_benchmark",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "config": {
            "iterations": iterations,
            "payload_bytes": payload_bytes_len,
            "include_rsa": include_rsa,
        },
        "benchmarks": results,
        "size_comparison": size_comparison,
    }


def benchmark_report_to_csv(report: dict[str, Any]) -> str:
    """Mengonversi hasil benchmark performa ke format CSV siap olah Excel/Python."""
    output = io.StringIO()
    fieldnames = [
        "family",
        "operation_code",
        "operation",
        "iterations",
        "mean_ms",
        "median_ms",
        "min_ms",
        "max_ms",
        "p95_ms",
        "ops_per_sec",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    for row in report["benchmarks"]:
        writer.writerow({k: row[k] for k in fieldnames})
    return output.getvalue()
