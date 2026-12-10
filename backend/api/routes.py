"""
Endpoint REST API CurveSeal (/api/v1/*).

Seluruh endpoint dikelompokkan berdasarkan domain:
- System & Specifications
- Key Management (Ephemeral In-Memory)
- Hybrid Envelope (Seal / Open untuk Pesan & File)
- Security Simulation & Export
- Performance Benchmark & Export
- Educational Elliptic Curve Math
"""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, File, Form, HTTPException, Query, Response, UploadFile

from backend.config import TEAM_MEMBERS, settings
from backend.crypto.benchmark import benchmark_report_to_csv, run_crypto_benchmark
from backend.crypto.ecc_math import run_toy_ecdh_demo
from backend.crypto.engine import open_envelope, seal_payload
from backend.crypto.key_store import EphemeralKeyStore
from backend.crypto.security_sim import run_security_test_suite, security_report_to_csv
from backend.crypto.suites import (
    CURVE_SPECIFICATIONS,
    ECC_VS_RSA_COMPARISON,
    CurveSuite,
)
from backend.schemas import (
    BenchmarkExportRequest,
    BenchmarkRequest,
    CreateIdentityRequest,
    OpenEnvelopeRequest,
    RotateKeyRequest,
    SealMessageRequest,
    SecurityExportRequest,
    SecuritySimulationRequest,
    ToyEcdhRequest,
)

router = APIRouter(prefix="/api/v1")

# Penyimpanan kunci in-memory (tanpa hardcode secret; otomatis dibangkitkan saat startup)
key_store = EphemeralKeyStore()


def _effective_reveal(requested: bool) -> bool:
    """Hanya mengizinkan pengungkapan private scalar jika diizinkan konfigurasi demo."""
    return bool(requested and settings.allow_demo_private_key_inspection)


# ---------------------------------------------------------------------------
# 1. System & Specifications
# ---------------------------------------------------------------------------
@router.get("/system/info", tags=["System"])
def get_system_info() -> dict[str, Any]:
    """Mengembalikan profil proyek, identitas kelompok, spesifikasi kurva, dan tabel ECC vs RSA."""
    return {
        "app_name": settings.app_name,
        "protocol_version": "CurveSeal-v1",
        "course": "Final Project Kriptografi — Elliptic Curve Cryptography (ECC)",
        "team": TEAM_MEMBERS,
        "default_suite": settings.default_curve_suite,
        "allow_demo_private_key_inspection": settings.allow_demo_private_key_inspection,
        "max_payload_bytes": settings.max_payload_bytes,
        "suites": {s.value: spec for s, spec in CURVE_SPECIFICATIONS.items()},
        "ecc_vs_rsa_table": ECC_VS_RSA_COMPARISON,
    }


# ---------------------------------------------------------------------------
# 2. Key Management
# ---------------------------------------------------------------------------
@router.get("/keys", tags=["Key Management"])
def list_keys(
    suite: CurveSuite = Query(default=CurveSuite.P256),
    reveal_private: bool = Query(default=False),
) -> dict[str, Any]:
    """Menampilkan daftar identitas dan kunci publik/metadata pada curve suite aktif."""
    reveal = _effective_reveal(reveal_private)
    return {
        "suite": suite.value,
        "private_inspection_allowed": settings.allow_demo_private_key_inspection,
        "private_revealed": reveal,
        "identities": key_store.list_suite(suite, reveal_private=reveal),
    }


@router.post("/keys/rotate", tags=["Key Management"])
def rotate_key(req: RotateKeyRequest) -> dict[str, Any]:
    """Membangkitkan ulang pasangan kunci ECDH & Signing untuk identitas tertentu."""
    try:
        updated = key_store.rotate_identity(req.suite, req.identity_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    reveal = _effective_reveal(req.reveal_private)
    return {
        "message": f"Pasangan kunci '{updated.display_name}' pada suite {req.suite.value} berhasil dirotasi.",
        "identity": updated.serialize_public_info(reveal_private=reveal),
    }


@router.post("/keys/create", tags=["Key Management"])
def create_identity(req: CreateIdentityRequest) -> dict[str, Any]:
    """Menambahkan identitas peserta baru secara dinamis di memori."""
    record = key_store.create_custom_identity(
        suite=req.suite,
        identity_id=req.identity_id,
        display_name=req.display_name,
        role=req.role,
    )
    return {
        "message": f"Identitas '{record.display_name}' berhasil dibuat.",
        "identity": record.serialize_public_info(reveal_private=False),
    }


# ---------------------------------------------------------------------------
# 3. Hybrid ECC Envelope (Seal & Open)
# ---------------------------------------------------------------------------
@router.post("/envelope/seal", tags=["Hybrid Envelope"])
def seal_message(req: SealMessageRequest) -> dict[str, Any]:
    """Mengenkripsi dan menandatangani pesan teks menggunakan skema hibrida ECC."""
    payload_bytes = req.message.encode("utf-8")
    if len(payload_bytes) > settings.max_payload_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"Ukuran pesan melebihi batas {settings.max_payload_bytes} byte.",
        )

    try:
        sender = key_store.get(req.suite, req.sender_id)
        recipient = key_store.get(req.suite, req.recipient_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    return seal_payload(
        suite=req.suite,
        sender=sender,
        recipient=recipient,
        payload_bytes=payload_bytes,
        payload_type="text",
        filename=req.filename or "pesan_rahasia.txt",
        mime_type="text/plain; charset=utf-8",
        reveal_ephemeral_secrets=_effective_reveal(req.reveal_ephemeral_secrets),
    )


@router.post("/envelope/seal-file", tags=["Hybrid Envelope"])
async def seal_file(
    file: UploadFile = File(...),
    suite: CurveSuite = Form(default=CurveSuite.P256),
    sender_id: str = Form(default="alice"),
    recipient_id: str = Form(default="bob"),
    reveal_ephemeral_secrets: bool = Form(default=False),
) -> dict[str, Any]:
    """Mengenkripsi dan menandatangani dokumen/file biner menggunakan skema hibrida ECC."""
    content = await file.read()
    if len(content) == 0:
        raise HTTPException(status_code=400, detail="File yang diunggah tidak boleh kosong.")
    if len(content) > settings.max_payload_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"Ukuran file melebihi batas maksimum {settings.max_payload_bytes} byte.",
        )

    try:
        sender = key_store.get(suite, sender_id)
        recipient = key_store.get(suite, recipient_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    safe_filename = (file.filename or "dokumen.bin").replace("\\", "_").replace("/", "_")
    return seal_payload(
        suite=suite,
        sender=sender,
        recipient=recipient,
        payload_bytes=content,
        payload_type="file",
        filename=safe_filename[:120],
        mime_type=file.content_type or "application/octet-stream",
        reveal_ephemeral_secrets=_effective_reveal(reveal_ephemeral_secrets),
    )


@router.post("/envelope/open", tags=["Hybrid Envelope"])
def open_sealed_envelope(req: OpenEnvelopeRequest) -> dict[str, Any]:
    """Memverifikasi tanda tangan digital dan mendekripsi envelope di sisi penerima."""
    try:
        suite = CurveSuite(req.envelope["header"]["suite"])
    except (KeyError, ValueError) as exc:
        raise HTTPException(
            status_code=400,
            detail="Struktur header envelope atau curve suite tidak valid.",
        ) from exc

    try:
        sender_verify = key_store.get(suite, req.sender_verify_id)
        recipient_decrypt = key_store.get(suite, req.recipient_decrypt_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    try:
        return open_envelope(
            envelope=req.envelope,
            sender_verify_identity=sender_verify,
            recipient_decrypt_identity=recipient_decrypt,
            reveal_ephemeral_secrets=_effective_reveal(req.reveal_ephemeral_secrets),
            continue_on_signature_failure=req.continue_on_signature_failure,
        )
    except (KeyError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"Envelope tidak valid: {exc}") from exc


# ---------------------------------------------------------------------------
# 4. Security Simulation & Tamper Detection Lab
# ---------------------------------------------------------------------------
@router.post("/security/run", tags=["Security Testing"])
def run_security_simulation(req: SecuritySimulationRequest) -> dict[str, Any]:
    """Menjalankan 7 skenario simulasi keamanan (tamper detection & wrong key)."""
    return run_security_test_suite(
        key_store=key_store,
        suite=req.suite,
        sample_message=req.sample_message,
    )


@router.post("/security/export", tags=["Security Testing"])
def export_security_simulation(req: SecurityExportRequest) -> Response:
    """Mengekspor ringkasan hasil uji keamanan ke format JSON atau CSV."""
    report = run_security_test_suite(
        key_store=key_store,
        suite=req.suite,
        sample_message=req.sample_message,
    )
    suite_slug = req.suite.value.lower().replace("-", "")
    if req.export_format == "csv":
        csv_text = security_report_to_csv(report)
        return Response(
            content=csv_text,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="curveseal_security_{suite_slug}.csv"'
            },
        )
    json_text = json.dumps(report, indent=2, ensure_ascii=False)
    return Response(
        content=json_text,
        media_type="application/json; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="curveseal_security_{suite_slug}.json"'
        },
    )


# ---------------------------------------------------------------------------
# 5. Performance Benchmark & Export
# ---------------------------------------------------------------------------
@router.post("/benchmark/run", tags=["Benchmark"])
def run_benchmark(req: BenchmarkRequest) -> dict[str, Any]:
    """Mengukur waktu eksekusi operasi ECC (P-256, Curve25519) serta perbandingan RSA."""
    if req.iterations > settings.max_benchmark_iterations:
        raise HTTPException(
            status_code=400,
            detail=f"Jumlah iterasi maksimum adalah {settings.max_benchmark_iterations}.",
        )
    return run_crypto_benchmark(
        iterations=req.iterations,
        payload_bytes_len=req.payload_bytes,
        include_rsa=req.include_rsa,
    )


@router.post("/benchmark/export", tags=["Benchmark"])
def export_benchmark(req: BenchmarkExportRequest) -> Response:
    """Mengekspor hasil pengukuran benchmark performa ke JSON atau CSV."""
    if req.iterations > settings.max_benchmark_iterations:
        raise HTTPException(
            status_code=400,
            detail=f"Jumlah iterasi maksimum adalah {settings.max_benchmark_iterations}.",
        )
    report = run_crypto_benchmark(
        iterations=req.iterations,
        payload_bytes_len=req.payload_bytes,
        include_rsa=req.include_rsa,
    )
    if req.export_format == "csv":
        csv_text = benchmark_report_to_csv(report)
        return Response(
            content=csv_text,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": 'attachment; filename="curveseal_benchmark.csv"'
            },
        )
    json_text = json.dumps(report, indent=2, ensure_ascii=False)
    return Response(
        content=json_text,
        media_type="application/json; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="curveseal_benchmark.json"'
        },
    )


# ---------------------------------------------------------------------------
# 6. Educational Elliptic Curve Math
# ---------------------------------------------------------------------------
@router.post("/education/toy-ecdh", tags=["Education"])
def education_toy_ecdh(req: ToyEcdhRequest) -> dict[str, Any]:
    """Menjalankan simulasi matematis kurva eliptik atas F_p beserta jejak Double-and-Add."""
    try:
        return run_toy_ecdh_demo(
            p=req.p,
            a=req.a,
            b=req.b,
            gx=req.gx,
            gy=req.gy,
            alice_private=req.alice_private,
            bob_private=req.bob_private,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
