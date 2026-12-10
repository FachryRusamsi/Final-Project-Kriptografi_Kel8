"""Model validasi input & output API (Pydantic v2) untuk CurveSeal."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from backend.crypto.suites import CurveSuite


class RotateKeyRequest(BaseModel):
    suite: CurveSuite = CurveSuite.P256
    identity_id: str = Field(..., min_length=2, max_length=32, pattern=r"^[a-zA-Z0-9_-]+$")
    reveal_private: bool = False


class CreateIdentityRequest(BaseModel):
    suite: CurveSuite = CurveSuite.P256
    identity_id: str = Field(..., min_length=2, max_length=32, pattern=r"^[a-zA-Z0-9_-]+$")
    display_name: str = Field(..., min_length=2, max_length=64)
    role: str = Field(default="participant", min_length=2, max_length=32)


class SealMessageRequest(BaseModel):
    suite: CurveSuite = CurveSuite.P256
    sender_id: str = Field(default="alice", min_length=2, max_length=32)
    recipient_id: str = Field(default="bob", min_length=2, max_length=32)
    message: str = Field(..., min_length=1, max_length=200_000)
    filename: str | None = Field(default="pesan_rahasia.txt", max_length=120)
    reveal_ephemeral_secrets: bool = False


class OpenEnvelopeRequest(BaseModel):
    envelope: dict[str, Any]
    sender_verify_id: str = Field(default="alice", min_length=2, max_length=32)
    recipient_decrypt_id: str = Field(default="bob", min_length=2, max_length=32)
    reveal_ephemeral_secrets: bool = False
    continue_on_signature_failure: bool = False


class SecuritySimulationRequest(BaseModel):
    suite: CurveSuite = CurveSuite.P256
    sample_message: str = Field(
        default="Dokumen rahasia kontrak penelitian Kriptografi ECC - Nominal Rp 125.000.000",
        min_length=1,
        max_length=10_000,
    )


class SecurityExportRequest(SecuritySimulationRequest):
    export_format: Literal["json", "csv"] = "json"


class BenchmarkRequest(BaseModel):
    iterations: int = Field(default=30, ge=5, le=200)
    payload_bytes: int = Field(default=1024, ge=64, le=1_048_576)
    include_rsa: bool = True


class BenchmarkExportRequest(BenchmarkRequest):
    export_format: Literal["json", "csv"] = "json"


class ToyEcdhRequest(BaseModel):
    p: int = Field(default=97, ge=5, le=251)
    a: int = Field(default=2, ge=0, le=250)
    b: int = Field(default=3, ge=0, le=250)
    gx: int = Field(default=0, ge=0, le=250)
    gy: int = Field(default=10, ge=0, le=250)
    alice_private: int = Field(default=17, ge=1, le=250)
    bob_private: int = Field(default=29, ge=1, le=250)
