"""
Integration Tests untuk seluruh REST API FastAPI CurveSeal:
- Health & System Info (termasuk identitas kelompok & security headers)
- Key listing & rotation
- Envelope Seal (text & file upload) + Open
- Security simulation & JSON/CSV export
- Performance benchmark & JSON/CSV export
- Educational Toy ECDH endpoint
"""

from __future__ import annotations

import json
from fastapi.testclient import TestClient

from backend.main import app

client = TestClient(app)


def test_health_and_security_headers() -> None:
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"
    assert res.headers["X-Content-Type-Options"] == "nosniff"
    assert res.headers["X-Frame-Options"] == "DENY"


def test_system_info_contains_team_members() -> None:
    res = client.get("/api/v1/system/info")
    assert res.status_code == 200
    data = res.json()
    nrps = {m["nrp"] for m in data["team"]}
    assert nrps == {"5027241031", "5027241069", "5027241076"}
    assert "P-256" in data["suites"]
    assert "CURVE25519" in data["suites"]


def test_keys_list_and_rotate() -> None:
    res1 = client.get("/api/v1/keys?suite=P-256&reveal_private=false")
    assert res1.status_code == 200
    alice_before = next(
        i for i in res1.json()["identities"] if i["identity_id"] == "alice"
    )
    fp_before = alice_before["key_exchange"]["fingerprint_sha256"]

    rot = client.post(
        "/api/v1/keys/rotate",
        json={"suite": "P-256", "identity_id": "alice", "reveal_private": False},
    )
    assert rot.status_code == 200
    fp_after = rot.json()["identity"]["key_exchange"]["fingerprint_sha256"]
    assert fp_after != fp_before


def test_envelope_seal_and_open_text_and_file() -> None:
    # 1. Text message
    seal_res = client.post(
        "/api/v1/envelope/seal",
        json={
            "suite": "CURVE25519",
            "sender_id": "alice",
            "recipient_id": "bob",
            "message": "Halo Bob via API Curve25519!",
            "filename": "halo.txt",
        },
    )
    assert seal_res.status_code == 200
    envelope = seal_res.json()["envelope"]

    open_res = client.post(
        "/api/v1/envelope/open",
        json={
            "envelope": envelope,
            "sender_verify_id": "alice",
            "recipient_decrypt_id": "bob",
        },
    )
    assert open_res.status_code == 200
    assert open_res.json()["verified"] is True
    assert open_res.json()["plaintext_text"] == "Halo Bob via API Curve25519!"

    # 2. File upload
    file_content = b"%PDF-1.4\nDummy confidential document bytes\n"
    file_seal = client.post(
        "/api/v1/envelope/seal-file",
        data={"suite": "P-256", "sender_id": "alice", "recipient_id": "bob"},
        files={"file": ("kontrak.pdf", file_content, "application/pdf")},
    )
    assert file_seal.status_code == 200
    file_env = file_seal.json()["envelope"]
    assert file_env["header"]["payload_type"] == "file"

    file_open = client.post(
        "/api/v1/envelope/open",
        json={
            "envelope": file_env,
            "sender_verify_id": "alice",
            "recipient_decrypt_id": "bob",
        },
    )
    assert file_open.status_code == 200
    assert file_open.json()["verified"] is True
    assert file_open.json()["filename"] == "kontrak.pdf"


def test_security_simulation_and_exports() -> None:
    run_res = client.post("/api/v1/security/run", json={"suite": "P-256"})
    assert run_res.status_code == 200
    assert run_res.json()["all_passed"] is True

    exp_json = client.post(
        "/api/v1/security/export",
        json={"suite": "P-256", "export_format": "json"},
    )
    assert exp_json.status_code == 200
    assert "application/json" in exp_json.headers["content-type"]
    parsed = json.loads(exp_json.text)
    assert parsed["total_cases"] == 7

    exp_csv = client.post(
        "/api/v1/security/export",
        json={"suite": "P-256", "export_format": "csv"},
    )
    assert exp_csv.status_code == 200
    assert "text/csv" in exp_csv.headers["content-type"]
    assert "case_id,suite,name" in exp_csv.text


def test_benchmark_and_exports() -> None:
    bench_res = client.post(
        "/api/v1/benchmark/run",
        json={"iterations": 5, "payload_bytes": 512, "include_rsa": False},
    )
    assert bench_res.status_code == 200
    data = bench_res.json()
    assert len(data["benchmarks"]) == 12  # 6 P-256 + 6 Curve25519
    assert len(data["size_comparison"]) == 2

    csv_res = client.post(
        "/api/v1/benchmark/export",
        json={
            "iterations": 5,
            "payload_bytes": 512,
            "include_rsa": False,
            "export_format": "csv",
        },
    )
    assert csv_res.status_code == 200
    assert "text/csv" in csv_res.headers["content-type"]
    assert "family,operation_code,operation" in csv_res.text


def test_frontend_root_served() -> None:
    res = client.get("/")
    assert res.status_code == 200
    assert "CurveSeal" in res.text


def test_education_toy_ecdh_default() -> None:
    res = client.post("/api/v1/education/toy-ecdh", json={})
    assert res.status_code == 200
    data = res.json()
    assert data["curve"]["generator_order"] == 50
    assert data["shared_secret"]["matches"] is True
    assert len(data["alice"]["scalar_mul_steps"]) >= 1
