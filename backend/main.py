"""
Entrypoint aplikasi FastAPI untuk CurveSeal ECC Workbench.

Menyediakan:
- REST API terdokumentasi otomatis (Swagger UI di /docs, ReDoc di /redoc)
- Security response headers dasar
- Static frontend serving di root path (/)
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from backend.api.routes import router as api_router
from backend.config import settings

ROOT_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = ROOT_DIR / "frontend"

app = FastAPI(
    title=settings.app_name,
    description=(
        "Workbench kriptografi hibrida berbasis Elliptic Curve Cryptography (ECC): "
        "Ephemeral ECDH + HKDF-SHA256 + AES-256-GCM + ECDSA/Ed25519, lengkap dengan "
        "Tamper Detection Lab, Performance Benchmark (ECC vs RSA), dan visualisasi "
        "matematika kurva eliptik atas medan prima F_p."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Menambahkan header keamanan HTTP dasar pada seluruh respons."""
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.get("/health", tags=["System"])
def health_check() -> dict[str, str]:
    """Endpoint pengecekan kesehatan server."""
    return {"status": "ok", "service": settings.app_name}


app.include_router(api_router)

if FRONTEND_DIR.exists():
    app.mount(
        "/static",
        StaticFiles(directory=str(FRONTEND_DIR)),
        name="static",
    )


@app.get("/", include_in_schema=False)
def serve_frontend() -> FileResponse:
    """Menyajikan antarmuka web CurveSeal."""
    index_path = FRONTEND_DIR / "index.html"
    return FileResponse(index_path)
