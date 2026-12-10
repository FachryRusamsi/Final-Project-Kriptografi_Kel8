"""Konfigurasi aplikasi berbasis environment variable (.env) tanpa secret hardcode."""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Konfigurasi runtime CurveSeal."""

    app_name: str = "CurveSeal ECC Workbench"
    app_env: str = "development"
    app_host: str = "127.0.0.1"
    app_port: int = 8000
    default_curve_suite: str = "P-256"
    max_payload_bytes: int = 5 * 1024 * 1024  # 5 MiB
    max_benchmark_iterations: int = 200
    allow_demo_private_key_inspection: bool = True
    cors_origins: str = "http://127.0.0.1:8000,http://localhost:8000"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


settings = Settings()

TEAM_MEMBERS = [
    {"name": "Muhammad Fachry Shalahuddin Rusamsi", "nrp": "5027241031"},
    {"name": "Prabaswara Febrian Winandika", "nrp": "5027241069"},
    {"name": "Gemilang Ananda Lingua", "nrp": "5027241076"},
]
