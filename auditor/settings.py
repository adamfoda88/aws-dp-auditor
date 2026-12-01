"""Configuration read from environment variables (see .env.example)."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field


def resource_path(relative: str) -> str:
    """Absolute path of a bundled file; also works inside a PyInstaller executable."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return os.path.join(base, relative)


@dataclass
class Settings:
    """Backend settings. Every value has a safe default."""

    db_path: str = field(default_factory=lambda: os.environ.get("AUDITOR_DB", "auditor.db"))
    api_key: str | None = field(default_factory=lambda: os.environ.get("AUDITOR_API_KEY") or None)
    allow_unauthenticated: bool = field(
        default_factory=lambda: os.environ.get("AUDITOR_ALLOW_UNAUTHENTICATED", "false").lower() == "true"
    )
    mapping_path: str = field(
        default_factory=lambda: (
            os.environ.get("AUDITOR_MAPPING") or resource_path(os.path.join("mappings", "compliance.yaml"))
        )
    )
    cors_origins: list[str] = field(
        default_factory=lambda: [
            o.strip() for o in os.environ.get("AUDITOR_CORS_ORIGINS", "").split(",") if o.strip()
        ]
    )
