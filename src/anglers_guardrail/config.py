"""Settings for the trusted service, read from environment variables (ANGLER_*)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    db_path: Path = Path("var/sandbox.db")
    busy_timeout_s: float = 5.0
    hash_chain_enabled: bool = False

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            db_path=Path(os.environ.get("ANGLER_DB_PATH", "var/sandbox.db")),
            busy_timeout_s=float(os.environ.get("ANGLER_BUSY_TIMEOUT_S", "5.0")),
            hash_chain_enabled=os.environ.get("ANGLER_HASH_CHAIN", "0") == "1",
        )
