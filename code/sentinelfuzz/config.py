"""Configuration and runtime safety limits for SentinelFuzz."""

from pathlib import Path
from typing import Optional
from pydantic import BaseModel, ConfigDict, Field


class LimitsConfig(BaseModel):
    """Execution and safety limits for target execution."""

    timeout_ms: int = Field(default=2000, ge=50, le=60000, description="Process wall-clock timeout in milliseconds")
    memory_mb: int = Field(default=256, ge=16, le=4096, description="Memory limit in megabytes")
    max_output_bytes: int = Field(default=64 * 1024, ge=1024, le=10 * 1024 * 1024, description="Max stdout/stderr bytes before truncation")
    max_input_bytes: int = Field(default=64 * 1024, ge=1, le=10 * 1024 * 1024, description="Max input size in bytes")


class GlobalConfig(BaseModel):
    """Global configuration settings for SentinelFuzz."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    data_dir: Path = Field(default_factory=lambda: Path("artifacts"))
    db_filename: str = Field(default="sentinelfuzz.sqlite3")
    default_limits: LimitsConfig = Field(default_factory=LimitsConfig)
    default_seed: int = Field(default=42)
    max_workers: int = Field(default=1, ge=1, le=32)
    reproduction_attempts: int = Field(default=3, ge=1, le=10)
    minimization_max_iterations: int = Field(default=100, ge=10, le=1000)


_GLOBAL_CONFIG: Optional[GlobalConfig] = None


def get_config() -> GlobalConfig:
    """Return the global configuration instance."""
    global _GLOBAL_CONFIG
    if _GLOBAL_CONFIG is None:
        _GLOBAL_CONFIG = GlobalConfig()
    return _GLOBAL_CONFIG


def set_config(config: GlobalConfig) -> None:
    """Set the global configuration instance."""
    global _GLOBAL_CONFIG
    _GLOBAL_CONFIG = config
