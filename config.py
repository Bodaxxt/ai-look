"""Application configuration loader and validator for AI Look."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Literal, Optional
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator


class ConfigError(ValueError):
    """Raised when config.yaml is missing, malformed, or fails validation."""


_FORBIDDEN_CONFIG_KEYS = frozenset({
    "api_key",
    "apikey",
    "secret",
    "client_secret",
    "token",
    "access_token",
    "refresh_token",
    "password",
    "passwd",
})


class AppConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(default="AI Look", min_length=1)
    environment: str = Field(default="development", min_length=1)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    @field_validator("log_level", mode="before")
    @classmethod
    def _normalize_log_level(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().upper()
        return value


class DatabaseConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str = Field(min_length=1)

    @field_validator("path")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("database.path must not be empty")
        return cleaned


class AIConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    provider: str = Field(default="deterministic", min_length=1)
    base_url: str = Field(default="http://127.0.0.1:8080/v1", min_length=1)
    model: str = Field(default="none", min_length=1)
    api_key_env: Optional[str] = None
    timeout_seconds: float = Field(default=60.0, gt=0.0, le=600.0)
    trust_env: bool = False
    proxy: Optional[str] = None

    @field_validator("base_url")
    @classmethod
    def _validate_base_url(cls, value: str) -> str:
        cleaned = value.strip()
        parts = urlsplit(cleaned)
        if parts.scheme not in {"http", "https"} or not parts.netloc:
            raise ValueError("ai.base_url must be a valid http:// or https:// URL")
        return cleaned

    @field_validator("model")
    @classmethod
    def _validate_model(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("ai.model must not be empty")
        return cleaned

    @field_validator("proxy")
    @classmethod
    def _validate_proxy(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        parts = urlsplit(cleaned)
        if parts.scheme not in {"http", "https", "socks5", "socks5h"} or not parts.netloc:
            raise ValueError("ai.proxy must be a valid http(s):// or socks5:// URL")
        return cleaned

    @field_validator("provider")
    @classmethod
    def _validate_provider(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not cleaned:
            raise ValueError("ai.provider must not be empty")
        return cleaned

    @field_validator("api_key_env")
    @classmethod
    def _validate_api_key_env(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        cleaned = value.strip()
        if not cleaned.replace("_", "").isalnum() or cleaned[0].isdigit():
            raise ValueError("ai.api_key_env must be an environment variable name")
        return cleaned

    def get_api_key(self) -> Optional[str]:
        """Read the provider key from its named environment variable only."""
        env_name = self.api_key_env or "AI_LOOK_AI_API_KEY"
        key = os.environ.get(env_name, "").strip()
        return key or None


class ScanConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_concurrency: int = Field(default=3, ge=1, le=100)
    request_timeout_seconds: float = Field(default=15.0, gt=0.0, le=300.0)
    respect_scope: bool = True
    browser_disable_sandbox_for_dev: bool = False


class MLConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    model_path: str = Field(default="models/ml_triage.json", min_length=1)


class KnowledgeConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cache_dir: str = Field(default="data/knowledge-cache", min_length=1)
    update_dir: str = Field(default="data/knowledge-updates", min_length=1)
    update_limit_per_source: int = Field(default=100, ge=1, le=2000)
    ttl_seconds: float = Field(default=86400.0, gt=0.0, le=30 * 86400.0)
    kev_ttl_seconds: float = Field(default=21600.0, gt=0.0, le=7 * 86400.0)
    timeout_seconds: float = Field(default=20.0, gt=0.0, le=120.0)
    offline: bool = False
    min_interval_seconds: float = Field(default=0.7, ge=0.0, le=60.0)
    proxy: Optional[str] = None

    @field_validator("proxy")
    @classmethod
    def _validate_proxy(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        parts = urlsplit(value.strip())
        if parts.scheme not in {"http", "https", "socks5", "socks5h"} or not parts.netloc:
            raise ValueError("knowledge.proxy must be a valid http(s):// or socks5:// URL")
        return value.strip()


class RagConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    index_path: str = Field(default="data/rag-index.json", min_length=1)
    top_k: int = Field(default=5, ge=1, le=50)
    method: Literal["bm25", "tfidf", "hybrid", "hybrid_rerank"] = "hybrid_rerank"


class EnrichmentConfig(BaseModel):
    """Unified advisory enrichment applied to every finding path.

    ML/RAG are local and on by default; authoritative lookup is cache-only
    unless explicitly set to "network". LLM stays opt-in via ai.enabled /
    --use-llm and is never part of default enrichment.
    """
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    ml: bool = True
    rag: bool = True
    lookup: Literal["off", "cache", "network"] = "cache"
    max_findings: int = Field(default=500, ge=1, le=10000)


class ApiConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str = Field(default="127.0.0.1", min_length=1)
    port: int = Field(default=8765, ge=1, le=65535)

    @staticmethod
    def get_api_token() -> Optional[str]:
        """API token comes from environment only, never config.yaml."""
        token = os.environ.get("AI_LOOK_API_TOKEN", "").strip()
        return token or None


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    app: AppConfig = Field(default_factory=AppConfig)
    database: DatabaseConfig
    ai: AIConfig = Field(default_factory=AIConfig)
    scan: ScanConfig = Field(default_factory=ScanConfig)
    ml: MLConfig = Field(default_factory=MLConfig)
    knowledge: KnowledgeConfig = Field(default_factory=KnowledgeConfig)
    rag: RagConfig = Field(default_factory=RagConfig)
    enrichment: EnrichmentConfig = Field(default_factory=EnrichmentConfig)
    api: ApiConfig = Field(default_factory=ApiConfig)


def _reject_secrets_in_raw_config(data: object, prefix: str = "") -> None:
    if isinstance(data, dict):
        for key, value in data.items():
            key_str = str(key)
            full_key = f"{prefix}.{key_str}" if prefix else key_str
            if key_str.lower() in _FORBIDDEN_CONFIG_KEYS:
                raise ConfigError(
                    f"Secret key '{full_key}' must not be stored in config.yaml; "
                    "use environment variable AI_LOOK_AI_API_KEY instead."
                )
            _reject_secrets_in_raw_config(value, full_key)
    elif isinstance(data, list):
        for idx, item in enumerate(data):
            _reject_secrets_in_raw_config(item, f"{prefix}[{idx}]")


def load_settings(path: str | Path = "config.yaml") -> Settings:
    """Load and validate application settings from a YAML file."""
    config_path = Path(path)
    if not config_path.is_file():
        raise ConfigError(f"Configuration file not found: {config_path}")

    try:
        raw_text = config_path.read_text(encoding="utf-8")
        raw_data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in {config_path}: {exc}") from exc
    except OSError as exc:
        raise ConfigError(f"Failed to read {config_path}: {exc}") from exc

    if not isinstance(raw_data, dict):
        raise ConfigError(
            f"Invalid configuration in {config_path}: top-level YAML value must be a mapping."
        )

    _reject_secrets_in_raw_config(raw_data)

    try:
        return Settings.model_validate(raw_data)
    except ValidationError as exc:
        raise ConfigError(f"Invalid configuration in {config_path}: {exc}") from exc
