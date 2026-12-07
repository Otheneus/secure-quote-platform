"""Settings from env vars; secrets from Azure Key Vault when KEY_VAULT_URL is set.

On Azure Container Apps the app reads secrets with its managed identity
(DefaultAzureCredential), so no password is in code, image or env file.
Locally and in tests the same names come from env vars.
"""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SQP_", env_file=None, extra="ignore")

    env: str = "local"
    database_url: SecretStr = SecretStr("sqlite+aiosqlite:///./sqp.db")
    redis_url: str | None = None
    cache_ttl_s: int = Field(900, ge=0)
    api_keys: SecretStr = SecretStr("")  # comma-separated; empty = auth disabled (local only)
    key_vault_url: str | None = None
    sanctions_file: str | None = None
    sanctions_threshold: float = Field(88.0, ge=50, le=100)
    duplicate_window_s: int = 86_400
    velocity_limit: int = 20  # quotes per customer per window before a fraud flag
    appinsights_connection_string: SecretStr | None = Field(
        default=None, validation_alias="APPLICATIONINSIGHTS_CONNECTION_STRING"
    )

    def api_key_set(self) -> set[str]:
        return {k.strip() for k in self.api_keys.get_secret_value().split(",") if k.strip()}


# Key Vault secret name -> settings field
_KV_SECRETS = {
    "sqp-database-url": "database_url",
    "sqp-api-keys": "api_keys",
    "sqp-redis-url": "redis_url",
}


def load_from_key_vault(s: Settings) -> Settings:  # pragma: no cover - needs Azure
    from azure.identity import DefaultAzureCredential
    from azure.keyvault.secrets import SecretClient

    client = SecretClient(vault_url=str(s.key_vault_url), credential=DefaultAzureCredential())
    upd: dict[str, object] = {}
    for name, fld in _KV_SECRETS.items():
        val = client.get_secret(name).value
        if val:
            upd[fld] = SecretStr(val) if fld != "redis_url" else val
    return s.model_copy(update=upd)


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    if s.key_vault_url:
        s = load_from_key_vault(s)
    if s.env not in ("local", "test") and not s.api_key_set():
        raise RuntimeError("SQP_API_KEYS (or Key Vault secret sqp-api-keys) is required outside local/test")
    return s
