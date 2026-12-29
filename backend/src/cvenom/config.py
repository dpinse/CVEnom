import ipaddress
from functools import lru_cache
from urllib.parse import urlsplit

from pydantic import SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    # Empty = unset: prod compose passes every setting as ${NAME:-}, so an unset .env value
    # must fall back to the default instead of failing to parse.
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", env_ignore_empty=True)

    database_url: str
    redis_url: str
    nvd_api_key: SecretStr | None = None
    vulncheck_api_token: SecretStr | None = None
    github_token: SecretStr | None = None
    epss_percentile_threshold: float = 0.95
    fresh_cvss_floor: float = 9.0
    fresh_window_hours: int = 48
    loud_window_hours: int = 72
    likely_window_days: int = 30
    velocity_window_days: int = 30
    # How far back NVD's first run looks (later runs fetch only what changed). 30 covers the
    # radar's longest range; older tracked CVEs still get NVD data through the per-id backfill.
    backfill_days: int = 30
    # KEV/VulnCheck: alert only for entries whose own add date is this recent.
    kev_alert_max_age_days: int = 14
    geo_retention_days: int = 30
    # Indicators not seen in any feed for this long are purged.
    indicator_retention_days: int = 90
    # When the actor catalog changes, stories published this recently are re-linked.
    actor_relink_days: int = 90
    geoip_dir: str = "data/geoip"
    maxmind_account_id: str | None = None
    maxmind_license_key: SecretStr | None = None
    ransomware_live_api_key: SecretStr | None = None
    cf_radar_token: SecretStr | None = None
    abusech_auth_key: SecretStr | None = None

    # --- API / auth / alerts (Plan 3) ---
    # base64 of 32 random bytes; required only when the secret box is used.
    secrets_key: SecretStr | None = None
    # true in production: the API refuses to start without a valid SECRETS_KEY.
    require_secrets_key: bool = False
    public_read: bool = True
    api_docs: bool = False
    cors_origins: list[str] = []
    trusted_proxy_cidrs: list[str] = []
    trust_cf_connecting_ip: bool = False
    jwt_issuer: str = "cvenom"
    jwt_audience: str = "cvenom-api"
    access_ttl_minutes: int = 15
    refresh_ttl_days: int = 30
    jwt_rotation_days: int = 7
    max_body_bytes: int = 65536
    rate_anon_per_min: int = 60
    rate_login_per_15min_ip: int = 10
    # Per email AND source network (/24, /56), well above the per-IP limit: neither one IP
    # nor many IPs elsewhere can lock an address out.
    rate_login_per_15min_email: int = 100
    rate_authed_per_min: int = 300
    # Failed MFA codes: 5 per 15 minutes, per user AND per IP (fail closed).
    rate_mfa_per_15min_user: int = 5
    rate_mfa_per_15min_ip: int = 5
    rate_alert_test_per_min: int = 5
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_username: str | None = None
    smtp_password: SecretStr | None = None
    smtp_from_addr: str | None = None
    smtp_starttls: bool = True
    # Where users open CVEnom, e.g. https://cvenom.example.com: links in the brief email. Unset = no links.
    app_url: str | None = None
    # Who runs this deployment and how to reach them: public, shown on the policy pages.
    operator_name: str | None = None
    contact_email: str | None = None

    @field_validator("app_url")
    @classmethod
    def _check_app_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        parts = urlsplit(value.strip())
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("APP_URL must be an http(s) URL")
        return value.strip().rstrip("/")

    @field_validator(
        "nvd_api_key", "vulncheck_api_token", "github_token", "maxmind_license_key",
        "ransomware_live_api_key", "cf_radar_token", "abusech_auth_key",
        "secrets_key", "smtp_password",
        mode="before",
    )
    @classmethod
    def _empty_secret_is_none(cls, v):
        # An empty env value (KEY=) means "not configured".
        if isinstance(v, str) and v == "":
            return None
        if isinstance(v, SecretStr) and v.get_secret_value() == "":
            return None
        return v

    @field_validator("cors_origins")
    @classmethod
    def _valid_origins(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for entry in v:
            raw = entry.strip()
            if raw.endswith("/"):
                raw = raw[:-1]
            try:
                u = urlsplit(raw)
                port = u.port  # validates the port
            except ValueError:
                raise ValueError(f"invalid cors_origins entry: {entry!r}") from None
            bad = (
                "*" in raw
                or u.scheme not in ("http", "https")
                or not u.hostname
                or "@" in u.netloc
                or u.path
                or u.query
                or u.fragment
                or "?" in raw
                or "#" in raw
            )
            if bad:
                raise ValueError(f"cors_origins entry must be a bare origin: {entry!r}")
            host = u.hostname  # urlsplit lowercases the host
            if ":" in host:
                host = f"[{host}]"
            default = 443 if u.scheme == "https" else 80
            netloc = host if port in (None, default) else f"{host}:{port}"
            out.append(f"{u.scheme}://{netloc}")
        return out

    @field_validator("trusted_proxy_cidrs")
    @classmethod
    def _valid_cidrs(cls, v: list[str]) -> list[str]:
        for entry in v:
            try:
                ipaddress.ip_network(entry, strict=False)
            except ValueError:
                raise ValueError(f"invalid trusted_proxy_cidrs entry: {entry!r}") from None
        return v


@lru_cache
def get_settings() -> Settings:
    return Settings()
