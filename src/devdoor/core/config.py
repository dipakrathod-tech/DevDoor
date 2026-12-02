"""Configuration discovery, validation, runtime paths, and registry locking."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import os
import re
import sys
import tempfile
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, NamedTuple, cast
from urllib.parse import urlsplit

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    ValidationInfo,
    field_validator,
    model_validator,
)

if sys.platform != "win32":
    import fcntl
else:
    import msvcrt

DEFAULT_HTTP_PORT = 10080
DEFAULT_HTTPS_PORT = 10443
DEFAULT_TLD = ".test"
DEFAULT_UPSTREAM_HOST = "127.0.0.1"
DEFAULT_CONNECT_TIMEOUT_S = 5.0
DEFAULT_INSPECTOR_MAX_EXCHANGES = 1000
MAX_DOMAIN_LENGTH = 253
CONFIG_FILENAMES = ("devdoor.yaml", ".devdoor.yaml")

LogMode = Literal["full", "minimal", "off"]

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_DURATION_TOKEN_RE = re.compile(r"(\d+)([smhd])")
_DURATION_UNITS: dict[str, int] = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_default_tld(raw: str) -> str:
    """Validate and normalize a TLD suffix (e.g. ``test`` or ``.localhost``)."""
    trimmed = raw.strip()
    if not trimmed or any(ch.isspace() for ch in trimmed) or trimmed.endswith("."):
        raise ValueError(f"Invalid default TLD: {raw!r}")
    label = trimmed.lstrip(".").lower()
    if not label or "." in label or not _LABEL_RE.fullmatch(label):
        raise ValueError(f"Invalid default TLD: {raw!r}")
    return f".{label}"


def normalize_upstream_host(raw: str) -> str:
    """Validate and normalize a local upstream IP/hostname (supports IPv4, IPv6, localhost)."""
    cleaned = raw.strip().lower()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1].strip()
    if (
        not cleaned
        or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in cleaned)
        or any(ch in cleaned for ch in ("/", "\\", "?", "#", "@"))
    ):
        raise ValueError(f"Invalid upstream host: {raw!r}")
    if ":" not in cleaned and not all(ch.isalnum() or ch in ".-" for ch in cleaned):
        raise ValueError(f"Invalid upstream host: {raw!r}")
    return cleaned


def format_host_port(host: str, port: int) -> str:
    """Format ``host:port`` safely, bracketing IPv6 literals."""
    normalized = normalize_upstream_host(host)
    bracketed = f"[{normalized}]" if ":" in normalized else normalized
    return f"{bracketed}:{port}"


class SafeUrlParts(NamedTuple):
    """Parsed URL components with validated port and lowercased scheme/host."""

    scheme: str
    hostname: str
    port: int | None
    path: str
    query: str
    fragment: str
    username: str | None
    password: str | None


def safe_urlsplit(raw: str) -> SafeUrlParts | None:
    """Split a URL safely without raising on invalid ports or control characters."""
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in raw) or "\\" in raw:
        return None
    try:
        parsed = urlsplit(raw)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return None
    return SafeUrlParts(
        scheme=parsed.scheme.lower(),
        hostname=(host or "").rstrip(".").lower(),
        port=port,
        path=parsed.path,
        query=parsed.query,
        fragment=parsed.fragment,
        username=parsed.username,
        password=parsed.password,
    )


def normalize_cors_origin(raw: str) -> str:
    """Validate and canonicalize an HTTP(S) CORS Origin value."""
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"Invalid control character in CORS origin: {raw!r}")
    cleaned = raw.strip().rstrip("/")
    if not cleaned:
        raise ValueError("CORS origin must not be empty.")
    parts = safe_urlsplit(cleaned)
    if parts is None:
        raise ValueError(f"Invalid CORS origin: {raw!r}")
    scheme, host, port, path, query, fragment, user, pwd = parts
    if (
        scheme not in {"http", "https"}
        or not host
        or user is not None
        or pwd is not None
        or path not in {"", "/"}
        or query
        or fragment
    ):
        raise ValueError(f"Invalid CORS origin (must be scheme://host[:port]): {raw!r}")
    bracketed = f"[{host}]" if ":" in host else host
    default_port = 80 if scheme == "http" else 443
    port_suffix = f":{port}" if port is not None and port != default_port else ""
    return f"{scheme}://{bracketed}{port_suffix}"


def parse_log_mode(raw: str) -> LogMode:
    """Parse ``full``, ``minimal``, or ``off`` into a validated ``LogMode`` literal."""
    cleaned = raw.strip().lower()
    if cleaned == "full":
        return "full"
    if cleaned == "minimal":
        return "minimal"
    if cleaned == "off":
        return "off"
    raise ValueError(f"log-mode must be full, minimal, or off; got {raw!r}")


def parse_duration_seconds(raw: str) -> int:
    """Parse durations like ``90``, ``30m``, ``2h``, or ``1h30m`` into positive seconds."""
    text = raw.strip().lower()
    if text.isdigit():
        seconds = int(text)
    else:
        pos = 0
        seconds = 0
        for match in _DURATION_TOKEN_RE.finditer(text):
            if match.start() != pos:
                raise ValueError(f"Invalid duration format: {raw!r}")
            seconds += int(match.group(1)) * _DURATION_UNITS[match.group(2)]
            pos = match.end()
        if pos != len(text) or seconds <= 0:
            raise ValueError(f"Invalid duration format: {raw!r}")
    if seconds <= 0:
        raise ValueError("Duration must be greater than 0")
    return seconds


class ConfigError(ValueError):
    """Raised when DevDoor configuration is missing or invalid."""


class ConfigNotFoundError(ConfigError):
    """Raised when no project config file can be discovered."""


@dataclass(frozen=True, slots=True)
class DevDoorPaths:
    """Resolved filesystem layout under ``~/.devdoor`` (or ``DEVDOOR_HOME``)."""

    home: Path

    @property
    def config_file(self) -> Path:
        return self.home / "config.yaml"

    @property
    def config_lock(self) -> Path:
        return self.home / "config.lock"

    @property
    def auth_file(self) -> Path:
        return self.home / "auth.json"

    @property
    def daemon_file(self) -> Path:
        return self.home / "daemon.json"

    @property
    def inspector_db(self) -> Path:
        return self.home / "inspector.db"

    @property
    def ca_dir(self) -> Path:
        return self.home / "ca"

    @property
    def certs_dir(self) -> Path:
        return self.home / "certs"

    @property
    def logs_dir(self) -> Path:
        return self.home / "logs"


@dataclass(frozen=True, slots=True)
class DomainValidation:
    """Result of validating and normalizing a domain name."""

    domain: str
    warnings: tuple[str, ...]


def resolve_paths(home_override: Path | None = None) -> DevDoorPaths:
    """Resolve DevDoor runtime directory paths, honoring ``DEVDOOR_HOME``."""
    if home_override is not None:
        return DevDoorPaths(home=home_override.expanduser().resolve())
    env_home = os.environ.get("DEVDOOR_HOME", "").strip()
    if env_home:
        return DevDoorPaths(home=Path(env_home).expanduser().resolve())
    return DevDoorPaths(home=(Path.home() / ".devdoor").resolve())


def validate_domain(raw: str, *, default_tld: str = DEFAULT_TLD) -> DomainValidation:
    """Validate and normalize a domain name, applying ``default_tld`` to bare labels."""
    stripped = raw.strip()
    if not stripped or any(ch.isspace() for ch in stripped) or ":" in stripped or "*" in stripped:
        raise ConfigError(f"Invalid domain name: {raw!r}")

    candidate = stripped.rstrip(".").lower()
    if not candidate:
        raise ConfigError(f"Invalid domain name: {raw!r}")

    if "." not in candidate:
        tld = default_tld.strip().lower().lstrip(".")
        if not tld:
            raise ConfigError(f"Invalid default TLD: {default_tld!r}")
        candidate = f"{candidate}.{tld}"

    if len(candidate) > MAX_DOMAIN_LENGTH:
        raise ConfigError(f"Domain exceeds {MAX_DOMAIN_LENGTH} characters: {candidate!r}")

    labels = candidate.split(".")
    for label in labels:
        if not _LABEL_RE.fullmatch(label):
            raise ConfigError(f"Invalid domain label {label!r} in {candidate!r}")

    warnings: list[str] = []
    if candidate.endswith(".local"):
        warnings.append(
            f"Domain {candidate!r} uses '.local', which may conflict with mDNS resolvers."
        )
    return DomainValidation(domain=candidate, warnings=tuple(warnings))


def _ensure_secure_dir(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        os.chmod(directory, 0o700)


def _reject_bool_int(value: object, *, label: str = "integer") -> object:
    if isinstance(value, bool):
        raise ValueError(f"Expected {label}, not a boolean.")
    return value


class RouteConfig(BaseModel):
    """Path-prefix upstream route rule for a local or tunneled service."""

    model_config = ConfigDict(extra="forbid")

    path: str
    port: int = Field(ge=1, le=65535)
    host: str | None = None
    strip_prefix: bool = True

    @field_validator("port", mode="before")
    @classmethod
    def _validate_port_type(cls, value: object) -> object:
        return _reject_bool_int(value, label="port 1..65535")

    @field_validator("host")
    @classmethod
    def _validate_host(cls, value: str | None) -> str | None:
        return normalize_upstream_host(value) if value is not None else None

    @field_validator("path")
    @classmethod
    def _normalize_path(cls, value: str) -> str:
        trimmed = value.strip()
        if not trimmed or not trimmed.startswith("/"):
            raise ValueError(f"Route path must start with '/': {value!r}")
        if any(ch.isspace() or ch in {"?", "#"} for ch in trimmed):
            raise ValueError(f"Route path must not contain spaces, '?' or '#': {value!r}")
        if len(trimmed) > 1:
            trimmed = trimmed.rstrip("/")
        return trimmed


def _empty_routes() -> list[RouteConfig]:
    return []


def _empty_domains() -> dict[str, RegisteredService]:
    return {}


class ServiceConfig(BaseModel):
    """A domain entry mapping traffic to a primary port and optional path routes."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = None
    domain: str
    port: int = Field(ge=1, le=65535)
    host: str | None = None
    routes: list[RouteConfig] = Field(default_factory=_empty_routes)
    cors: bool | None = None
    log_mode: LogMode | None = None

    @field_validator("port", mode="before")
    @classmethod
    def _validate_port_type(cls, value: object) -> object:
        return _reject_bool_int(value, label="port 1..65535")

    @field_validator("host")
    @classmethod
    def _validate_host(cls, value: str | None) -> str | None:
        return normalize_upstream_host(value) if value is not None else None

    @field_validator("domain")
    @classmethod
    def _normalize_domain_field(cls, value: str, info: ValidationInfo) -> str:
        raw_ctx: object = info.context
        context = cast(dict[str, object], raw_ctx) if isinstance(raw_ctx, dict) else {}
        raw_tld = context.get("default_tld", DEFAULT_TLD)
        default_tld = raw_tld if isinstance(raw_tld, str) else DEFAULT_TLD
        return validate_domain(value, default_tld=default_tld).domain

    @model_validator(mode="after")
    def _validate_unique_routes(self) -> ServiceConfig:
        seen_paths: set[str] = set()
        for route in self.routes:
            if route.path in seen_paths:
                raise ValueError(f"Duplicate route path {route.path!r} on domain {self.domain!r}")
            seen_paths.add(route.path)
        return self


class RegisteredService(ServiceConfig):
    """Service entry persisted inside global ``~/.devdoor/config.yaml``."""

    project_dir: str | None = None


class ProjectConfig(BaseModel):
    """Validated ``devdoor.yaml`` / ``.devdoor.yaml`` project configuration."""

    model_config = ConfigDict(extra="forbid")

    services: list[ServiceConfig] = Field(min_length=1)
    log_mode: LogMode = "full"
    cors: bool = False

    @model_validator(mode="after")
    def _validate_unique_domains(self) -> ProjectConfig:
        seen_domains: set[str] = set()
        for service in self.services:
            if service.domain in seen_domains:
                raise ValueError(f"Duplicate service domain: {service.domain!r}")
            seen_domains.add(service.domain)
        return self


class GlobalConfig(BaseModel):
    """Global DevDoor runtime configuration and active domain registry."""

    model_config = ConfigDict(extra="forbid")

    relay_url: str | None = None
    default_tld: str | None = None
    log_mode: LogMode = "full"
    cors: bool = False
    cors_allowed_origins: list[str] = Field(default_factory=list)
    record_secrets: bool = False
    http_port: int = Field(default=DEFAULT_HTTP_PORT, ge=1, le=65535)
    https_port: int = Field(default=DEFAULT_HTTPS_PORT, ge=1, le=65535)
    control_port: int = Field(default=0, ge=0, le=65535)
    upstream_host: str = DEFAULT_UPSTREAM_HOST
    connect_timeout_seconds: float = Field(default=DEFAULT_CONNECT_TIMEOUT_S, gt=0.0, le=300.0)
    inspector_max_exchanges: int = Field(default=DEFAULT_INSPECTOR_MAX_EXCHANGES, ge=1, le=100_000)
    domains: dict[str, RegisteredService] = Field(default_factory=_empty_domains)

    @field_validator(
        "http_port",
        "https_port",
        "control_port",
        "inspector_max_exchanges",
        mode="before",
    )
    @classmethod
    def _validate_int_fields(cls, value: object) -> object:
        return _reject_bool_int(value)

    @field_validator("default_tld")
    @classmethod
    def _validate_default_tld(cls, value: str | None) -> str | None:
        return parse_default_tld(value) if value is not None else None

    @field_validator("upstream_host")
    @classmethod
    def _validate_upstream_host(cls, value: str) -> str:
        return normalize_upstream_host(value)

    @field_validator("cors_allowed_origins")
    @classmethod
    def _validate_cors_origins(cls, value: list[str]) -> list[str]:
        return list(dict.fromkeys(normalize_cors_origin(item) for item in value))

    @model_validator(mode="after")
    def _validate_ports_and_domain_keys(self) -> GlobalConfig:
        if self.http_port == self.https_port:
            raise ValueError(f"http_port and https_port must be distinct (both {self.http_port}).")
        if self.control_port != 0 and self.control_port in {self.http_port, self.https_port}:
            raise ValueError(
                f"control_port ({self.control_port}) cannot match http_port or https_port."
            )
        effective_tld = self.default_tld or DEFAULT_TLD
        normalized: dict[str, RegisteredService] = {}
        for key, entry in self.domains.items():
            key_norm = validate_domain(key, default_tld=effective_tld).domain
            if key_norm != entry.domain:
                raise ValueError(
                    f"Registered domain key {key!r} does not match service domain {entry.domain!r}"
                )
            normalized[key_norm] = entry
        self.domains = normalized
        return self


@dataclass(frozen=True, slots=True)
class LoadedProjectConfig:
    """Loaded project config together with source path and non-fatal warnings."""

    config_path: Path
    project: ProjectConfig
    warnings: tuple[str, ...]


def discover_project_config(
    *,
    start_dir: Path | None = None,
    config_path: Path | None = None,
) -> Path:
    """Locate ``devdoor.yaml`` or ``.devdoor.yaml`` searching upward from ``start_dir``."""
    if config_path is not None:
        resolved = config_path.expanduser().resolve()
        if not resolved.is_file():
            raise ConfigNotFoundError(f"Config file not found: {resolved}")
        return resolved

    current = (start_dir or Path.cwd()).expanduser().resolve()
    if current.is_file():
        current = current.parent

    for directory in (current, *current.parents):
        for filename in CONFIG_FILENAMES:
            candidate = directory / filename
            if candidate.is_file():
                return candidate

    raise ConfigNotFoundError(
        f"No devdoor.yaml or .devdoor.yaml found searching upward from {current}"
    )


def _read_yaml_mapping(path: Path) -> dict[str, object]:
    try:
        text = path.read_text(encoding="utf-8")
        raw = yaml.safe_load(text)
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"Failed to read YAML config {path}: {exc}") from exc

    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ConfigError(f"Config file {path} must contain a top-level YAML mapping.")
    mapping = cast(dict[object, object], raw)
    return {str(k): v for k, v in mapping.items()}


def load_project_config(
    *,
    start_dir: Path | None = None,
    config_path: Path | None = None,
    default_tld: str = DEFAULT_TLD,
) -> LoadedProjectConfig:
    """Discover, parse, and validate a ``devdoor.yaml`` / ``.devdoor.yaml`` file."""
    path = discover_project_config(start_dir=start_dir, config_path=config_path)
    raw = _read_yaml_mapping(path)

    try:
        project = ProjectConfig.model_validate(raw, context={"default_tld": default_tld})
    except ValidationError as exc:
        raise ConfigError(f"Invalid project config in {path}: {exc}") from exc

    warnings: list[str] = []
    for service in project.services:
        warnings.extend(validate_domain(service.domain, default_tld=default_tld).warnings)

    return LoadedProjectConfig(
        config_path=path,
        project=project,
        warnings=tuple(dict.fromkeys(warnings)),
    )


@contextmanager
def with_config_lock(paths: DevDoorPaths | None = None) -> Generator[Path]:
    """Acquire an exclusive advisory lock on ``~/.devdoor/config.lock``."""
    resolved = paths or resolve_paths()
    _ensure_secure_dir(resolved.home)
    lock_path = resolved.config_lock

    with lock_path.open("a+b") as lock_file:
        if sys.platform != "win32":
            os.chmod(lock_path, 0o600)
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        else:
            lock_file.seek(0, os.SEEK_END)
            if lock_file.tell() == 0:
                lock_file.write(b"\0")
                lock_file.flush()
            lock_file.seek(0)
            msvcrt.locking(lock_file.fileno(), msvcrt.LK_LOCK, 1)

        try:
            yield lock_path
        finally:
            if sys.platform != "win32":
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
            else:
                lock_file.seek(0)
                msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)


def _read_global_config_unlocked(paths: DevDoorPaths) -> GlobalConfig:
    if not paths.config_file.exists():
        return GlobalConfig()
    raw = _read_yaml_mapping(paths.config_file)
    try:
        return GlobalConfig.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(f"Invalid global config in {paths.config_file}: {exc}") from exc


def load_global_config(paths: DevDoorPaths | None = None) -> GlobalConfig:
    """Load global configuration from ``~/.devdoor/config.yaml``."""
    resolved = paths or resolve_paths()
    return _read_global_config_unlocked(resolved)


def atomic_write_text(target: Path, content: str, *, mode: int = 0o600) -> None:
    """Atomically write UTF-8 text to ``target`` with secure permissions."""
    _ensure_secure_dir(target.parent)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target.parent,
            prefix=f".{target.name}-",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(content)
        if sys.platform != "win32":
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
        tmp_path = None
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def _write_global_config_unlocked(config: GlobalConfig, paths: DevDoorPaths) -> None:
    payload = yaml.safe_dump(config.model_dump(mode="json", exclude_none=True), sort_keys=False)
    atomic_write_text(paths.config_file, payload, mode=0o600)


def save_global_config(config: GlobalConfig, paths: DevDoorPaths | None = None) -> None:
    """Persist ``config`` atomically under ``with_config_lock``."""
    resolved = paths or resolve_paths()
    with with_config_lock(resolved):
        _write_global_config_unlocked(config, resolved)


def mutate_global_config(
    mutator: Callable[[GlobalConfig], GlobalConfig],
    *,
    paths: DevDoorPaths | None = None,
) -> GlobalConfig:
    """Atomically read, transform, and save ``~/.devdoor/config.yaml`` under ``config.lock``."""
    resolved = paths or resolve_paths()
    with with_config_lock(resolved):
        current = _read_global_config_unlocked(resolved)
        updated = mutator(current)
        _write_global_config_unlocked(updated, resolved)
        return updated
