"""Host normalization and longest-prefix segment-safe request routing."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from devdoor.core.config import (
    DEFAULT_UPSTREAM_HOST,
    GlobalConfig,
    LogMode,
    ProjectConfig,
    RouteConfig,
    ServiceConfig,
)


@dataclass(frozen=True, slots=True)
class RouteMatch:
    """Resolved upstream target and forwarding policy for an incoming request."""

    domain: str
    port: int
    matched_prefix: str | None
    target_path: str
    strip_prefix: bool
    cors: bool
    log_mode: LogMode
    upstream_host: str = DEFAULT_UPSTREAM_HOST


@dataclass(frozen=True, slots=True)
class _CompiledService:
    domain: str
    default_port: int
    default_host: str
    routes: tuple[RouteConfig, ...]
    cors: bool
    log_mode: LogMode


def normalize_host(host: str) -> str:
    """Normalize an incoming ``Host`` header value by stripping whitespace, dot, and port."""
    cleaned = host.strip().lower()
    if cleaned.startswith("["):
        end_bracket = cleaned.find("]")
        if end_bracket != -1:
            cleaned = cleaned[1:end_bracket]
    elif ":" in cleaned:
        cleaned = cleaned.split(":", 1)[0]
    return cleaned.rstrip(".")


def _split_target(raw_target: str) -> tuple[str, str | None]:
    if not raw_target:
        return "/", None
    path, has_query, query = raw_target.partition("?")
    normalized_path = path if path.startswith("/") else f"/{path}"
    return normalized_path, query if has_query else None


def _matches_prefix(path: str, prefix: str) -> bool:
    if path == prefix:
        return True
    if not path.startswith(prefix):
        return False
    return prefix == "/" or prefix.endswith("/") or path[len(prefix)] == "/"


def _build_target_path(path: str, query: str | None, route: RouteConfig | None) -> str:
    if route is None or not route.strip_prefix or route.path == "/":
        base = path
    else:
        remainder = path[len(route.path) :]
        base = remainder if remainder else "/"
    return f"{base}?{query}" if query is not None else base


def _compile_table(
    services: Iterable[ServiceConfig],
    *,
    default_cors: bool,
    default_log_mode: LogMode,
    default_host: str = DEFAULT_UPSTREAM_HOST,
) -> dict[str, _CompiledService]:
    table: dict[str, _CompiledService] = {}
    for service in services:
        domain = normalize_host(service.domain)
        sorted_routes = tuple(
            sorted(service.routes, key=lambda route: len(route.path), reverse=True)
        )
        table[domain] = _CompiledService(
            domain=domain,
            default_port=service.port,
            default_host=service.host or default_host,
            routes=sorted_routes,
            cors=default_cors if service.cors is None else service.cors,
            log_mode=default_log_mode if service.log_mode is None else service.log_mode,
        )
    return table


class Router:
    """Thread- and task-safe router supporting longest-prefix matching and atomic reload."""

    def __init__(self, table: dict[str, _CompiledService] | None = None) -> None:
        self._table: dict[str, _CompiledService] = dict(table or {})

    @classmethod
    def from_project(
        cls,
        project: ProjectConfig,
        *,
        default_host: str = DEFAULT_UPSTREAM_HOST,
    ) -> Router:
        """Build a ``Router`` from a validated ``ProjectConfig``."""
        table = _compile_table(
            project.services,
            default_cors=project.cors,
            default_log_mode=project.log_mode,
            default_host=default_host,
        )
        return cls(table)

    @classmethod
    def from_global(cls, config: GlobalConfig) -> Router:
        """Build a ``Router`` from a ``GlobalConfig`` domain registry."""
        table = _compile_table(
            config.domains.values(),
            default_cors=config.cors,
            default_log_mode=config.log_mode,
            default_host=config.upstream_host,
        )
        return cls(table)

    @property
    def domains(self) -> tuple[str, ...]:
        """Return currently configured domain names."""
        return tuple(self._table.keys())

    def has_domain(self, host: str) -> bool:
        """Check whether ``host`` matches a configured domain."""
        return normalize_host(host) in self._table

    def reload_global(self, config: GlobalConfig) -> None:
        """Atomically swap routing entries from ``config``."""
        self._table = _compile_table(
            config.domains.values(),
            default_cors=config.cors,
            default_log_mode=config.log_mode,
            default_host=config.upstream_host,
        )

    def match(self, host: str, raw_target: str) -> RouteMatch | None:
        """Resolve ``host`` and ``raw_target`` to a ``RouteMatch`` or ``None``."""
        table = self._table
        service = table.get(normalize_host(host))
        if service is None:
            return None

        path, query = _split_target(raw_target)
        for route in service.routes:
            if _matches_prefix(path, route.path):
                return RouteMatch(
                    domain=service.domain,
                    port=route.port,
                    matched_prefix=route.path,
                    target_path=_build_target_path(path, query, route),
                    strip_prefix=route.strip_prefix,
                    cors=service.cors,
                    log_mode=service.log_mode,
                    upstream_host=route.host or service.default_host,
                )

        return RouteMatch(
            domain=service.domain,
            port=service.default_port,
            matched_prefix=None,
            target_path=_build_target_path(path, query, None),
            strip_prefix=False,
            cors=service.cors,
            log_mode=service.log_mode,
            upstream_host=service.default_host,
        )
