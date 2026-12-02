"""Relay endpoint resolution, credential persistence, and OAuth/token login flows."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import os
import time
import webbrowser
from collections.abc import Callable
from pathlib import Path
from typing import cast
from urllib.parse import urlsplit

import aiohttp
from pydantic import BaseModel, ConfigDict, ValidationError

from devdoor.core.config import (
    DevDoorPaths,
    atomic_write_text,
    load_global_config,
    resolve_paths,
)
from devdoor.tunnel.httperr import (
    ManagedHttpClient,
    RelayRequestError,
    decode_json_response,
    format_http_error,
    format_network_error,
)

DEFAULT_RELAY_URL = "https://relay.dipakrathod.me"


class AuthCredentials(BaseModel):
    """Stored CLI authentication state persisted in ``~/.devdoor/auth.json``."""

    model_config = ConfigDict(extra="forbid")

    token: str
    name: str = ""
    email: str = ""
    relay_url: str = DEFAULT_RELAY_URL


def _is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    cleaned = host.strip("[]").rstrip(".").lower()
    if cleaned == "localhost" or cleaned.endswith(".localhost"):
        return True
    candidate_ip = cleaned.split("%", 1)[0]
    try:
        return ipaddress.ip_address(candidate_ip).is_loopback
    except ValueError:
        return False


def is_insecure_relay_allowed(explicit: bool = False) -> bool:
    """Return whether explicit flag or ``DEVDOOR_ALLOW_INSECURE_RELAY`` permits plaintext relays."""
    if explicit:
        return True
    raw = os.environ.get("DEVDOOR_ALLOW_INSECURE_RELAY", "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def _reject_unsafe_url_chars(value: str, *, allow_quotes: bool = True) -> None:
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in value) or "\\" in value:
        raise ValueError(f"Unsafe whitespace or control characters in URL: {value!r}")
    if not allow_quotes and any(ch in value for ch in ('"', "'")):
        raise ValueError(f"Unsafe quote character in URL: {value!r}")


def normalize_relay_url(raw: str, *, allow_insecure: bool = False) -> str:
    """Normalize an HTTP/WS relay base URL and require HTTPS on non-loopback hosts."""
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"Unsafe control characters in URL: {raw!r}")
    cleaned = raw.strip().rstrip("/")
    if not cleaned:
        raise ValueError("Relay URL must not be empty.")
    _reject_unsafe_url_chars(cleaned)
    lower = cleaned.lower()
    if lower.startswith("wss://"):
        cleaned = "https://" + cleaned[6:]
    elif lower.startswith("ws://"):
        cleaned = "http://" + cleaned[5:]
    elif lower.startswith("https://"):
        cleaned = "https://" + cleaned[8:]
    elif lower.startswith("http://"):
        cleaned = "http://" + cleaned[7:]
    else:
        raise ValueError(f"Relay URL must use https:// or http://: {raw!r}")
    try:
        parsed = urlsplit(cleaned)
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid relay URL {raw!r}: {exc}") from exc
    if not host or parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Relay URL must include a clean host without credentials: {raw!r}")
    if parsed.query or parsed.fragment:
        raise ValueError(f"Relay base URL must not contain query or fragment components: {raw!r}")
    if (
        parsed.scheme == "http"
        and not is_insecure_relay_allowed(allow_insecure)
        and not _is_loopback_host(host)
    ):
        raise ValueError(
            f"Non-loopback relay URL must use https:// (got {raw!r}); "
            "pass --allow-insecure-relay to override."
        )
    normalized_host = host.lower()
    canonical_host = f"[{normalized_host}]" if ":" in normalized_host else normalized_host
    default_port = 443 if parsed.scheme == "https" else 80
    port_suffix = f":{port}" if port is not None and port != default_port else ""
    base_path = parsed.path.rstrip("/")
    return f"{parsed.scheme}://{canonical_host}{port_suffix}{base_path}"


def _validate_browser_auth_url(auth_url: str, *, allow_insecure: bool = False) -> str:
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in auth_url):
        raise ValueError(f"Unsafe auth_url returned by relay: {auth_url!r}")
    cleaned = auth_url.strip()
    try:
        _reject_unsafe_url_chars(cleaned, allow_quotes=False)
        parsed = urlsplit(cleaned)
        host = parsed.hostname
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"Unsafe auth_url returned by relay: {auth_url!r}") from exc
    scheme = parsed.scheme.lower()
    if (
        scheme not in {"https", "http"}
        or not host
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError(f"Unsafe auth_url returned by relay: {auth_url!r}")
    if (
        scheme == "http"
        and not is_insecure_relay_allowed(allow_insecure)
        and not _is_loopback_host(host)
    ):
        raise ValueError(f"Unsafe plaintext auth_url returned by relay: {auth_url!r}")
    return cleaned


def resolve_relay_with_source(
    *,
    cli_relay: str | None = None,
    paths: DevDoorPaths | None = None,
    allow_insecure: bool = False,
) -> tuple[str, str]:
    """Resolve ``(relay_url, source)`` (--relay > env > config > auth > default)."""
    if cli_relay is not None:
        return normalize_relay_url(cli_relay, allow_insecure=allow_insecure), "cli"

    env_relay = os.environ.get("DEVDOOR_RELAY_URL", "").strip()
    if env_relay:
        return normalize_relay_url(env_relay, allow_insecure=allow_insecure), "env"

    cfg = load_global_config(paths)
    if cfg.relay_url and cfg.relay_url.strip():
        return normalize_relay_url(cfg.relay_url, allow_insecure=allow_insecure), "config"

    creds = load_credentials(paths)
    if creds is not None and creds.relay_url and creds.relay_url.strip():
        return normalize_relay_url(creds.relay_url, allow_insecure=allow_insecure), "auth"

    return DEFAULT_RELAY_URL, "default"


def resolve_relay_url(
    *,
    cli_relay: str | None = None,
    paths: DevDoorPaths | None = None,
    allow_insecure: bool = False,
) -> str:
    """Resolve relay base URL across CLI, env, config.yaml, auth.json, and default."""
    relay_url, _ = resolve_relay_with_source(
        cli_relay=cli_relay,
        paths=paths,
        allow_insecure=allow_insecure,
    )
    return relay_url


def relay_ws_url(http_relay_url: str, *, allow_insecure: bool = False) -> str:
    """Convert an HTTP(S) relay base URL to its ``/ws/tunnel`` WebSocket URL."""
    base = normalize_relay_url(http_relay_url, allow_insecure=allow_insecure)
    if base.startswith("https://"):
        return "wss://" + base.removeprefix("https://") + "/ws/tunnel"
    return "ws://" + base.removeprefix("http://") + "/ws/tunnel"


def load_credentials(paths: DevDoorPaths | None = None) -> AuthCredentials | None:
    """Load credentials from ``~/.devdoor/auth.json`` if present and valid."""
    resolved = paths or resolve_paths()
    auth_file: Path = resolved.auth_file
    if not auth_file.is_file():
        return None
    try:
        return AuthCredentials.model_validate_json(auth_file.read_text(encoding="utf-8"))
    except OSError, ValidationError:
        return None


def save_credentials(
    credentials: AuthCredentials,
    *,
    paths: DevDoorPaths | None = None,
) -> None:
    """Atomically write ``auth.json`` with ``0600`` permissions on POSIX."""
    resolved = paths or resolve_paths()
    atomic_write_text(
        resolved.auth_file,
        credentials.model_dump_json(indent=2),
        mode=0o600,
    )


def clear_credentials(*, paths: DevDoorPaths | None = None) -> bool:
    """Remove ``~/.devdoor/auth.json`` if present; return whether a file existed."""
    resolved = paths or resolve_paths()
    if not resolved.auth_file.exists():
        return False
    resolved.auth_file.unlink(missing_ok=True)
    return True


def resolve_auth_token(
    *,
    paths: DevDoorPaths | None = None,
    relay_url: str | None = None,
) -> str | None:
    """Resolve auth token following ``DEVDOOR_TOKEN > ~/.devdoor/auth.json``.

    When ``relay_url`` is given, saved credentials in ``auth.json`` are only
    returned if their ``relay_url`` matches the canonical target relay URL.
    """
    env_token = os.environ.get("DEVDOOR_TOKEN", "").strip()
    if env_token:
        return env_token
    creds = load_credentials(paths)
    if creds is None or not creds.token:
        return None
    if relay_url is not None:
        try:
            target = normalize_relay_url(relay_url, allow_insecure=True)
            saved = normalize_relay_url(creds.relay_url, allow_insecure=True)
        except ValueError:
            return None
        if target != saved:
            return None
    return creds.token


def describe_missing_auth(relay_url: str, *, paths: DevDoorPaths | None = None) -> str:
    """Return a targeted guidance message when no usable token matches ``relay_url``."""
    creds = load_credentials(paths)
    if creds is not None and creds.token:
        return (
            f"Saved credentials belong to {creds.relay_url}, not {relay_url}. "
            f"Run 'devdoor login --relay {relay_url}' or set DEVDOOR_TOKEN."
        )
    return "Not logged in. Run 'devdoor login' first."


def _extract_identity_fields(mapping: dict[object, object]) -> tuple[str, str]:
    source: dict[object, object] = mapping
    nested = mapping.get("user")
    if isinstance(nested, dict):
        source = cast(dict[object, object], nested)
    raw_name = source.get("name")
    raw_email = source.get("email")
    return (
        raw_name if isinstance(raw_name, str) else "",
        raw_email if isinstance(raw_email, str) else "",
    )


class AuthClient(ManagedHttpClient):
    """Async REST client for relay token verification and CLI browser login."""

    def __init__(
        self,
        *,
        paths: DevDoorPaths | None = None,
        session: aiohttp.ClientSession | None = None,
        timeout_seconds: float = 15.0,
        allow_insecure: bool = False,
    ) -> None:
        super().__init__(session=session, timeout_seconds=timeout_seconds)
        self._paths = paths or resolve_paths()
        self._allow_insecure = allow_insecure

    async def verify_token(self, token: str, *, relay_url: str) -> AuthCredentials:
        """Validate ``token`` via ``GET /api/me`` and return ``AuthCredentials``."""
        base = normalize_relay_url(relay_url, allow_insecure=self._allow_insecure)
        cleaned_token = token.strip()
        if not cleaned_token:
            raise RelayRequestError("Authentication token must not be empty.")
        try:
            async with self._session().get(
                f"{base}/api/me",
                headers={"Authorization": f"Bearer {cleaned_token}"},
            ) as resp:
                data = await decode_json_response(resp)
        except (aiohttp.ClientError, TimeoutError, OSError) as exc:
            raise format_network_error(exc, base) from exc

        name, email = _extract_identity_fields(cast(dict[object, object], data))
        return AuthCredentials(
            token=cleaned_token,
            name=name,
            email=email,
            relay_url=base,
        )

    async def login_with_token(self, token: str, *, relay_url: str) -> AuthCredentials:
        """Validate ``token`` against the relay and persist ``auth.json``."""
        creds = await self.verify_token(token, relay_url=relay_url)
        save_credentials(creds, paths=self._paths)
        return creds

    async def start_cli_auth(
        self,
        *,
        relay_url: str,
        provider: str | None = None,
    ) -> tuple[str, str]:
        """Initiate CLI device-poll login via ``POST /api/auth/cli``."""
        base = normalize_relay_url(relay_url, allow_insecure=self._allow_insecure)
        body = {"provider": provider} if provider else {}
        try:
            async with self._session().post(f"{base}/api/auth/cli", json=body) as resp:
                data = await decode_json_response(resp)
        except (aiohttp.ClientError, TimeoutError, OSError) as exc:
            raise format_network_error(exc, base) from exc

        code = data.get("code")
        auth_url = data.get("url") or data.get("auth_url")
        if not isinstance(code, str) or not code or not isinstance(auth_url, str) or not auth_url:
            raise RelayRequestError("Relay returned incomplete CLI login initiation payload.")
        validated_url = _validate_browser_auth_url(auth_url, allow_insecure=self._allow_insecure)
        return code, validated_url

    async def poll_cli_auth(
        self,
        code: str,
        *,
        relay_url: str,
        poll_interval: float = 2.0,
        timeout: float = 300.0,
    ) -> AuthCredentials:
        """Poll ``GET /api/auth/cli/poll`` until authentication completes or expires."""
        base = normalize_relay_url(relay_url, allow_insecure=self._allow_insecure)
        deadline = time.monotonic() + timeout
        last_error: RelayRequestError | None = None

        while time.monotonic() < deadline:
            try:
                async with self._session().get(
                    f"{base}/api/auth/cli/poll",
                    params={"code": code},
                ) as resp:
                    body = await resp.text()
                    if resp.status == 202:
                        last_error = None
                    elif 400 <= resp.status < 500 and resp.status != 429:
                        raise format_http_error(resp.status, body)
                    elif resp.status >= 400:
                        last_error = format_http_error(resp.status, body)
                    else:
                        parsed: object = json.loads(body) if body.strip() else {}
                        if isinstance(parsed, dict):
                            mapping = cast(dict[object, object], parsed)
                            if mapping.get("status") != "pending":
                                token = mapping.get("token")
                                if not isinstance(token, str) or not token:
                                    raise RelayRequestError(
                                        "Relay poll succeeded without returning an API token."
                                    )
                                name, email = _extract_identity_fields(mapping)
                                return AuthCredentials(
                                    token=token,
                                    name=name,
                                    email=email,
                                    relay_url=base,
                                )
                            last_error = None
            except (aiohttp.ClientError, TimeoutError, OSError) as exc:
                last_error = format_network_error(exc, base)

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            await asyncio.sleep(min(poll_interval, remaining))

        if last_error is not None:
            raise last_error
        raise TimeoutError(f"CLI login timed out after {timeout:.0f}s.")

    async def login_with_browser(
        self,
        *,
        relay_url: str,
        provider: str | None = None,
        poll_interval: float = 2.0,
        timeout: float = 300.0,
        open_browser_fn: Callable[[str], bool] = webbrowser.open,
        notify_fn: Callable[[str], None] | None = None,
    ) -> AuthCredentials:
        """Run interactive browser device-poll login and save credentials."""
        code, auth_url = await self.start_cli_auth(relay_url=relay_url, provider=provider)
        validated = _validate_browser_auth_url(auth_url, allow_insecure=self._allow_insecure)
        if notify_fn is not None:
            notify_fn(f"Open this URL in your browser to authenticate:\n{validated}")
        with contextlib.suppress(OSError, webbrowser.Error):
            open_browser_fn(validated)
        creds = await self.poll_cli_auth(
            code,
            relay_url=relay_url,
            poll_interval=poll_interval,
            timeout=timeout,
        )
        save_credentials(creds, paths=self._paths)
        return creds
