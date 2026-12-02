"""Friendly network and HTTP error translation for relay REST and WebSocket calls."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import json
import socket
from typing import Self, cast

import aiohttp


class RelayRequestError(RuntimeError):
    """Actionable error surfaced when communicating with ``devdoor-relay``."""

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        hint: str | None = None,
    ) -> None:
        self.status = status
        self.message = message
        self.hint = hint
        full = f"{message} ({hint})" if hint else message
        super().__init__(full)


_HTTP_STATUS_TEMPLATES: dict[int, tuple[str, str | None]] = {
    401: (
        "Authentication failed or session expired.",
        "Run 'devdoor login' to sign in again.",
    ),
    403: (
        "Access forbidden by relay.",
        "Verify your account permissions or domain ownership.",
    ),
    404: (
        "Requested relay endpoint or resource was not found.",
        "If your CLI is outdated, run 'devdoor upgrade'.",
    ),
    409: (
        "Resource conflict on relay.",
        None,
    ),
    429: (
        "Relay rate limit exceeded.",
        "Wait briefly and retry.",
    ),
    502: (
        "Relay service temporarily unavailable.",
        "Check relay health or retry shortly.",
    ),
    503: (
        "Relay service temporarily unavailable.",
        "Check relay health or retry shortly.",
    ),
    504: (
        "Relay gateway timed out.",
        "Check relay health or retry shortly.",
    ),
}


def _extract_server_message(body_text: str) -> str:
    stripped = body_text.strip()
    if not stripped:
        return ""
    try:
        parsed: object = json.loads(stripped)
    except ValueError:
        return stripped if len(stripped) <= 200 else stripped[:200]

    if isinstance(parsed, dict):
        data = cast(dict[object, object], parsed)
        for key in ("message", "error", "detail"):
            raw = data.get(key)
            if isinstance(raw, str) and raw.strip():
                return raw.strip()
    return ""


def format_http_error(status: int, body_text: str = "") -> RelayRequestError:
    """Map an HTTP status code and optional body into a user-friendly ``RelayRequestError``."""
    server_msg = _extract_server_message(body_text)
    template = _HTTP_STATUS_TEMPLATES.get(status)
    if template is not None:
        default_msg, hint = template
        message = f"{default_msg} {server_msg}".strip() if server_msg else default_msg
        return RelayRequestError(message, status=status, hint=hint)
    fallback = f"Relay returned HTTP {status}."
    message = f"{fallback} {server_msg}".strip() if server_msg else fallback
    return RelayRequestError(message, status=status)


def format_network_error(exc: BaseException, relay_url: str) -> RelayRequestError:
    """Translate low-level DNS, connection, or timeout failures into clear CLI errors."""
    cause = getattr(exc, "__cause__", None) or getattr(exc, "os_error", None) or exc
    if isinstance(exc, socket.gaierror) or isinstance(cause, socket.gaierror):
        return RelayRequestError(
            f"Could not resolve relay host for {relay_url}.",
            hint="Check internet connectivity and DEVDOOR_RELAY_URL / --relay.",
        )
    if isinstance(exc, TimeoutError) or isinstance(cause, TimeoutError):
        return RelayRequestError(
            f"Timed out connecting to relay at {relay_url}.",
            hint="Verify network reachability or retry shortly.",
        )
    if isinstance(exc, (ConnectionRefusedError, aiohttp.ClientConnectorError)) or isinstance(
        cause, ConnectionRefusedError
    ):
        return RelayRequestError(
            f"Could not connect to relay at {relay_url}.",
            hint="Verify the relay URL is reachable and running.",
        )
    return RelayRequestError(
        f"Network error talking to relay at {relay_url}: {exc}",
    )


async def decode_json_response(resp: aiohttp.ClientResponse) -> dict[str, object]:
    """Validate HTTP status on ``resp`` and decode a JSON mapping cleanly."""
    text = await resp.text()
    if resp.status >= 400:
        raise format_http_error(resp.status, text)
    if not text.strip():
        return {}
    try:
        parsed: object = json.loads(text)
    except ValueError as exc:
        raise RelayRequestError(f"Relay returned invalid JSON payload: {exc}") from exc
    if not isinstance(parsed, dict):
        raise RelayRequestError("Relay returned unexpected non-object JSON payload.")
    mapping = cast(dict[object, object], parsed)
    return {str(k): v for k, v in mapping.items()}


class ManagedHttpClient:
    """Shared async ``aiohttp.ClientSession`` lifecycle mixin for relay HTTP clients."""

    def __init__(
        self,
        *,
        session: aiohttp.ClientSession | None = None,
        timeout_seconds: float = 15.0,
    ) -> None:
        self._external_session = session
        self._owned_session: aiohttp.ClientSession | None = None
        self._timeout = aiohttp.ClientTimeout(total=timeout_seconds)

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.close()

    def _session(self) -> aiohttp.ClientSession:
        if self._external_session is not None:
            return self._external_session
        if self._owned_session is None or self._owned_session.closed:
            self._owned_session = aiohttp.ClientSession(timeout=self._timeout)
        return self._owned_session

    async def close(self) -> None:
        """Close owned HTTP client resources."""
        if self._owned_session is not None and not self._owned_session.closed:
            await self._owned_session.close()
        self._owned_session = None
