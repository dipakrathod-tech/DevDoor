"""Safe shell-quoted cURL snippet generation with default secret redaction."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import shlex
from typing import Literal

from devdoor.core.config import format_host_port, safe_urlsplit
from devdoor.core.events import CapturedExchange, redact_headers

ShellKind = Literal["posix", "powershell"]

_OMIT_CURL_HEADERS: frozenset[str] = frozenset(
    {
        "host",
        "content-length",
        "connection",
        "accept-encoding",
    }
)


def _quote_arg(value: str, *, shell: ShellKind) -> str:
    if shell == "powershell":
        escaped = value.replace("'", "''")
        return f"'{escaped}'"
    return shlex.quote(value)


def format_exchange_url(
    exchange: CapturedExchange,
    *,
    scheme: str = "https",
    https_port: int = 443,
) -> str:
    """Format the request URL for ``exchange``, retaining non-443 ``.localhost`` ports."""
    path = exchange.path if exchange.path.startswith("/") else f"/{exchange.path}"
    parsed = safe_urlsplit(f"//{exchange.host}")
    hostname = (parsed.hostname if parsed is not None else "") or exchange.host
    if parsed is not None and parsed.port is not None:
        authority = format_host_port(hostname, parsed.port)
    elif (
        scheme.lower() == "https"
        and exchange.source == "local"
        and https_port != 443
        and hostname.rstrip(".").lower().endswith(".localhost")
    ):
        authority = format_host_port(hostname, https_port)
    elif ":" in hostname and not hostname.startswith("["):
        authority = f"[{hostname}]"
    else:
        authority = hostname
    return f"{scheme}://{authority}{path}"


def build_curl_command(
    exchange: CapturedExchange,
    *,
    scheme: str = "https",
    https_port: int = 443,
    reveal_secrets: bool = False,
    shell: ShellKind = "posix",
) -> str:
    """Format ``exchange`` into a copyable POSIX or PowerShell ``cURL`` command."""
    cmd_name = "curl.exe" if shell == "powershell" else "curl"
    parts: list[str] = [cmd_name]

    method = exchange.method.upper()
    if method != "GET":
        parts.extend(["-X", _quote_arg(method, shell=shell)])

    url = format_exchange_url(exchange, scheme=scheme, https_port=https_port)
    parts.append(_quote_arg(url, shell=shell))

    headers = redact_headers(exchange.req_headers, include_secrets=reveal_secrets)
    for name, value in headers:
        if name.lower() in _OMIT_CURL_HEADERS:
            continue
        parts.extend(["-H", _quote_arg(f"{name}: {value}", shell=shell)])

    if exchange.req_body_preview:
        try:
            body_text = exchange.req_body_preview.decode("utf-8")
            if "\x00" in body_text:
                raise ValueError("NUL byte in body")
            parts.extend(["--data-raw", _quote_arg(body_text, shell=shell)])
        except UnicodeDecodeError, ValueError:
            parts.extend(
                [
                    "--data-binary",
                    _quote_arg(f"<binary {len(exchange.req_body_preview)} bytes>", shell=shell),
                ]
            )

    return " ".join(parts)
