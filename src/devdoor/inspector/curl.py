"""Safe shell-quoted cURL snippet generation with default secret redaction."""

from __future__ import annotations

import shlex
from typing import Literal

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


def build_curl_command(
    exchange: CapturedExchange,
    *,
    scheme: str = "https",
    reveal_secrets: bool = False,
    shell: ShellKind = "posix",
) -> str:
    """Format ``exchange`` into a copyable POSIX or PowerShell ``cURL`` command."""
    cmd_name = "curl.exe" if shell == "powershell" else "curl"
    parts: list[str] = [cmd_name]

    method = exchange.method.upper()
    if method != "GET":
        parts.extend(["-X", _quote_arg(method, shell=shell)])

    path = exchange.path if exchange.path.startswith("/") else f"/{exchange.path}"
    url = f"{scheme}://{exchange.host}{path}"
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
