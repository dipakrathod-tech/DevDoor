"""Client-side subdomain validation and typed REST client for devdoor-relay."""

from __future__ import annotations

import re
from typing import cast

import aiohttp
from pydantic import BaseModel, ConfigDict

from devdoor.tunnel.auth_client import normalize_relay_url
from devdoor.tunnel.httperr import (
    ManagedHttpClient,
    RelayRequestError,
    decode_json_response,
    format_network_error,
)

_SUBDOMAIN_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")

RESERVED_SYSTEM_SUBDOMAINS: frozenset[str] = frozenset(
    {
        "admin",
        "api",
        "app",
        "auth",
        "billing",
        "cdn",
        "dashboard",
        "devdoor",
        "docs",
        "localhost",
        "login",
        "mail",
        "oauth",
        "relay",
        "root",
        "status",
        "support",
        "ws",
        "www",
    }
)

PROTECTED_BRAND_KEYWORDS: tuple[str, ...] = (
    "amazon",
    "anthropic",
    "apple",
    "auth0",
    "aws",
    "bankofamerica",
    "binance",
    "chase",
    "cloudflare",
    "coinbase",
    "discord",
    "dropbox",
    "facebook",
    "github",
    "google",
    "meta",
    "microsoft",
    "netflix",
    "okta",
    "openai",
    "paypal",
    "slack",
    "stripe",
    "vercel",
    "wellsfargo",
)


class SubdomainValidationError(ValueError):
    """Raised when a requested subdomain fails syntax or brand-protection checks."""


def validate_subdomain(raw: str) -> str:
    """Normalize and validate a requested tunnel subdomain before contacting the relay."""
    candidate = raw.strip().lower()
    if len(candidate) < 3 or len(candidate) > 63:
        raise SubdomainValidationError(f"Subdomain {raw!r} must be between 3 and 63 characters.")
    if candidate.startswith("xn--"):
        raise SubdomainValidationError("Punycode 'xn--' subdomains are not permitted.")
    if not _SUBDOMAIN_RE.fullmatch(candidate):
        raise SubdomainValidationError(
            f"Subdomain {raw!r} may only contain lowercase letters, digits, and hyphens."
        )
    if candidate in RESERVED_SYSTEM_SUBDOMAINS:
        raise SubdomainValidationError(f"Subdomain {candidate!r} is reserved by the relay.")

    compact = candidate.replace("-", "")
    for brand in PROTECTED_BRAND_KEYWORDS:
        if brand in compact:
            raise SubdomainValidationError(
                f"Subdomain {candidate!r} resembles protected brand {brand!r}."
            )
    return candidate


class DomainRecord(BaseModel):
    """Relay custom-domain ownership and DNS verification status."""

    model_config = ConfigDict(extra="ignore")

    id: str
    domain: str
    verified: bool = False
    txt_name: str | None = None
    txt_value: str | None = None
    cname_target: str | None = None
    a_target: str | None = None


class SubdomainRecord(BaseModel):
    """Account-reserved vanity subdomain returned by ``GET /api/subdomains``."""

    model_config = ConfigDict(extra="ignore")

    name: str
    url: str = ""
    created_at: str | None = None
    active: bool = False


class ActiveTunnelRecord(BaseModel):
    """Active tunnel summary returned by ``GET /api/tunnels/active``."""

    model_config = ConfigDict(extra="ignore")

    subdomain: str
    url: str
    domain: str | None = None
    started_at: str | None = None
    ttl_seconds: int | None = None


class RelayApiClient(ManagedHttpClient):
    """Typed async client for relay domain, subdomain, and active tunnel endpoints."""

    def __init__(
        self,
        *,
        relay_url: str,
        token: str,
        session: aiohttp.ClientSession | None = None,
        timeout_seconds: float = 15.0,
    ) -> None:
        super().__init__(session=session, timeout_seconds=timeout_seconds)
        self._relay_url = normalize_relay_url(relay_url)
        cleaned_token = token.strip()
        if not cleaned_token:
            raise RelayRequestError("Not authenticated. Run 'devdoor login' first.")
        self._token = cleaned_token

    async def _request_json(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, object] | None = None,
        params: dict[str, str] | None = None,
    ) -> dict[str, object]:
        headers = {"Authorization": f"Bearer {self._token}"}
        try:
            async with self._session().request(
                method,
                f"{self._relay_url}{path}",
                headers=headers,
                json=json_body,
                params=params,
            ) as resp:
                return await decode_json_response(resp)
        except (aiohttp.ClientError, TimeoutError, OSError) as exc:
            raise format_network_error(exc, self._relay_url) from exc

    async def list_domains(self) -> list[DomainRecord]:
        """List custom domains registered for the current account."""
        payload = await self._request_json("GET", "/api/domains")
        raw_items = payload.get("domains", [])
        if not isinstance(raw_items, list):
            return []
        return [
            DomainRecord.model_validate(item)
            for item in cast(list[object], raw_items)
            if isinstance(item, dict)
        ]

    async def add_domain(self, domain: str) -> DomainRecord:
        """Register a custom domain via ``POST /api/domains``."""
        normalized = domain.strip().lower().rstrip(".")
        if not normalized or "." not in normalized:
            raise ValueError(f"Expected a fully qualified domain name, got {domain!r}")
        payload = await self._request_json("POST", "/api/domains", json_body={"domain": normalized})
        return DomainRecord.model_validate(payload)

    async def _resolve_domain_id(self, domain_or_id: str) -> str:
        target = domain_or_id.strip().lower().rstrip(".")
        for item in await self.list_domains():
            if item.id == domain_or_id or item.domain.lower() == target:
                return item.id
        if "." not in domain_or_id:
            return domain_or_id
        raise RelayRequestError(f"Custom domain {target!r} was not found on your account.")

    async def verify_domain(self, domain_or_id: str) -> DomainRecord:
        """Trigger DNS TXT/CNAME verification via ``POST /api/domains/{id}/verify``."""
        domain_id = await self._resolve_domain_id(domain_or_id)
        payload = await self._request_json("POST", f"/api/domains/{domain_id}/verify")
        return DomainRecord.model_validate(payload)

    async def remove_domain(self, domain_or_id: str, *, force: bool = False) -> None:
        """Delete a registered custom domain via ``DELETE /api/domains/{id}``."""
        domain_id = await self._resolve_domain_id(domain_or_id)
        params = {"force": "true"} if force else None
        await self._request_json("DELETE", f"/api/domains/{domain_id}", params=params)

    async def list_subdomains(self) -> list[SubdomainRecord]:
        """List reserved subdomains from ``GET /api/subdomains``."""
        payload = await self._request_json("GET", "/api/subdomains")
        raw_items = payload.get("subdomains", [])
        if not isinstance(raw_items, list):
            return []
        return [
            SubdomainRecord.model_validate(item)
            for item in cast(list[object], raw_items)
            if isinstance(item, dict)
        ]

    async def release_subdomain(self, name: str) -> None:
        """Release a reserved subdomain via ``DELETE /api/subdomains/{name}``."""
        cleaned = name.strip().lower()
        await self._request_json("DELETE", f"/api/subdomains/{cleaned}")

    async def list_active_tunnels(self) -> list[ActiveTunnelRecord]:
        """List active public tunnels from ``GET /api/tunnels/active``."""
        payload = await self._request_json("GET", "/api/tunnels/active")
        raw_items = payload.get("tunnels", [])
        if not isinstance(raw_items, list):
            return []
        return [
            ActiveTunnelRecord.model_validate(item)
            for item in cast(list[object], raw_items)
            if isinstance(item, dict)
        ]
