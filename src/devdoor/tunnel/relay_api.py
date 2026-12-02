"""Client-side subdomain validation and typed REST client for devdoor-relay."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import re
from typing import cast
from urllib.parse import quote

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
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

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

_TOKEN_MATCH_BRAND_KEYWORDS: frozenset[str] = frozenset(
    {
        "amex",
        "apple",
        "aws",
        "chase",
        "dhl",
        "ebay",
        "fedex",
        "meta",
        "okta",
        "signal",
        "slack",
        "ups",
        "usps",
        "zoom",
    }
)

PROTECTED_BRAND_KEYWORDS: tuple[str, ...] = (
    "adobe",
    "amazon",
    "amex",
    "anthropic",
    "apple",
    "auth0",
    "aws",
    "bankofamerica",
    "binance",
    "cashapp",
    "chase",
    "citibank",
    "cloudflare",
    "coinbase",
    "devdoor",
    "dhl",
    "discord",
    "docusign",
    "dropbox",
    "ebay",
    "facebook",
    "fedex",
    "github",
    "gitlab",
    "google",
    "hotmail",
    "icloud",
    "instagram",
    "linkedin",
    "meta",
    "metamask",
    "microsoft",
    "netflix",
    "okta",
    "onedrive",
    "openai",
    "outlook",
    "paypal",
    "salesforce",
    "shopify",
    "signal",
    "slack",
    "stripe",
    "telegram",
    "twitter",
    "ups",
    "usps",
    "venmo",
    "vercel",
    "walmart",
    "wellsfargo",
    "whatsapp",
    "yahoo",
    "zelle",
    "zoom",
)


class SubdomainValidationError(ValueError):
    """Raised when a requested subdomain fails syntax or brand-protection checks."""


def _matches_protected_brand(candidate: str, compact: str, tokens: list[str], brand: str) -> bool:
    if brand in _TOKEN_MATCH_BRAND_KEYWORDS:
        return any(
            tok == brand or (tok.startswith(brand) and tok[len(brand) :].isdigit())
            for tok in tokens
        )
    return brand in compact or brand in candidate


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
    tokens = [tok for tok in candidate.split("-") if tok]
    for brand in PROTECTED_BRAND_KEYWORDS:
        if _matches_protected_brand(candidate, compact, tokens, brand):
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


def _encode_path_segment(value: str) -> str:
    cleaned = value.strip()
    if (
        not cleaned
        or cleaned in {".", ".."}
        or ".." in cleaned
        or "\\" in cleaned
        or "?" in cleaned
        or "#" in cleaned
        or "%" in cleaned
        or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in cleaned)
    ):
        raise ValueError(f"Invalid URL path segment: {value!r}")
    return quote(cleaned, safe="")


class RelayApiClient(ManagedHttpClient):
    """Typed async client for relay domain, subdomain, and active tunnel endpoints."""

    def __init__(
        self,
        *,
        relay_url: str,
        token: str,
        session: aiohttp.ClientSession | None = None,
        timeout_seconds: float = 15.0,
        allow_insecure: bool = False,
    ) -> None:
        super().__init__(session=session, timeout_seconds=timeout_seconds)
        self._relay_url = normalize_relay_url(relay_url, allow_insecure=allow_insecure)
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
        labels = normalized.split(".")
        if (
            not normalized
            or len(normalized) > 253
            or len(labels) < 2
            or any(not _DOMAIN_LABEL_RE.fullmatch(lbl) for lbl in labels)
        ):
            raise ValueError(f"Expected a fully qualified domain name, got {domain!r}")
        payload = await self._request_json("POST", "/api/domains", json_body={"domain": normalized})
        return DomainRecord.model_validate(payload)

    async def _resolve_domain_id(self, domain_or_id: str) -> str:
        raw_clean = domain_or_id.strip()
        if not raw_clean or raw_clean in {".", ".."}:
            raise ValueError(f"Invalid domain or ID: {domain_or_id!r}")
        target = raw_clean.lower().rstrip(".")
        for item in await self.list_domains():
            if item.id.strip() == raw_clean or item.domain.strip().lower().rstrip(".") == target:
                return item.id
        if (
            "." not in raw_clean
            and "/" not in raw_clean
            and "\\" not in raw_clean
            and "%" not in raw_clean
        ):
            return raw_clean
        if "." not in raw_clean:
            raise ValueError(f"Invalid domain ID: {domain_or_id!r}")
        raise RelayRequestError(f"Custom domain {target!r} was not found on your account.")

    async def verify_domain(self, domain_or_id: str) -> DomainRecord:
        """Trigger DNS TXT/CNAME verification via ``POST /api/domains/{id}/verify``."""
        domain_id = await self._resolve_domain_id(domain_or_id)
        encoded_id = _encode_path_segment(domain_id)
        payload = await self._request_json("POST", f"/api/domains/{encoded_id}/verify")
        return DomainRecord.model_validate(payload)

    async def remove_domain(self, domain_or_id: str, *, force: bool = False) -> None:
        """Delete a registered custom domain via ``DELETE /api/domains/{id}``."""
        domain_id = await self._resolve_domain_id(domain_or_id)
        encoded_id = _encode_path_segment(domain_id)
        params = {"force": "true"} if force else None
        await self._request_json("DELETE", f"/api/domains/{encoded_id}", params=params)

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
        if not _SUBDOMAIN_RE.fullmatch(cleaned):
            raise SubdomainValidationError(f"Invalid subdomain name: {name!r}")
        encoded_name = _encode_path_segment(cleaned)
        await self._request_json("DELETE", f"/api/subdomains/{encoded_name}")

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
