# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import json
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from aiohttp import web
from typer.testing import CliRunner

from devdoor.cli.app import app
from devdoor.core.config import resolve_paths
from devdoor.tunnel.auth_client import AuthCredentials, save_credentials
from devdoor.tunnel.httperr import RelayRequestError
from devdoor.tunnel.relay_api import (
    DomainRecord,
    RelayApiClient,
    SubdomainValidationError,
    validate_subdomain,
)


@asynccontextmanager
async def _run_mock_api(app_web: web.Application) -> AsyncGenerator[str]:
    runner = web.AppRunner(app_web)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    assert runner.addresses
    port = int(runner.addresses[0][1])
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        await runner.cleanup()


def test_validate_subdomain_rules_and_brand_blocklist() -> None:
    assert validate_subdomain("My-App-1") == "my-app-1"
    assert validate_subdomain("  dev01 ") == "dev01"

    invalid = [
        "",
        "ab",
        "a" * 64,
        "-bad",
        "bad-",
        "bad_name",
        "sub.domain",
        "xn--evil",
        "admin",
        "api",
        "devdoor",
        "paypal",
        "secure-paypal-login",
        "my-github-oauth",
        "stripe-billing",
    ]
    for candidate in invalid:
        with pytest.raises(SubdomainValidationError):
            validate_subdomain(candidate)


async def test_relay_api_client_domains_subdomains_and_tunnels() -> None:
    deleted_forces: list[str | None] = []
    verified_ids: list[str] = []

    async def handle_domains(request: web.Request) -> web.Response:
        if request.method == "POST":
            body = await request.json()
            return web.json_response(
                {
                    "id": "dom-1",
                    "domain": body["domain"],
                    "verified": False,
                    "txt_name": f"_devdoor.{body['domain']}",
                    "txt_value": "devdoor-verify=abc123",
                    "cname_target": "edge.devdoor.dev",
                },
                status=201,
            )
        return web.json_response(
            {
                "domains": [
                    {
                        "id": "dom-1",
                        "domain": "app.example.com",
                        "verified": True,
                        "txt_name": "_devdoor.app.example.com",
                        "txt_value": "devdoor-verify=abc123",
                        "cname_target": "edge.devdoor.dev",
                    }
                ]
            }
        )

    async def handle_domain_verify(request: web.Request) -> web.Response:
        domain_id = request.match_info["domain_id"]
        verified_ids.append(domain_id)
        return web.json_response({"id": domain_id, "domain": "app.example.com", "verified": True})

    async def handle_domain_delete(request: web.Request) -> web.Response:
        force = request.query.get("force")
        deleted_forces.append(force)
        if force != "true":
            return web.json_response({"message": "Domain has active tunnel"}, status=409)
        return web.json_response({"ok": True})

    async def handle_subdomains(_request: web.Request) -> web.Response:
        return web.json_response(
            {"subdomains": [{"name": "demo", "url": "https://demo.devdoor.dev", "active": True}]}
        )

    async def handle_subdomain_delete(request: web.Request) -> web.Response:
        if request.match_info["name"] == "missing":
            return web.json_response({"message": "Not found"}, status=404)
        return web.json_response({"ok": True})

    async def handle_active_tunnels(_request: web.Request) -> web.Response:
        return web.json_response(
            {
                "tunnels": [
                    {
                        "subdomain": "demo",
                        "url": "https://demo.devdoor.dev",
                        "ttl_seconds": 1800,
                    }
                ]
            }
        )

    web_app = web.Application()
    web_app.router.add_get("/api/domains", handle_domains)
    web_app.router.add_post("/api/domains", handle_domains)
    web_app.router.add_post("/api/domains/{domain_id}/verify", handle_domain_verify)
    web_app.router.add_delete("/api/domains/{domain_id}", handle_domain_delete)
    web_app.router.add_get("/api/subdomains", handle_subdomains)
    web_app.router.add_delete("/api/subdomains/{name}", handle_subdomain_delete)
    web_app.router.add_get("/api/tunnels/active", handle_active_tunnels)

    async with (
        _run_mock_api(web_app) as relay_url,
        RelayApiClient(relay_url=relay_url, token="dd_tok") as client,
    ):
        created = await client.add_domain("App.Example.com.")
        assert created.id == "dom-1"
        assert created.domain == "app.example.com"
        assert created.txt_value == "devdoor-verify=abc123"

        listed = await client.list_domains()
        assert len(listed) == 1 and listed[0].verified is True

        verified = await client.verify_domain("app.example.com")
        assert verified.verified is True
        assert verified_ids == ["dom-1"]

        with pytest.raises(RelayRequestError) as conflict:
            await client.remove_domain("app.example.com")
        assert conflict.value.status == 409

        await client.remove_domain("app.example.com", force=True)
        assert deleted_forces == [None, "true"]

        subs = await client.list_subdomains()
        assert len(subs) == 1 and subs[0].name == "demo"

        await client.release_subdomain("demo")
        with pytest.raises(RelayRequestError) as not_found:
            await client.release_subdomain("missing")
        assert not_found.value.status == 404

        tunnels = await client.list_active_tunnels()
        assert len(tunnels) == 1 and tunnels[0].subdomain == "demo"


def test_root_cli_help_domain_subdomain_version_and_upgrade(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "cli-home"))
    save_credentials(
        AuthCredentials(
            token="dd_cli_tok",
            name="Tester",
            email="test@example.com",
            relay_url="https://relay.devdoor.dev",
        ),
        paths=resolve_paths(),
    )

    runner = CliRunner()
    help_res = runner.invoke(app, ["--help"])
    assert help_res.exit_code == 0
    for cmd in ("login", "logout", "config", "domain", "subdomain", "version", "upgrade", "update"):
        assert cmd in help_res.output

    from devdoor import __version__

    ver_res = runner.invoke(app, ["version"])
    assert ver_res.exit_code == 0
    assert __version__ in ver_res.output

    async def fake_add(self: RelayApiClient, domain: str) -> object:
        from devdoor.tunnel.relay_api import DomainRecord

        return DomainRecord(
            id="d-9",
            domain=domain,
            verified=False,
            txt_name=f"_devdoor.{domain}",
            txt_value="verify-xyz",
            cname_target="edge.devdoor.dev",
        )

    async def fake_list_domains(self: RelayApiClient) -> list[object]:
        from devdoor.tunnel.relay_api import DomainRecord

        return [
            DomainRecord(
                id="d-9",
                domain="custom.example.com",
                verified=True,
                txt_name="_devdoor.custom.example.com",
                txt_value="verify-xyz",
                cname_target="edge.devdoor.dev",
            )
        ]

    async def fake_verify(self: RelayApiClient, domain: str) -> object:
        from devdoor.tunnel.relay_api import DomainRecord

        return DomainRecord(id="d-9", domain=domain, verified=True)

    remove_calls: list[bool] = []

    async def fake_remove(self: RelayApiClient, domain: str, *, force: bool = False) -> None:
        remove_calls.append(force)
        if not force:
            raise RelayRequestError("Domain has active tunnel", status=409)

    async def fake_list_subs(self: RelayApiClient) -> list[object]:
        from devdoor.tunnel.relay_api import SubdomainRecord

        return [SubdomainRecord(name="demo", url="https://demo.devdoor.dev", active=True)]

    async def fake_release_sub(self: RelayApiClient, name: str) -> None:
        return None

    monkeypatch.setattr(RelayApiClient, "add_domain", fake_add)
    monkeypatch.setattr(RelayApiClient, "list_domains", fake_list_domains)
    monkeypatch.setattr(RelayApiClient, "verify_domain", fake_verify)
    monkeypatch.setattr(RelayApiClient, "remove_domain", fake_remove)
    monkeypatch.setattr(RelayApiClient, "list_subdomains", fake_list_subs)
    monkeypatch.setattr(RelayApiClient, "release_subdomain", fake_release_sub)

    add_res = runner.invoke(app, ["domain", "add", "custom.example.com"])
    assert add_res.exit_code == 0, add_res.output
    assert "verify-xyz" in add_res.output

    list_json = runner.invoke(app, ["domain", "list", "--json"])
    assert list_json.exit_code == 0
    assert json.loads(list_json.output)[0]["domain"] == "custom.example.com"

    verify_res = runner.invoke(app, ["domain", "verify", "custom.example.com"])
    assert verify_res.exit_code == 0

    # 409 confirmation triggers second forced remove call when user confirms 'y'
    rm_res = runner.invoke(app, ["domain", "remove", "custom.example.com"], input="y\n")
    assert rm_res.exit_code == 0, rm_res.output
    assert remove_calls == [False, True]

    sub_list = runner.invoke(app, ["subdomain", "list"])
    assert sub_list.exit_code == 0 and "demo" in sub_list.output
    sub_rel = runner.invoke(app, ["subdomain", "release", "demo"])
    assert sub_rel.exit_code == 0


def test_cli_upgrade_detect_and_table_error_paths(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from devdoor.cli.app import detect_upgrade_command
    from devdoor.tunnel.relay_api import DomainRecord

    assert detect_upgrade_command(lambda name: "/bin/uv" if name == "uv" else None) == [
        "uv",
        "tool",
        "upgrade",
        "devdoor",
    ]
    assert detect_upgrade_command(lambda name: "/bin/pipx" if name == "pipx" else None) == [
        "pipx",
        "upgrade",
        "devdoor",
    ]
    assert detect_upgrade_command(lambda name: "/bin/pip" if name == "pip" else None) == [
        "pip",
        "install",
        "-U",
        "devdoor",
    ]
    assert detect_upgrade_command(lambda _name: None) is None

    runner = CliRunner()
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "empty-home"))
    unauth = runner.invoke(app, ["domain", "list"])
    assert unauth.exit_code == 1
    assert "Not logged in" in unauth.output

    save_credentials(
        AuthCredentials(
            token="dd_tok",
            name="T",
            email="t@example.com",
            relay_url="https://relay.devdoor.dev",
        ),
        paths=resolve_paths(),
    )

    async def fake_list_domains(self: RelayApiClient) -> list[DomainRecord]:
        return [
            DomainRecord(
                id="d-1",
                domain="app.example.com",
                verified=False,
                cname_target="edge.devdoor.dev",
            )
        ]

    monkeypatch.setattr(RelayApiClient, "list_domains", fake_list_domains)
    table_res = runner.invoke(app, ["domain", "list"])
    assert table_res.exit_code == 0
    assert "app.example.com" in table_res.output

    up_check = runner.invoke(app, ["upgrade", "--check"])
    assert up_check.exit_code == 0
    upd_check = runner.invoke(app, ["update", "--check"])
    assert upd_check.exit_code == 0


async def test_subdomain_expanded_brand_blocklist_and_encoded_api_paths() -> None:
    for brand in (
        "instagram-verify",
        "linkedin-jobs",
        "icloud-unlock",
        "citibank-auth",
        "metamask-wallet",
        "docusign-login",
        "usps-track",
    ):
        with pytest.raises(SubdomainValidationError):
            validate_subdomain(brand)

    seen_paths: list[str] = []

    async def capture(request: web.Request) -> web.Response:
        seen_paths.append(request.raw_path)
        return web.json_response({"id": "dom/id", "domain": "app.example.com", "verified": True})

    async def handle_domains(_request: web.Request) -> web.Response:
        return web.json_response(
            {
                "domains": [
                    {
                        "id": "dom/id",
                        "domain": "app.example.com",
                        "verified": False,
                    }
                ]
            }
        )

    web_app = web.Application()
    web_app.router.add_get("/api/domains", handle_domains)
    web_app.router.add_route("*", "/api/domains/{tail:.*}", capture)

    async with (
        _run_mock_api(web_app) as relay_url,
        RelayApiClient(relay_url=relay_url, token="t") as api,
    ):
        with pytest.raises(SubdomainValidationError):
            await api.release_subdomain("../admin")
        await api.verify_domain("app.example.com")
        await api.remove_domain("app.example.com", force=True)

    assert any("dom%2Fid" in path for path in seen_paths)


async def test_subdomain_token_brand_precision_and_domain_add() -> None:
    for benign in ("backups", "metadata", "flaws", "purchase", "pineapple-dev", "zoominfo"):
        assert validate_subdomain(benign) == benign

    for spoof in ("aws1", "usps-track", "apple-login", "chase-bank", "meta-auth"):
        with pytest.raises(SubdomainValidationError):
            validate_subdomain(spoof)

    async with RelayApiClient(relay_url="https://relay.example.com", token="t") as api:
        for bad_domain in ("", "..", "bad domain.com", "https://evil.example.com"):
            with pytest.raises(ValueError):
                await api.add_domain(bad_domain)


def test_domain_list_allow_insecure_cli_flag(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from devdoor.core.config import GlobalConfig, save_global_config

    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "dom-insecure-home"))
    paths = resolve_paths()
    save_global_config(GlobalConfig(relay_url="http://relay.example.com"), paths=paths)
    save_credentials(
        AuthCredentials(
            token="dd_dom_tok",
            name="Domain User",
            email="dom@example.com",
            relay_url="http://relay.example.com",
        ),
        paths=paths,
    )

    seen_relay_urls: list[str] = []
    orig_init = RelayApiClient.__init__

    def spy_init(
        self: RelayApiClient,
        *,
        relay_url: str,
        token: str,
        allow_insecure: bool = False,
    ) -> None:
        seen_relay_urls.append(relay_url)
        orig_init(self, relay_url=relay_url, token=token, allow_insecure=allow_insecure)

    async def fake_list_domains(self: RelayApiClient) -> list[DomainRecord]:
        del self
        return []

    monkeypatch.setattr(RelayApiClient, "__init__", spy_init)
    monkeypatch.setattr(RelayApiClient, "list_domains", fake_list_domains)
    runner = CliRunner()
    denied = runner.invoke(app, ["domain", "list"])
    assert denied.exit_code != 0

    allowed = runner.invoke(app, ["domain", "list", "--allow-insecure-relay"])
    assert allowed.exit_code == 0, allowed.output
    assert seen_relay_urls == ["http://relay.example.com"]


def test_root_cli_short_help_and_version_flags() -> None:
    from devdoor import __version__

    runner = CliRunner()
    no_args = runner.invoke(app, [])
    assert "Usage:" in no_args.output and "Commands" in no_args.output

    for help_args in (["-h"], ["--help"], ["start", "-h"], ["config", "-h"], ["domain", "-h"]):
        res = runner.invoke(app, help_args)
        assert res.exit_code == 0, (help_args, res.output)
        assert "Usage:" in res.output

    ver_sub = runner.invoke(app, ["version"])
    assert ver_sub.exit_code == 0

    for ver_flag in ("-v", "-V", "--version"):
        res = runner.invoke(app, [ver_flag])
        assert res.exit_code == 0, (ver_flag, res.output)
        assert f"devdoor {__version__}" in res.output
        assert res.output == ver_sub.output
