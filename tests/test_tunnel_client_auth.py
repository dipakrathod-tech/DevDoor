from __future__ import annotations

import asyncio
import json
import os
import socket
import stat
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
import typer
from aiohttp import web
from typer.testing import CliRunner

from devdoor.cli.auth import config_app, login_command, logout_command
from devdoor.core.config import GlobalConfig, resolve_paths, save_global_config
from devdoor.tunnel.auth_client import (
    DEFAULT_RELAY_URL,
    AuthClient,
    AuthCredentials,
    clear_credentials,
    load_credentials,
    relay_ws_url,
    resolve_auth_token,
    resolve_relay_url,
    save_credentials,
)
from devdoor.tunnel.httperr import RelayRequestError, format_http_error, format_network_error


@asynccontextmanager
async def _run_mock_relay(app: web.Application) -> AsyncGenerator[str]:
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    assert runner.addresses
    port = int(runner.addresses[0][1])
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        await runner.cleanup()


def _make_auth_cli() -> typer.Typer:
    app = typer.Typer()
    app.command("login")(login_command)
    app.command("logout")(logout_command)
    app.add_typer(config_app, name="config")
    return app


def test_relay_url_and_token_precedence_and_credentials_permissions(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("DEVDOOR_RELAY_URL", raising=False)
    monkeypatch.delenv("DEVDOOR_TOKEN", raising=False)
    paths = resolve_paths()

    assert resolve_relay_url(paths=paths) == DEFAULT_RELAY_URL
    assert relay_ws_url("https://relay.example.com/") == "wss://relay.example.com/ws/tunnel"
    assert relay_ws_url("http://127.0.0.1:8080") == "ws://127.0.0.1:8080/ws/tunnel"

    save_global_config(GlobalConfig(relay_url="https://cfg.example.com/"), paths=paths)
    assert resolve_relay_url(paths=paths) == "https://cfg.example.com"

    monkeypatch.setenv("DEVDOOR_RELAY_URL", "https://env.example.com/")
    assert resolve_relay_url(paths=paths) == "https://env.example.com"
    assert (
        resolve_relay_url(cli_relay="http://127.0.0.1:9000/", paths=paths)
        == "http://127.0.0.1:9000"
    )

    assert resolve_auth_token(paths=paths) is None
    save_credentials(
        AuthCredentials(
            token="file-tok",
            name="Ada",
            email="ada@example.com",
            relay_url="https://cfg.example.com",
        ),
        paths=paths,
    )
    if os.name == "posix":
        assert stat.S_IMODE(paths.auth_file.stat().st_mode) == 0o600
    assert resolve_auth_token(paths=paths) == "file-tok"

    monkeypatch.setenv("DEVDOOR_TOKEN", "env-tok")
    assert resolve_auth_token(paths=paths) == "env-tok"

    clear_credentials(paths=paths)
    assert load_credentials(paths=paths) is None


def test_httperr_actionable_hints() -> None:
    err_401 = format_http_error(401, json.dumps({"message": "bad token"}))
    assert isinstance(err_401, RelayRequestError)
    assert err_401.status == 401
    assert "devdoor login" in str(err_401)

    err_404 = format_http_error(404)
    assert "devdoor upgrade" in str(err_404)

    err_429 = format_http_error(429)
    assert err_429.status == 429

    err_503 = format_http_error(503)
    assert "unavailable" in str(err_503).lower()

    dns_err = format_network_error(socket.gaierror(-2, "Name or service not known"), "https://r")
    assert "resolve" in str(dns_err).lower()

    timeout_err = format_network_error(TimeoutError("timed out"), "https://r")
    assert "timed out" in str(timeout_err).lower()

    conn_err = format_network_error(ConnectionRefusedError("refused"), "http://127.0.0.1:1")
    assert "connect" in str(conn_err).lower()


async def test_auth_client_static_token_and_device_poll_flows(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "home"))
    paths = resolve_paths()

    poll_calls = 0

    async def handle_me(request: web.Request) -> web.Response:
        if request.headers.get("Authorization") != "Bearer valid-tok":
            return web.json_response({"message": "Invalid token"}, status=401)
        return web.json_response({"name": "Dev User", "email": "dev@example.com"})

    async def handle_cli_start(request: web.Request) -> web.Response:
        body = await request.json()
        provider = body.get("provider", "default")
        return web.json_response(
            {
                "code": "cli-code-123",
                "auth_url": f"https://relay.test/authorize?code=cli-code-123&p={provider}",
            }
        )

    async def handle_cli_poll(request: web.Request) -> web.Response:
        nonlocal poll_calls
        assert request.query.get("code") == "cli-code-123"
        poll_calls += 1
        if poll_calls < 3:
            return web.json_response({"status": "pending"}, status=202)
        return web.json_response(
            {
                "token": "oauth-tok-789",
                "name": "OAuth User",
                "email": "oauth@example.com",
            }
        )

    app = web.Application()
    app.router.add_get("/api/me", handle_me)
    app.router.add_post("/api/auth/cli", handle_cli_start)
    app.router.add_get("/api/auth/cli/poll", handle_cli_poll)

    async with _run_mock_relay(app) as relay_url, AuthClient(paths=paths) as client:
        with pytest.raises(RelayRequestError) as exc_info:
            await client.verify_token("wrong-tok", relay_url=relay_url)
        assert exc_info.value.status == 401

        saved = await client.login_with_token("valid-tok", relay_url=relay_url)
        assert saved.token == "valid-tok"
        assert saved.email == "dev@example.com"
        assert load_credentials(paths=paths) == saved

        opened_urls: list[str] = []
        oauth_creds = await client.login_with_browser(
            relay_url=relay_url,
            provider="github",
            poll_interval=0.02,
            timeout=2.0,
            open_browser_fn=lambda url: (opened_urls.append(url), True)[1],
        )
        assert len(opened_urls) == 1
        assert "p=github" in opened_urls[0]
        assert oauth_creds.token == "oauth-tok-789"
        assert poll_calls == 3

        # Timeout test cleanly raises TimeoutError
        poll_calls = 0
        with pytest.raises((TimeoutError, asyncio.TimeoutError)):
            await client.poll_cli_auth(
                "cli-code-123",
                relay_url=relay_url,
                poll_interval=0.05,
                timeout=0.08,
            )


async def test_poll_cli_auth_retries_transient_5xx_and_fails_fast_on_404(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "retry-home"))
    paths = resolve_paths()
    attempts = 0
    mode = "retry-then-ok"

    async def handle_poll(_request: web.Request) -> web.Response:
        nonlocal attempts
        attempts += 1
        if mode == "fail-fast":
            return web.json_response({"message": "login code expired"}, status=404)
        if attempts < 3:
            return web.json_response({"message": "temporary upstream error"}, status=503)
        return web.json_response({"status": "complete", "token": "recovered-tok"})

    app = web.Application()
    app.router.add_get("/api/auth/cli/poll", handle_poll)
    async with _run_mock_relay(app) as relay_url, AuthClient(paths=paths) as client:
        creds = await client.poll_cli_auth(
            "code-retry",
            relay_url=relay_url,
            poll_interval=0.02,
            timeout=1.5,
        )
        assert creds.token == "recovered-tok"
        assert attempts == 3

        attempts = 0
        mode = "fail-fast"
        with pytest.raises(RelayRequestError) as exc_info:
            await client.poll_cli_auth(
                "code-expired",
                relay_url=relay_url,
                poll_interval=0.02,
                timeout=1.5,
            )
        assert exc_info.value.status == 404
        assert attempts == 1


def test_cli_login_logout_and_config_commands(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "cli-home"))
    paths = resolve_paths()

    async def fake_verify(
        self: AuthClient,
        token: str,
        *,
        relay_url: str,
    ) -> AuthCredentials:
        creds = AuthCredentials(
            token=token,
            name="CLI Tester",
            email="cli@example.com",
            relay_url=relay_url,
        )
        save_credentials(creds, paths=paths)
        return creds

    monkeypatch.setattr(AuthClient, "verify_token", fake_verify)
    monkeypatch.setattr(AuthClient, "login_with_token", fake_verify)

    cli = _make_auth_cli()
    runner = CliRunner()

    cfg_set = runner.invoke(cli, ["config", "set", "relay-url", "https://custom.relay.dev"])
    assert cfg_set.exit_code == 0, cfg_set.output
    assert runner.invoke(cli, ["config", "set", "default-tld", ".localhost"]).exit_code == 0
    assert runner.invoke(cli, ["config", "set", "log-mode", "minimal"]).exit_code == 0
    assert runner.invoke(cli, ["config", "set", "cors", "true"]).exit_code == 0
    assert runner.invoke(cli, ["config", "set", "http-port", "18080"]).exit_code == 0
    assert runner.invoke(cli, ["config", "set", "https-port", "18443"]).exit_code == 0
    assert runner.invoke(cli, ["config", "set", "unknown-key", "val"]).exit_code != 0
    assert runner.invoke(cli, ["config", "set", "http-port", "99999"]).exit_code != 0
    assert runner.invoke(cli, ["config", "set", "log-mode", "bogus"]).exit_code != 0
    assert runner.invoke(cli, ["config", "set", "cors", "maybe"]).exit_code != 0

    cfg_table = runner.invoke(cli, ["config", "show"])
    assert cfg_table.exit_code == 0
    assert "https://custom.relay.dev" in cfg_table.output

    cfg_show = runner.invoke(cli, ["config", "show", "--json"])
    assert cfg_show.exit_code == 0
    parsed = json.loads(cfg_show.output)
    assert parsed["relay_url"] == "https://custom.relay.dev"
    assert parsed["default_tld"] == ".localhost"
    assert parsed["log_mode"] == "minimal"
    assert parsed["cors"] is True
    assert parsed["http_port"] == 18080
    assert parsed["https_port"] == 18443

    login_res = runner.invoke(cli, ["login", "--token", "cli-tok-123"])
    assert login_res.exit_code == 0, login_res.output
    creds = load_credentials(paths=paths)
    assert creds is not None
    assert creds.token == "cli-tok-123"
    assert creds.relay_url == "https://custom.relay.dev"

    bad_relay = runner.invoke(cli, ["login", "--relay", "ftp://bad", "--token", "x"])
    assert bad_relay.exit_code != 0

    logout_res = runner.invoke(cli, ["logout"])
    assert logout_res.exit_code == 0
    assert load_credentials(paths=paths) is None
    assert "Already logged out" in runner.invoke(cli, ["logout"]).output

    alias_res = runner.invoke(cli, ["config", "set", "relay", "https://alias.relay.dev"])
    assert alias_res.exit_code == 0, alias_res.output
    tld_alias = runner.invoke(cli, ["config", "set", "tld", "dev"])
    assert tld_alias.exit_code == 0, tld_alias.output
    aliased_json = json.loads(runner.invoke(cli, ["config", "show", "--json"]).output)
    assert aliased_json["relay_url"] == "https://alias.relay.dev"
    assert aliased_json["default_tld"] == ".dev"
