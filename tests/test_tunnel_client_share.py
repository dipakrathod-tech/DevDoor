# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path

import aiohttp
import pytest
from aiohttp import web
from typer.testing import CliRunner

from devdoor.cli.app import app
from devdoor.cli.share import ShareError, parse_ttl_seconds, resolve_share_target, run_share
from devdoor.core.config import resolve_paths
from devdoor.core.protocol import (
    BinaryFrame,
    FrameType,
    RegistrationResponse,
    StreamOpenRequest,
    StreamOpenResponse,
    decode_frame,
    decode_registration_request,
    decode_stream_open,
    encode_frame,
    encode_registration_response,
    encode_stream_open_request,
)
from devdoor.tunnel.auth_client import AuthCredentials, save_credentials


@asynccontextmanager
async def _run_app(web_app: web.Application) -> AsyncGenerator[int]:
    runner = web.AppRunner(web_app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    assert runner.addresses
    port = int(runner.addresses[0][1])
    try:
        yield port
    finally:
        await runner.cleanup()


def test_parse_ttl_seconds_valid_and_invalid() -> None:
    assert parse_ttl_seconds("90") == 90
    assert parse_ttl_seconds("30m") == 1800
    assert parse_ttl_seconds("2h") == 7200
    assert parse_ttl_seconds("1h30m15s") == 5415
    assert parse_ttl_seconds("1d") == 86400

    for bad in ("", "0", "0s", "-10", "-5m", "abc", "1hfoo", "1.5h"):
        with pytest.raises(ValueError):
            parse_ttl_seconds(bad)


def test_resolve_share_target_modes_and_validation(tmp_path: Path) -> None:
    single = resolve_share_target(port=3000)
    assert single.service.port == 3000
    single_hit = single.router.match(single.service.domain, "/hello")
    assert single_hit is not None and single_hit.port == 3000

    # Multi-service devdoor.yaml resolution
    proj_dir = tmp_path / "proj"
    nested = proj_dir / "nested"
    nested.mkdir(parents=True)
    (proj_dir / "devdoor.yaml").write_text(
        "\n".join(
            [
                "services:",
                "  - name: web",
                "    domain: web.test",
                "    port: 5173",
                "    routes:",
                "      - path: /api",
                "        port: 8080",
                "  - domain: docs.test",
                "    port: 4000",
            ]
        ),
        encoding="utf-8",
    )

    with pytest.raises(ShareError, match="Multiple services"):
        resolve_share_target(cwd=nested)

    by_name = resolve_share_target(service="web", cwd=nested)
    assert by_name.service.domain == "web.test"
    api_hit = by_name.router.match("web.test", "/api/users")
    assert api_hit is not None and api_hit.port == 8080 and api_hit.target_path == "/users"

    by_label = resolve_share_target(service="docs", cwd=nested)
    assert by_label.service.domain == "docs.test" and by_label.service.port == 4000

    # Invalid flag combinations fail cleanly before any network activity
    runner = CliRunner()
    conflict = runner.invoke(
        app,
        ["share", "--port", "3000", "--subdomain", "demo", "--domain", "app.example.com"],
    )
    assert conflict.exit_code != 0

    bad_sub = runner.invoke(app, ["share", "--port", "3000", "--subdomain", "paypal"])
    assert bad_sub.exit_code != 0

    bad_port = runner.invoke(app, ["share", "--port", "70000"])
    assert bad_port.exit_code != 0

    bad_ttl = runner.invoke(app, ["share", "--port", "3000", "--ttl", "0m"])
    assert bad_ttl.exit_code != 0


async def test_share_end_to_end_multi_route_and_preserve_host(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "home"))
    save_credentials(
        AuthCredentials(
            token="dd_share_tok",
            name="Share User",
            email="share@example.com",
            relay_url="https://relay.devdoor.dev",
        ),
        paths=resolve_paths(),
    )

    seen_front_hosts: list[tuple[str, str, str | None]] = []
    seen_api_hosts: list[tuple[str, str, str | None]] = []

    async def front_handler(request: web.Request) -> web.Response:
        seen_front_hosts.append(
            (
                request.raw_path,
                request.headers.get("Host", ""),
                request.headers.get("X-Forwarded-Host"),
            )
        )
        return web.json_response({"ok": "front"})

    async def api_handler(request: web.Request) -> web.Response:
        seen_api_hosts.append(
            (
                request.raw_path,
                request.headers.get("Host", ""),
                request.headers.get("X-Forwarded-Host"),
            )
        )
        return web.json_response({"ok": "api"})

    front_app = web.Application()
    front_app.router.add_route("*", "/{tail:.*}", front_handler)
    api_app = web.Application()
    api_app.router.add_route("*", "/{tail:.*}", api_handler)

    async with _run_app(front_app) as front_port, _run_app(api_app) as api_port:
        cfg_file = tmp_path / "devdoor.yaml"
        cfg_file.write_text(
            "\n".join(
                [
                    "services:",
                    "  - domain: app.test",
                    f"    port: {front_port}",
                    "    routes:",
                    "      - path: /api",
                    f"        port: {api_port}",
                ]
            ),
            encoding="utf-8",
        )

        async def _drive_once(*, preserve_host: bool) -> list[int]:
            statuses: list[int] = []
            stop_event = asyncio.Event()
            logged_lines: list[str] = []

            async def mock_relay_ws(request: web.Request) -> web.WebSocketResponse:
                ws = web.WebSocketResponse()
                await ws.prepare(request)
                reg = decode_registration_request(await ws.receive_str())
                assert reg.token == "dd_share_tok"
                assert reg.ttl_seconds == 1800

                await ws.send_str(
                    encode_registration_response(
                        RegistrationResponse(
                            ok=True,
                            url="https://share-demo.devdoor.dev",
                            subdomain="share-demo",
                            domain="custom.example.com" if not preserve_host else "",
                        )
                    )
                )

                for sid, path in ((1, "/"), (3, "/api/health")):
                    await ws.send_bytes(
                        encode_frame(
                            encode_stream_open_request(
                                sid,
                                StreamOpenRequest(
                                    kind="http",
                                    method="GET",
                                    raw_path=path,
                                    headers=(("Host", "share-demo.devdoor.dev"),),
                                ),
                            )
                        )
                    )
                    await ws.send_bytes(
                        encode_frame(BinaryFrame(stream_id=sid, frame_type=FrameType.END))
                    )
                    while True:
                        msg = await ws.receive()
                        if msg.type != aiohttp.WSMsgType.BINARY:
                            break
                        fr = decode_frame(msg.data)
                        if fr.frame_type == FrameType.STREAM_OPEN:
                            resp = decode_stream_open(fr)
                            assert isinstance(resp, StreamOpenResponse)
                            statuses.append(resp.status)
                        elif fr.frame_type == FrameType.END:
                            break
                stop_event.set()
                await ws.close()
                return ws

            relay_app = web.Application()
            relay_app.router.add_get("/ws/tunnel", mock_relay_ws)
            async with _run_app(relay_app) as relay_port:
                target = resolve_share_target(config_path=cfg_file)
                await run_share(
                    target=target,
                    relay_url=f"http://127.0.0.1:{relay_port}",
                    token="dd_share_tok",
                    ttl_seconds=1800,
                    preserve_host=preserve_host,
                    stop_event=stop_event,
                    output_fn=logged_lines.append,
                )
            joined = "\n".join(logged_lines)
            assert "https://share-demo.devdoor.dev" in joined
            if not preserve_host:
                assert "https://custom.example.com" in joined
            assert "dd_share_tok" not in joined
            assert "/api/health" in joined
            return statuses

        assert await _drive_once(preserve_host=False) == [200, 200]
        assert seen_front_hosts[0] == ("/", f"localhost:{front_port}", "share-demo.devdoor.dev")
        assert seen_api_hosts[0] == ("/health", f"localhost:{api_port}", "share-demo.devdoor.dev")

        assert await _drive_once(preserve_host=True) == [200, 200]
        assert seen_front_hosts[1][1] == "share-demo.devdoor.dev"
        assert seen_api_hosts[1][1] == "share-demo.devdoor.dev"


async def test_share_password_env_stdin_safe_cors_and_privacy_defaults(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "share-sec-home"))
    save_credentials(
        AuthCredentials(
            token="dd_share_tok",
            name="Share User",
            email="share@example.com",
            relay_url="https://relay.devdoor.dev",
        ),
        paths=resolve_paths(),
    )

    seen_password: list[str] = []
    seen_cors_headers: list[tuple[str | None, str | None]] = []

    async def upstream(request: web.Request) -> web.Response:
        return web.Response(
            text="secret-resp",
            headers={"Set-Cookie": "sid=super-secret", "Content-Type": "text/plain"},
        )

    up_app = web.Application()
    up_app.router.add_route("*", "/{tail:.*}", upstream)

    async with _run_app(up_app) as up_port:
        stop_event = asyncio.Event()

        async def mock_relay_ws(request: web.Request) -> web.WebSocketResponse:
            ws = web.WebSocketResponse()
            await ws.prepare(request)
            reg = decode_registration_request(await ws.receive_str())
            seen_password.append(reg.password)
            await ws.send_str(
                encode_registration_response(
                    RegistrationResponse(ok=True, url="https://sec.devdoor.dev", subdomain="sec")
                )
            )
            await ws.send_bytes(
                encode_frame(
                    encode_stream_open_request(
                        1,
                        StreamOpenRequest(
                            kind="http",
                            method="GET",
                            raw_path="/check",
                            headers=(
                                ("Host", "sec.devdoor.dev"),
                                ("Origin", "https://evil.example"),
                                ("Authorization", "Bearer top-secret"),
                            ),
                        ),
                    )
                )
            )
            await ws.send_bytes(encode_frame(BinaryFrame(stream_id=1, frame_type=FrameType.END)))
            while True:
                msg = await ws.receive()
                if msg.type != aiohttp.WSMsgType.BINARY:
                    break
                fr = decode_frame(msg.data)
                if fr.frame_type == FrameType.STREAM_OPEN:
                    resp = decode_stream_open(fr)
                    assert isinstance(resp, StreamOpenResponse)
                    hdr_map = {k.lower(): v for k, v in resp.headers}
                    seen_cors_headers.append(
                        (
                            hdr_map.get("access-control-allow-origin"),
                            hdr_map.get("access-control-allow-credentials"),
                        )
                    )
                elif fr.frame_type == FrameType.END:
                    break
            stop_event.set()
            await ws.close()
            return ws

        relay_app = web.Application()
        relay_app.router.add_get("/ws/tunnel", mock_relay_ws)
        async with _run_app(relay_app) as relay_port:
            monkeypatch.setenv("DEVDOOR_SHARE_PASSWORD", "env-pass-42")
            target = resolve_share_target(port=up_port)
            from devdoor.cli.share import ShareTarget
            from devdoor.core.config import ProjectConfig, ServiceConfig
            from devdoor.core.events import TrafficEventBus
            from devdoor.core.router import Router

            cors_svc = ServiceConfig(domain=target.service.domain, port=up_port, cors=True)
            cors_target = ShareTarget(
                service=cors_svc,
                router=Router.from_project(ProjectConfig(cors=True, services=[cors_svc])),
                log_mode="full",
            )
            captured_lines: list[str] = []
            bus = TrafficEventBus()
            q = bus.subscribe()
            await run_share(
                target=cors_target,
                relay_url=f"http://127.0.0.1:{relay_port}",
                token="dd_share_tok",
                password=None,
                stop_event=stop_event,
                output_fn=captured_lines.append,
                event_bus=bus,
            )
            ev = q.get_nowait()
            req_hdrs = dict(ev.req_headers)
            assert req_hdrs.get("Authorization") == "[REDACTED]"
            assert dict(ev.resp_headers).get("Set-Cookie") == "[REDACTED]"

    assert seen_password == ["env-pass-42"]
    assert seen_cors_headers == [("*", None)]
    assert "Password protection enabled (passphrase set at startup)." in "\n".join(captured_lines)


def test_share_cli_password_cors_origin_validation_and_no_record_secrets(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "share-reconcile-home"))
    paths = resolve_paths()
    save_credentials(
        AuthCredentials(
            token="dd_share_tok",
            name="Share User",
            email="share@example.com",
            relay_url="https://relay.devdoor.dev",
        ),
        paths=paths,
    )

    runner = CliRunner()
    for args, stdin_data in (
        (["share", "--port", "3000", "--password", "   "], None),
        (["share", "--port", "3000", "--password-stdin"], "   \n"),
        (["share", "--port", "3000", "--cors-origin", "   "], None),
        (["share", "--port", "3000", "--cors-origin", "*"], None),
        (["share", "--port", "3000", "--domain", "   "], None),
    ):
        res = runner.invoke(app, args, input=stdin_data)
        assert res.exit_code != 0, f"Expected failure for {args}"

    # Verify --no-record-secrets overrides global record-secrets: true config
    from devdoor.cli.share import ShareTarget
    from devdoor.core.config import GlobalConfig, save_global_config

    save_global_config(GlobalConfig(record_secrets=True), paths=paths)
    recorded_flags: list[tuple[bool, tuple[str, ...]]] = []

    async def fake_run_share(
        *,
        target: ShareTarget,
        relay_url: str,
        token: str,
        subdomain: str | None = None,
        domain: str | None = None,
        password: str | None = None,
        ttl_seconds: int | None = None,
        preserve_host: bool = False,
        allow_insecure: bool = False,
        record_secrets: bool = False,
        cors_allowed_origins: tuple[str, ...] = (),
        use_tui: bool = False,
    ) -> None:
        del target, relay_url, token, subdomain, domain, password, ttl_seconds
        del preserve_host, allow_insecure, use_tui
        recorded_flags.append((record_secrets, cors_allowed_origins))

    monkeypatch.setattr("devdoor.cli.share.run_share", fake_run_share)
    res_override = runner.invoke(
        app,
        [
            "share",
            "--port",
            "3000",
            "--no-record-secrets",
            "--cors-origin",
            "HTTPS://App.Example.COM/",
        ],
    )
    assert res_override.exit_code == 0, res_override.output
    assert recorded_flags == [(False, ("https://app.example.com",))]


async def test_share_run_share_rejects_blank_env_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = resolve_share_target(port=3000)
    monkeypatch.setenv("DEVDOOR_SHARE_PASSWORD", "   ")
    with pytest.raises(ValueError, match="DEVDOOR_SHARE_PASSWORD"):
        await run_share(
            target=target,
            relay_url="http://127.0.0.1:19999",
            token="dd_share_tok",
        )
