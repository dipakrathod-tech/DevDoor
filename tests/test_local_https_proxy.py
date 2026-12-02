# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import asyncio
import datetime
import ipaddress
import os
import socket
import ssl
import stat
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path

import aiohttp
import pytest
from aiohttp import web
from aiohttp.abc import ResolveResult
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from devdoor.core.config import ProjectConfig, RouteConfig, ServiceConfig, resolve_paths
from devdoor.core.events import TrafficEventBus
from devdoor.core.router import Router
from devdoor.proxy.certs import CertManager, read_cert_metadata
from devdoor.proxy.forwarder import Forwarder
from devdoor.proxy.https_server import LocalProxyServer


@asynccontextmanager
async def _run_upstream(app: web.Application) -> AsyncGenerator[int]:
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    assert runner.addresses
    port = int(runner.addresses[0][1])
    try:
        yield port
    finally:
        await runner.cleanup()


def test_cert_manager_root_ca_sans_limits_and_30d_autorenewal(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "cert-home"))
    paths = resolve_paths()
    manager = CertManager(paths=paths)

    ca_cert_path, ca_key_path = manager.ensure_root_ca()
    assert ca_cert_path.is_file() and ca_key_path.is_file()
    if os.name == "posix":
        assert stat.S_IMODE(ca_key_path.stat().st_mode) == 0o600

    ca_meta = read_cert_metadata(ca_cert_path)
    assert ca_meta.is_ca is True
    assert ca_meta.common_name == "DevDoor Root CA"

    leaf_cert_path, leaf_key_path = manager.ensure_leaf_cert("App1.TEST.")
    if os.name == "posix":
        assert stat.S_IMODE(leaf_key_path.stat().st_mode) == 0o600

    leaf_x509 = x509.load_pem_x509_certificate(leaf_cert_path.read_bytes())
    validity = leaf_x509.not_valid_after_utc - leaf_x509.not_valid_before_utc
    assert validity <= datetime.timedelta(days=398)
    san = leaf_x509.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "app1.test" in san.get_values_for_type(x509.DNSName)
    ips = san.get_values_for_type(x509.IPAddress)
    assert ipaddress.IPv4Address("127.0.0.1") in ips
    assert ipaddress.IPv6Address("::1") in ips
    eku = leaf_x509.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert ExtendedKeyUsageOID.SERVER_AUTH in eku

    # Fresh cert (>30d left) must reuse existing serial
    first_serial = leaf_x509.serial_number
    manager.ensure_leaf_cert("app1.test")
    assert x509.load_pem_x509_certificate(leaf_cert_path.read_bytes()).serial_number == first_serial

    # Replace leaf on disk with a near-expiry cert (10 days left) -> auto-renews (<30d rule)
    ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
    ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)
    assert isinstance(ca_key, ec.EllipticCurvePrivateKey)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.UTC)
    expiring_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "app1.test")]))
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=355))
        .not_valid_after(now + datetime.timedelta(days=10))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("app1.test")]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    expiring_serial = expiring_cert.serial_number
    leaf_cert_path.write_bytes(expiring_cert.public_bytes(serialization.Encoding.PEM))
    leaf_key_path.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )

    manager.ensure_leaf_cert("app1.test")
    renewed = x509.load_pem_x509_certificate(leaf_cert_path.read_bytes())
    assert renewed.serial_number != expiring_serial
    assert (renewed.not_valid_after_utc - datetime.datetime.now(datetime.UTC)).days > 300


class _LoopbackLocalhostConnector(aiohttp.TCPConnector):
    """Map .test domains to 127.0.0.1 in tests without touching /etc/hosts."""

    async def _resolve_host(
        self,
        host: str,
        port: int,
        traces: object = None,
    ) -> list[ResolveResult]:
        return [
            {
                "hostname": host,
                "host": "127.0.0.1",
                "port": port,
                "family": socket.AF_INET,
                "proto": 0,
                "flags": 0,
            }
        ]


async def test_local_proxy_server_redirect_multi_sni_routing_sse_and_ws(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "proxy-home"))
    paths = resolve_paths()

    async def app1_handler(request: web.Request) -> web.StreamResponse:
        if request.headers.get("Upgrade", "").lower() == "websocket":
            ws = web.WebSocketResponse()
            await ws.prepare(request)
            async for msg in ws:
                if msg.type == aiohttp.WSMsgType.TEXT:
                    await ws.send_str(f"tls-ws:{msg.data}")
            return ws
        if request.path == "/sse":
            resp = web.StreamResponse(status=200, headers={"Content-Type": "text/event-stream"})
            await resp.prepare(request)
            await resp.write(b"data: local-tls-sse\n\n")
            await resp.write_eof()
            return resp
        return web.Response(text=f"app1:{request.raw_path}")

    async def app2_handler(request: web.Request) -> web.Response:
        return web.Response(text=f"app2:{request.raw_path}")

    app1 = web.Application()
    app1.router.add_route("*", "/{tail:.*}", app1_handler)
    app2 = web.Application()
    app2.router.add_route("*", "/{tail:.*}", app2_handler)

    async with _run_upstream(app1) as port1, _run_upstream(app2) as port2:
        router = Router.from_project(
            ProjectConfig(
                services=[
                    ServiceConfig(
                        domain="app1.test",
                        port=port1,
                        routes=[RouteConfig(path="/api", port=port2, strip_prefix=True)],
                    ),
                    ServiceConfig(domain="app2.test", port=port2),
                ]
            )
        )
        bus = TrafficEventBus()
        events_q = bus.subscribe()
        forwarder = Forwarder(bus)
        cert_manager = CertManager(paths=paths)

        server = LocalProxyServer(
            router=router,
            forwarder=forwarder,
            cert_manager=cert_manager,
            http_port=0,
            https_port=0,
            redirect_include_port=True,
        )
        await server.start()
        try:
            assert server.bound_http_port > 0
            assert server.bound_https_port > 0
            ca_cert_path, _ = cert_manager.ensure_root_ca()

            client_ssl = ssl.create_default_context(cafile=str(ca_cert_path))
            connector = _LoopbackLocalhostConnector(ssl=client_ssl)

            async with aiohttp.ClientSession(connector=connector) as client:
                # 1. HTTP -> HTTPS 301 redirect
                async with client.get(
                    f"http://app1.test:{server.bound_http_port}/hello?x=1",
                    allow_redirects=False,
                ) as redir:
                    assert redir.status == 301
                    assert (
                        redir.headers["Location"]
                        == f"https://app1.test:{server.bound_https_port}/hello?x=1"
                    )

                # 2. SNI routing to app1.test & stripped /api route
                async with client.get(
                    f"https://app1.test:{server.bound_https_port}/home",
                ) as r1:
                    assert r1.status == 200
                    assert await r1.text() == "app1:/home"

                async with client.get(
                    f"https://app1.test:{server.bound_https_port}/api/users",
                ) as r_api:
                    assert r_api.status == 200
                    assert await r_api.text() == "app2:/users"

                # 3. Second SNI domain selects app2.test certificate & server
                async with client.get(
                    f"https://app2.test:{server.bound_https_port}/ping",
                ) as r2:
                    assert r2.status == 200
                    assert await r2.text() == "app2:/ping"

                # 4. SSE over local TLS
                async with client.get(
                    f"https://app1.test:{server.bound_https_port}/sse",
                ) as r_sse:
                    assert b"local-tls-sse" in await r_sse.read()

                # 5. WSS upgrade over local TLS
                async with client.ws_connect(
                    f"wss://app1.test:{server.bound_https_port}/ws",
                ) as ws:
                    await ws.send_str("hi")
                    assert await ws.receive_str() == "tls-ws:hi"
                    await ws.close()

                # 6. Unknown SNI hostname rejected at TLS handshake
                with pytest.raises((aiohttp.ClientError, ssl.SSLError, OSError)):
                    async with client.get(
                        f"https://unknown.test:{server.bound_https_port}/",
                    ):
                        pass

            ev = await asyncio.wait_for(events_q.get(), timeout=2.0)
            assert ev.source == "local"
        finally:
            await server.stop()
            await forwarder.close()
