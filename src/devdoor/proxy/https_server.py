"""Local HTTP->HTTPS redirector and SNI-aware HTTPS reverse proxy server."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

from aiohttp import web

from devdoor.core.config import DEFAULT_HTTP_PORT, DEFAULT_HTTPS_PORT, GlobalConfig
from devdoor.core.router import Router, normalize_host
from devdoor.proxy.certs import CertManager
from devdoor.proxy.forwarder import Forwarder


class LocalProxyServer:
    """Runs local HTTP redirect (``:10080``) and SNI TLS reverse proxy (``:10443``)."""

    def __init__(
        self,
        *,
        router: Router,
        forwarder: Forwarder,
        cert_manager: CertManager,
        http_port: int = DEFAULT_HTTP_PORT,
        https_port: int = DEFAULT_HTTPS_PORT,
        redirect_include_port: bool = False,
        bind_host: str = "127.0.0.1",
    ) -> None:
        self._router = router
        self._forwarder = forwarder
        self._cert_manager = cert_manager
        self._http_port = http_port
        self._https_port = https_port
        self._redirect_include_port = redirect_include_port
        self._bind_host = bind_host

        self._http_runner: web.AppRunner | None = None
        self._https_runner: web.AppRunner | None = None
        self._bound_http_port = http_port
        self._bound_https_port = https_port

    @property
    def bound_http_port(self) -> int:
        return self._bound_http_port

    @property
    def bound_https_port(self) -> int:
        return self._bound_https_port

    def sync_certs(self) -> None:
        """Pre-mint Root CA and leaf certificates for all currently configured domains."""
        self._cert_manager.sync_domains(self._router.domains)

    def handle_reload(self, _config: GlobalConfig) -> None:
        """Pre-mint certificates for any newly added domains on config reload."""
        self.sync_certs()

    async def start(self) -> None:
        """Start the local HTTP redirector and SNI HTTPS proxy listeners."""
        if self._http_runner is not None or self._https_runner is not None:
            return

        self.sync_certs()
        ssl_context = self._cert_manager.build_base_ssl_context(self._router.has_domain)

        https_app = web.Application(client_max_size=0)
        https_app.router.add_route("*", "/{tail:.*}", self._handle_https)
        https_runner = web.AppRunner(https_app)
        await https_runner.setup()

        http_app = web.Application(client_max_size=0)
        http_app.router.add_route("*", "/{tail:.*}", self._handle_http_redirect)
        http_runner = web.AppRunner(http_app)
        await http_runner.setup()

        try:
            https_site = web.TCPSite(
                https_runner,
                self._bind_host,
                self._https_port,
                ssl_context=ssl_context,
            )
            await https_site.start()
            if https_runner.addresses:
                self._bound_https_port = int(https_runner.addresses[0][1])

            http_site = web.TCPSite(http_runner, self._bind_host, self._http_port)
            await http_site.start()
            if http_runner.addresses:
                self._bound_http_port = int(http_runner.addresses[0][1])
        except BaseException:
            await http_runner.cleanup()
            await https_runner.cleanup()
            raise

        self._https_runner = https_runner
        self._http_runner = http_runner

    async def stop(self) -> None:
        """Stop both HTTP and HTTPS listeners cleanly."""
        if self._http_runner is not None:
            await self._http_runner.cleanup()
            self._http_runner = None
        if self._https_runner is not None:
            await self._https_runner.cleanup()
            self._https_runner = None

    async def _handle_http_redirect(self, request: web.Request) -> web.StreamResponse:
        host = normalize_host(request.host)
        if not host or not self._router.has_domain(host):
            return web.Response(status=404, text="Unknown local domain")

        target = request.raw_path or "/"
        if self._redirect_include_port and self._bound_https_port != 443:
            location = f"https://{host}:{self._bound_https_port}{target}"
        else:
            location = f"https://{host}{target}"
        return web.Response(status=301, headers={"Location": location})

    async def _handle_https(self, request: web.Request) -> web.StreamResponse:
        match = self._router.match(request.host, request.raw_path or "/")
        if match is None:
            return web.Response(status=404, text="Unknown local domain")
        return await self._forwarder.handle_request(request, match, source="local")
