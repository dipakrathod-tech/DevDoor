# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

from devdoor.core.config import (
    GlobalConfig,
    ProjectConfig,
    RegisteredService,
    RouteConfig,
    ServiceConfig,
)
from devdoor.core.router import Router


def test_router_normalizes_host_and_falls_back_to_service_port() -> None:
    project = ProjectConfig(
        services=[
            ServiceConfig(domain="app.test", port=3000),
            ServiceConfig(domain="admin.test", port=3001),
        ],
        log_mode="full",
        cors=False,
    )
    router = Router.from_project(project)

    assert router.domains == ("app.test", "admin.test")
    assert router.has_domain("APP.TEST.")
    assert router.has_domain("app.test:10443")
    assert not router.has_domain("unknown.test")

    hit = router.match("  APP.TEST.:10443 ", "/dashboard?tab=1")
    assert hit is not None
    assert hit.domain == "app.test"
    assert hit.port == 3000
    assert hit.matched_prefix is None
    assert hit.target_path == "/dashboard?tab=1"
    assert hit.strip_prefix is False
    assert hit.cors is False
    assert hit.log_mode == "full"

    empty_path = router.match("admin.test", "")
    assert empty_path is not None
    assert empty_path.target_path == "/"

    assert router.match("missing.test", "/") is None


def test_router_longest_prefix_boundary_and_strip_prefix() -> None:
    project = ProjectConfig(
        services=[
            ServiceConfig(
                domain="myapp.test",
                port=3000,
                routes=[
                    RouteConfig(path="/api", port=4000, strip_prefix=True),
                    RouteConfig(path="/api/v2", port=4002, strip_prefix=True),
                    RouteConfig(path="/admin", port=5000, strip_prefix=False),
                    RouteConfig(path="/static/", port=6000, strip_prefix=True),
                ],
            )
        ],
        log_mode="minimal",
        cors=True,
    )
    router = Router.from_project(project)

    # Boundary safety: /apiv2 must NOT match /api
    non_boundary = router.match("myapp.test", "/apiv2")
    assert non_boundary is not None
    assert non_boundary.port == 3000
    assert non_boundary.matched_prefix is None
    assert non_boundary.target_path == "/apiv2"

    # Exact prefix match strips to /
    api_root = router.match("myapp.test", "/api")
    assert api_root is not None
    assert api_root.port == 4000
    assert api_root.matched_prefix == "/api"
    assert api_root.target_path == "/"

    # Subpath + query string preserves query after stripping
    api_users = router.match("myapp.test", "/api/users?active=true&page=2")
    assert api_users is not None
    assert api_users.port == 4000
    assert api_users.matched_prefix == "/api"
    assert api_users.target_path == "/users?active=true&page=2"

    # Longest prefix wins (/api/v2 over /api)
    api_v2 = router.match("myapp.test", "/api/v2/items?q=hello")
    assert api_v2 is not None
    assert api_v2.port == 4002
    assert api_v2.matched_prefix == "/api/v2"
    assert api_v2.target_path == "/items?q=hello"

    # strip_prefix=False retains full path + query
    admin = router.match("myapp.test", "/admin/users?tab=1")
    assert admin is not None
    assert admin.port == 5000
    assert admin.matched_prefix == "/admin"
    assert admin.strip_prefix is False
    assert admin.target_path == "/admin/users?tab=1"

    # Normalized trailing slash prefix (/static/ -> /static)
    static = router.match("myapp.test", "/static/app.js")
    assert static is not None
    assert static.port == 6000
    assert static.matched_prefix == "/static"
    assert static.target_path == "/app.js"


def test_router_root_route_and_service_flag_overrides() -> None:
    project = ProjectConfig(
        services=[
            ServiceConfig(
                domain="web.test",
                port=3000,
                cors=True,
                log_mode="off",
                routes=[RouteConfig(path="/", port=3001, strip_prefix=True)],
            )
        ],
        log_mode="full",
        cors=False,
    )
    router = Router.from_project(project)

    hit = router.match("web.test", "/hello?x=1")
    assert hit is not None
    assert hit.port == 3001
    assert hit.matched_prefix == "/"
    assert hit.target_path == "/hello?x=1"
    assert hit.cors is True
    assert hit.log_mode == "off"


def test_router_atomic_reload_from_global_and_project() -> None:
    initial = GlobalConfig(
        log_mode="full",
        cors=False,
        domains={
            "one.test": RegisteredService(domain="one.test", port=4001),
        },
    )
    router = Router.from_global(initial)
    first = router.match("one.test", "/ping")
    assert first is not None and first.port == 4001

    updated = GlobalConfig(
        log_mode="minimal",
        cors=True,
        domains={
            "two.test": RegisteredService(
                domain="two.test",
                port=4002,
                routes=[RouteConfig(path="/ws", port=4003)],
            )
        },
    )
    router.reload_global(updated)

    assert router.match("one.test", "/") is None
    second = router.match("two.test", "/ws/chat")
    assert second is not None
    assert second.port == 4003
    assert second.target_path == "/chat"
    assert second.cors is True
    assert second.log_mode == "minimal"
