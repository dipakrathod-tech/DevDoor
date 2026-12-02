# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import os
import stat
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from devdoor.core.config import (
    DEFAULT_HTTP_PORT,
    DEFAULT_HTTPS_PORT,
    ConfigError,
    ConfigNotFoundError,
    GlobalConfig,
    RegisteredService,
    RouteConfig,
    ServiceConfig,
    discover_project_config,
    load_global_config,
    load_project_config,
    mutate_global_config,
    resolve_paths,
    validate_domain,
    with_config_lock,
)


def test_resolve_paths_defaults_and_devdoor_home_override(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.delenv("DEVDOOR_HOME", raising=False)
    default_paths = resolve_paths()
    expected_home = (Path.home() / ".devdoor").resolve()
    assert default_paths.home == expected_home
    assert default_paths.config_file == expected_home / "config.yaml"
    assert default_paths.config_lock == expected_home / "config.lock"
    assert default_paths.auth_file == expected_home / "auth.json"
    assert default_paths.daemon_file == expected_home / "daemon.json"
    assert default_paths.inspector_db == expected_home / "inspector.db"
    assert default_paths.ca_dir == expected_home / "ca"
    assert default_paths.certs_dir == expected_home / "certs"
    assert default_paths.logs_dir == expected_home / "logs"

    monkeypatch.setenv("DEVDOOR_HOME", "   ")
    assert resolve_paths().home == expected_home

    custom = tmp_path / "custom-home"
    monkeypatch.setenv("DEVDOOR_HOME", str(custom))
    custom_paths = resolve_paths()
    assert custom_paths.home == custom.resolve()
    assert custom_paths.config_file == custom.resolve() / "config.yaml"


def test_discover_project_config_walks_upward_and_prefers_devdoor_yaml(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    sub = root / "apps" / "web"
    sub.mkdir(parents=True)

    hidden = root / ".devdoor.yaml"
    hidden.write_text("services:\n  - domain: app\n    port: 3000\n", encoding="utf-8")
    assert discover_project_config(start_dir=sub) == hidden.resolve()

    primary = root / "apps" / "devdoor.yaml"
    primary.write_text("services:\n  - domain: web\n    port: 5173\n", encoding="utf-8")
    assert discover_project_config(start_dir=sub) == primary.resolve()

    both_hidden = root / "apps" / ".devdoor.yaml"
    both_hidden.write_text("services:\n  - domain: old\n    port: 4000\n", encoding="utf-8")
    assert discover_project_config(start_dir=sub) == primary.resolve()

    explicit = tmp_path / "custom.yaml"
    explicit.write_text("services:\n  - domain: custom\n    port: 8000\n", encoding="utf-8")
    assert discover_project_config(config_path=explicit) == explicit.resolve()

    with pytest.raises(ConfigNotFoundError):
        discover_project_config(config_path=tmp_path / "missing.yaml")

    empty_dir = tmp_path / "isolated"
    empty_dir.mkdir()
    with pytest.raises(ConfigNotFoundError):
        discover_project_config(start_dir=empty_dir)


def test_validate_domain_normalizes_bare_labels_warns_local_and_rejects_invalid() -> None:
    res = validate_domain("myapp", default_tld=".test")
    assert res.domain == "myapp.test"
    assert res.warnings == ()

    res_win = validate_domain("MyApp", default_tld="localhost")
    assert res_win.domain == "myapp.localhost"
    assert res_win.warnings == ()

    res_fqdn = validate_domain("  API.Example.TEST. ", default_tld=".test")
    assert res_fqdn.domain == "api.example.test"
    assert res_fqdn.warnings == ()

    res_local = validate_domain("printer.local", default_tld=".test")
    assert res_local.domain == "printer.local"
    assert len(res_local.warnings) == 1
    assert ".local" in res_local.warnings[0]

    invalid_inputs = [
        "",
        "   ",
        ".",
        "-bad.test",
        "bad-.test",
        "a" * 64 + ".test",
        ".".join(["a" * 50] * 6),
        "bad host.test",
        "app.test:3000",
        "foo..bar.test",
        "*.app.test",
    ]
    for raw in invalid_inputs:
        with pytest.raises(ConfigError):
            validate_domain(raw, default_tld=".test")


def test_load_project_config_valid_and_validation_errors(tmp_path: Path) -> None:
    cfg_file = tmp_path / "devdoor.yaml"
    cfg_file.write_text(
        "\n".join(
            [
                "log_mode: minimal",
                "cors: true",
                "services:",
                "  - name: frontend",
                "    domain: myapp",
                "    port: 3000",
                "    routes:",
                "      - path: /api/",
                "        port: 8000",
                "      - path: /legacy",
                "        port: 8001",
                "        strip_prefix: false",
                "  - domain: docs.local",
                "    port: 4000",
            ]
        ),
        encoding="utf-8",
    )

    loaded = load_project_config(config_path=cfg_file, default_tld=".test")
    assert loaded.config_path == cfg_file.resolve()
    assert loaded.project.log_mode == "minimal"
    assert loaded.project.cors is True
    assert len(loaded.project.services) == 2
    assert loaded.project.services[0].domain == "myapp.test"
    assert loaded.project.services[0].routes[0] == RouteConfig(
        path="/api", port=8000, strip_prefix=True
    )
    assert loaded.project.services[0].routes[1] == RouteConfig(
        path="/legacy", port=8001, strip_prefix=False
    )
    assert loaded.project.services[1].domain == "docs.local"
    assert len(loaded.warnings) == 1

    bad_cases = [
        "services: []\n",
        "services:\n  - domain: app.test\n    port: 0\n",
        "services:\n  - domain: app.test\n    port: 65536\n",
        (
            "services:\n  - domain: app.test\n    port: 3000\n"
            "    routes:\n      - path: api\n        port: 8000\n"
        ),
        "services:\n  - domain: app\n    port: 3000\n  - domain: app.test\n    port: 4000\n",
        (
            "services:\n  - domain: app.test\n    port: 3000\n"
            "    routes:\n      - path: /api/\n        port: 8000\n"
            "      - path: /api\n        port: 8001\n"
        ),
        "unknown_top_key: 1\nservices:\n  - domain: app.test\n    port: 3000\n",
        "services: [\n",
    ]
    for content in bad_cases:
        bad_file = tmp_path / "bad.yaml"
        bad_file.write_text(content, encoding="utf-8")
        with pytest.raises(ConfigError):
            load_project_config(config_path=bad_file, default_tld=".test")


def test_global_config_roundtrip_and_concurrent_lock(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "home"))
    paths = resolve_paths()

    empty_cfg = load_global_config(paths)
    assert isinstance(empty_cfg, GlobalConfig)
    assert empty_cfg.http_port == DEFAULT_HTTP_PORT
    assert empty_cfg.https_port == DEFAULT_HTTPS_PORT
    assert empty_cfg.domains == {}

    def register(idx: int) -> None:
        def _mutate(cfg: GlobalConfig) -> GlobalConfig:
            domain = f"svc-{idx}.test"
            updated = dict(cfg.domains)
            updated[domain] = RegisteredService(
                domain=domain,
                port=4000 + idx,
                routes=[RouteConfig(path="/api", port=5000 + idx, strip_prefix=True)],
                project_dir=str(tmp_path / f"proj-{idx}"),
            )
            return cfg.model_copy(update={"domains": updated})

        mutate_global_config(_mutate, paths=paths)

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(register, range(12)))

    assert paths.config_lock.exists()
    final_cfg = load_global_config(paths)
    assert len(final_cfg.domains) == 12
    for idx in range(12):
        entry = final_cfg.domains[f"svc-{idx}.test"]
        assert entry.port == 4000 + idx
        assert entry.routes[0].port == 5000 + idx

    if os.name == "posix":
        mode = stat.S_IMODE(paths.config_file.stat().st_mode)
        assert mode == 0o600

    with with_config_lock(paths):
        assert paths.config_lock.exists()

    # Check ServiceConfig direct construction validation
    svc = ServiceConfig(domain="direct.test", port=3000)
    assert svc.domain == "direct.test"
