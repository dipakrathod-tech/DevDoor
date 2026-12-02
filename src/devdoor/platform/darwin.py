"""macOS platform adapter (System Keychain CA, ``/etc/hosts``, and ``pfctl``)."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from pathlib import Path

from devdoor.core.config import DevDoorPaths, atomic_write_text, resolve_paths
from devdoor.platform.base import (
    CommandRunner,
    PlatformAdapterError,
    PosixHostsMixin,
    default_command_runner,
    remove_system_file,
    run_checked,
    validate_port_pair,
    write_system_text,
)
from devdoor.proxy.certs import ROOT_CA_CN

SYSTEM_KEYCHAIN = "/Library/Keychains/System.keychain"
PF_ANCHOR_NAME = "com.devdoor"
_TOKEN_RE = re.compile(r"Token\s*:\s*(\S+)")
_PF_ANCHOR_LINE_RE = re.compile(r'^(?:rdr-anchor|anchor|load\s+anchor)\s+"com\.devdoor"(?:\s|$)')


def _render_pf_anchor(http_port: int, https_port: int) -> str:
    return "".join(
        f"rdr pass on lo0 inet proto tcp from any to 127.0.0.1 port {src} -> 127.0.0.1 port {dst}\n"
        for src, dst in ((80, http_port), (443, https_port))
    )


def _combined_output(proc: subprocess.CompletedProcess[str]) -> str:
    return f"{proc.stdout or ''}\n{proc.stderr or ''}"


def _insert_pf_anchor_lines(pf_conf_text: str, anchor_path: Path) -> str:
    rdr_line = f'rdr-anchor "{PF_ANCHOR_NAME}"'
    load_line = f'load anchor "{PF_ANCHOR_NAME}" from "{anchor_path}"'
    lines = pf_conf_text.splitlines()
    has_rdr = any(line.strip() == rdr_line for line in lines)
    has_load = any(line.strip() == load_line for line in lines)
    if has_rdr and has_load:
        return pf_conf_text

    cleaned = [line for line in lines if _PF_ANCHOR_LINE_RE.match(line.strip()) is None]
    new_lines: list[str] = []
    inserted_rdr = False
    for line in cleaned:
        new_lines.append(line)
        if not inserted_rdr and line.strip().startswith("rdr-anchor"):
            new_lines.append(rdr_line)
            inserted_rdr = True
    if not inserted_rdr:
        new_lines.append(rdr_line)
    new_lines.append(load_line)
    return "\n".join(new_lines) + "\n"


def _has_pf_anchor_lines(pf_conf_text: str) -> bool:
    return any(
        _PF_ANCHOR_LINE_RE.match(line.strip()) is not None for line in pf_conf_text.splitlines()
    )


def _remove_pf_anchor_lines(pf_conf_text: str) -> str:
    kept = [
        line for line in pf_conf_text.splitlines() if _PF_ANCHOR_LINE_RE.match(line.strip()) is None
    ]
    return "\n".join(kept) + ("\n" if kept else "")


class DarwinAdapter(PosixHostsMixin):
    """macOS privilege adapter wrapping ``security``, ``/etc/hosts``, and ``pfctl``."""

    default_tld = ".test"

    def __init__(
        self,
        *,
        runner: CommandRunner = default_command_runner,
        paths: DevDoorPaths | None = None,
        hosts_path: Path = Path("/etc/hosts"),
        pf_conf_path: Path = Path("/etc/pf.conf"),
        pf_anchor_path: Path = Path(f"/etc/pf.anchors/{PF_ANCHOR_NAME}"),
        pf_token_path: Path | None = None,
    ) -> None:
        self._runner = runner
        self._paths = paths or resolve_paths()
        self._hosts_path = hosts_path
        self._pf_conf_path = pf_conf_path
        self._pf_anchor_path = pf_anchor_path
        self._pf_token_path = pf_token_path or (self._paths.home / "pf-token")

    def is_ca_trusted(self, cert_path: str | None = None) -> bool:
        result = self._runner(
            ("security", "find-certificate", "-c", ROOT_CA_CN, SYSTEM_KEYCHAIN),
            None,
        )
        if result.returncode != 0:
            return False
        if cert_path is not None and Path(cert_path).is_file():
            verify = self._runner(("security", "verify-cert", "-c", cert_path), None)
            if verify.returncode != 0:
                return False
        return True

    def trust_ca(self, cert_path: str) -> None:
        run_checked(
            self._runner,
            (
                "sudo",
                "security",
                "add-trusted-cert",
                "-d",
                "-r",
                "trustRoot",
                "-k",
                SYSTEM_KEYCHAIN,
                cert_path,
            ),
            error_prefix="Failed to trust DevDoor Root CA",
        )

    def untrust_ca(self, cert_path: str) -> None:
        find_res = self._runner(
            ("security", "find-certificate", "-c", ROOT_CA_CN, SYSTEM_KEYCHAIN),
            None,
        )
        if find_res.returncode != 0 and not Path(cert_path).is_file():
            return
        if Path(cert_path).is_file():
            self._runner(
                ("sudo", "security", "remove-trusted-cert", "-d", cert_path),
                None,
            )
        if find_res.returncode == 0:
            del_res = self._runner(
                ("sudo", "security", "delete-certificate", "-t", "-c", ROOT_CA_CN, SYSTEM_KEYCHAIN),
                None,
            )
            detail = _combined_output(del_res).lower()
            if del_res.returncode != 0 and "could not be found" not in detail:
                raise PlatformAdapterError(
                    f"Failed to remove DevDoor Root CA from System Keychain: "
                    f"{_combined_output(del_res).strip()}"
                )

    def enable_port_forwarding(self, http_port: int, https_port: int) -> None:
        validate_port_pair(http_port, https_port)
        write_system_text(
            self._pf_anchor_path,
            _render_pf_anchor(http_port, https_port),
            runner=self._runner,
        )
        existing_conf = (
            self._pf_conf_path.read_text(encoding="utf-8") if self._pf_conf_path.is_file() else ""
        )
        updated_conf = _insert_pf_anchor_lines(existing_conf, self._pf_anchor_path)
        if updated_conf != existing_conf:
            write_system_text(self._pf_conf_path, updated_conf, runner=self._runner)

        run_checked(
            self._runner,
            ("sudo", "pfctl", "-f", str(self._pf_conf_path)),
            error_prefix="Failed to load pf.conf",
        )
        self._ensure_pf_enabled_with_token()

    def _is_pf_token_active(self, token: str) -> bool:
        if not token:
            return False
        refs = self._runner(("sudo", "pfctl", "-s", "References"), None)
        if refs.returncode != 0:
            return False
        pattern = re.compile(rf"(?:^|\s){re.escape(token)}(?:\s|$)")
        return pattern.search(_combined_output(refs)) is not None

    def _write_pf_token(self, token: str) -> None:
        if self._pf_token_path.parent == self._paths.home:
            atomic_write_text(self._pf_token_path, token, mode=0o600)
            return
        self._pf_token_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self._pf_token_path.parent,
                prefix=".pf-token-",
                delete=False,
            ) as handle:
                tmp_path = Path(handle.name)
                handle.write(token)
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, self._pf_token_path)
            tmp_path = None
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)

    def _ensure_pf_enabled_with_token(self) -> None:
        existing_token = ""
        if self._pf_token_path.is_file():
            os.chmod(self._pf_token_path, 0o600)
            existing_token = self._pf_token_path.read_text(encoding="utf-8").strip()
        if existing_token and self._is_pf_token_active(existing_token):
            self._runner(("sudo", "pfctl", "-e"), None)
            return

        enable_res = self._runner(("sudo", "pfctl", "-E"), None)
        combined = _combined_output(enable_res)
        if enable_res.returncode == 0:
            match = _TOKEN_RE.search(combined)
            if match:
                self._write_pf_token(match.group(1))
            return
        self._runner(("sudo", "pfctl", "-e"), None)

    def has_port_forwarding_config(self) -> bool:
        """Return whether DevDoor PF anchor files, conf lines, or tokens exist (read-only)."""
        if self._pf_anchor_path.exists():
            return True
        if self._pf_conf_path.is_file() and _has_pf_anchor_lines(
            self._pf_conf_path.read_text(encoding="utf-8")
        ):
            return True
        return bool(
            self._pf_token_path.is_file()
            and self._pf_token_path.read_text(encoding="utf-8").strip()
        )

    def disable_port_forwarding(self) -> None:
        if not self.has_port_forwarding_config():
            return
        if self._pf_conf_path.is_file():
            existing_conf = self._pf_conf_path.read_text(encoding="utf-8")
            updated_conf = _remove_pf_anchor_lines(existing_conf)
            if updated_conf != existing_conf:
                write_system_text(self._pf_conf_path, updated_conf, runner=self._runner)

        remove_system_file(self._pf_anchor_path, runner=self._runner)
        self._runner(("sudo", "pfctl", "-a", PF_ANCHOR_NAME, "-F", "all"), None)
        if self._pf_conf_path.is_file():
            run_checked(
                self._runner,
                ("sudo", "pfctl", "-vnf", str(self._pf_conf_path)),
                error_prefix="Refusing to reload invalid pf.conf",
            )
            run_checked(
                self._runner,
                ("sudo", "pfctl", "-f", str(self._pf_conf_path)),
                error_prefix="Failed to reload pf.conf",
            )

        if self._pf_token_path.is_file():
            token = self._pf_token_path.read_text(encoding="utf-8").strip()
            if token:
                self._runner(("sudo", "pfctl", "-X", token), None)
            self._pf_token_path.unlink(missing_ok=True)

    def is_port_forwarding_active(self) -> bool:
        info = self._runner(("sudo", "pfctl", "-s", "info"), None)
        if info.returncode != 0 or "status: enabled" not in _combined_output(info).lower():
            return False
        res = self._runner(("sudo", "pfctl", "-a", PF_ANCHOR_NAME, "-s", "nat"), None)
        return res.returncode == 0 and "rdr" in _combined_output(res)
