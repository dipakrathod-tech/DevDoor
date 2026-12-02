"""Local ECDSA P-256 Root CA and dynamic SNI leaf certificate manager."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import datetime
import ipaddress
import ssl
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from devdoor.core.config import DevDoorPaths, atomic_write_text, resolve_paths
from devdoor.core.router import normalize_host

ROOT_CA_VALIDITY_DAYS = 3650
LEAF_VALIDITY_DAYS = 365
RENEWAL_WINDOW_DAYS = 30
ROOT_CA_CN = "DevDoor Root CA"


@dataclass(frozen=True, slots=True)
class CertMetadata:
    """Parsed X.509 summary used by diagnostics (``devdoor doctor``)."""

    path: Path
    common_name: str
    dns_names: tuple[str, ...]
    ip_addresses: tuple[str, ...]
    not_valid_after_utc: datetime.datetime
    remaining_days: float
    is_ca: bool


def read_cert_metadata(cert_path: Path) -> CertMetadata:
    """Load an X.509 PEM certificate and extract SANs, CN, and remaining lifetime."""
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    common_name = str(cn_attrs[0].value) if cn_attrs else ""

    dns_names: tuple[str, ...] = ()
    ip_addrs: tuple[str, ...] = ()
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns_names = tuple(san.get_values_for_type(x509.DNSName))
        ip_addrs = tuple(str(addr) for addr in san.get_values_for_type(x509.IPAddress))
    except x509.ExtensionNotFound:
        pass

    is_ca = False
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        is_ca = bc.ca
    except x509.ExtensionNotFound:
        pass

    remaining = (cert.not_valid_after_utc - datetime.datetime.now(datetime.UTC)).total_seconds()
    return CertMetadata(
        path=cert_path,
        common_name=common_name,
        dns_names=dns_names,
        ip_addresses=ip_addrs,
        not_valid_after_utc=cert.not_valid_after_utc,
        remaining_days=remaining / 86400.0,
        is_ca=is_ca,
    )


def _private_key_pem(key: ec.EllipticCurvePrivateKey) -> str:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")


def _cert_pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")


def _leaf_filename_stem(hostname: str) -> str:
    cleaned = hostname.strip().lower().replace(":", "_")
    return "".join(ch if (ch.isalnum() or ch in {".", "-", "_"}) else "_" for ch in cleaned)


class CertManager:
    """Manages ``~/.devdoor/ca`` Root CA, leaf SAN certificates, and cached SSL contexts."""

    def __init__(self, *, paths: DevDoorPaths | None = None) -> None:
        self._paths = paths or resolve_paths()
        self._contexts: dict[str, ssl.SSLContext] = {}

    @property
    def root_ca_cert_path(self) -> Path:
        return self._paths.ca_dir / "rootCA.pem"

    @property
    def root_ca_key_path(self) -> Path:
        return self._paths.ca_dir / "rootCA-key.pem"

    @property
    def leaves_dir(self) -> Path:
        return self._paths.ca_dir / "leaves"

    def leaf_cert_path(self, hostname: str) -> Path:
        host = normalize_host(hostname)
        return self.leaves_dir / f"{_leaf_filename_stem(host)}.pem"

    def leaf_key_path(self, hostname: str) -> Path:
        host = normalize_host(hostname)
        return self.leaves_dir / f"{_leaf_filename_stem(host)}-key.pem"

    def ensure_root_ca(self, *, force: bool = False) -> tuple[Path, Path]:
        """Load an existing valid Root CA or mint a fresh 10-year ECDSA P-256 CA."""
        cert_path = self.root_ca_cert_path
        key_path = self.root_ca_key_path
        if not force and cert_path.is_file() and key_path.is_file():
            try:
                existing = x509.load_pem_x509_certificate(cert_path.read_bytes())
                serialization.load_pem_private_key(key_path.read_bytes(), password=None)
                if existing.not_valid_after_utc > datetime.datetime.now(datetime.UTC):
                    return cert_path, key_path
            except ValueError, OSError:
                pass

        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.datetime.now(datetime.UTC)
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ROOT_CA_CN)])
        ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=ROOT_CA_VALIDITY_DAYS))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(ski, critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski),
                critical=False,
            )
            .sign(private_key=key, algorithm=hashes.SHA256())
        )

        atomic_write_text(key_path, _private_key_pem(key), mode=0o600)
        atomic_write_text(cert_path, _cert_pem(cert), mode=0o644)
        self._contexts.clear()
        return cert_path, key_path

    def _load_ca(self) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
        cert_path, key_path = self.ensure_root_ca()
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise TypeError("DevDoor Root CA key must use ECDSA.")
        return cert, key

    def _is_leaf_reusable(
        self,
        cert_path: Path,
        key_path: Path,
        *,
        host: str,
        ca_cert: x509.Certificate,
    ) -> bool:
        if not cert_path.is_file() or not key_path.is_file():
            return False
        try:
            leaf = x509.load_pem_x509_certificate(cert_path.read_bytes())
            serialization.load_pem_private_key(key_path.read_bytes(), password=None)
            if leaf.issuer != ca_cert.subject:
                return False
            remaining = leaf.not_valid_after_utc - datetime.datetime.now(datetime.UTC)
            if remaining < datetime.timedelta(days=RENEWAL_WINDOW_DAYS):
                return False
            san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            dns = set(san.get_values_for_type(x509.DNSName))
            ips = set(san.get_values_for_type(x509.IPAddress))
            return (
                host in dns
                and ipaddress.IPv4Address("127.0.0.1") in ips
                and ipaddress.IPv6Address("::1") in ips
            )
        except ValueError, x509.ExtensionNotFound, OSError:
            return False

    def ensure_leaf_cert(self, hostname: str, *, force: bool = False) -> tuple[Path, Path]:
        """Return valid ``(cert_path, key_path)`` for ``hostname``, auto-renewing <30d expiry."""
        host = normalize_host(hostname)
        if not host:
            raise ValueError(f"Invalid hostname for leaf certificate: {hostname!r}")

        ca_cert, ca_key = self._load_ca()
        cert_path = self.leaf_cert_path(host)
        key_path = self.leaf_key_path(host)
        if not force and self._is_leaf_reusable(cert_path, key_path, host=host, ca_cert=ca_cert):
            return cert_path, key_path

        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.datetime.now(datetime.UTC)
        san = x509.SubjectAlternativeName(
            [
                x509.DNSName(host),
                x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                x509.IPAddress(ipaddress.IPv6Address("::1")),
            ]
        )
        ca_ski = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
            .issuer_name(ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=LEAF_VALIDITY_DAYS))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(san, critical=False)
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
                critical=False,
            )
            .sign(private_key=ca_key, algorithm=hashes.SHA256())
        )

        atomic_write_text(key_path, _private_key_pem(key), mode=0o600)
        atomic_write_text(cert_path, _cert_pem(cert), mode=0o644)
        self._contexts.pop(host, None)
        return cert_path, key_path

    def sync_domains(self, domains: Iterable[str]) -> None:
        """Pre-mint leaf certs and warm SSL contexts for all configured ``domains``."""
        self.ensure_root_ca()
        for domain in domains:
            self.get_ssl_context_for_host(domain)

    def get_ssl_context_for_host(self, hostname: str) -> ssl.SSLContext:
        """Return a cached TLS server ``SSLContext`` for ``hostname``."""
        host = normalize_host(hostname)
        cached = self._contexts.get(host)
        if cached is not None:
            return cached

        cert_path, key_path = self.ensure_leaf_cert(host)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        ctx.set_alpn_protocols(["http/1.1"])
        self._contexts[host] = ctx
        return ctx

    def build_base_ssl_context(self, is_allowed_host: Callable[[str], bool]) -> ssl.SSLContext:
        """Build the primary TLS listener ``SSLContext`` wired with SNI selection."""
        fallback_cert, fallback_key = self.ensure_leaf_cert("localhost")
        base = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        base.minimum_version = ssl.TLSVersion.TLSv1_2
        base.load_cert_chain(certfile=str(fallback_cert), keyfile=str(fallback_key))
        base.set_alpn_protocols(["http/1.1"])

        def _on_sni(
            ssl_sock: ssl.SSLObject,
            server_name: str,
            _orig_ctx: ssl.SSLContext,
        ) -> int | None:
            host = normalize_host(server_name)
            if not host or not is_allowed_host(host):
                return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
            ssl_sock.context = self.get_ssl_context_for_host(host)
            return None

        base.sni_callback = _on_sni
        return base
