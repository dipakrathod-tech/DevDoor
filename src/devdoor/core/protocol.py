"""Zero-dependency wire protocol shared by DevDoor and devdoor-relay."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import json
import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import Literal, cast

PROTOCOL_VERSION = 1
MAX_FRAME_PAYLOAD = 65_536
MAX_CONTROL_PAYLOAD = 1_048_576
INITIAL_STREAM_WINDOW = 1_048_576
WINDOW_UPDATE_THRESHOLD = 524_288

CLOSE_TTL_EXPIRED = 4000
CLOSE_TUNNEL_DROPPED = 4001
CLOSE_AUTH_REVOKED = 4002
CLOSE_PROTOCOL_ERROR = 4003

HEADER_STRUCT = struct.Struct("!IBI")
HEADER_SIZE = HEADER_STRUCT.size
_U32_STRUCT = struct.Struct("!I")
_U64_STRUCT = struct.Struct("!Q")
_MAX_U32 = 0xFFFF_FFFF

HeaderPair = tuple[str, str]


class ProtocolError(ValueError):
    """Raised when a wire frame or handshake payload violates protocol invariants."""


class FrameType(IntEnum):
    """Binary multiplexed frame opcodes."""

    STREAM_OPEN = 0x01
    DATA = 0x02
    END = 0x03
    RST = 0x04
    WS_OPEN_OK = 0x05
    WS_FRAME = 0x06
    WINDOW_UPDATE = 0x07
    HEARTBEAT = 0x08
    HEARTBEAT_ACK = 0x09


class WsOpcode(IntEnum):
    """WebSocket frame flags carried inside WS_FRAME."""

    TEXT = 1
    BINARY = 2
    CLOSE = 8


@dataclass(frozen=True, slots=True)
class RegistrationRequest:
    """Initial client-to-relay JSON handshake message."""

    token: str
    version: int = PROTOCOL_VERSION
    subdomain: str = ""
    domain: str = ""
    password: str = ""
    ttl_seconds: int | None = None
    client_version: str = ""


@dataclass(frozen=True, slots=True)
class RegistrationResponse:
    """Relay-to-client JSON handshake reply."""

    ok: bool
    url: str = ""
    subdomain: str = ""
    domain: str = ""
    expires_at: str | None = None
    error_code: str = ""
    error: str = ""


@dataclass(frozen=True, slots=True)
class BinaryFrame:
    """Decoded binary multiplexed tunnel frame."""

    stream_id: int
    frame_type: FrameType
    flags: int = 0
    payload: bytes = b""


@dataclass(frozen=True, slots=True)
class StreamOpenRequest:
    """Visitor request metadata carried in a relay-to-client STREAM_OPEN frame."""

    kind: Literal["http", "ws"]
    method: str
    raw_path: str
    headers: tuple[HeaderPair, ...] = ()
    client_ip: str = ""


@dataclass(frozen=True, slots=True)
class StreamOpenResponse:
    """Upstream HTTP response metadata carried in a client-to-relay STREAM_OPEN frame."""

    status: int
    reason: str = ""
    headers: tuple[HeaderPair, ...] = ()


@dataclass(frozen=True, slots=True)
class WsOpenOk:
    """Upstream WebSocket 101 acceptance metadata carried in WS_OPEN_OK."""

    headers: tuple[HeaderPair, ...] = ()


def _encode_json_bytes(payload: dict[str, object]) -> bytes:
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _encode_json_text(payload: dict[str, object]) -> str:
    return json.dumps(payload, separators=(",", ":"), sort_keys=True)


def _decode_json_object(raw: str | bytes) -> dict[str, object]:
    try:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        parsed: object = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError(f"invalid JSON payload: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ProtocolError("expected JSON object")
    return cast(dict[str, object], parsed)


def _as_str(obj: dict[str, object], key: str, default: str = "") -> str:
    val = obj.get(key, default)
    if not isinstance(val, str):
        raise ProtocolError(f"field {key!r} must be a string")
    return val


def _as_optional_str(obj: dict[str, object], key: str) -> str | None:
    val = obj.get(key)
    if val is not None and not isinstance(val, str):
        raise ProtocolError(f"field {key!r} must be a string or null")
    return val


def _as_int(obj: dict[str, object], key: str) -> int:
    val = obj.get(key)
    if isinstance(val, bool) or not isinstance(val, int):
        raise ProtocolError(f"field {key!r} must be an integer")
    return val


def _normalize_headers(raw_headers: object) -> tuple[HeaderPair, ...]:
    if not isinstance(raw_headers, list):
        raise ProtocolError("headers must be a list of [name, value] pairs")
    pairs: list[HeaderPair] = []
    for entry in cast(list[object], raw_headers):
        if not isinstance(entry, (list, tuple)):
            raise ProtocolError("each header entry must be a [name, value] pair")
        seq = cast(list[object] | tuple[object, ...], entry)
        if len(seq) != 2 or not isinstance(seq[0], str) or not isinstance(seq[1], str):
            raise ProtocolError("each header entry must contain two strings")
        pairs.append((seq[0], seq[1]))
    return tuple(pairs)


def _validate_registration_request(req: RegistrationRequest) -> None:
    if req.version != PROTOCOL_VERSION:
        raise ProtocolError(f"unsupported protocol version: {req.version}")
    if req.ttl_seconds is not None and (isinstance(req.ttl_seconds, bool) or req.ttl_seconds < 0):
        raise ProtocolError("ttl_seconds must be a non-negative integer or null")


def _validate_registration_response(resp: RegistrationResponse) -> None:
    if resp.ok and not resp.url:
        raise ProtocolError("successful registration response must include url")


def encode_registration_request(req: RegistrationRequest) -> str:
    """Serialize and validate a client registration request as JSON."""
    _validate_registration_request(req)
    return _encode_json_text(
        {
            "version": req.version,
            "token": req.token,
            "subdomain": req.subdomain,
            "domain": req.domain,
            "password": req.password,
            "ttl_seconds": req.ttl_seconds,
            "client_version": req.client_version,
        }
    )


def decode_registration_request(raw: str) -> RegistrationRequest:
    """Parse and validate a JSON registration request."""
    obj = _decode_json_object(raw)
    version = _as_int(obj, "version")
    ttl_val = obj.get("ttl_seconds")
    if ttl_val is not None and (isinstance(ttl_val, bool) or not isinstance(ttl_val, int)):
        raise ProtocolError("field 'ttl_seconds' must be an integer or null")
    req = RegistrationRequest(
        version=version,
        token=_as_str(obj, "token"),
        subdomain=_as_str(obj, "subdomain"),
        domain=_as_str(obj, "domain"),
        password=_as_str(obj, "password"),
        ttl_seconds=ttl_val,
        client_version=_as_str(obj, "client_version"),
    )
    _validate_registration_request(req)
    return req


def encode_registration_response(resp: RegistrationResponse) -> str:
    """Serialize and validate a relay registration response as JSON."""
    _validate_registration_response(resp)
    return _encode_json_text(
        {
            "ok": resp.ok,
            "url": resp.url,
            "subdomain": resp.subdomain,
            "domain": resp.domain,
            "expires_at": resp.expires_at,
            "error_code": resp.error_code,
            "error": resp.error,
        }
    )


def decode_registration_response(raw: str) -> RegistrationResponse:
    """Parse and validate a JSON registration response."""
    obj = _decode_json_object(raw)
    ok_val = obj.get("ok")
    if not isinstance(ok_val, bool):
        raise ProtocolError("field 'ok' must be a boolean")
    resp = RegistrationResponse(
        ok=ok_val,
        url=_as_str(obj, "url"),
        subdomain=_as_str(obj, "subdomain"),
        domain=_as_str(obj, "domain"),
        expires_at=_as_optional_str(obj, "expires_at"),
        error_code=_as_str(obj, "error_code"),
        error=_as_str(obj, "error"),
    )
    _validate_registration_response(resp)
    return resp


def _validate_frame(frame: BinaryFrame) -> None:
    if not (0 <= frame.stream_id <= _MAX_U32):
        raise ProtocolError(f"stream_id out of uint32 range: {frame.stream_id}")
    if not (0 <= frame.flags <= _MAX_U32):
        raise ProtocolError(f"flags out of uint32 range: {frame.flags}")

    ftype = frame.frame_type
    payload_len = len(frame.payload)

    if ftype in (FrameType.HEARTBEAT, FrameType.HEARTBEAT_ACK):
        if frame.stream_id != 0:
            raise ProtocolError(f"{ftype.name} requires stream_id == 0")
        if payload_len not in (0, 8):
            raise ProtocolError(f"{ftype.name} payload must be 0 or 8 bytes")
        return

    if frame.stream_id == 0:
        raise ProtocolError(f"{ftype.name} requires stream_id > 0")

    if ftype == FrameType.DATA:
        if payload_len == 0 or payload_len > MAX_FRAME_PAYLOAD:
            raise ProtocolError(f"DATA payload length must be 1..{MAX_FRAME_PAYLOAD}")
    elif ftype == FrameType.END:
        if payload_len != 0 or frame.flags != 0:
            raise ProtocolError("END frame must have empty payload and flags == 0")
    elif ftype in (FrameType.STREAM_OPEN, FrameType.WS_OPEN_OK):
        if payload_len == 0 or payload_len > MAX_CONTROL_PAYLOAD:
            raise ProtocolError(f"{ftype.name} payload length must be 1..{MAX_CONTROL_PAYLOAD}")
    elif ftype == FrameType.RST:
        if payload_len > MAX_CONTROL_PAYLOAD:
            raise ProtocolError(f"RST payload exceeds {MAX_CONTROL_PAYLOAD}")
    elif ftype == FrameType.WS_FRAME:
        if frame.flags not in (WsOpcode.TEXT, WsOpcode.BINARY, WsOpcode.CLOSE):
            raise ProtocolError(f"invalid WS_FRAME opcode: {frame.flags}")
        if payload_len > MAX_FRAME_PAYLOAD:
            raise ProtocolError(f"WS_FRAME payload exceeds {MAX_FRAME_PAYLOAD}")
        if frame.flags == WsOpcode.CLOSE and payload_len == 1:
            raise ProtocolError("WS_FRAME CLOSE payload cannot be 1 byte")
    elif ftype == FrameType.WINDOW_UPDATE:
        if payload_len != 4:
            raise ProtocolError("WINDOW_UPDATE payload must be exact 4-byte uint32")
        (credit,) = _U32_STRUCT.unpack(frame.payload)
        if credit == 0:
            raise ProtocolError("WINDOW_UPDATE credit must be > 0")


def encode_frame(frame: BinaryFrame) -> bytes:
    """Validate and encode a BinaryFrame into wire bytes."""
    _validate_frame(frame)
    return HEADER_STRUCT.pack(frame.stream_id, int(frame.frame_type), frame.flags) + frame.payload


def decode_frame(raw: bytes) -> BinaryFrame:
    """Decode and validate wire bytes into a BinaryFrame."""
    if len(raw) < HEADER_SIZE:
        raise ProtocolError(f"frame too short: {len(raw)} bytes (minimum {HEADER_SIZE})")
    stream_id, raw_type, flags = HEADER_STRUCT.unpack_from(raw, 0)
    try:
        frame_type = FrameType(raw_type)
    except ValueError as exc:
        raise ProtocolError(f"unknown frame type: {raw_type:#x}") from exc
    frame = BinaryFrame(
        stream_id=stream_id,
        frame_type=frame_type,
        flags=flags,
        payload=raw[HEADER_SIZE:],
    )
    _validate_frame(frame)
    return frame


def encode_stream_open_request(stream_id: int, request: StreamOpenRequest) -> BinaryFrame:
    """Build a validated STREAM_OPEN frame for an incoming visitor request."""
    payload = _encode_json_bytes(
        {
            "kind": request.kind,
            "method": request.method,
            "raw_path": request.raw_path,
            "headers": [[k, v] for k, v in request.headers],
            "client_ip": request.client_ip,
        }
    )
    frame = BinaryFrame(stream_id=stream_id, frame_type=FrameType.STREAM_OPEN, payload=payload)
    _validate_frame(frame)
    return frame


def encode_stream_open_response(stream_id: int, response: StreamOpenResponse) -> BinaryFrame:
    """Build a validated STREAM_OPEN frame for an upstream HTTP response."""
    payload = _encode_json_bytes(
        {
            "kind": "http",
            "status": response.status,
            "reason": response.reason,
            "headers": [[k, v] for k, v in response.headers],
        }
    )
    frame = BinaryFrame(stream_id=stream_id, frame_type=FrameType.STREAM_OPEN, payload=payload)
    _validate_frame(frame)
    return frame


def decode_stream_open(frame: BinaryFrame) -> StreamOpenRequest | StreamOpenResponse:
    """Decode a STREAM_OPEN frame into a request or response metadata object."""
    if frame.frame_type != FrameType.STREAM_OPEN:
        raise ProtocolError(f"expected STREAM_OPEN frame, got {frame.frame_type.name}")
    obj = _decode_json_object(frame.payload)
    headers = _normalize_headers(obj.get("headers", []))
    if "status" in obj:
        status = _as_int(obj, "status")
        return StreamOpenResponse(
            status=status,
            reason=_as_str(obj, "reason"),
            headers=headers,
        )
    kind = _as_str(obj, "kind")
    if kind == "http":
        stream_kind: Literal["http", "ws"] = "http"
    elif kind == "ws":
        stream_kind = "ws"
    else:
        raise ProtocolError(f"invalid stream kind: {kind!r}")
    return StreamOpenRequest(
        kind=stream_kind,
        method=_as_str(obj, "method"),
        raw_path=_as_str(obj, "raw_path"),
        headers=headers,
        client_ip=_as_str(obj, "client_ip"),
    )


def encode_ws_open_ok(stream_id: int, ws_ok: WsOpenOk) -> BinaryFrame:
    """Build a WS_OPEN_OK frame confirming WebSocket upgrade."""
    payload = _encode_json_bytes({"headers": [[k, v] for k, v in ws_ok.headers]})
    frame = BinaryFrame(stream_id=stream_id, frame_type=FrameType.WS_OPEN_OK, payload=payload)
    _validate_frame(frame)
    return frame


def decode_ws_open_ok(frame: BinaryFrame) -> WsOpenOk:
    """Decode a WS_OPEN_OK frame."""
    if frame.frame_type != FrameType.WS_OPEN_OK:
        raise ProtocolError(f"expected WS_OPEN_OK frame, got {frame.frame_type.name}")
    obj = _decode_json_object(frame.payload)
    return WsOpenOk(headers=_normalize_headers(obj.get("headers", [])))


def encode_rst(stream_id: int, code: str = "", message: str = "") -> BinaryFrame:
    """Build an RST abort frame."""
    payload = _encode_json_bytes({"code": code, "message": message}) if (code or message) else b""
    frame = BinaryFrame(stream_id=stream_id, frame_type=FrameType.RST, payload=payload)
    _validate_frame(frame)
    return frame


def decode_rst(frame: BinaryFrame) -> tuple[str, str]:
    """Decode an RST frame into (code, message)."""
    if frame.frame_type != FrameType.RST:
        raise ProtocolError(f"expected RST frame, got {frame.frame_type.name}")
    if not frame.payload:
        return ("", "")
    obj = _decode_json_object(frame.payload)
    return (_as_str(obj, "code"), _as_str(obj, "message"))


def encode_window_update(stream_id: int, credit_bytes: int) -> BinaryFrame:
    """Build a WINDOW_UPDATE flow-control frame."""
    if credit_bytes <= 0 or credit_bytes > _MAX_U32:
        raise ProtocolError(f"WINDOW_UPDATE credit out of range: {credit_bytes}")
    frame = BinaryFrame(
        stream_id=stream_id,
        frame_type=FrameType.WINDOW_UPDATE,
        payload=_U32_STRUCT.pack(credit_bytes),
    )
    _validate_frame(frame)
    return frame


def decode_window_update(frame: BinaryFrame) -> int:
    """Extract credit_bytes from a WINDOW_UPDATE frame."""
    if frame.frame_type != FrameType.WINDOW_UPDATE:
        raise ProtocolError(f"expected WINDOW_UPDATE frame, got {frame.frame_type.name}")
    _validate_frame(frame)
    (credit,) = _U32_STRUCT.unpack(frame.payload)
    return credit


def encode_heartbeat(nonce_ms: int, *, ack: bool = False) -> BinaryFrame:
    """Build a HEARTBEAT or HEARTBEAT_ACK frame carrying an 8-byte nonce."""
    if nonce_ms < 0:
        raise ProtocolError("heartbeat nonce must be non-negative")
    ftype = FrameType.HEARTBEAT_ACK if ack else FrameType.HEARTBEAT
    frame = BinaryFrame(stream_id=0, frame_type=ftype, payload=_U64_STRUCT.pack(nonce_ms))
    _validate_frame(frame)
    return frame


def decode_heartbeat(frame: BinaryFrame) -> int:
    """Extract the uint64 nonce from a HEARTBEAT or HEARTBEAT_ACK frame."""
    if frame.frame_type not in (FrameType.HEARTBEAT, FrameType.HEARTBEAT_ACK):
        raise ProtocolError(f"expected HEARTBEAT/ACK frame, got {frame.frame_type.name}")
    _validate_frame(frame)
    if not frame.payload:
        return 0
    (nonce,) = _U64_STRUCT.unpack(frame.payload)
    return nonce
