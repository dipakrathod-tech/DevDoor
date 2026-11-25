from __future__ import annotations

import ast
import json
import struct
from pathlib import Path

import pytest

from devdoor.core.protocol import (
    CLOSE_AUTH_REVOKED,
    CLOSE_PROTOCOL_ERROR,
    CLOSE_TTL_EXPIRED,
    CLOSE_TUNNEL_DROPPED,
    HEADER_SIZE,
    INITIAL_STREAM_WINDOW,
    MAX_CONTROL_PAYLOAD,
    MAX_FRAME_PAYLOAD,
    PROTOCOL_VERSION,
    WINDOW_UPDATE_THRESHOLD,
    BinaryFrame,
    FrameType,
    ProtocolError,
    RegistrationRequest,
    RegistrationResponse,
    WsOpcode,
    decode_frame,
    decode_registration_request,
    decode_registration_response,
    encode_frame,
    encode_registration_request,
    encode_registration_response,
)


def test_constants_match_spec() -> None:
    assert PROTOCOL_VERSION == 1
    assert HEADER_SIZE == 9
    assert MAX_FRAME_PAYLOAD == 65_536
    assert MAX_CONTROL_PAYLOAD == 1_048_576
    assert INITIAL_STREAM_WINDOW == 1_048_576
    assert WINDOW_UPDATE_THRESHOLD == 524_288
    assert (
        CLOSE_TTL_EXPIRED,
        CLOSE_TUNNEL_DROPPED,
        CLOSE_AUTH_REVOKED,
        CLOSE_PROTOCOL_ERROR,
    ) == (4000, 4001, 4002, 4003)


def test_protocol_module_uses_stdlib_only() -> None:
    protocol_path = Path(__file__).resolve().parents[1] / "src" / "devdoor" / "core" / "protocol.py"
    tree = ast.parse(protocol_path.read_text(encoding="utf-8"))
    allowed = {"__future__", "dataclasses", "enum", "json", "struct", "typing"}
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".", 1)[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".", 1)[0])
    assert imported <= allowed


def test_registration_handshake_round_trip() -> None:
    req = RegistrationRequest(token="dd_tok", subdomain="myapp", ttl_seconds=3600)
    assert decode_registration_request(encode_registration_request(req)) == req

    resp = RegistrationResponse(ok=True, url="https://myapp.devdoor.dev", subdomain="myapp")
    assert decode_registration_response(encode_registration_response(resp)) == resp


def test_registration_validation_errors() -> None:
    with pytest.raises(ProtocolError):
        decode_registration_request("{not json")
    with pytest.raises(ProtocolError):
        decode_registration_request(json.dumps({"version": 2, "token": "abc"}))
    with pytest.raises(ProtocolError):
        encode_registration_request(RegistrationRequest(version=1, token="abc", ttl_seconds=-1))
    with pytest.raises(ProtocolError):
        encode_registration_response(RegistrationResponse(ok=True, url=""))
    with pytest.raises(ProtocolError):
        decode_registration_response(json.dumps({"ok": "yes"}))


@pytest.mark.parametrize(
    "frame",
    [
        BinaryFrame(stream_id=1, frame_type=FrameType.DATA, payload=b"hello"),
        BinaryFrame(stream_id=3, frame_type=FrameType.END),
        BinaryFrame(
            stream_id=5, frame_type=FrameType.WS_FRAME, flags=WsOpcode.TEXT, payload=b"ping"
        ),
        BinaryFrame(
            stream_id=7, frame_type=FrameType.WINDOW_UPDATE, payload=struct.pack("!I", 524_288)
        ),
        BinaryFrame(stream_id=0, frame_type=FrameType.HEARTBEAT, payload=struct.pack("!Q", 1)),
    ],
)
def test_binary_frame_round_trip(frame: BinaryFrame) -> None:
    assert decode_frame(encode_frame(frame)) == frame


@pytest.mark.parametrize(
    "raw_frame",
    [
        b"",
        b"\x00\x00\x00\x01",
        struct.pack("!IBI", 1, 0xFF, 0),
        struct.pack("!IBI", 0, FrameType.DATA, 0) + b"abc",
        struct.pack("!IBI", 1, FrameType.HEARTBEAT, 0) + struct.pack("!Q", 1),
        struct.pack("!IBI", 1, FrameType.DATA, 0),
        struct.pack("!IBI", 1, FrameType.DATA, 0) + (b"x" * (MAX_FRAME_PAYLOAD + 1)),
        struct.pack("!IBI", 1, FrameType.END, 0) + b"trailing",
        struct.pack("!IBI", 1, FrameType.END, 1),
        struct.pack("!IBI", 1, FrameType.WINDOW_UPDATE, 0) + b"\x00\x00",
        struct.pack("!IBI", 1, FrameType.WINDOW_UPDATE, 0) + struct.pack("!I", 0),
        struct.pack("!IBI", 1, FrameType.WS_FRAME, 99) + b"hi",
        struct.pack("!IBI", 1, FrameType.WS_FRAME, WsOpcode.CLOSE) + b"\x03",
    ],
)
def test_decode_frame_rejects_malformed_frames(raw_frame: bytes) -> None:
    with pytest.raises(ProtocolError):
        decode_frame(raw_frame)
