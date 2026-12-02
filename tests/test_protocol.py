# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import ast
import json
import struct
from pathlib import Path
from typing import Any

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
    StreamOpenRequest,
    StreamOpenResponse,
    WsOpcode,
    WsOpenOk,
    decode_frame,
    decode_heartbeat,
    decode_registration_request,
    decode_registration_response,
    decode_rst,
    decode_stream_open,
    decode_window_update,
    decode_ws_open_ok,
    encode_frame,
    encode_heartbeat,
    encode_registration_request,
    encode_registration_response,
    encode_rst,
    encode_stream_open_request,
    encode_stream_open_response,
    encode_window_update,
    encode_ws_open_ok,
)

FIXTURES_PATH = Path(__file__).parent / "fixtures" / "protocol_vectors.json"


def _load_vectors() -> dict[str, Any]:
    return json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))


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


def test_registration_handshake_vectors_round_trip() -> None:
    vectors = _load_vectors()
    req_data = vectors["registration_request"]
    req = RegistrationRequest(**req_data["model"])
    encoded_req = encode_registration_request(req)
    assert encoded_req == req_data["json"]
    assert decode_registration_request(encoded_req) == req

    resp_data = vectors["registration_response"]
    resp = RegistrationResponse(**resp_data["model"])
    encoded_resp = encode_registration_response(resp)
    assert encoded_resp == resp_data["json"]
    assert decode_registration_response(encoded_resp) == resp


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
            stream_id=7,
            frame_type=FrameType.WINDOW_UPDATE,
            payload=struct.pack("!I", 524_288),
        ),
        BinaryFrame(stream_id=0, frame_type=FrameType.HEARTBEAT, payload=struct.pack("!Q", 1)),
    ],
)
def test_binary_frame_round_trip(frame: BinaryFrame) -> None:
    assert decode_frame(encode_frame(frame)) == frame


def test_binary_frame_contract_vectors() -> None:
    vectors = _load_vectors()
    for item in vectors["frames"]:
        frame = BinaryFrame(
            stream_id=item["stream_id"],
            frame_type=FrameType(item["frame_type"]),
            flags=item["flags"],
            payload=bytes.fromhex(item["payload_hex"]),
        )
        wire = encode_frame(frame)
        assert wire.hex() == item["wire_hex"], item["name"]
        assert decode_frame(wire) == frame, item["name"]


def test_stream_open_preserves_duplicate_ordered_headers() -> None:
    req = StreamOpenRequest(
        kind="http",
        method="POST",
        raw_path="/webhooks/stripe?attempt=2",
        headers=(
            ("host", "myapp.devdoor.dev"),
            ("set-cookie", "a=1; Path=/"),
            ("set-cookie", "b=2; HttpOnly"),
        ),
        client_ip="203.0.113.10",
    )
    frame = encode_stream_open_request(stream_id=1, request=req)
    decoded = decode_stream_open(frame)
    assert decoded == req

    resp = StreamOpenResponse(
        status=200,
        reason="OK",
        headers=(
            ("content-type", "text/event-stream"),
            ("set-cookie", "s1=x"),
            ("set-cookie", "s2=y"),
        ),
    )
    resp_frame = encode_stream_open_response(stream_id=1, response=resp)
    assert decode_stream_open(resp_frame) == resp

    ws_req = StreamOpenRequest(
        kind="ws",
        method="GET",
        raw_path="/ws/hmr",
        headers=(("upgrade", "websocket"),),
    )
    assert decode_stream_open(encode_stream_open_request(stream_id=11, request=ws_req)) == ws_req


def test_ws_rst_window_and_heartbeat_helpers() -> None:
    ws_ok = WsOpenOk(headers=(("sec-websocket-accept", "abc="),))
    ws_ok_frame = encode_ws_open_ok(stream_id=5, ws_ok=ws_ok)
    assert decode_ws_open_ok(ws_ok_frame) == ws_ok

    ws_close = BinaryFrame(
        stream_id=5,
        frame_type=FrameType.WS_FRAME,
        flags=WsOpcode.CLOSE,
        payload=struct.pack("!H", 1000) + b"normal",
    )
    assert decode_frame(encode_frame(ws_close)) == ws_close

    rst_frame = encode_rst(stream_id=9, code="upstream_down", message="connection refused")
    assert decode_rst(rst_frame) == ("upstream_down", "connection refused")

    win_frame = encode_window_update(stream_id=7, credit_bytes=524_288)
    assert decode_window_update(win_frame) == 524_288

    hb = encode_heartbeat(nonce_ms=1_764_500_000_000, ack=False)
    assert decode_heartbeat(hb) == 1_764_500_000_000
    hb_ack = encode_heartbeat(nonce_ms=1_764_500_000_000, ack=True)
    assert hb_ack.frame_type == FrameType.HEARTBEAT_ACK
    assert decode_heartbeat(hb_ack) == 1_764_500_000_000


@pytest.mark.parametrize(
    "raw_frame",
    [
        b"",
        b"\x00\x00\x00\x01",  # < 9 bytes
        struct.pack("!IBI", 1, 0xFF, 0),  # unknown FrameType
        struct.pack("!IBI", 0, FrameType.DATA, 0) + b"abc",  # stream_id 0 on DATA
        struct.pack("!IBI", 1, FrameType.HEARTBEAT, 0) + struct.pack("!Q", 1),  # nonzero hb
        struct.pack("!IBI", 1, FrameType.DATA, 0),  # empty DATA
        struct.pack("!IBI", 1, FrameType.DATA, 0) + (b"x" * (MAX_FRAME_PAYLOAD + 1)),
        struct.pack("!IBI", 1, FrameType.END, 0) + b"trailing",  # non-empty END
        struct.pack("!IBI", 1, FrameType.END, 1),  # non-zero flags on END
        struct.pack("!IBI", 1, FrameType.WINDOW_UPDATE, 0) + b"\x00\x00",  # bad length
        struct.pack("!IBI", 1, FrameType.WINDOW_UPDATE, 0) + struct.pack("!I", 0),  # zero credit
        struct.pack("!IBI", 1, FrameType.WS_FRAME, 99) + b"hi",  # invalid WS opcode
        struct.pack("!IBI", 1, FrameType.WS_FRAME, WsOpcode.CLOSE)
        + b"\x03",  # 1-byte close payload
    ],
)
def test_decode_frame_rejects_malformed_frames(raw_frame: bytes) -> None:
    with pytest.raises(ProtocolError):
        decode_frame(raw_frame)


def test_decode_stream_open_rejects_invalid_payloads() -> None:
    bad_utf8 = BinaryFrame(stream_id=1, frame_type=FrameType.STREAM_OPEN, payload=b"\xff\xfe")
    with pytest.raises(ProtocolError):
        decode_stream_open(bad_utf8)

    bad_headers = BinaryFrame(
        stream_id=1,
        frame_type=FrameType.STREAM_OPEN,
        payload=json.dumps(
            {"kind": "http", "method": "GET", "raw_path": "/", "headers": "bad"}
        ).encode(),
    )
    with pytest.raises(ProtocolError):
        decode_stream_open(bad_headers)

    wrong_type = BinaryFrame(stream_id=1, frame_type=FrameType.DATA, payload=b"abc")
    with pytest.raises(ProtocolError):
        decode_stream_open(wrong_type)
    with pytest.raises(ProtocolError):
        decode_ws_open_ok(wrong_type)
    with pytest.raises(ProtocolError):
        decode_rst(wrong_type)
    with pytest.raises(ProtocolError):
        decode_window_update(wrong_type)
    with pytest.raises(ProtocolError):
        decode_heartbeat(wrong_type)

    bad_kind = BinaryFrame(
        stream_id=1,
        frame_type=FrameType.STREAM_OPEN,
        payload=json.dumps({"kind": "tcp", "method": "GET", "raw_path": "/"}).encode(),
    )
    with pytest.raises(ProtocolError):
        decode_stream_open(bad_kind)

    empty_rst = encode_rst(stream_id=9)
    assert decode_rst(empty_rst) == ("", "")
    empty_hb = BinaryFrame(stream_id=0, frame_type=FrameType.HEARTBEAT, payload=b"")
    assert decode_heartbeat(empty_hb) == 0

    with pytest.raises(ProtocolError):
        encode_window_update(stream_id=7, credit_bytes=0)
    with pytest.raises(ProtocolError):
        encode_heartbeat(nonce_ms=-1)
