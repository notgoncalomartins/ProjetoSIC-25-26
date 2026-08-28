"""Secure frame encoding with per-link MAC."""

from __future__ import annotations

import hmac
import hashlib
import struct
from dataclasses import dataclass
from typing import Tuple

from .config import PROTOCOL_VERSION, MAC_SIZE

FLAG_PLAIN = 0x01
FLAG_FLOOD = 0x02


@dataclass
class FrameHeader:
    version: int
    msg_type: int
    flags: int
    src_nid: bytes
    dst_nid: bytes
    service: str
    client_id: int
    seq: int
    payload_len: int

    def encode(self) -> bytes:
        service_bytes = self.service.encode("ascii") if self.service else b""
        if len(service_bytes) > 255:
            raise ValueError("service name too long")
        return struct.pack(
            ">BBBB16s16sIQI",
            self.version,
            self.msg_type,
            self.flags,
            len(service_bytes),
            self.src_nid,
            self.dst_nid,
            self.client_id,
            self.seq,
            self.payload_len,
        ) + service_bytes

    @staticmethod
    def decode(data: bytes) -> Tuple["FrameHeader", int]:
        if len(data) < 52:
            raise ValueError("frame too short")
        version, msg_type, flags, service_len, src_nid, dst_nid, client_id, seq, payload_len = struct.unpack(
            ">BBBB16s16sIQI",
            data[:52],
        )
        header_len = 52 + service_len
        if len(data) < header_len:
            raise ValueError("frame header truncated")
        service = data[52:header_len].decode("ascii") if service_len else ""
        header = FrameHeader(
            version=version,
            msg_type=msg_type,
            flags=flags,
            src_nid=src_nid,
            dst_nid=dst_nid,
            service=service,
            client_id=client_id,
            seq=seq,
            payload_len=payload_len,
        )
        return header, header_len


@dataclass
class SecureFrame:
    header: FrameHeader
    payload: bytes
    mac: bytes = b""

    def encode(self, mac_key: bytes | None = None) -> bytes:
        header_bytes = self.header.encode()
        body = header_bytes + self.payload
        if self.header.flags & FLAG_PLAIN:
            return body
        if mac_key is None:
            raise ValueError("mac_key required for secure frame")
        mac = compute_mac(mac_key, body)
        return body + mac


def compute_mac(mac_key: bytes, body: bytes) -> bytes:
    return hmac.new(mac_key, body, hashlib.sha256).digest()[:MAC_SIZE]


def decode_frame(data: bytes, mac_key: bytes | None = None) -> SecureFrame:
    header, header_len = FrameHeader.decode(data)
    payload_end = header_len + header.payload_len
    if len(data) < payload_end:
        raise ValueError("payload truncated")
    payload = data[header_len:payload_end]

    mac = b""
    if not (header.flags & FLAG_PLAIN):
        if len(data) < payload_end + MAC_SIZE:
            raise ValueError("mac truncated")
        mac = data[payload_end:payload_end + MAC_SIZE]
        if mac_key is not None:
            expected = compute_mac(mac_key, data[:payload_end])
            if not hmac.compare_digest(mac, expected):
                raise ValueError("mac verification failed")

    return SecureFrame(header=header, payload=payload, mac=mac)


def build_header(
    msg_type: int,
    src_nid: bytes,
    dst_nid: bytes,
    service: str,
    client_id: int,
    seq: int,
    flags: int,
    payload_len: int,
) -> FrameHeader:
    return FrameHeader(
        version=PROTOCOL_VERSION,
        msg_type=msg_type,
        flags=flags,
        src_nid=src_nid,
        dst_nid=dst_nid,
        service=service,
        client_id=client_id,
        seq=seq,
        payload_len=payload_len,
    )
