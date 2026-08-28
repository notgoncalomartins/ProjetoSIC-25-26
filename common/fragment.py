"""Fragmentation and reassembly for BLE GATT payloads."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Dict, Optional

FRAG_VERSION = 1
HEADER_LEN = 7


def _pack_header(msg_id: int, frag_index: int, frag_total: int, chunk_len: int) -> bytes:
    return bytes([
        FRAG_VERSION,
        (msg_id >> 8) & 0xFF,
        msg_id & 0xFF,
        frag_index & 0xFF,
        frag_total & 0xFF,
        (chunk_len >> 8) & 0xFF,
        chunk_len & 0xFF,
    ])


def _unpack_header(data: bytes) -> tuple[int, int, int, int, int]:
    if len(data) < HEADER_LEN:
        raise ValueError("fragment header too short")
    version = data[0]
    msg_id = (data[1] << 8) | data[2]
    frag_index = data[3]
    frag_total = data[4]
    chunk_len = (data[5] << 8) | data[6]
    return version, msg_id, frag_index, frag_total, chunk_len


def fragment(data: bytes, max_chunk: int) -> list[bytes]:
    if max_chunk <= HEADER_LEN:
        raise ValueError("max_chunk too small")
    if len(data) <= max_chunk - HEADER_LEN:
        msg_id = int.from_bytes(os.urandom(2), "big")
        header = _pack_header(msg_id, 0, 1, len(data))
        return [header + data]

    msg_id = int.from_bytes(os.urandom(2), "big")
    chunks = []
    payload_size = max_chunk - HEADER_LEN
    total = (len(data) + payload_size - 1) // payload_size
    for idx in range(total):
        start = idx * payload_size
        end = start + payload_size
        chunk = data[start:end]
        header = _pack_header(msg_id, idx, total, len(chunk))
        chunks.append(header + chunk)
    return chunks


@dataclass
class ReassemblyBuffer:
    total: int
    created_at: float
    chunks: Dict[int, bytes] = field(default_factory=dict)


class Reassembler:
    def __init__(self, timeout_sec: float = 5.0):
        self._timeout = timeout_sec
        self._buffers: Dict[int, ReassemblyBuffer] = {}

    def add_fragment(self, data: bytes, now: Optional[float] = None) -> Optional[bytes]:
        now = now or time.time()
        version, msg_id, frag_index, frag_total, chunk_len = _unpack_header(data)
        if version != FRAG_VERSION:
            raise ValueError("unsupported fragment version")
        if frag_total <= 0:
            raise ValueError("invalid fragment total")
        if frag_index >= frag_total:
            raise ValueError("invalid fragment index")
        if len(data) < HEADER_LEN + chunk_len:
            raise ValueError("fragment payload truncated")

        payload = data[HEADER_LEN:HEADER_LEN + chunk_len]
        buf = self._buffers.get(msg_id)
        if buf is None:
            buf = ReassemblyBuffer(total=frag_total, created_at=now)
            self._buffers[msg_id] = buf

        buf.chunks[frag_index] = payload
        if len(buf.chunks) == buf.total:
            assembled = b"".join(buf.chunks[i] for i in range(buf.total))
            del self._buffers[msg_id]
            return assembled
        return None

    def cleanup(self, now: Optional[float] = None) -> None:
        now = now or time.time()
        expired = [msg_id for msg_id, buf in self._buffers.items() if now - buf.created_at > self._timeout]
        for msg_id in expired:
            del self._buffers[msg_id]
