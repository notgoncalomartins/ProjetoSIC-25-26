"""Anti-replay window for per-link sequence numbers."""

from __future__ import annotations


class ReplayWindow:
    def __init__(self, size: int):
        if size <= 0 or size > 256:
            raise ValueError("Replay window size must be between 1 and 256")
        self._size = size
        self._max_seq = -1
        self._mask = 0

    @property
    def max_seq(self) -> int:
        return self._max_seq

    def accept(self, seq: int) -> bool:
        if seq < 0:
            return False

        if self._max_seq < 0:
            self._max_seq = seq
            self._mask = 1
            return True

        if seq > self._max_seq:
            shift = seq - self._max_seq
            if shift >= self._size:
                self._mask = 1
            else:
                self._mask = (self._mask << shift) | 1
                self._mask &= (1 << self._size) - 1
            self._max_seq = seq
            return True

        offset = self._max_seq - seq
        if offset >= self._size:
            return False

        if self._mask & (1 << offset):
            return False

        self._mask |= 1 << offset
        return True
