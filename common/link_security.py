"""Per-link security state (session key, sequence numbers, replay)."""

from __future__ import annotations

from dataclasses import dataclass, field

from .config import SEQ_WINDOW_SIZE
from .replay import ReplayWindow


@dataclass
class LinkSession:
    mac_key: bytes
    send_seq: int = 0
    replay: ReplayWindow = field(default_factory=lambda: ReplayWindow(SEQ_WINDOW_SIZE))

    def next_seq(self) -> int:
        seq = self.send_seq
        self.send_seq += 1
        return seq
