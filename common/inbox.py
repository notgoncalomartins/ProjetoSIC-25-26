"""Inbox service - simplified version using authenticated channel."""

from __future__ import annotations

from dataclasses import dataclass
import logging
from typing import List

from .config import MessageType, SERVICE_INBOX

logger = logging.getLogger(__name__)

@dataclass
class InboxMessage:
    src_nid: bytes
    text: str
    client_id: int


class InboxService:
    def __init__(
        self,
        router,
        dtls,  # Kept for compatibility but not used
        local_nid: bytes,
        sink_nid: bytes,
        is_sink: bool,
        auto_ack: bool = True,
    ):
        self._router = router
        self._local_nid = local_nid
        self._sink_nid = sink_nid
        self._is_sink = is_sink
        self._auto_ack = auto_ack
        self._received: List[InboxMessage] = []

        self._router.register_service(SERVICE_INBOX, self._handle_service)

    @property
    def received(self) -> List[InboxMessage]:
        return list(self._received)

    def send_message(self, text: str, client_id: int) -> bool:
        """Send inbox message using authenticated channel (no additional DTLS)."""
        peer_nid = self._sink_nid if not self._is_sink else None
        if not peer_nid:
            logger.warning("Cannot send: no peer NID")
            return False

        # Send directly using authenticated channel
        payload = text.encode("utf-8")
        return self._router.send_service(
            SERVICE_INBOX,
            payload,
            client_id=client_id,
            msg_type=MessageType.DATA,
            dst_nid=peer_nid,
        )

    def _handle_service(self, src_nid: bytes, client_id: int, msg_type: int, payload: bytes) -> None:
        """Handle incoming inbox message."""
        if msg_type != MessageType.DATA:
            return

        try:
            text = payload.decode("utf-8", errors="replace")
        except Exception as e:
            logger.warning(f"Failed to decode inbox message: {e}")
            return

        message = InboxMessage(src_nid=src_nid, text=text, client_id=client_id)
        self._received.append(message)
        logger.info(f"Inbox message from {src_nid.hex()[:8]}: {text}")

        if self._is_sink and self._auto_ack:
            ack_text = f"ACK: {text}"
            ack_payload = ack_text.encode("utf-8")
            self._router.send_service(
                SERVICE_INBOX,
                ack_payload,
                client_id=client_id,
                msg_type=MessageType.DATA,
                dst_nid=src_nid,
            )
