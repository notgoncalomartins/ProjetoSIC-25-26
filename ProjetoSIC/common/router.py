"""Routing, per-link auth, and heartbeat handling."""

from __future__ import annotations

import logging
import struct
import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict, Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .auth import (
    AuthHello,
    AuthProve,
    build_hello,
    build_prove,
    build_transcript,
    derive_session_key,
    deserialize_public_key,
    generate_ephemeral_key,
    generate_nonce,
    parse_hello,
    parse_prove,
    serialize_public_key,
    sign_transcript,
    verify_transcript_signature,
)
from .certs import CertIdentity, extract_identity
from .config import (
    ConnectionState,
    HEARTBEAT_INTERVAL,
    HEARTBEAT_TIMEOUT_COUNT,
    MessageType,
)
from .link_security import LinkSession
from .secure_frame import FLAG_FLOOD, FLAG_PLAIN, FrameHeader, build_header, decode_frame, SecureFrame

logger = logging.getLogger(__name__)


@dataclass
class AuthState:
    local_nonce: bytes
    local_eph_priv: ec.EllipticCurvePrivateKey
    local_hello: bytes
    peer_hello: Optional[AuthHello] = None
    transcript: Optional[bytes] = None
    local_prove_sent: bool = False
    peer_prove_verified: bool = False


@dataclass
class LinkState:
    peer: object
    session: Optional[LinkSession] = None
    auth: Optional[AuthState] = None


class Router:
    def __init__(
        self,
        local_identity: CertIdentity,
        device_cert,
        device_key,
        ca_cert,
        link_manager,
        is_sink: bool,
        sink_cert=None,
    ):
        self._identity = local_identity
        self._cert = device_cert
        self._key = device_key
        self._ca_cert = ca_cert
        self._link = link_manager
        self._is_sink = is_sink
        self._sink_cert = sink_cert
        self._sink_identity = extract_identity(sink_cert) if sink_cert is not None else None

        self._links: Dict[str, LinkState] = {}
        self._forwarding_table: Dict[bytes, str] = {}

        self._uplink_address: Optional[str] = None
        self._messages_routed_uplink = 0
        self._last_frame: Dict[str, bytes] = {}

        self._heartbeat_blocked = set()
        self._heartbeat_counter = 0
        self._last_heartbeat_time: Optional[float] = None
        self._missed_heartbeats = 0

        self._running = False
        self._heartbeat_thread: Optional[threading.Thread] = None

        self._on_uplink_down: Optional[Callable[[str], None]] = None
        self._service_handlers: Dict[str, Callable[[bytes, int, int, bytes], None]] = {}

    @property
    def nid(self) -> bytes:
        return self._identity.nid

    @property
    def is_sink(self) -> bool:
        return self._is_sink

    @property
    def forwarding_table(self) -> Dict[bytes, str]:
        return dict(self._forwarding_table)

    @property
    def missed_heartbeats(self) -> int:
        return self._missed_heartbeats

    @property
    def messages_routed_uplink(self) -> int:
        return self._messages_routed_uplink

    def set_uplink(self, address: Optional[str]) -> None:
        self._uplink_address = address
        self._messages_routed_uplink = 0

    def register_service(self, service: str, handler: Callable[[bytes, int, int, bytes], None]) -> None:
        self._service_handlers[service] = handler

    def on_uplink_down(self, callback: Callable[[str], None]) -> None:
        self._on_uplink_down = callback

    def stop_heartbeat_to(self, address: str) -> None:
        self._heartbeat_blocked.add(address)

    def resume_heartbeat_to(self, address: str) -> None:
        self._heartbeat_blocked.discard(address)

    def is_heartbeat_blocked(self, address: str) -> bool:
        return address in self._heartbeat_blocked

    def start(self) -> None:
        self._running = True
        self._link.on_data_received(self._handle_raw_data)
        self._start_heartbeat_loop()

    def stop(self) -> None:
        self._running = False
        if self._heartbeat_thread:
            self._heartbeat_thread.join(timeout=2)

    def register_link(self, peer, is_uplink: bool, is_downlink: bool) -> None:
        peer.is_uplink = is_uplink
        peer.is_downlink = is_downlink
        self._links[peer.address] = LinkState(peer=peer)
        if is_uplink:
            self.set_uplink(peer.address)
        self._start_auth(peer)

    def unregister_link(self, peer) -> None:
        self._links.pop(peer.address, None)
        if peer.address in self._heartbeat_blocked:
            self._heartbeat_blocked.discard(peer.address)
        if peer.address == self._uplink_address:
            self.set_uplink(None)
        # Remove forwarding entries learned via this link
        stale = [nid for nid, addr in self._forwarding_table.items() if addr == peer.address]
        for nid in stale:
            del self._forwarding_table[nid]

    def send_service(
        self,
        service: str,
        payload: bytes,
        client_id: int = 0,
        msg_type: int = MessageType.DATA,
        dst_nid: Optional[bytes] = None,
    ) -> bool:
        if self._is_sink:
            if dst_nid is None:
                logger.warning("Sink send_service requires dst_nid")
                return False
            return self.send_to_nid(dst_nid, service, payload, client_id, msg_type)

        if not self._uplink_address:
            logger.warning("No uplink; cannot send service message")
            return False

        if not self._sink_identity:
            logger.warning("Sink identity unknown; cannot send service message")
            return False

        return self._send_secure(
            self._uplink_address,
            msg_type=msg_type,
            dst_nid=self._sink_identity.nid,
            service=service,
            client_id=client_id,
            payload=payload,
        )

    def send_to_nid(
        self,
        dst_nid: bytes,
        service: str,
        payload: bytes,
        client_id: int = 0,
        msg_type: int = MessageType.DATA,
    ) -> bool:
        if self._is_sink:
            next_hop = self._forwarding_table.get(dst_nid)
            if not next_hop:
                logger.warning("No forwarding entry for dst_nid")
                return False
            return self._send_secure(
                next_hop,
                msg_type=msg_type,
                dst_nid=dst_nid,
                service=service,
                client_id=client_id,
                payload=payload,
            )
        return False

    # ---------------------------------------------------------------------
    # Authentication and per-link security
    # ---------------------------------------------------------------------

    def _start_auth(self, peer) -> None:
        state = self._links[peer.address]
        if state.auth is not None:
            return
        local_nonce = generate_nonce()
        eph_priv = generate_ephemeral_key()
        eph_pub = serialize_public_key(eph_priv.public_key())
        hello = build_hello(self._cert, self.nid, local_nonce, eph_pub)
        state.auth = AuthState(
            local_nonce=local_nonce,
            local_eph_priv=eph_priv,
            local_hello=hello,
        )
        self._send_plain(peer.address, MessageType.AUTH_HELLO, hello)

    def _handle_auth_hello(self, peer, payload: bytes) -> None:
        state = self._links.get(peer.address)
        if state is None:
            return

        try:
            auth_hello = parse_hello(payload, self._ca_cert)
        except Exception as exc:
            logger.warning("Auth hello rejected from %s: %s", peer.address, exc)
            return

        if state.auth is None:
            self._start_auth(peer)
        state.auth.peer_hello = auth_hello
        peer.nid = auth_hello.nid

        if state.auth.transcript is None:
            state.auth.transcript = build_transcript(state.auth.local_hello, auth_hello.raw)

        if not state.auth.local_prove_sent and state.auth.transcript:
            signature = sign_transcript(self._key, state.auth.transcript)
            prove = build_prove(signature)
            self._send_plain(peer.address, MessageType.AUTH_PROVE, prove)
            state.auth.local_prove_sent = True

    def _handle_auth_prove(self, peer, payload: bytes) -> None:
        state = self._links.get(peer.address)
        if state is None or state.auth is None or state.auth.peer_hello is None:
            return

        try:
            auth_prove = parse_prove(payload)
        except Exception as exc:
            logger.warning("Auth prove rejected from %s: %s", peer.address, exc)
            return

        if state.auth.transcript is None:
            state.auth.transcript = build_transcript(state.auth.local_hello, state.auth.peer_hello.raw)

        try:
            verify_transcript_signature(
                state.auth.peer_hello.cert.public_key(),
                state.auth.transcript,
                auth_prove.signature,
            )
        except Exception as exc:
            logger.warning("Auth signature invalid from %s: %s", peer.address, exc)
            return

        state.auth.peer_prove_verified = True

        if state.session is None:
            shared = state.auth.local_eph_priv.exchange(
                ec.ECDH(),
                deserialize_public_key(state.auth.peer_hello.eph_pub_bytes),
            )
            session_key = derive_session_key(
                shared,
                state.auth.local_nonce,
                state.auth.peer_hello.nonce,
                state.auth.transcript,
            )
            state.session = LinkSession(mac_key=session_key)
            peer.state = ConnectionState.AUTHENTICATED
            logger.info(
                "Link authenticated with %s nid=%s session_id=%s",
                peer.address,
                peer.nid_hex if hasattr(peer, "nid_hex") else "unknown",
                session_key[:4].hex(),
            )

    # ---------------------------------------------------------------------
    # Frame handling
    # ---------------------------------------------------------------------

    def _handle_raw_data(self, peer, data: bytes) -> None:
        try:
            header, _ = FrameHeader.decode(data)
        except Exception:
            logger.debug("Failed to decode header from %s", peer.address, exc_info=True)
            return

        if header.flags & FLAG_PLAIN:
            try:
                frame = decode_frame(data, mac_key=None)
            except Exception as exc:
                logger.debug("Failed to decode plain frame from %s: %s", peer.address, exc)
                return
            if header.msg_type == MessageType.AUTH_HELLO:
                self._handle_auth_hello(peer, frame.payload)
            elif header.msg_type == MessageType.AUTH_PROVE:
                self._handle_auth_prove(peer, frame.payload)
            return

        link_state = self._links.get(peer.address)
        if link_state is None or link_state.session is None:
            logger.debug("Dropping secure frame from unauthenticated link %s", peer.address)
            return

        try:
            frame = decode_frame(data, mac_key=link_state.session.mac_key)
        except Exception as exc:
            logger.warning("MAC/replay check failed from %s: %s", peer.address, exc)
            return

        if not link_state.session.replay.accept(frame.header.seq):
            logger.warning("Replay detected from %s", peer.address)
            return

        self._handle_secure_frame(peer, frame)

    def _handle_secure_frame(self, peer, frame: SecureFrame) -> None:
        if peer.is_downlink:
            self._forwarding_table[frame.header.src_nid] = peer.address

        if frame.header.msg_type == MessageType.HEARTBEAT:
            self._process_heartbeat(peer, frame)
            return

        if frame.header.dst_nid == self.nid:
            handler = self._service_handlers.get(frame.header.service)
            if handler:
                handler(frame.header.src_nid, frame.header.client_id, frame.header.msg_type, frame.payload)
            return

        # Forwarding rules
        if self._is_sink and peer.is_downlink:
            next_hop = self._forwarding_table.get(frame.header.dst_nid)
            if next_hop and next_hop != peer.address:
                self._send_secure(
                    next_hop,
                    frame.header.msg_type,
                    frame.header.dst_nid,
                    frame.header.service,
                    frame.header.client_id,
                    frame.payload,
                    src_nid=frame.header.src_nid,
                )
            return

        if peer.is_downlink and self._uplink_address:
            self._messages_routed_uplink += 1
            self._send_secure(
                self._uplink_address,
                frame.header.msg_type,
                frame.header.dst_nid,
                frame.header.service,
                frame.header.client_id,
                frame.payload,
                src_nid=frame.header.src_nid,
            )
            return

        if peer.is_uplink:
            next_hop = self._forwarding_table.get(frame.header.dst_nid)
            if next_hop and next_hop != peer.address:
                self._send_secure(
                    next_hop,
                    frame.header.msg_type,
                    frame.header.dst_nid,
                    frame.header.service,
                    frame.header.client_id,
                    frame.payload,
                    src_nid=frame.header.src_nid,
                )

    def _send_plain(self, address: str, msg_type: int, payload: bytes) -> None:
        logger.info(f"[ROUTER] Sending plain msg_type={msg_type} to {address}, payload_len={len(payload)}")
        header = build_header(
            msg_type=msg_type,
            src_nid=self.nid,
            dst_nid=b"\x00" * 16,
            service="",
            client_id=0,
            seq=0,
            flags=FLAG_PLAIN,
            payload_len=len(payload),
        )
        frame = SecureFrame(header=header, payload=payload)
        result = self._link.send_data(address, frame.encode(mac_key=None))
        logger.info(f"[ROUTER] Plain send result: {result}")

    def _send_secure(
        self,
        address: str,
        msg_type: int,
        dst_nid: bytes,
        service: str,
        client_id: int,
        payload: bytes,
        flags: int = 0,
        src_nid: Optional[bytes] = None,
    ) -> bool:
        link_state = self._links.get(address)
        if link_state is None:
            logger.debug("No link state for %s", address)
            return False
        
        if link_state.session is None:
            auth = link_state.auth
            if auth:
                logger.debug("No session for %s - auth state: peer_hello=%s, local_prove=%s, peer_prove=%s",
                           address, 
                           auth.peer_hello is not None,
                           auth.local_prove_sent,
                           auth.peer_prove_verified)
            else:
                logger.debug("No session for %s - auth not started", address)
            return False

        seq = link_state.session.next_seq()
        src = src_nid if src_nid is not None else self.nid
        header = build_header(
            msg_type=msg_type,
            src_nid=src,
            dst_nid=dst_nid,
            service=service,
            client_id=client_id,
            seq=seq,
            flags=flags,
            payload_len=len(payload),
        )
        frame = SecureFrame(header=header, payload=payload)
        raw = frame.encode(mac_key=link_state.session.mac_key)
        self._last_frame[address] = raw
        sent = self._link.send_data(address, raw)
        if sent and (not self._is_sink) and address == self._uplink_address:
            self._messages_routed_uplink += 1
        return sent

    # Debug helpers for MAC/replay demos
    def send_tampered(self, address: str, service: str, payload: bytes, client_id: int = 0) -> bool:
        link_state = self._links.get(address)
        if link_state is None or link_state.session is None:
            return False
        seq = link_state.session.next_seq()
        header = build_header(
            msg_type=MessageType.DATA,
            src_nid=self.nid,
            dst_nid=self._sink_identity.nid if self._sink_identity else b"\x00" * 16,
            service=service,
            client_id=client_id,
            seq=seq,
            flags=0,
            payload_len=len(payload),
        )
        frame = SecureFrame(header=header, payload=payload)
        raw = frame.encode(mac_key=link_state.session.mac_key)
        if raw:
            tampered = raw[:-1] + bytes([raw[-1] ^ 0xFF])
        else:
            tampered = raw
        return self._link.send_data(address, tampered)

    def replay_last(self, address: str) -> bool:
        raw = self._last_frame.get(address)
        if not raw:
            return False
        return self._link.send_data(address, raw)

    # ---------------------------------------------------------------------
    # Heartbeat
    # ---------------------------------------------------------------------

    def _start_heartbeat_loop(self) -> None:
        if self._heartbeat_thread and self._heartbeat_thread.is_alive():
            return
        self._heartbeat_thread = threading.Thread(
            target=self._heartbeat_loop,
            daemon=True,
            name="HeartbeatLoop",
        )
        self._heartbeat_thread.start()

    def _heartbeat_loop(self) -> None:
        while self._running:
            time.sleep(HEARTBEAT_INTERVAL)
            if not self._running:
                break
            if self._is_sink:
                self._send_heartbeats()
            self._check_heartbeat_timeout()

    def _send_heartbeats(self) -> None:
        self._heartbeat_counter += 1
        timestamp = int(time.time())
        payload = struct.pack(">16sIQ", self.nid, self._heartbeat_counter, timestamp)
        signature = self._key.sign(payload, ec.ECDSA(hashes.SHA256()))
        payload += struct.pack(">H", len(signature)) + signature

        for peer in self._link.get_downlinks():
            if peer.address in self._heartbeat_blocked:
                continue
            self._send_secure(
                peer.address,
                MessageType.HEARTBEAT,
                dst_nid=b"\x00" * 16,
                service="",
                client_id=0,
                payload=payload,
                flags=FLAG_FLOOD,
            )

    def _process_heartbeat(self, peer, frame: SecureFrame) -> None:
        if not self._sink_cert:
            logger.warning("No sink certificate available; heartbeat dropped")
            return

        if len(frame.payload) < 30:
            return

        sink_nid, counter, timestamp = struct.unpack(">16sIQ", frame.payload[:28])
        sig_len = struct.unpack(">H", frame.payload[28:30])[0]
        signature = frame.payload[30:30 + sig_len]
        if len(signature) != sig_len:
            return

        try:
            self._sink_cert.public_key().verify(signature, frame.payload[:28], ec.ECDSA(hashes.SHA256()))
        except Exception:
            logger.warning("Invalid heartbeat signature from %s", peer.address)
            return

        self._last_heartbeat_time = time.time()
        self._missed_heartbeats = 0

        # Forward heartbeat to all downlinks
        for downlink in self._link.get_downlinks():
            if downlink.address == peer.address:
                continue
            if downlink.address in self._heartbeat_blocked:
                continue
            self._send_secure(
                downlink.address,
                MessageType.HEARTBEAT,
                dst_nid=b"\x00" * 16,
                service="",
                client_id=0,
                payload=frame.payload,
                flags=FLAG_FLOOD,
                src_nid=frame.header.src_nid,
            )

    def _check_heartbeat_timeout(self) -> None:
        if self._is_sink:
            return
        if not self._uplink_address:
            return
        if not self._last_heartbeat_time:
            return

        elapsed = time.time() - self._last_heartbeat_time
        missed = int(elapsed / HEARTBEAT_INTERVAL)
        self._missed_heartbeats = missed

        if missed >= HEARTBEAT_TIMEOUT_COUNT:
            logger.warning("Heartbeat timeout; missed %d", missed)
            if self._on_uplink_down:
                self._on_uplink_down(self._uplink_address)
            self._last_heartbeat_time = None
