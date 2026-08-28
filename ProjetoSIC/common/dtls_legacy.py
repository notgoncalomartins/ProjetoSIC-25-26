"""DTLS-like end-to-end protection for Inbox service."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .auth import (
    AuthHello,
    AuthProve,
    build_hello,
    build_prove,
    build_transcript,
    generate_ephemeral_key,
    generate_nonce,
    parse_hello,
    parse_prove,
    serialize_public_key,
    sign_transcript,
    verify_transcript_signature,
    deserialize_public_key,
)
from .certs import CertIdentity, extract_identity
from .config import MessageType, SEQ_WINDOW_SIZE
from .replay import ReplayWindow


@dataclass
class DtlsState:
    local_nonce: bytes
    local_eph_priv: ec.EllipticCurvePrivateKey
    local_hello: bytes
    peer_hello: Optional[AuthHello] = None
    transcript: Optional[bytes] = None
    local_prove_sent: bool = False
    peer_prove_verified: bool = False


class DtlsSession:
    def __init__(self, key: bytes, salt: bytes):
        self._aesgcm = AESGCM(key)
        self._salt = salt
        self._send_seq = 0
        self._replay = ReplayWindow(SEQ_WINDOW_SIZE)

    def encrypt(self, plaintext: bytes, aad: bytes) -> bytes:
        seq = self._send_seq
        self._send_seq += 1
        nonce = self._salt + struct.pack(">Q", seq)
        ciphertext = self._aesgcm.encrypt(nonce, plaintext, aad)
        return struct.pack(">Q", seq) + ciphertext

    def decrypt(self, payload: bytes, aad: bytes) -> bytes:
        if len(payload) < 8:
            raise ValueError("DTLS payload too short")
        seq = struct.unpack(">Q", payload[:8])[0]
        if not self._replay.accept(seq):
            raise ValueError("DTLS replay detected")
        nonce = self._salt + struct.pack(">Q", seq)
        return self._aesgcm.decrypt(nonce, payload[8:], aad)


class DtlsManager:
    def __init__(
        self,
        local_identity: CertIdentity,
        device_cert: x509.Certificate,
        device_key,
        ca_cert: x509.Certificate,
        sink_cert: x509.Certificate,
        is_sink: bool,
    ):
        self._identity = local_identity
        self._cert = device_cert
        self._key = device_key
        self._ca_cert = ca_cert
        self._sink_cert = sink_cert
        self._sink_identity = extract_identity(sink_cert)
        self._is_sink = is_sink

        self._states: Dict[bytes, DtlsState] = {}
        self._sessions: Dict[bytes, DtlsSession] = {}

    def has_session(self, peer_nid: bytes) -> bool:
        return peer_nid in self._sessions

    def initiate(self, peer_nid: bytes) -> bytes:
        if peer_nid in self._states:
            return self._states[peer_nid].local_hello
        local_nonce = generate_nonce()
        eph_priv = generate_ephemeral_key()
        eph_pub = serialize_public_key(eph_priv.public_key())
        hello = build_hello(self._cert, self._identity.nid, local_nonce, eph_pub)
        self._states[peer_nid] = DtlsState(
            local_nonce=local_nonce,
            local_eph_priv=eph_priv,
            local_hello=hello,
        )
        return hello

    def handle_handshake(self, peer_nid: bytes, payload: bytes) -> List[Tuple[int, bytes]]:
        responses: List[Tuple[int, bytes]] = []
        if len(payload) < 2:
            return responses

        msg_type = payload[1]
        if msg_type == 0x01:
            responses.extend(self._handle_hello(peer_nid, payload))
        elif msg_type == 0x02:
            responses.extend(self._handle_prove(peer_nid, payload))
        return responses

    def _handle_hello(self, peer_nid: bytes, payload: bytes) -> List[Tuple[int, bytes]]:
        responses: List[Tuple[int, bytes]] = []
        try:
            peer_hello = parse_hello(payload, self._ca_cert)
        except Exception:
            return responses

        peer_identity = extract_identity(peer_hello.cert)
        if not self._is_sink and not peer_identity.is_sink:
            return responses
        if self._is_sink and peer_identity.is_sink:
            return responses

        state = self._states.get(peer_nid)
        if state is None:
            local_nonce = generate_nonce()
            eph_priv = generate_ephemeral_key()
            eph_pub = serialize_public_key(eph_priv.public_key())
            hello = build_hello(self._cert, self._identity.nid, local_nonce, eph_pub)
            state = DtlsState(
                local_nonce=local_nonce,
                local_eph_priv=eph_priv,
                local_hello=hello,
            )
            self._states[peer_nid] = state
            responses.append((MessageType.DTLS_HANDSHAKE, hello))

        state.peer_hello = peer_hello
        if state.transcript is None:
            state.transcript = build_transcript(state.local_hello, peer_hello.raw) + b"dtls-v1"

        if not state.local_prove_sent:
            signature = sign_transcript(self._key, state.transcript)
            prove = build_prove(signature)
            responses.append((MessageType.DTLS_HANDSHAKE, prove))
            state.local_prove_sent = True

        return responses

    def _handle_prove(self, peer_nid: bytes, payload: bytes) -> List[Tuple[int, bytes]]:
        responses: List[Tuple[int, bytes]] = []
        state = self._states.get(peer_nid)
        if state is None or state.peer_hello is None:
            return responses
        try:
            prove = parse_prove(payload)
        except Exception:
            return responses

        if state.transcript is None:
            state.transcript = build_transcript(state.local_hello, state.peer_hello.raw) + b"dtls-v1"

        try:
            verify_transcript_signature(state.peer_hello.cert.public_key(), state.transcript, prove.signature)
        except Exception:
            return responses

        state.peer_prove_verified = True
        if peer_nid not in self._sessions:
            shared = state.local_eph_priv.exchange(
                ec.ECDH(),
                deserialize_public_key(state.peer_hello.eph_pub_bytes),
            )
            key, salt = self._derive_key_material(shared, state.local_nonce, state.peer_hello.nonce, state.transcript)
            self._sessions[peer_nid] = DtlsSession(key=key, salt=salt)
            self._states.pop(peer_nid, None)
        return responses

    def _derive_key_material(self, shared: bytes, nonce_a: bytes, nonce_b: bytes, transcript: bytes) -> Tuple[bytes, bytes]:
        if nonce_a <= nonce_b:
            salt = nonce_a + nonce_b
        else:
            salt = nonce_b + nonce_a
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=36,
            salt=salt,
            info=transcript,
        )
        keymat = hkdf.derive(shared)
        return keymat[:32], keymat[32:]

    def encrypt(self, peer_nid: bytes, plaintext: bytes, aad: bytes) -> bytes:
        session = self._sessions.get(peer_nid)
        if not session:
            raise ValueError("DTLS session not established")
        return session.encrypt(plaintext, aad)

    def decrypt(self, peer_nid: bytes, payload: bytes, aad: bytes) -> bytes:
        session = self._sessions.get(peer_nid)
        if not session:
            raise ValueError("DTLS session not established")
        return session.decrypt(payload, aad)
