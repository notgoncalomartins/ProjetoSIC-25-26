"""RFC 6347 DTLS endpoint over routed datagrams (pyOpenSSL)."""

from __future__ import annotations

from dataclasses import dataclass
import os
import tempfile
from typing import Callable, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption
from cryptography import x509

try:
    from OpenSSL import SSL, crypto
except Exception as exc:  # pragma: no cover - handled at runtime
    SSL = None
    crypto = None

from .config import MessageType
from .certs import extract_identity


class DtlsError(RuntimeError):
    pass


@dataclass
class DtlsSessionState:
    endpoint: "DtlsEndpoint"
    handshake_complete: bool = False
    peer_verified: bool = False


class DtlsEndpoint:
    def __init__(self, is_server: bool, cert_pem: bytes, key_pem: bytes, ca_pem: bytes):
        if SSL is None or crypto is None:
            raise DtlsError("pyOpenSSL is required for DTLS (RFC 6347)")

        method = None
        if hasattr(SSL, "DTLSv1_2_METHOD"):
            method = SSL.DTLSv1_2_METHOD
        elif hasattr(SSL, "DTLS_METHOD"):
            method = SSL.DTLS_METHOD
        elif hasattr(SSL, "DTLSv1_METHOD"):
            method = SSL.DTLSv1_METHOD
        if method is None:
            raise DtlsError("DTLS method not available in pyOpenSSL")

        self._ctx = SSL.Context(method)
        self._ctx.use_certificate(crypto.load_certificate(crypto.FILETYPE_PEM, cert_pem))
        self._ctx.use_privatekey(crypto.load_privatekey(crypto.FILETYPE_PEM, key_pem))
        self._ctx.check_privatekey()
        def _verify_cb(conn, cert, errno, depth, preverify_ok):
            return preverify_ok

        self._ctx.set_verify(SSL.VERIFY_PEER | SSL.VERIFY_FAIL_IF_NO_PEER_CERT, _verify_cb)
        try:
            self._ctx.load_verify_locations(cadata=ca_pem.decode("ascii"))
        except TypeError:
            with tempfile.NamedTemporaryFile(delete=False) as tmp:
                tmp.write(ca_pem)
                tmp.flush()
                cafile = tmp.name
            try:
                self._ctx.load_verify_locations(cafile=cafile)
            finally:
                os.unlink(cafile)

        self._conn = SSL.Connection(self._ctx, None)
        try:
            self._conn.set_bio(SSL.MemoryBIO(), SSL.MemoryBIO())
        except AttributeError as exc:
            raise DtlsError("DTLS MemoryBIO not supported by pyOpenSSL") from exc
        if is_server:
            self._conn.set_accept_state()
        else:
            self._conn.set_connect_state()

    def start_handshake(self) -> List[bytes]:
        self._do_handshake()
        return self._drain_outgoing()

    def handle_datagram(self, data: bytes) -> Tuple[List[bytes], List[bytes]]:
        self._conn.bio_write(data)
        self._do_handshake()
        outgoing = self._drain_outgoing()
        appdata = self._drain_appdata()
        return outgoing, appdata

    def send_appdata(self, data: bytes) -> List[bytes]:
        self._conn.send(data)
        return self._drain_outgoing()

    def is_handshake_complete(self) -> bool:
        try:
            cipher = self._conn.get_cipher_name()
            if cipher:
                return True
        except Exception:
            pass
        return self._conn.get_state_string().lower().startswith("ssl negotiation finished")

    def cipher(self) -> str:
        try:
            return self._conn.get_cipher_name()
        except Exception:
            return "unknown"

    def peer_certificate(self) -> Optional[x509.Certificate]:
        try:
            peer = self._conn.get_peer_certificate()
        except Exception:
            peer = None
        if peer is None:
            return None
        try:
            der = crypto.dump_certificate(crypto.FILETYPE_ASN1, peer)
            return x509.load_der_x509_certificate(der)
        except Exception:
            return None

    def _do_handshake(self) -> None:
        try:
            self._conn.do_handshake()
        except SSL.WantReadError:
            return
        except SSL.WantWriteError:
            return
        except SSL.Error as exc:
            raise DtlsError(str(exc)) from exc

    def _drain_outgoing(self) -> List[bytes]:
        output = []
        while True:
            try:
                chunk = self._conn.bio_read(2048)
            except SSL.WantReadError:
                break
            if not chunk:
                break
            output.append(chunk)
        return output

    def _drain_appdata(self) -> List[bytes]:
        payloads = []
        while True:
            try:
                data = self._conn.recv(2048)
            except SSL.WantReadError:
                break
            except SSL.ZeroReturnError:
                break
            if not data:
                break
            payloads.append(data)
        return payloads


class DtlsManager:
    def __init__(
        self,
        device_cert: x509.Certificate,
        device_key,
        ca_cert: x509.Certificate,
        is_sink: bool,
    ):
        self._device_cert = device_cert
        self._device_key = device_key
        self._ca_cert = ca_cert
        self._is_sink = is_sink
        self._sessions: Dict[bytes, DtlsSessionState] = {}

    def _cert_pem(self) -> bytes:
        return self._device_cert.public_bytes(Encoding.PEM)

    def _key_pem(self) -> bytes:
        return self._device_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())

    def _ca_pem(self) -> bytes:
        return self._ca_cert.public_bytes(Encoding.PEM)

    def has_session(self, peer_nid: bytes) -> bool:
        session = self._sessions.get(peer_nid)
        return bool(session and session.handshake_complete and session.peer_verified)

    def initiate(self, peer_nid: bytes) -> List[bytes]:
        if peer_nid not in self._sessions:
            endpoint = DtlsEndpoint(is_server=False, cert_pem=self._cert_pem(), key_pem=self._key_pem(), ca_pem=self._ca_pem())
            self._sessions[peer_nid] = DtlsSessionState(endpoint=endpoint)
        session = self._sessions[peer_nid]
        return session.endpoint.start_handshake()

    def handle_datagram(self, peer_nid: bytes, payload: bytes) -> Tuple[List[bytes], List[bytes]]:
        session = self._sessions.get(peer_nid)
        if session is None:
            endpoint = DtlsEndpoint(is_server=self._is_sink, cert_pem=self._cert_pem(), key_pem=self._key_pem(), ca_pem=self._ca_pem())
            session = DtlsSessionState(endpoint=endpoint)
            self._sessions[peer_nid] = session
        outgoing, appdata = session.endpoint.handle_datagram(payload)
        session.handshake_complete = session.endpoint.is_handshake_complete()
        if session.handshake_complete and not session.peer_verified:
            self._verify_peer_identity(peer_nid, session.endpoint)
            session.peer_verified = True
        return outgoing, appdata

    def send_appdata(self, peer_nid: bytes, data: bytes) -> List[bytes]:
        session = self._sessions.get(peer_nid)
        if not session or not session.handshake_complete or not session.peer_verified:
            raise DtlsError("DTLS session not established")
        return session.endpoint.send_appdata(data)

    def cipher(self, peer_nid: bytes) -> str:
        session = self._sessions.get(peer_nid)
        if not session:
            return "unknown"
        return session.endpoint.cipher()

    def _verify_peer_identity(self, peer_nid: bytes, endpoint: DtlsEndpoint) -> None:
        cert = endpoint.peer_certificate()
        if cert is None:
            raise DtlsError("DTLS peer certificate missing")
        identity = extract_identity(cert)
        if identity.nid != peer_nid:
            raise DtlsError("DTLS peer NID mismatch")
        if self._is_sink:
            if identity.is_sink:
                raise DtlsError("DTLS peer role invalid (expected node)")
        else:
            if not identity.is_sink:
                raise DtlsError("DTLS peer role invalid (expected sink)")
