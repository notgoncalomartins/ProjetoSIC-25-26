"""Mutual authentication and session key derivation."""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from typing import Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .config import AUTH_VERSION, NID_SIZE
from .certs import extract_identity, verify_certificate_chain

HELLO_TYPE = 0x01
PROVE_TYPE = 0x02


@dataclass
class AuthHello:
    cert: x509.Certificate
    nid: bytes
    nonce: bytes
    eph_pub_bytes: bytes
    raw: bytes


@dataclass
class AuthProve:
    signature: bytes
    raw: bytes


def generate_nonce(length: int = 16) -> bytes:
    return os.urandom(length)


def generate_ephemeral_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP521R1())


def serialize_public_key(pub_key: ec.EllipticCurvePublicKey) -> bytes:
    return pub_key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def deserialize_public_key(data: bytes) -> ec.EllipticCurvePublicKey:
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP521R1(), data)


def build_hello(cert: x509.Certificate, nid: bytes, nonce: bytes, eph_pub_bytes: bytes) -> bytes:
    cert_bytes = cert.public_bytes(Encoding.DER)
    if len(nid) != NID_SIZE:
        raise ValueError("invalid NID size")
    if len(nonce) != 16:
        raise ValueError("invalid nonce size")
    header = struct.pack(
        ">BB16s16sHH",
        AUTH_VERSION,
        HELLO_TYPE,
        nid,
        nonce,
        len(cert_bytes),
        len(eph_pub_bytes),
    )
    return header + cert_bytes + eph_pub_bytes


def parse_hello(data: bytes, ca_cert: x509.Certificate) -> AuthHello:
    # Header layout: >BB16s16sHH => 38 bytes
    header_len = 38
    if len(data) < header_len:
        raise ValueError("hello too short")
    version, msg_type, nid, nonce, cert_len, eph_len = struct.unpack(
        ">BB16s16sHH",
        data[:header_len],
    )
    if version != AUTH_VERSION or msg_type != HELLO_TYPE:
        raise ValueError("invalid hello header")
    expected_len = header_len + cert_len + eph_len
    if len(data) < expected_len:
        raise ValueError("hello truncated")
    cert_bytes = data[header_len:header_len + cert_len]
    eph_bytes = data[header_len + cert_len:expected_len]

    cert = x509.load_der_x509_certificate(cert_bytes)
    verify_certificate_chain(cert, ca_cert)
    identity = extract_identity(cert)
    if identity.nid != nid:
        raise ValueError("NID does not match certificate")

    return AuthHello(cert=cert, nid=nid, nonce=nonce, eph_pub_bytes=eph_bytes, raw=data[:expected_len])


def build_prove(signature: bytes) -> bytes:
    header = struct.pack(">BBH", AUTH_VERSION, PROVE_TYPE, len(signature))
    return header + signature


def parse_prove(data: bytes) -> AuthProve:
    if len(data) < 4:
        raise ValueError("prove too short")
    version, msg_type, sig_len = struct.unpack(">BBH", data[:4])
    if version != AUTH_VERSION or msg_type != PROVE_TYPE:
        raise ValueError("invalid prove header")
    if len(data) < 4 + sig_len:
        raise ValueError("prove truncated")
    signature = data[4:4 + sig_len]
    return AuthProve(signature=signature, raw=data[:4 + sig_len])


def build_transcript(hello_a: bytes, hello_b: bytes) -> bytes:
    if hello_a <= hello_b:
        return b"auth-v1" + hello_a + hello_b
    return b"auth-v1" + hello_b + hello_a


def sign_transcript(private_key: ec.EllipticCurvePrivateKey, transcript: bytes) -> bytes:
    return private_key.sign(transcript, ec.ECDSA(hashes.SHA256()))


def verify_transcript_signature(public_key: ec.EllipticCurvePublicKey, transcript: bytes, signature: bytes) -> None:
    public_key.verify(signature, transcript, ec.ECDSA(hashes.SHA256()))


def derive_session_key(shared_secret: bytes, nonce_a: bytes, nonce_b: bytes, transcript: bytes) -> bytes:
    if nonce_a <= nonce_b:
        salt = nonce_a + nonce_b
    else:
        salt = nonce_b + nonce_a
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=transcript,
    )
    return hkdf.derive(shared_secret)
