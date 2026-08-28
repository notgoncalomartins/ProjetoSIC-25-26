"""Certificate utilities for IoT devices and Sink."""

from __future__ import annotations

import datetime
from dataclasses import dataclass
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ObjectIdentifier

from .config import nid_to_hex

# Private enterprise OIDs for project-specific subject fields
NID_OID = ObjectIdentifier("1.3.6.1.4.1.55555.1.1")
ROLE_OID = ObjectIdentifier("1.3.6.1.4.1.55555.1.2")


@dataclass
class CertIdentity:
    nid: bytes
    is_sink: bool
    subject: x509.Name


def load_certificate(path: str) -> x509.Certificate:
    with open(path, "rb") as f:
        data = f.read()
    return x509.load_pem_x509_certificate(data)


def load_private_key(path: str, password: Optional[bytes] = None):
    with open(path, "rb") as f:
        data = f.read()
    return serialization.load_pem_private_key(data, password=password)


def save_private_key(path: str, key) -> None:
    data = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    with open(path, "wb") as f:
        f.write(data)


def save_certificate(path: str, cert: x509.Certificate) -> None:
    with open(path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def extract_identity(cert: x509.Certificate) -> CertIdentity:
    nid_hex = None
    is_sink = False

    for attr in cert.subject:
        if attr.oid == NID_OID:
            nid_hex = attr.value.strip()
        elif attr.oid == ROLE_OID and attr.value.strip().lower() == "sink":
            is_sink = True
        elif attr.oid == NameOID.ORGANIZATIONAL_UNIT_NAME and attr.value.strip().lower() == "sink":
            is_sink = True

    if nid_hex is None:
        raise ValueError("Certificate missing NID subject field")

    nid = bytes.fromhex(nid_hex)
    return CertIdentity(nid=nid, is_sink=is_sink, subject=cert.subject)


def verify_certificate_chain(cert: x509.Certificate, ca_cert: x509.Certificate) -> None:
    if cert.issuer != ca_cert.subject:
        raise ValueError("Certificate issuer does not match CA")

    now = datetime.datetime.now(datetime.timezone.utc)
    if cert.not_valid_before_utc and cert.not_valid_before_utc > now:
        raise ValueError("Certificate not yet valid")
    if cert.not_valid_after_utc and cert.not_valid_after_utc < now:
        raise ValueError("Certificate expired")

    ca_pub = ca_cert.public_key()
    ca_pub.verify(
        cert.signature,
        cert.tbs_certificate_bytes,
        ec.ECDSA(cert.signature_hash_algorithm),
    )


def cert_summary(cert: x509.Certificate) -> str:
    try:
        identity = extract_identity(cert)
        role = "sink" if identity.is_sink else "node"
        return f"{role} nid={nid_to_hex(identity.nid)}"
    except Exception:
        return "unknown"
