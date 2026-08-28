import os
import datetime

import pytest

try:
    import OpenSSL  # noqa: F401
    from OpenSSL import SSL
    DTLS_SUPPORTED = (
        hasattr(SSL, "DTLS_METHOD")
        and hasattr(SSL, "MemoryBIO")
        and hasattr(SSL.Connection, "set_bio")
    )
except Exception:
    OpenSSL = None
    DTLS_SUPPORTED = False

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from common.dtls import DtlsManager
from common.certs import NID_OID, ROLE_OID


@pytest.mark.skipif(OpenSSL is None or not DTLS_SUPPORTED, reason="DTLS MemoryBIO not supported")
def test_dtls_loopback_handshake_and_data():
    ca_key = ec.generate_private_key(ec.SECP521R1())
    ca_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_subject)
        .issuer_name(ca_subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.utcnow() - datetime.timedelta(days=1))
        .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    def issue_cert(common_name: str, nid: bytes, is_sink: bool):
        key = ec.generate_private_key(ec.SECP521R1())
        subject_attrs = [
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            x509.NameAttribute(NID_OID, nid.hex()),
        ]
        if is_sink:
            subject_attrs.append(x509.NameAttribute(ROLE_OID, "sink"))
        subject = x509.Name(subject_attrs)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime.utcnow() - datetime.timedelta(days=1))
            .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(ca_key, hashes.SHA256())
        )
        return cert, key

    nid_client = os.urandom(16)
    nid_server = os.urandom(16)

    client_cert, client_key = issue_cert("client", nid_client, False)
    server_cert, server_key = issue_cert("server", nid_server, True)

    client = DtlsManager(device_cert=client_cert, device_key=client_key, ca_cert=ca_cert, is_sink=False)
    server = DtlsManager(device_cert=server_cert, device_key=server_key, ca_cert=ca_cert, is_sink=True)

    to_server = client.initiate(nid_server)
    to_client = []

    for _ in range(100):
        while to_server:
            data = to_server.pop(0)
            out, _ = server.handle_datagram(nid_client, data)
            to_client.extend(out)
        while to_client:
            data = to_client.pop(0)
            out, _ = client.handle_datagram(nid_server, data)
            to_server.extend(out)
        if client.has_session(nid_server) and server.has_session(nid_client):
            break

    assert client.has_session(nid_server)
    assert server.has_session(nid_client)

    payloads = client.send_appdata(nid_server, b"ping")
    appdata = []
    for data in payloads:
        _, app = server.handle_datagram(nid_client, data)
        appdata.extend(app)

    assert appdata == [b"ping"]
