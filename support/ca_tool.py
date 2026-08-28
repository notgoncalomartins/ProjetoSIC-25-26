#!/usr/bin/env python3
"""CA tooling for issuing IoT device certificates."""

from __future__ import annotations

import argparse
import datetime
import os
from pathlib import Path
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from common.certs import NID_OID, ROLE_OID, save_certificate, save_private_key


def _ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)


def generate_ca(out_dir: Path, common_name: str, days: int) -> None:
    _ensure_dir(out_dir)
    key = ec.generate_private_key(ec.SECP521R1())

    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])

    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )

    save_private_key(str(out_dir / "ca_key.pem"), key)
    save_certificate(str(out_dir / "ca_cert.pem"), cert)


def issue_device_cert(
    ca_key_path: Path,
    ca_cert_path: Path,
    nid_hex: str,
    out_dir: Path,
    prefix: str,
    is_sink: bool,
    days: int,
) -> None:
    _ensure_dir(out_dir)

    with open(ca_key_path, "rb") as f:
        ca_key = serialization.load_pem_private_key(f.read(), password=None)
    with open(ca_cert_path, "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())

    device_key = ec.generate_private_key(ec.SECP521R1())

    subject_attrs = [
        x509.NameAttribute(NameOID.COMMON_NAME, "IoT Sink" if is_sink else "IoT Device"),
        x509.NameAttribute(NID_OID, nid_hex),
    ]
    if is_sink:
        subject_attrs.append(x509.NameAttribute(ROLE_OID, "sink"))
        subject_attrs.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Sink"))

    subject = x509.Name(subject_attrs)
    now = datetime.datetime.now(datetime.timezone.utc)

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(device_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    key_name = f"{prefix}_key.pem"
    cert_name = f"{prefix}_cert.pem"
    save_private_key(str(out_dir / key_name), device_key)
    save_certificate(str(out_dir / cert_name), cert)


def main() -> None:
    parser = argparse.ArgumentParser(description="CA tooling for IoT certificates")
    subparsers = parser.add_subparsers(dest="cmd", required=True)

    ca_parser = subparsers.add_parser("init-ca", help="Generate a CA key and certificate")
    ca_parser.add_argument("--out-dir", default="support/ca", help="Output directory")
    ca_parser.add_argument("--cn", default="IoT CA", help="CA common name")
    ca_parser.add_argument("--days", type=int, default=3650, help="Validity in days")

    issue_parser = subparsers.add_parser("issue", help="Issue a device or sink certificate")
    issue_parser.add_argument("--ca-key", default="support/ca/ca_key.pem", help="CA key path")
    issue_parser.add_argument("--ca-cert", default="support/ca/ca_cert.pem", help="CA cert path")
    issue_parser.add_argument("--nid", required=True, help="Device NID as hex string")
    issue_parser.add_argument("--out-dir", default="support/ca", help="Output directory")
    issue_parser.add_argument("--prefix", default=None, help="Output filename prefix")
    issue_parser.add_argument("--sink", action="store_true", help="Issue a Sink certificate")
    issue_parser.add_argument("--days", type=int, default=3650, help="Validity in days")

    args = parser.parse_args()

    if args.cmd == "init-ca":
        generate_ca(Path(args.out_dir), args.cn, args.days)
        print(f"CA created under {args.out_dir}")
    elif args.cmd == "issue":
        prefix = args.prefix or ("sink" if args.sink else args.nid)
        issue_device_cert(
            Path(args.ca_key),
            Path(args.ca_cert),
            args.nid,
            Path(args.out_dir),
            prefix,
            args.sink,
            args.days,
        )
        print(f"Certificate issued under {args.out_dir} with prefix '{prefix}'")


if __name__ == "__main__":
    main()
