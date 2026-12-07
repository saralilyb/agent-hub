"""Prepare a five-minute invitation for trusted delivery via Xcode.

Run locally against the private pilot state directory. Transfer the output
file to the paired iPhone application's Documents/pair.json with devicectl.
"""

import argparse
import hashlib
import ipaddress
import json
import secrets
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from pilot_devices import save_private  # noqa: E402


def server_certificate(key, host):
    now = datetime.now(UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
                                         "Mail Pilot")])
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(
                x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([
                x509.IPAddress(ipaddress.ip_address(host))]),
                critical=False)
            .add_extension(x509.ExtendedKeyUsage([
                ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))


def certificate(directory, host):
    cert_path = directory / "cert.pem"
    key_path = directory / "tls.key"
    if not cert_path.exists() and not key_path.exists():
        key = ec.generate_private_key(ec.SECP256R1())
        cert = server_certificate(key, host)
        with key_path.open("xb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        with cert_path.open("xb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    key = serialization.load_pem_private_key(key_path.read_bytes(), None)
    if cert.public_key() != key.public_key():
        raise ValueError("TLS key and certificate differ")
    return cert.fingerprint(hashes.SHA256()).hex()


def invitation(directory, host, output):
    registry = directory / "devices.json"
    devices = json.loads(registry.read_text()) if registry.exists() else {}
    data = {"endpoint": f"https://{host}:19899",
            "pin": certificate(directory, host)}
    for role in ("phone", "watch"):
        if role in devices:
            continue
        code = secrets.token_hex(24)
        save_private(directory / (role + ".ticket"), {
            "hash": hashlib.sha256(code.encode()).hexdigest(),
            "expires": int(time.time()) + 300,
        })
        data[role] = code
    save_private(output, data)


if __name__ == "__main__":
    import os
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("host", type=ipaddress.IPv4Address)
    parser.add_argument("output", type=Path)
    options = parser.parse_args()
    if options.directory.stat().st_mode & 0o077:
        parser.error("state directory must be private")
    invitation(options.directory, str(options.host), options.output)
