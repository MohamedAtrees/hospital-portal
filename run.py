"""Start the portal:  python run.py          HTTPS on https://localhost:5443
                      python run.py --http   plain HTTP for quick local checks only
"""
import argparse
import ipaddress
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from werkzeug.serving import WSGIRequestHandler

from app import create_app


class QuietServerHeader(WSGIRequestHandler):
    """Do not tell visitors which server and Python version is running."""

    def version_string(self):
        return "portal"


def local_certificate(folder):
    """Create a self-signed TLS certificate for localhost on first run."""
    cert_file, key_file = folder / "cert.pem", folder / "key.pem"
    if cert_file.exists() and key_file.exists():
        return str(cert_file), str(key_file)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    names = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    key_file.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return str(cert_file), str(key_file)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Noor Valley Hospital portal")
    parser.add_argument("--http", action="store_true", help="plain HTTP, local checks only")
    args = parser.parse_args()

    app = create_app(https=not args.http)
    # 127.0.0.1 keeps the portal off the network: only this computer can open it.
    app.run(
        host="127.0.0.1",
        port=5000 if args.http else 5443,
        debug=False,
        ssl_context=None if args.http else local_certificate(Path(app.instance_path)),
        request_handler=QuietServerHeader,
    )
