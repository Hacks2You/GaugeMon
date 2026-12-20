import datetime, ipaddress, os, ssl

DATA = os.environ.get("DATA_DIR", "/data")
CERT_DIR = os.path.join(DATA, "certs")
certfile = os.path.join(CERT_DIR, "server.crt")
keyfile = os.path.join(CERT_DIR, "server.key")
bind = "0.0.0.0:8443"
workers = 1          # SQLite: one process, several threads
threads = 8


def _make_cert():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    os.makedirs(CERT_DIR, exist_ok=True)
    host = os.environ.get("CERT_HOST", "localhost")
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    san = [x509.DNSName(host), x509.DNSName("localhost")]
    for ip in filter(None, os.environ.get("CERT_IPS", "").split(",")):
        san.append(x509.IPAddress(ipaddress.ip_address(ip.strip())))
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.SubjectAlternativeName(san), critical=False)
            .sign(key, hashes.SHA256()))
    with open(keyfile, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    os.chmod(keyfile, 0o600)
    with open(certfile, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


if not (os.path.exists(certfile) and os.path.exists(keyfile)):
    _make_cert()


def ssl_context(conf, default_ssl_context_factory):
    ctx = default_ssl_context_factory()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3   # TLS 1.3 only
    return ctx
