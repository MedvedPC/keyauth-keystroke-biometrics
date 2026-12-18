"""Сертификаты учебного стенда: CA, сертификат сервера, сертификаты станций.

Только для стенда. В промышленной эксплуатации сертификаты выпускает
удостоверяющий центр организации, а закрытый ключ станции хранится
неэкспортируемым (TPM, хранилище сертификатов Windows).

Ключи — ECDSA P-256; сертификат станции: CN = идентификатор станции,
ExtendedKeyUsage = clientAuth; сертификат сервера: SubjectAlternativeName
с именами и адресами узла, ExtendedKeyUsage = serverAuth. Идентификаторы ключей (SKI/AKI) обязательны
при строгой проверке X.509 (Python 3.13+). Закрытые ключи
записываются в PEM (PKCS#8), ключ станции — зашифрованным паролем.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import os
from dataclasses import dataclass
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ..model.ids import require_station_id


@dataclass(frozen=True)
class Issued:
    cert_pem: bytes
    key: ec.EllipticCurvePrivateKey

    def key_pem(self, password: Optional[bytes] = None) -> bytes:
        enc = (serialization.BestAvailableEncryption(password) if password
               else serialization.NoEncryption())
        return self.key.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.PKCS8, enc)

    @property
    def cert(self) -> x509.Certificate:
        return x509.load_pem_x509_certificate(self.cert_pem)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "keyauth stand"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _builder(subject: x509.Name, issuer: x509.Name, public_key, days: int):
    now = dt.datetime.now(dt.timezone.utc)
    return (x509.CertificateBuilder()
            .subject_name(subject).issuer_name(issuer).public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=days)))


def create_ca(cn: str = "keyauth stand CA", days: int = 3650) -> Issued:
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (_builder(_name(cn), _name(cn), key.public_key(), days)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True,
                                         False, False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                           critical=False)
            .sign(key, hashes.SHA256()))
    return Issued(cert.public_bytes(serialization.Encoding.PEM), key)


def _leaf(ca: Issued, cn: str, days: int, eku, san: Optional[list] = None) -> Issued:
    key = ec.generate_private_key(ec.SECP256R1())
    builder = (_builder(_name(cn), ca.cert.subject, key.public_key(), days)
               .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
               .add_extension(x509.KeyUsage(True, False, False, False, False, False, False,
                                            False, False), critical=True)
               .add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                              critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                   ca.key.public_key()), critical=False))
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName(san), critical=False)
    cert = builder.sign(ca.key, hashes.SHA256())
    return Issued(cert.public_bytes(serialization.Encoding.PEM), key)


def issue_server_cert(ca: Issued, hostnames: list[str], days: int = 825) -> Issued:
    """Сертификат сервера; hostnames — DNS-имена и/или IP-адреса узла."""
    san: list = []
    for name in hostnames:
        try:
            san.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            san.append(x509.DNSName(name))
    return _leaf(ca, hostnames[0], days, ExtendedKeyUsageOID.SERVER_AUTH, san)


def issue_station_cert(ca: Issued, station_id: str, days: int = 825) -> Issued:
    """Сертификат станции: CN = идентификатор станции, назначение clientAuth."""
    require_station_id("station_id", station_id)
    return _leaf(ca, station_id, days, ExtendedKeyUsageOID.CLIENT_AUTH)


def load_ca(cert_path: str, key_path: str, password: Optional[bytes] = None) -> Issued:
    with open(cert_path, "rb") as fh:
        cert_pem = fh.read()
    with open(key_path, "rb") as fh:
        key = serialization.load_pem_private_key(fh.read(), password=password)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ValueError("ключ CA: ожидается ECDSA")
    return Issued(cert_pem, key)


def write_private(path: str, data: bytes) -> None:
    """Запись файла с правами 0600 (существующий файл не перезаписывается)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
