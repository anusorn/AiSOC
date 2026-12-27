"""The Wazuh connector trusts a private CA without turning verification off."""

from __future__ import annotations

import datetime
import ssl
from pathlib import Path

import certifi
import pytest
from app.connectors.wazuh import _tls_verification
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def _private_ca() -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test wazuh ca")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def test_verification_off_stays_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AISOC_WAZUH_CA_FILE", certifi.where())
    assert _tls_verification(False) is False


def test_without_a_ca_file_the_public_cas_are_used(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AISOC_WAZUH_CA_FILE", raising=False)
    assert _tls_verification(True) is True


def test_the_private_ca_is_added_to_the_public_ones(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    ca_file = tmp_path / "root-ca.pem"
    ca_file.write_bytes(_private_ca())
    monkeypatch.setenv("AISOC_WAZUH_CA_FILE", str(ca_file))

    context = _tls_verification(True)

    assert isinstance(context, ssl.SSLContext)
    assert context.verify_mode is ssl.CERT_REQUIRED
    assert context.check_hostname
    subjects = [str(ca["subject"]) for ca in context.get_ca_certs()]
    assert any("test wazuh ca" in subject for subject in subjects)
    assert len(subjects) > 1


@pytest.mark.parametrize("content", [None, "not a certificate"])
def test_an_unusable_ca_file_leaves_verification_on(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, content: str | None) -> None:
    ca_file = tmp_path / "root-ca.pem"
    if content is not None:
        ca_file.write_text(content)
    monkeypatch.setenv("AISOC_WAZUH_CA_FILE", str(ca_file))
    assert _tls_verification(True) is True
