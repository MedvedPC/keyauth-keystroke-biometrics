"""TLS с взаимной аутентификацией: настоящий uvicorn на 127.0.0.1 и транспорт
станции на http.client/ssl. Сертификаты генерируются для каждого запуска."""
import os
import socket
import ssl
import threading
import time

import pytest

pytest.importorskip("uvicorn")

import uvicorn  # noqa: E402

from server_helpers import SID_A, SID_B, login_samples, make_ctx, provision, rng  # noqa: E402
from synthetic import login_user  # noqa: E402

from keyauth.config import ServerLinkConfig  # noqa: E402
from keyauth.server import pki  # noqa: E402
from keyauth.server.api import create_station_app  # noqa: E402
from keyauth.server.config import TlsEndpoint  # noqa: E402
from keyauth.server.runner import build_uvicorn_config  # noqa: E402
from keyauth.server.tlsident import fingerprint_pem, make_server_ssl_context  # noqa: E402
from keyauth.service.transport import (  # noqa: E402
    HttpsTransport, ServerRejected, ServerUnavailable, make_client_ssl_context,
)

KEY_PASSWORD = b"station-key-pass"


def _write(directory, name, data):
    path = os.path.join(directory, name)
    with open(path, "wb") as fh:
        fh.write(data)
    return path


@pytest.fixture(scope="module")
def stand(tmp_path_factory):
    d = str(tmp_path_factory.mktemp("pki"))
    ca = pki.create_ca()
    server = pki.issue_server_cert(ca, ["localhost", "127.0.0.1"])
    certs = {name: pki.issue_station_cert(ca, name) for name in ("ws1", "ws2", "ws3")}
    rogue_ca = pki.create_ca("rogue CA")
    rogue = pki.issue_station_cert(rogue_ca, "ws1")

    files = {"ca": _write(d, "ca.pem", ca.cert_pem),
             "srv_cert": _write(d, "srv.pem", server.cert_pem),
             "srv_key": _write(d, "srv.key", server.key_pem())}
    for name, issued in [*certs.items(), ("rogue", rogue)]:
        files[name] = (_write(d, f"{name}.pem", issued.cert_pem),
                       _write(d, f"{name}.key", issued.key_pem(KEY_PASSWORD)))

    ctx = make_ctx()
    provision(ctx, "ws1", SID_A, fingerprint_pem(certs["ws1"].cert_pem))
    provision(ctx, "ws2", SID_B, fingerprint_pem(certs["ws2"].cert_pem))
    provision(ctx, "ws3", SID_B, fingerprint_pem(certs["ws3"].cert_pem))
    ctx.repos.stations.set_enabled("ws3", False)
    r = rng(30)
    ctx.issuing.enroll_login("ws1", SID_A, login_samples(r, login_user(r)))

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    ssl_ctx = make_server_ssl_context(files["srv_cert"], files["srv_key"], files["ca"])
    server_obj = uvicorn.Server(build_uvicorn_config(
        create_station_app(ctx), TlsEndpoint(port=port), ssl_ctx, mutual_tls=True))
    thread = threading.Thread(target=server_obj.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server_obj.started and time.time() < deadline:
        time.sleep(0.05)
    assert server_obj.started
    yield {"port": port, "files": files, "ctx": ctx}
    server_obj.should_exit = True
    thread.join(timeout=5)


def _transport(stand, name, host="localhost"):
    cert, key = stand["files"][name]
    link = ServerLinkConfig(host=host, port=stand["port"], ca_file=stand["files"]["ca"],
                            cert_file=cert, key_file=key, timeout_s=5)
    return HttpsTransport(link, make_client_ssl_context(link, KEY_PASSWORD))


def test_valid_station_certificate_is_accepted(stand):
    tr = _transport(stand, "ws1")
    assert tr.get_policy(None)
    assert tr.get_template(SID_A, "login", None)
    assert tr.get_template(SID_A, "login", 1) is None       # 304


def test_tls_server_requires_client_certificate(stand):
    ctx = ssl.create_default_context(cafile=stand["files"]["ca"])
    with socket.create_connection(("127.0.0.1", stand["port"]), timeout=5) as raw:
        with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
            with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
                tls.sendall(b"GET /api/v1/policy HTTP/1.1\r\nHost: localhost\r\n\r\n")
                if not tls.recv(1024):
                    raise ConnectionError("соединение закрыто сервером")


def test_certificate_from_foreign_ca_is_rejected(stand):
    with pytest.raises(ServerUnavailable):
        _transport(stand, "rogue").get_policy(None)


def test_disabled_station_and_foreign_user(stand):
    with pytest.raises(ServerRejected) as exc:
        _transport(stand, "ws3").get_policy(None)
    assert exc.value.status == 403
    with pytest.raises(ServerRejected) as exc:                # ws2 запрашивает пользователя ws1
        _transport(stand, "ws2").get_template(SID_A, "login", None)
    assert exc.value.status == 403


def test_revoked_certificate_fingerprint(stand):
    ctx = stand["ctx"]
    ctx.repos.stations.set_certificate("ws2", "00" * 32)       # администратор сменил сертификат
    try:
        with pytest.raises(ServerRejected):
            _transport(stand, "ws2").get_policy(None)
    finally:
        cert_pem = open(stand["files"]["ws2"][0], "rb").read()
        ctx.repos.stations.set_certificate("ws2", fingerprint_pem(cert_pem))


def test_server_name_is_verified(stand):
    with pytest.raises(ServerUnavailable):                     # имени нет в сертификате сервера
        _transport(stand, "ws1", host="127.0.0.2").get_policy(None)
