"""AES-256-GCM, Ed25519, подписанные артефакты, кэш станции."""
import base64
import dataclasses
import json

import numpy as np
import pytest

pytest.importorskip("cryptography")

from keyauth.crypto import BindingError, FormatError, IntegrityError, RollbackError
from keyauth.crypto.aes_gcm import AesGcmCipher, generate_key
from keyauth.crypto.artifacts import (
    issue_policy, issue_template, open_policy, open_template,
    policy_associated_data, seal, template_associated_data, unseal,
)
from keyauth.crypto.ed25519 import Ed25519Signer, Ed25519Verifier, generate_keypair
from keyauth.crypto.envelope import sign_artifact, verify_artifact
from keyauth.model import Policy, Template

CIPHER = AesGcmCipher()
SIGNER = Ed25519Signer()
VERIFIER = Ed25519Verifier()
PRIV, PUB = generate_keypair()


def _template(version=1, user="S-1-5-21-1111111111-2222222222-3333333333-1001"):
    return Template(
        user_id=user, station_id="ws1", mode="login", version=version,
        feature_order=["H0", "H1"], feature_mean=[0.1, 0.12],
        feature_std=[0.01, 0.02], feature_mad=[0.008, 0.015],
        calibration={"manhattan_scaled": {"d_ref": 2.0}},
    )


# --- AES-256-GCM -------------------------------------------------------------

def test_aes_gcm_roundtrip_and_random_nonce():
    key = generate_key()
    a = CIPHER.encrypt(key, b"data", b"ad")
    b = CIPHER.encrypt(key, b"data", b"ad")
    assert a != b                                   # новый nonce на каждое шифрование
    assert CIPHER.decrypt(key, a, b"ad") == b"data"


def test_aes_gcm_detects_tampering_wrong_ad_wrong_key():
    key = generate_key()
    ct = bytearray(CIPHER.encrypt(key, b"template", b"ad"))
    ct[-1] ^= 1
    with pytest.raises(IntegrityError):
        CIPHER.decrypt(key, bytes(ct), b"ad")
    ct = CIPHER.encrypt(key, b"template", b"ad")
    with pytest.raises(IntegrityError):
        CIPHER.decrypt(key, ct, b"other-ad")
    with pytest.raises(IntegrityError):
        CIPHER.decrypt(generate_key(), ct, b"ad")


def test_aes_gcm_rejects_bad_key_and_short_blob():
    with pytest.raises(ValueError):
        CIPHER.encrypt(b"short", b"x", b"")
    with pytest.raises(FormatError):
        CIPHER.decrypt(generate_key(), b"\x01" + b"\x00" * 10, b"")


# --- Ed25519 и подписанный артефакт ----------------------------------------

def test_ed25519_sign_verify():
    sig = SIGNER.sign(PRIV, b"msg")
    assert VERIFIER.verify(PUB, b"msg", sig)
    assert not VERIFIER.verify(PUB, b"msg2", sig)
    assert not VERIFIER.verify(generate_keypair()[1], b"msg", sig)
    assert not VERIFIER.verify(PUB, b"msg", sig[:10])


def test_envelope_detects_payload_change():
    blob = sign_artifact("policy", {"version": 1}, SIGNER, PRIV)
    obj = json.loads(blob)
    obj["payload"]["version"] = 2
    with pytest.raises(IntegrityError):
        verify_artifact(json.dumps(obj).encode(), "policy", VERIFIER, PUB)


def test_envelope_kind_cannot_be_swapped():
    blob = sign_artifact("policy", {"version": 1}, SIGNER, PRIV)
    with pytest.raises(IntegrityError):
        verify_artifact(blob, "template", VERIFIER, PUB)
    obj = json.loads(blob)
    obj["kind"] = "template"            # подпись покрывает поле kind
    with pytest.raises(IntegrityError):
        verify_artifact(json.dumps(obj).encode(), "template", VERIFIER, PUB)


@pytest.mark.parametrize("blob", [
    b"not json",
    b"[]",
    b'{"format":1,"kind":"policy","payload":{}}',                       # нет подписи
    b'{"format":2,"kind":"policy","payload":{},"sig":""}',
    b'{"format":1,"kind":"policy","payload":{},"sig":"@@@"}',
    b'{"format":1,"kind":"policy","payload":{"x":NaN},"sig":"AAAA"}',
])
def test_envelope_rejects_malformed(blob):
    with pytest.raises(FormatError):
        verify_artifact(blob, "policy", VERIFIER, PUB)


# --- Шаблоны и политики ----------------------------------------------------

def test_template_issue_open_roundtrip():
    blob = issue_template(_template(), SIGNER, PRIV)
    t = open_template(blob, VERIFIER, PUB, user_id="S-1-5-21-1111111111-2222222222-3333333333-1001", station_id="ws1",
                      mode="login", accepted_version=None)
    assert t.to_dict() == _template().to_dict() | {"created_at": t.created_at}


def test_template_binding_and_rollback():
    blob = issue_template(_template(user="S-1-5-21-1111111111-2222222222-3333333333-1002"), SIGNER, PRIV)
    with pytest.raises(BindingError):
        open_template(blob, VERIFIER, PUB, user_id="S-1-5-21-1111111111-2222222222-3333333333-1001", station_id="ws1",
                      mode="login", accepted_version=None)
    blob = issue_template(_template(version=2), SIGNER, PRIV)
    with pytest.raises(RollbackError):
        open_template(blob, VERIFIER, PUB, user_id="S-1-5-21-1111111111-2222222222-3333333333-1001", station_id="ws1",
                      mode="login", accepted_version=3)
    # Та же версия допустима (повторная доставка).
    open_template(blob, VERIFIER, PUB, user_id="S-1-5-21-1111111111-2222222222-3333333333-1001", station_id="ws1",
                  mode="login", accepted_version=2)


def test_signed_but_invalid_template_rejected():
    payload = _template().to_dict()
    payload["feature_std"] = [0.0, 0.0]
    blob = sign_artifact("template", payload, SIGNER, PRIV)
    with pytest.raises(FormatError):
        open_template(blob, VERIFIER, PUB, user_id="S-1-5-21-1111111111-2222222222-3333333333-1001", station_id="ws1",
                      mode="login", accepted_version=None)


def test_policy_issue_open_and_rollback():
    p = dataclasses.replace(Policy(), version=5)
    blob = issue_policy(p, SIGNER, PRIV)
    assert open_policy(blob, VERIFIER, PUB, accepted_version=4) == p
    with pytest.raises(RollbackError):
        open_policy(blob, VERIFIER, PUB, accepted_version=6)


# --- Кэш станции -----------------------------------------------------------

def test_cache_seal_unseal_and_ad_binding():
    key = generate_key()
    blob = issue_template(_template(version=2), SIGNER, PRIV)
    ad = template_associated_data("S-1-5-21-1111111111-2222222222-3333333333-1001", "login", 2, "ws1")
    sealed = seal(CIPHER, key, blob, ad)
    assert unseal(CIPHER, key, sealed, ad) == blob
    for other in (template_associated_data("S-1-5-21-1111111111-2222222222-3333333333-1002", "login", 2, "ws1"),
                  template_associated_data("S-1-5-21-1111111111-2222222222-3333333333-1001", "login", 1, "ws1"),
                  template_associated_data("S-1-5-21-1111111111-2222222222-3333333333-1001", "continuous", 2, "ws1"),
                  policy_associated_data(2, "ws1")):
        with pytest.raises(IntegrityError):
            unseal(CIPHER, key, sealed, other)


def test_ad_encoding_is_unambiguous():
    # Без длин полей "ab"+"c" и "a"+"bc" дали бы одинаковые байты.
    assert (template_associated_data("ab", "login", 1, "c")
            != template_associated_data("a", "login", 1, "bc"))


def test_full_chain_with_scoring():
    pytest.importorskip("sklearn")
    from keyauth.scoring import BuildConfig, TemplateScorer, build_login_template
    rng = np.random.default_rng(40)
    x = 0.1 + rng.normal(0, 0.01, (12, 28))
    t = build_login_template("S-1-5-21-1111111111-2222222222-3333333333-1001", "ws1", x, BuildConfig())
    key = generate_key()
    ad = template_associated_data("S-1-5-21-1111111111-2222222222-3333333333-1001", "login", t.version, "ws1")
    sealed = seal(CIPHER, key, issue_template(t, SIGNER, PRIV), ad)
    restored = open_template(unseal(CIPHER, key, sealed, ad), VERIFIER, PUB,
                             user_id="S-1-5-21-1111111111-2222222222-3333333333-1001", station_id="ws1", mode="login",
                             accepted_version=None)
    from keyauth.model import Method
    np.testing.assert_allclose(TemplateScorer(restored).scores(x, Method.OCSVM),
                               TemplateScorer(t).scores(x, Method.OCSVM))
