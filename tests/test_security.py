from datetime import datetime, timedelta, timezone

import jwt
import pytest

from app.core.config.settings import Setting, setting
from app.core.security.hashed import hash_password, verify_password
from app.core.security.tokens import create_acces_token, hash_token, refresh_token_is_reused
from app.dependency.protect_endpoints import _decode_access_token
from fastapi import HTTPException
from types import SimpleNamespace


def test_passwords_are_hashed_and_wrong_passwords_fail():
    password = "CorrectHorse9!"
    hashed = hash_password(password)

    assert hashed != password
    assert verify_password(password, hashed)
    assert not verify_password("wrong-password", hashed)


def test_access_token_contains_bound_session_claims():
    token, expires_in = create_acces_token(user_id=7, session_id="s" * 64)

    assert expires_in > 0
    assert _decode_access_token(token) == (7, "s" * 64)


def test_tampered_access_token_is_rejected():
    token, _ = create_acces_token(user_id=7, session_id="s" * 64)
    header, payload, signature = token.split(".")
    tampered = ".".join([header, payload + "x", signature])

    with pytest.raises(HTTPException):
        _decode_access_token(tampered)


def test_wrong_issuer_and_audience_are_rejected():
    now = datetime.now(timezone.utc)
    token = jwt.encode(
        {
            "sub": "7",
            "sid": "s" * 64,
            "type": "access",
            "iss": "attacker",
            "aud": "wrong-api",
            "iat": now,
            "exp": now + timedelta(minutes=5),
        },
        setting.jwt_secret,
        algorithm=setting.jwt_algorithm,
    )

    with pytest.raises(HTTPException):
        _decode_access_token(token)


def test_unapproved_jwt_algorithm_is_rejected_in_configuration():
    with pytest.raises(ValueError):
        Setting(
            database_url="mysql+aiomysql://localhost/db",
            jwt_secret="development-secret",
            jwt_algorithm="none",
        )


def test_production_rejects_placeholder_jwt_secret():
    with pytest.raises(ValueError):
        Setting(
            database_url="mysql+aiomysql://localhost/db",
            jwt_secret="replace-this-with-a-long-random-secret",
            environment="production",
        )


def test_random_token_is_stored_only_as_a_hash():
    raw = "a" * 43
    assert hash_token(raw) != raw
    assert len(hash_token(raw)) == 64


@pytest.mark.parametrize(
    "attributes",
    [
        {"used_at": datetime.now(timezone.utc)},
        {"revoked_at": datetime.now(timezone.utc)},
        {"replaced_by_id": 2},
    ],
)
def test_refresh_token_reuse_is_detected(attributes):
    token = SimpleNamespace(used_at=None, revoked_at=None, replaced_by_id=None)
    for name, value in attributes.items():
        setattr(token, name, value)

    assert refresh_token_is_reused(token)
