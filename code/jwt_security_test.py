"""
Регрессия безопасности JWT: попытки обойти проверку токена должны отвергаться.

Каждый тест выпускает поддельный токен под известную атаку и убеждается, что
``TokenService.decode`` его отклоняет. Покрывает классы: ``alg:none``,
алгоритмическая подмена (HS256 на публичном ключе), подпись чужим ключом,
отсутствие обязательных claim, чужой издатель, истечение и подмена типа токена.
"""

import base64
import hashlib
import hmac
import json
import time
from typing import Any

import jwt
import pytest
from app.core.config import Settings
from app.core.exceptions import TokenExpiredError, TokenInvalidError
from app.core.security import TokenService, TokenType
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _valid_payload(settings: Settings) -> dict[str, Any]:
    """Корректная по структуре нагрузка access-токена (отличие — только атака)."""
    now = int(time.time())
    return {
        "sub": "1",
        "token_type": "access",
        "tenants": [],
        "jti": "jti",
        "auth_time": now,
        "iss": settings.jwt.issuer,
        "iat": now,
        "exp": now + 900,
    }


def _private_pem(settings: Settings) -> str:
    """PEM реального приватного ключа подписи (для валидных-по-подписи подделок)."""
    return settings.jwt.private_key.get_secret_value()


def _b64url(data: dict[str, Any]) -> str:
    raw = json.dumps(data, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def test_alg_none_token_rejected(
    token_service: TokenService,
    test_settings: Settings,
) -> None:
    """Токен с ``alg:none`` и пустой подписью отвергается (подпись не пропускается)."""
    header = _b64url({"alg": "none", "typ": "JWT"})
    payload = _b64url(_valid_payload(test_settings))
    forged = f"{header}.{payload}."

    with pytest.raises(TokenInvalidError):
        token_service.decode(forged)


def test_algorithm_confusion_hs256_rejected(
    token_service: TokenService,
    test_settings: Settings,
) -> None:
    """
    HS256-подпись на байтах публичного ключа (подмена алгоритма) отвергается.

    Подпись собрана вручную: ``jwt.encode`` сам блокирует асимметричный ключ
    как HMAC-секрет. Так же поступил бы атакующий, зная публичный ключ. Наш
    ``decode`` отвергает подделку — в whitelist только EdDSA.
    """
    header = _b64url({"alg": "HS256", "typ": "JWT"})
    payload = _b64url(_valid_payload(test_settings))
    signing_input = f"{header}.{payload}".encode()
    signature = hmac.new(
        test_settings.jwt.public_key.encode(),
        signing_input,
        hashlib.sha256,
    ).digest()
    forged = f"{header}.{payload}.{base64.urlsafe_b64encode(signature).rstrip(b'=').decode()}"

    with pytest.raises(TokenInvalidError):
        token_service.decode(forged)


def test_signature_by_foreign_key_rejected(
    token_service: TokenService,
    test_settings: Settings,
) -> None:
    """EdDSA-подпись чужим ключом не проходит проверку нашим публичным ключом."""
    foreign_key = Ed25519PrivateKey.generate()
    foreign_pem = foreign_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    forged = jwt.encode(
        _valid_payload(test_settings),
        foreign_pem,
        algorithm="EdDSA",
    )

    with pytest.raises(TokenInvalidError):
        token_service.decode(forged)


def test_missing_required_claim_rejected(
    token_service: TokenService,
    test_settings: Settings,
) -> None:
    """Корректно подписанный токен без обязательного claim (``exp``) отвергается."""
    payload = _valid_payload(test_settings)
    del payload["exp"]
    forged = jwt.encode(payload, _private_pem(test_settings), algorithm="EdDSA")

    with pytest.raises(TokenInvalidError):
        token_service.decode(forged)


def test_foreign_issuer_rejected(
    token_service: TokenService,
    test_settings: Settings,
) -> None:
    """Токен с чужим издателем отвергается (проверка ``iss``)."""
    payload = _valid_payload(test_settings)
    payload["iss"] = "evil-issuer"
    forged = jwt.encode(payload, _private_pem(test_settings), algorithm="EdDSA")

    with pytest.raises(TokenInvalidError):
        token_service.decode(forged)


def test_expired_token_rejected(
    token_service: TokenService,
    test_settings: Settings,
) -> None:
    """Истёкший токен отвергается даже с валидной подписью."""
    payload = _valid_payload(test_settings)
    # За пределами leeway (30 с): exp в прошлом на минуту, не на 1 с.
    payload["exp"] = int(time.time()) - 60
    forged = jwt.encode(payload, _private_pem(test_settings), algorithm="EdDSA")

    with pytest.raises(TokenExpiredError):
        token_service.decode(forged)


def test_iat_slightly_in_future_accepted(
    token_service: TokenService,
    test_settings: Settings,
) -> None:
    """
    Небольшой ``iat`` в будущем (clock skew) принимается в пределах leeway.

    Вектор: encode и decode на соседних воркерах xdist / NTP-скачок на
    1–5 с; без leeway PyJWT отвергает токен как «not yet valid (iat)» → 401.
    """
    payload = _valid_payload(test_settings)
    payload["iat"] = int(time.time()) + 5
    token = jwt.encode(payload, _private_pem(test_settings), algorithm="EdDSA")

    claims = token_service.decode(token)
    assert claims.jti == "jti"


def test_iat_far_in_future_rejected(
    token_service: TokenService,
    test_settings: Settings,
) -> None:
    """
    ``iat`` далеко в будущем (свыше leeway) отвергается.

    Атака/баг: клиент подставляет будущий iat, чтобы «отложить» старт
    жизни токена; leeway 30 с не должен пропускать минуты/часы вперёд.
    """
    payload = _valid_payload(test_settings)
    payload["iat"] = int(time.time()) + 120
    forged = jwt.encode(payload, _private_pem(test_settings), algorithm="EdDSA")

    with pytest.raises(TokenInvalidError) as exc_info:
        token_service.decode(forged)

    message = exc_info.value.internal_message.lower()
    assert "not yet valid" in message or "iat" in message


def test_refresh_token_rejected_where_access_expected(
    token_service: TokenService,
) -> None:
    """Refresh-токен не принимается там, где ожидается access (подмена типа)."""
    refresh = token_service.create_refresh_token(
        person_id=1,
        tenants=[],
        auth_time=int(time.time()),
    )

    with pytest.raises(TokenInvalidError):
        token_service.decode(refresh, expected_type=TokenType.ACCESS)


def test_malformed_claims_structure_rejected(
    token_service: TokenService,
    test_settings: Settings,
) -> None:
    """
    Подпись верна, но структура claims не проходит Pydantic → TokenInvalidError.

    Вектор: атакующий (или баг старого клиента) подсовывает неизвестный
    ``token_type`` / битый payload при валидной EdDSA-подписи.
    """
    payload = _valid_payload(test_settings)
    payload["token_type"] = "not-a-type"
    forged = jwt.encode(payload, _private_pem(test_settings), algorithm="EdDSA")

    with pytest.raises(TokenInvalidError) as exc_info:
        token_service.decode(forged)

    assert "структура claims" in exc_info.value.internal_message
