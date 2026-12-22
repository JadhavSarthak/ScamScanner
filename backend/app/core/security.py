"""API security helpers: API key verification, input sanitization, and masking."""

import hmac
import re
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import Depends, HTTPException, Security, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt

from app.core.config import get_settings

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
bearer_scheme = HTTPBearer(auto_error=False)

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


async def verify_api_key(
    api_key: Optional[str] = Security(api_key_header),
) -> Optional[str]:
    """Validate X-API-Key header when REQUIRE_API_KEY is enabled."""
    settings = get_settings()
    if not settings.REQUIRE_API_KEY:
        return api_key

    if not settings.API_KEY:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API authentication is enabled but API_KEY is not configured.",
        )

    if not api_key or not hmac.compare_digest(api_key, settings.API_KEY):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key.",
        )
    return api_key


async def verify_moderator_key(
    api_key: Optional[str] = Security(api_key_header),
) -> str:
    """Strictly require valid moderator or API key for moderation endpoints."""
    settings = get_settings()
    expected = settings.MODERATOR_API_KEY or settings.API_KEY
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Moderator authentication is not configured.",
        )
    if not api_key or not hmac.compare_digest(api_key, expected):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Moderator authorization required.",
        )
    return api_key


def create_access_token(
    subject: str, expires_minutes: int = 60
) -> str:
    """Create a signed HS256 JWT access token for an authenticated user."""
    settings = get_settings()
    if not settings.SECRET_KEY:
        raise RuntimeError("SECRET_KEY must be configured to issue JWT tokens.")
    now = datetime.now(timezone.utc)
    payload = {
        "sub": subject,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=expires_minutes)).timestamp()),
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


async def get_current_user_id(
    credentials: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
) -> str:
    """Validate Bearer JWT token and return authenticated user_id (sub claim)."""
    settings = get_settings()
    if not settings.SECRET_KEY:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="JWT authentication is not configured.",
        )
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Bearer JWT token.",
        )
    try:
        payload = jwt.decode(
            credentials.credentials,
            settings.SECRET_KEY,
            algorithms=[settings.ALGORITHM],
        )
        sub = payload.get("sub")
        if not sub or not isinstance(sub, str):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid JWT token: missing subject.",
            )
        return sub
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired JWT token.",
        )


def sanitize_text(value: str, max_length: int = 500) -> str:
    """Strip control characters and bound text length."""
    cleaned = _CONTROL_CHARS_RE.sub("", value).strip()
    return cleaned[:max_length]


def mask_utr(utr: Optional[str]) -> Optional[str]:
    """Mask all but the last 4 characters of a UTR for public responses."""
    if not utr:
        return None
    cleaned = utr.strip()
    if len(cleaned) <= 4:
        return "*" * len(cleaned)
    return ("*" * (len(cleaned) - 4)) + cleaned[-4:]
