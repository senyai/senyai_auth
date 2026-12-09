"""
We want to allow user to manage public keys. Public keys are for accessing git
and other ssh sessions. Content value should be visible only for LDAP service.
"""

from __future__ import annotations
from typing import Annotated
from pydantic import BaseModel, StringConstraints, Field
from fastapi import APIRouter, status, Depends, Response, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import load_only
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import permissions_api_stmt, PermissionsAPI, User, PublicKey
from .auth import get_current_user
from ..app import get_async_session
from .exceptions import (
    conflict_description,
    conflict_exception,
    not_authorized_exception,
    response_description,
    response_with_perm_check,
    validation_error,
)
from base64 import b64decode, b64encode
from hashlib import sha256
from struct import unpack_from, error as StructError
from datetime import datetime

router = APIRouter(prefix="/public_key", tags=["public_key"])


def _check_valid_ssh_key(v: str) -> tuple[str, str, bytes]:
    v = v.strip()
    parts = v.split(maxsplit=2)
    if len(parts) < 2:
        raise ValueError("Invalid SSH public key format")

    key_type, key_b64, name = parts

    # Only allow common secure types
    allowed_types = {
        "ssh-ed25519",  # ssh-keygen -t ed25519
        "ssh-rsa",  # ssh-keygen -t rsa -b 4096 (somewhat not recommended)
        "ecdsa-sha2-nistp256",  # ssh-keygen -t ecdsa -b 256
        "ecdsa-sha2-nistp384",  # ssh-keygen -t ecdsa -b 384 (the cool one)
        "ecdsa-sha2-nistp521",  # ssh-keygen -t ecdsa -b 521
        # FIDO2
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "sk-ecdsa-sha2-nistp384@openssh.com",
        "sk-ecdsa-sha2-nistp384-cert-v01@openssh.com",
        "sk-ssh-ed25519@openssh.com",
        "sk-ssh-ed25519-cert-v01@openssh.com",
    }
    if key_type not in allowed_types:
        raise ValueError(f"Unsupported key type: {key_type}")

    try:
        key_bytes = b64decode(key_b64, validate=True)
    except Exception:
        raise ValueError("Invalid Base64 encoding")

    # Check whether the key type in the blob matches the declared type
    if len(key_bytes) < 40:
        raise ValueError("Key data too short")
    (type_len,) = unpack_from(">I", key_bytes)
    internal_type = key_bytes[4 : 4 + type_len].decode(
        "ascii", errors="ignore"
    )
    if internal_type != key_type:
        raise ValueError("Key type mismatch")

    # For ssh-ed25519, further verify the public key length
    if key_type == "ssh-ed25519":
        try:
            (key_len,) = unpack_from(">I", key_bytes, 4 + type_len)
        except StructError:
            raise ValueError("Malformed ed25519 key")
        if key_len != 32:
            raise ValueError("Invalid ed25519 key length")

    return name, v, key_bytes


class CreatePublicKeyModel(
    BaseModel, strict=True, frozen=True, extra="forbid"
):
    name: Annotated[
        str,
        Field(
            description="Any name, but usually the same as the one provided by context"
        ),
    ]
    content: Annotated[
        str,
        StringConstraints(strip_whitespace=True, ascii_only=True),
        Field(
            examples=[
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJQkaZ0cmHdIO/scN5sItuMsKHvMMpkIs7CKNxOgt/8v pc600@physech",
                "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDINHYHWg1NfI0nfalhMiOhIQGKZOAwf0LjmKcTM+xV/JsxuJo0zqAFphzch20zH7zfAAzQp9Fwcidmf7S43eVaKrkEvYlQXDCi8iHB73vfSCmugDPo3CHN/LSAaLcVYe2/6ye1ThHQvXmwmtjPyASJIhr11/1I6DPQOn+SIvXJ2OstO2OCGVDoOU0eCYzgIAWHs4/2KvtzDot9AnupztAKovJRVgkqTFA9vue3JyVoYHYZNVZaW0jsnF1h7BtEdj5Gu1uoWUwXXUSpGQVa1+w4Snjzm2AfTabMnvSJTS9wM5xsHNj6jWEh0z92v9eVhssKgv5gFBJzHC9v6nj+fyEP pc300@physech",
            ]
        ),
    ]

    def make_public_key(self, user_id: int) -> PublicKey:
        name, content, key_bytes = _check_valid_ssh_key(self.content)
        fingerprint = (
            b64encode(sha256(key_bytes).digest()).decode().rstrip("=")
        )
        return PublicKey(
            fingerprint=f"SHA256:{fingerprint}",
            user_id=user_id,
            name=name,
            content=content,
        )


@router.post(
    "",
    status_code=status.HTTP_201_CREATED,
    responses={
        status.HTTP_401_UNAUTHORIZED: response_with_perm_check,
        status.HTTP_409_CONFLICT: conflict_description(
            "Key already exists", "name"
        ),
    },
)
async def create_public_key(
    public_key: CreatePublicKeyModel,
    auth_user: Annotated[User, Depends(get_current_user)],
    session: AsyncSession = Depends(get_async_session),
) -> None:
    """
    ## Create public key fro currently authorized user
    """
    permissions = await session.scalar(
        permissions_api_stmt, {"user_id": auth_user.id}
    )
    assert permissions is not None
    if permissions < PermissionsAPI.user:
        raise not_authorized_exception
    try:
        public_key_db = public_key.make_public_key(auth_user.id)
    except ValueError as e:
        raise validation_error(e, "content")

    session.add(public_key_db)
    try:
        await session.commit()
    except IntegrityError:
        raise conflict_exception(f"Key already exists", "content")


class PublicKeyModel(BaseModel, extra="forbid"):
    id: int
    name: str
    fingerprint: str
    created_at: datetime


@router.get(
    "",
    status_code=status.HTTP_200_OK,
    responses={status.HTTP_401_UNAUTHORIZED: response_with_perm_check},
)
async def list_public_key(
    auth_user: Annotated[User, Depends(get_current_user)],
    session: AsyncSession = Depends(get_async_session),
) -> list[PublicKeyModel]:
    permissions = await session.scalar(
        permissions_api_stmt, {"user_id": auth_user.id}
    )
    assert permissions is not None
    if permissions < PermissionsAPI.user:
        raise not_authorized_exception

    public_keys = await session.scalars(
        select(PublicKey)
        .where(PublicKey.user_id == auth_user.id)
        .order_by(PublicKey.user_id)
        .limit(1000)
        .options(
            load_only(
                PublicKey.id,
                PublicKey.name,
                PublicKey.fingerprint,
                PublicKey.created_at,
            )
        )
    )

    return [
        PublicKeyModel(
            id=pk.id,
            name=pk.name,
            fingerprint=pk.fingerprint,
            created_at=pk.created_at,
        )
        for pk in public_keys
    ]


@router.delete(
    "/{public_key_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        status.HTTP_401_UNAUTHORIZED: response_with_perm_check,
        status.HTTP_404_NOT_FOUND: response_description("Key not found"),
    },
)
async def remove_public_key(
    public_key_id: int,
    auth_user: Annotated[User, Depends(get_current_user)],
    session: AsyncSession = Depends(get_async_session),
) -> Response:
    """ """
    permissions = await session.scalar(
        permissions_api_stmt, {"user_id": auth_user.id}
    )
    assert permissions is not None
    if permissions < PermissionsAPI.user:
        raise not_authorized_exception
    public_key_db = await session.get(PublicKey, public_key_id)
    if public_key_db is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Key not found"
        )
    if public_key_db.user_id != auth_user.id:
        # user can only delete their key
        raise not_authorized_exception
    await session.delete(public_key_db)
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
