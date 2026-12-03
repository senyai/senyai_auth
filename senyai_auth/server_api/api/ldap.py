from __future__ import annotations
from typing import Annotated, Literal
from pydantic import BaseModel, StringConstraints
from fastapi import APIRouter, Depends, status, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from sqlalchemy.orm import load_only
from ..db import (
    all_users_extra_stmt,
    all_users_git_stmt,
    all_users_storage_stmt,
    get_user_by_username_or_email_stmt,
    permissions_api_stmt,
    permissions_extra_stmt,
    permissions_git_stmt,
    permissions_storage_stmt,
    PermissionsAPI,
    select_userid_by_username_stmt,
    User,
    MemberRole,
    SudoRole,
    PublicKey,
)
from .auth import get_current_user
from ..app import get_async_session
from .exceptions import (
    not_authorized_exception,
    response_description,
    response_with_perm_check,
)
from .role import host_match_search

router = APIRouter(prefix="/ldap", tags=["ldap"])
Domain = Literal["git", "storage", "extra"]


def _permissions_from_str(permissions: str | None) -> list[str]:
    if permissions:
        return sorted(set(permissions.split("|")))
    return []


class LDAPUser(BaseModel, strict=True, frozen=True):
    username: str
    display_name: str
    email: str
    permissions: list[str]
    ssh_keys: list[str] = []


@router.get(
    "/find_user/{domain}",
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_401_UNAUTHORIZED: response_with_perm_check,
        status.HTTP_404_NOT_FOUND: response_description("User not found"),
    },
)
async def find_user(
    username_or_email: Annotated[
        str, StringConstraints(min_length=1, max_length=32)
    ],
    domain: Domain,
    auth_user: Annotated[User, Depends(get_current_user)],
    session: AsyncSession = Depends(get_async_session),
) -> LDAPUser:
    """
    ## Find user for LDAP server

    * Return user that has git permissions assigned
    """
    permissions = await session.scalar(
        permissions_api_stmt, {"user_id": auth_user.id}
    )
    assert permissions is not None
    if permissions >= PermissionsAPI.admin:
        # Admin can fetch any user. TODO: limit to managed projects only.
        user = await session.scalar(
            get_user_by_username_or_email_stmt,
            {"username_or_email": username_or_email},
        )
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User not found",
            )
    else:
        await session.refresh(auth_user, ("display_name", "email"))
        if (
            auth_user.username == username_or_email
            or auth_user.email == username_or_email
        ):
            user = auth_user
        else:
            raise not_authorized_exception

    permissions_stmt = {
        "extra": permissions_extra_stmt,
        "git": permissions_git_stmt,
        "storage": permissions_storage_stmt,
    }[domain]
    permissions_str = await session.scalar(
        permissions_stmt, {"user_id": user.id}
    )

    ssh_keys = list(
        await session.scalars(
            select(PublicKey.content).where(PublicKey.user_id == user.id)
        )
    )

    return LDAPUser(
        username=user.username,
        display_name=user.display_name,
        email=user.email,
        permissions=_permissions_from_str(permissions_str),
        ssh_keys=ssh_keys,
    )


@router.get(
    "/users/{domain}",
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_401_UNAUTHORIZED: response_with_perm_check,
    },
)
async def all_users(
    domain: Domain,
    auth_user: Annotated[User, Depends(get_current_user)],
    session: AsyncSession = Depends(get_async_session),
) -> list[LDAPUser]:
    """
    ## List all enabled users that have non empty specified domain

    * Only admins can do this action
    """
    permissions = await session.scalar(
        permissions_api_stmt, {"user_id": auth_user.id}
    )
    assert permissions is not None
    if permissions < PermissionsAPI.admin:
        raise not_authorized_exception

    domain_field = {
        "extra": all_users_extra_stmt,
        "storage": all_users_storage_stmt,
        "git": all_users_git_stmt,
    }[domain]

    return [
        LDAPUser(
            username=username,
            display_name=display_name,
            email=email,
            permissions=_permissions_from_str(permissions_str),
        )
        for username, display_name, email, permissions_str in await session.execute(
            domain_field
        )
    ]


@router.get(
    "/roles/{domain}",
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_401_UNAUTHORIZED: response_with_perm_check,
        status.HTTP_404_NOT_FOUND: response_description("User not found"),
    },
)
async def user_roles(
    domain: Domain,
    auth_user: Annotated[User, Depends(get_current_user)],
    username: str | None = None,
    session: AsyncSession = Depends(get_async_session),
) -> list[str]:
    """
    ## This is exactly like `find_user`, but the output is just list of roles

    Useful for `server_dav`, but also used in `server_ldap`

    * View current user roles, acceptable for everyone
    * Only admins can view roles of specified `username`
    """
    if username is None or auth_user.username == username:
        user_id = auth_user.id
    else:
        permissions = await session.scalar(
            permissions_api_stmt, {"user_id": auth_user.id}
        )
        assert permissions is not None
        if permissions < PermissionsAPI.admin:
            raise not_authorized_exception

        user_id = await session.scalar(
            select_userid_by_username_stmt, {"username": username}
        )
        if user_id is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User not found",
            )
    permissions_stmt = {
        "extra": permissions_extra_stmt,
        "git": permissions_git_stmt,
        "storage": permissions_storage_stmt,
    }[domain]
    permissions_str = await session.scalar(
        permissions_stmt, {"user_id": user_id}
    )
    return _permissions_from_str(permissions_str)


class SudoGroup(BaseModel, strict=True, frozen=True):
    # dn `cn=admins,ou=Groups,dc=example,dc=com` - construct on client side
    # objectClass: list[str] - construct on client side
    cn: str
    gidNumber: int
    memberUids: list[str]
    record: dict[str, str | list[str]]
    # members: list[str] - construct on client side


class SudoUser(BaseModel, strict=True, frozen=True):
    # dn `uid=alice,ou=People,dc=example,dc=com` - construct on client side
    # objectClass: list[str] - construct on client side
    uid: str
    uidNumber: int
    gidNumber: int
    cn: str
    homeDirectory: str
    loginShell: str
    sshKeys: list[str]


class LDAPSudo(BaseModel, strict=True, frozen=True):
    users: list[SudoUser]
    groups: list[SudoGroup]


@router.get(
    "/sudo_roles/{host}",
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_401_UNAUTHORIZED: response_with_perm_check,
        status.HTTP_404_NOT_FOUND: response_description("Host not found"),
    },
)
async def sudo_roles(
    host: str,
    auth_user: Annotated[User, Depends(get_current_user)],
    session: AsyncSession = Depends(get_async_session),
) -> list[SudoGroup]:
    """
    Trying to implement `sudoers.ldap`
    """
    permissions = await session.scalar(
        permissions_api_stmt, {"user_id": auth_user.id}
    )
    assert permissions is not None
    if permissions < PermissionsAPI.admin:
        raise not_authorized_exception
    roles_dict = {
        role_db.id: SudoGroup(
            cn=role_db.cn,
            gidNumber=10_000 + role_db.id,
            memberUids=[],
            record=role_db.record,
        )
        for role_db in await session.scalars(
            select(SudoRole).where(
                SudoRole.host_match.in_(host_match_search(host))
            )
        )
    }

    users_dict: dict[int, SudoUser] = {}
    for role_id, user in await session.execute(
        select(MemberRole.role_id, User)
        .join(MemberRole, User.id == MemberRole.user_id)
        .where(MemberRole.role_id.in_(roles_dict.keys()))
    ):
        roles_dict[role_id].memberUids.append(user.username)
        if user.id not in users_dict:
            users_dict[user.id] = SudoUser(
                uid=user.username,
                uidNumber=40_000 + user.id,
                gidNumber=40_000 + user.id,
                cn=user.display_name,
                homeDirectory=f"/home/{user.username}",
                loginShell="/bin/bash",
                sshKeys=[],
            )

    return list(roles_dict.values())


@router.get(
    "/sudo_posix_account/{username_or_userid}",
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_401_UNAUTHORIZED: response_with_perm_check,
        status.HTTP_404_NOT_FOUND: response_description("User not found"),
    },
)
async def sudo_posix_account(
    username_or_userid: str,
    auth_user: Annotated[User, Depends(get_current_user)],
    session: AsyncSession = Depends(get_async_session),
) -> SudoUser:
    """
    Trying to implement `sudoers.ldap`
    """
    permissions = await session.scalar(
        permissions_api_stmt, {"user_id": auth_user.id}
    )
    assert permissions is not None
    if permissions < PermissionsAPI.admin:
        raise not_authorized_exception
    if username_or_userid.isdecimal():
        user_id = int(username_or_userid) - 40_000
        query = select(User).where(User.id == user_id)
    else:
        query = select(User).where(User.username == username_or_userid)
    user = await session.scalar(query)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    ssh_keys = list(
        await session.scalars(
            select(PublicKey.content).where(PublicKey.user_id == user.id)
        )
    )
    return SudoUser(
        uid=user.username,
        uidNumber=40_000 + user.id,
        gidNumber=40_000 + user.id,
        cn=user.display_name,
        homeDirectory=f"/home/{user.username}",
        loginShell="/bin/bash",
        sshKeys=ssh_keys,
    )


@router.get(
    "/sudo_posix_groups/{username}",
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_401_UNAUTHORIZED: response_with_perm_check,
        status.HTTP_404_NOT_FOUND: response_description("User not found"),
    },
)
async def sudo_posix_groups(
    username: str,
    auth_user: Annotated[User, Depends(get_current_user)],
    session: AsyncSession = Depends(get_async_session),
) -> list[SudoGroup]:
    """
    Trying to implement `sudoers.ldap`
    """
    permissions = await session.scalar(
        permissions_api_stmt, {"user_id": auth_user.id}
    )
    assert permissions is not None
    if permissions < PermissionsAPI.admin:
        raise not_authorized_exception
    user = await session.scalar(
        select(User)
        .where(User.username == username)
        .options(load_only(User.id))
    )
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    roles: list[SudoGroup] = []
    for role_db in await session.scalars(
        select(SudoRole)
        .join(MemberRole, SudoRole.role_id == MemberRole.role_id)
        .where(MemberRole.user_id == user.id)
    ):
        roles.append(
            SudoGroup(
                cn=role_db.cn,
                gidNumber=10_000 + role_db.id,
                memberUids=[],
                record=role_db.record,
            )
        )
    return roles
