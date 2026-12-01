from __future__ import annotations
from typing import Annotated, Literal
from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    Field,
    model_validator,
    PlainSerializer,
    StringConstraints,
    TypeAdapter,
    ValidationError,
)
from fastapi import APIRouter, Depends, status, HTTPException, Response
from sqlalchemy import delete, insert, literal, select, exists
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from ..db import (
    auth_for_project_stmt,
    Member,
    MemberRole,
    PermissionsAPI,
    Role,
    SudoRole,
    User,
)
from .auth import get_current_user
from ..app import get_async_session
from .project import Description
from .exceptions import (
    conflict_description,
    conflict_exception,
    not_authorized_exception,
    response_description,
    response_with_perm_check,
    validation_error,
)

router = APIRouter(tags=["role"])
role_not_found = HTTPException(
    status_code=status.HTTP_404_NOT_FOUND, detail="Role not found"
)

type RoleName = Annotated[
    str,
    Field(description="Name as it will be used in url string"),
    StringConstraints(min_length=2, max_length=32, strip_whitespace=True),
]

type PermissionsType = Literal[
    "none", "user", "manager", "admin", "superadmin"
]


def host_match_search(cn: str) -> list[str]:
    cns = [f"{cn[:i]}*" for i in range(len(cn))]
    cns.append(f"{cn}*")
    cns.append(cn)
    return cns


async def _update_sudo_roles(session: AsyncSession, role: Role) -> None:
    if not role.permissions_extra:
        return
    data = SudoRolesInfo.validate_json(role.permissions_extra)
    await session.flush()
    assert role.id is not None

    new_roles: list[SudoRole] = []

    for host_match, records in data.items():
        exist_query = exists().where(
            SudoRole.host_match.in_(host_match_search(host_match))
        )
        for record in records:
            record_dict = record.model_dump(exclude_unset=True)
            cn = record_dict.pop("cn")
            cn_already_exists = await session.scalar(
                select(exist_query.where(SudoRole.cn == cn))
            )
            if cn_already_exists:
                raise ValueError(f"cn `{cn}` already exists")
            new_roles.append(
                SudoRole(
                    role_id=role.id,
                    host_match=host_match,
                    cn=cn,
                    record=record_dict,
                )
            )
    session.add_all(new_roles)


def _validate_sudo_json(v: str) -> str:
    if v:
        try:
            SudoRolesInfo.validate_json(v)
        except ValidationError as e:
            # Key: raising ValueError will be wrapped by Pydantic and returned as 422 by FastAPI
            raise ValueError(f"Invalid JSON structure: {e}")
    return v


PermissionsExtra = Annotated[
    str,
    BeforeValidator(_validate_sudo_json),
    Field(
        description="""JSON Object Field. Example:
    ```json
        {
        "vpc1": [
            {
                "cn": "fulladmin",
            }
        ]
        }
    ```"""
    ),
]


class RoleCreate(BaseModel, strict=True, frozen=True, extra="forbid"):
    project_id: Annotated[int, Field(strict=False)]
    name: RoleName
    description: Description = ""
    permissions_api: PermissionsType = "none"
    permissions_git: Annotated[
        str, Field(description="none, user or admin")
    ] = ""
    permissions_storage: Annotated[
        str, Field(description="new line separated list of storage paths")
    ] = ""
    permissions_extra: PermissionsExtra = ""

    @model_validator(mode="after")
    def check_model_does_something(self):
        if (
            self.permissions_api == "none"
            and self.permissions_git
            == self.permissions_storage
            == self.permissions_extra
            == ""
        ):
            raise ValueError(
                "Can't create a Role that does nothing. Please, "
                "set at least one permission."
            )
        return self

    def make_role(self, user_permission: PermissionsAPI):
        permissions = PermissionsAPI[self.permissions_api]
        if permissions > user_permission:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"User can't create role with higher permissions"
                f"({permissions.name} > {user_permission.name})",
            )

        return Role(
            project_id=self.project_id,
            name=self.name,
            description=self.description,
            permissions_api=permissions,
            permissions_git=self.permissions_git,
            permissions_storage=self.permissions_storage,
            permissions_extra=self.permissions_extra,
        )


class RoleModel(BaseModel, strict=True):
    role_id: int


@router.post(
    "/role",
    status_code=status.HTTP_201_CREATED,
    responses={
        status.HTTP_401_UNAUTHORIZED: response_with_perm_check,
        status.HTTP_409_CONFLICT: conflict_description(
            "Role 'Administrator' already exists", "name"
        ),
    },
)
async def new_role(
    role: RoleCreate,
    user: Annotated[User, Depends(get_current_user)],
    session: AsyncSession = Depends(get_async_session),
) -> RoleModel:
    """
    ## Create Role for a project

    * Admins only
    """
    permission = await session.scalar(
        auth_for_project_stmt,
        {"user_id": user.id, "project_id": role.project_id},
    )
    assert permission is not None
    if permission < PermissionsAPI.admin:
        raise not_authorized_exception
    role_db = role.make_role(permission)
    session.add(role_db)
    try:
        await _update_sudo_roles(session, role_db)
        await session.commit()
    except IntegrityError:
        raise conflict_exception(f"Role '{role.name}' already exists", "name")
    except ValueError as e:
        raise validation_error(e, "permissions_extra")
    return RoleModel(role_id=role_db.id)


class RoleInfo(BaseModel, strict=True, frozen=True):
    """
    For getting /role/{role_id}
    """

    id: int
    name: str
    description: str
    permissions_api: str
    permissions_git: str
    permissions_storage: str
    permissions_extra: str

    @classmethod
    def from_role(cls, role: Role):
        return cls(
            id=role.id,
            name=role.name,
            description=role.description,
            permissions_api=role.permissions_api.name or "",
            permissions_git=role.permissions_git,
            permissions_storage=role.permissions_storage.replace("|", "\n"),
            permissions_extra=role.permissions_extra,
        )


@router.get(
    "/role/{role_id}",
    responses={
        status.HTTP_401_UNAUTHORIZED: response_with_perm_check,
        status.HTTP_404_NOT_FOUND: response_description("Role not found"),
    },
)
async def role(
    role_id: int,
    user: Annotated[User, Depends(get_current_user)],
    session: AsyncSession = Depends(get_async_session),
) -> RoleInfo:
    """
    ## Get role

    * Managers only
    """
    role_db = await session.get(Role, role_id)
    if role_db is None:
        raise role_not_found
    permission = await session.scalar(
        auth_for_project_stmt,
        {"user_id": user.id, "project_id": role_db.project_id},
    )
    assert permission is not None
    if permission < PermissionsAPI.manager:
        raise not_authorized_exception
    return RoleInfo.from_role(role_db)


class SudoRoleInfo(BaseModel, strict=True, frozen=True, extra="forbid"):
    # https://www.sudo.ws/docs/man/1.8.17/sudoers.ldap.man/#Sudo_schema_for_OpenLDAP
    cn: str
    sudoUser: str | list[str] | None = Field(
        default=None, description="User(s) who may  run sudo"
    )
    sudoHost: str | list[str] | None = Field(
        default="ALL", description="Host(s) who may run sudo"
    )
    sudoCommand: str | list[str] | None = Field(
        default=None, description="Command(s) to be executed by sudo"
    )
    sudoRunAs: str | list[str] | None = Field(
        default=None, description="User(s) impersonated by sudo"
    )
    sudoOption: str | list[str] | None = Field(
        default=None, description="Options(s) followed by sudo’"
    )
    sudoRunAsUser: str | list[str] | None = Field(
        default=None, description="User(s) impersonated by sudo"
    )
    sudoRunAsGroup: str | list[str] | None = Field(
        default=None, description="Group(s) impersonated by sudo"
    )
    sudoNotBefore: str | None = Field(
        default=None,
        description="Start of time interval for which the entry is valid",
    )
    sudoNotAfter: str | None = Field(
        default=None,
        description="End of time interval for which the entry is valid",
    )
    sudoOrder: int | None = Field(
        default=None, description="an integer to order the sudoRole entries"
    )
    description: str | None = Field(default=None, description="")


SudoRolesInfo = TypeAdapter(dict[str, list[SudoRoleInfo]])


class RoleUpdate(BaseModel, strict=True, frozen=True, extra="forbid"):
    name: RoleName | None = None
    description: Description | None = None
    permissions_api: Annotated[
        PermissionsType | None, AfterValidator(lambda v: PermissionsAPI[v])
    ] = None
    permissions_git: str | None = None
    permissions_storage: Annotated[
        str | None, PlainSerializer(lambda s: s.replace("\n", "|"))
    ] = None
    permissions_extra: PermissionsExtra | None = None

    async def update(self, session: AsyncSession, role: Role) -> None:
        initial_permissions_extra = role.permissions_extra
        for key, value in self.model_dump(
            exclude_unset=True, exclude_none=True
        ).items():
            setattr(role, key, value)
        if initial_permissions_extra != self.permissions_extra:
            from sqlalchemy import delete

            await session.execute(
                delete(SudoRole).where(SudoRole.role_id == role.id)
            )
            if self.permissions_extra:
                await _update_sudo_roles(session, role)
            await session.commit()


@router.patch(
    "/role/{role_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        status.HTTP_401_UNAUTHORIZED: response_with_perm_check,
        status.HTTP_404_NOT_FOUND: response_description("Role not found"),
    },
)
async def update_role(
    role_id: int,
    role: RoleUpdate,
    user: Annotated[User, Depends(get_current_user)],
    session: AsyncSession = Depends(get_async_session),
) -> Response:
    """
    ## Update role

    * Admins only
    """
    role_db = await session.get(Role, role_id)
    if role_db is None:
        raise role_not_found
    permission = await session.scalar(
        auth_for_project_stmt,
        {"user_id": user.id, "project_id": role_db.project_id},
    )
    assert permission is not None
    if permission < PermissionsAPI.admin:
        raise not_authorized_exception
    if role_db.permissions_api > permission:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User can't update role to have higher permissions "
            f"({role_db.permissions_api.name} > {permission.name})",
        )
    await role.update(session, role_db)
    session.add(role_db)

    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.delete(
    "/role/{role_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        status.HTTP_401_UNAUTHORIZED: response_with_perm_check,
        status.HTTP_404_NOT_FOUND: response_description("Role not found"),
    },
)
async def delete_role(
    role_id: int,
    user: Annotated[User, Depends(get_current_user)],
    session: AsyncSession = Depends(get_async_session),
) -> Response:
    """
    ## Delete role

    * Admins only
    """
    role_db = await session.get(Role, role_id)
    if role_db is None:
        raise role_not_found
    permission = await session.scalar(
        auth_for_project_stmt,
        {"user_id": user.id, "project_id": role_db.project_id},
    )
    assert permission is not None
    if permission < PermissionsAPI.admin:
        raise not_authorized_exception
    await session.delete(role_db)  # must automatically delete SudoRole
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/role/{role_id}/users",
    status_code=status.HTTP_201_CREATED,
    responses={
        status.HTTP_401_UNAUTHORIZED: response_with_perm_check,
        status.HTTP_404_NOT_FOUND: response_description("Role not found"),
    },
)
async def add_users_to_a_role(
    role_id: int,
    user_ids: list[int],
    auth_user: Annotated[User, Depends(get_current_user)],
    session: AsyncSession = Depends(get_async_session),
) -> Response:
    """
    ## Add users to a group

    * Managers only
    * `user_ids` must be existing members of Role's project
    """

    role_db = await session.get(Role, role_id)
    if role_db is None:
        raise role_not_found
    permission = await session.scalar(
        auth_for_project_stmt,
        {"user_id": auth_user.id, "project_id": role_db.project_id},
    )
    assert permission is not None
    if permission < PermissionsAPI.manager:
        raise not_authorized_exception
    if role_db.permissions_api > permission:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"No permissions for adding users to role {role_db.name}"
            f"({role_db.permissions_api.name} > {permission.name})",
        )

    await session.execute(
        insert(MemberRole).from_select(
            ("user_id", "role_id"),
            select(User.id, literal(role_id).label("role_id"))
            .join(Member)
            .where(
                Member.project_id == role_db.project_id,
                Member.user_id.in_(user_ids),
            ),
        )
    )

    await session.commit()
    return Response(status_code=status.HTTP_201_CREATED)


@router.delete(
    "/role/{role_id}/users",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        status.HTTP_401_UNAUTHORIZED: response_with_perm_check,
        status.HTTP_404_NOT_FOUND: response_description("Role not found"),
    },
)
async def remove_users_from_role(
    role_id: int,
    user_ids: list[int],
    auth_user: Annotated[User, Depends(get_current_user)],
    session: AsyncSession = Depends(get_async_session),
) -> Response:
    """
    * Managers only
    """
    role_db = await session.get(Role, role_id)
    if role_db is None:
        raise role_not_found
    permission = await session.scalar(
        auth_for_project_stmt,
        {"user_id": auth_user.id, "project_id": role_db.project_id},
    )
    assert permission is not None
    if permission < PermissionsAPI.manager:
        raise not_authorized_exception
    if role_db.permissions_api > permission:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"No permissions for removing users from role {role_db.name}"
            f"({role_db.permissions_api.name} > {permission.name})",
        )

    affected = await session.execute(
        delete(MemberRole).where(
            MemberRole.role_id == role_id, MemberRole.user_id.in_(user_ids)
        )
    )
    if affected.rowcount == 0:
        raise HTTPException(status_code=404, detail="No users were removed")
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
