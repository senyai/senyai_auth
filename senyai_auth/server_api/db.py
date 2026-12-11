from __future__ import annotations

from sqlalchemy import (
    bindparam,
    CheckConstraint,
    Column,
    Dialect,
    exists,
    ForeignKey,
    func,
    Integer,
    JSON,
    select,
    String,
    Table,
    TypeDecorator,
    UniqueConstraint,
    update,
)
from sqlalchemy.orm import (
    DeclarativeBase,
    load_only,
    mapped_column,
    Mapped,
    relationship,
    WriteOnlyMapped,
)
from sqlalchemy.orm.attributes import InstrumentedAttribute
from datetime import datetime
from argon2 import PasswordHasher
from .permissions import PermissionsAPI


class Base(DeclarativeBase):
    pass


#
# What to read to understand how to write these models:
#
# * https://docs.sqlalchemy.org/en/20/orm/declarative_config.html
# * https://docs.sqlalchemy.org/en/20/orm/relationship_api.html


class MemberRole(Base):
    """
    Assign a role user to a user. Must be managed carefully, because users
    can be removed from `Project` `Member`s
    """

    __tablename__ = "member_role"

    # ToDo: remove this primary key
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("user.id", ondelete="CASCADE"), nullable=False
    )
    role_id: Mapped[int] = mapped_column(
        ForeignKey("role.id", ondelete="CASCADE"), nullable=False
    )
    idx_uniq_user_role = UniqueConstraint(
        user_id, role_id, name="idx_uniq_user_role"
    )

    role: Mapped[Role] = relationship(foreign_keys=[role_id])
    # user: Mapped[User] = relationship(
    #     foreign_keys=[user_id], back_populates="member_roles"
    # )
    # member: Mapped[Member] = relationship()


# parameters are much weaker than recommended in `rfc9106`, but we are
# deploying on weak hardware and all passwords should be fine
PH = PasswordHasher(time_cost=3, memory_cost=2048, parallelism=1)


class User(Base):
    __tablename__ = "user"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(
        index=True, unique=True, nullable=False
    )
    display_name: Mapped[str] = mapped_column(
        nullable=False,
        default=lambda x: x.get_current_parameters()["username"],
    )
    password_hash: Mapped[str] = mapped_column(nullable=False)
    token_ver: Mapped[int] = mapped_column(nullable=False, default=0)
    salt: Mapped[str] = mapped_column(nullable=False, default="deprecated")
    email: Mapped[str] = mapped_column(nullable=False, unique=True)
    contacts: Mapped[str] = mapped_column(
        default="", nullable=False, deferred=True
    )
    disabled: Mapped[bool] = mapped_column(default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        server_default=func.now(), nullable=False
    )
    last_login_at: Mapped[datetime | None]

    # optional convenience:
    # projects = relationship("Project", secondary="member", viewonly=True)

    member_roles: WriteOnlyMapped[Role] = relationship(
        "Role",
        secondary="member_role",
    )
    CheckConstraint(
        ~username.contains("@") & email.contains("@"),
        name="unique_username_and_email",
        comment="we must ensure that username and email do not "
        "intersect, otherwise login would not work correctly",
    )

    @staticmethod
    def create_password_hash(password: str) -> str:
        """
        Convenient method for when a new user is created or
        existing user changes its password
        """
        return PH.hash(password)

    def validate_password(self, password: str) -> bool:
        """
        This method should ony be used once in login /token api
        """
        try:
            res = PH.verify(self.password_hash, password)
            if PH.check_needs_rehash(self.password_hash):
                self.update_password(password)
            return res
        except Exception:
            return False

    def update_token_ver(self):
        tv = self.token_ver
        # not atomic, but should be fine
        self.token_ver = tv + 1 if tv < 0x7FFFFFFF else 0

    def update_password(self, password: str) -> None:
        self.password_hash = PH.hash(password)
        self.update_token_ver()

    def mark_deleted(self):
        self.username = f"deleted-user-{self.id}"
        self.display_name = f"Deleted User {self.id}"
        self.password_hash = ""
        self.salt = ""
        self.email = f"deleted-user@localhost"
        self.contacts = ""
        self.disabled = True
        self.update_token_ver()
        # do not touch `created_at` and `last_login_at`

    def __repr__(self) -> str:
        return f"{super().__repr__()[:-1]} username={self.username!r}>"


class Member(Base):
    """
    Exists to add a list of `User`s to a `Project`
    """

    __tablename__ = "member"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("project.id", ondelete="CASCADE"), nullable=False
    )
    user_id: Mapped[int] = mapped_column(
        ForeignKey(User.id, ondelete="CASCADE"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        server_default=func.now(), nullable=False
    )
    idx_uniq_project_user = UniqueConstraint(
        project_id, user_id, name="idx_uniq_project_user"
    )

    user: Mapped[User] = relationship(foreign_keys=[user_id])
    project: Mapped[Project] = relationship(foreign_keys=[project_id])


class Project(Base):
    __tablename__ = "project"  # Organizational Unit in LDAP terms

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(index=True, unique=True)
    display_name: Mapped[str] = mapped_column(nullable=False)
    description: Mapped[str] = mapped_column(default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        server_default=func.now(), nullable=False
    )
    parent_id: Mapped[int | None] = mapped_column(
        ForeignKey("project.id", ondelete="CASCADE"), nullable=True
    )

    parent: Mapped[Project | None] = relationship(
        remote_side=[id], back_populates="children"
    )
    members: Mapped[list[User]] = relationship(
        User,
        secondary=Member.__table__,
        overlaps="user,project",
    )
    children: Mapped[list[Project]] = relationship(back_populates="parent")
    roles: Mapped[list[Role]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"{super().__repr__()[:-1]} project_id={self.name}!r>"


class PermissionsAPIType(TypeDecorator[PermissionsAPI]):
    impl = Integer
    cache_ok = True

    def process_bind_param(
        self, value: PermissionsAPI | None, dialect: Dialect
    ) -> int | None:
        return None if value is None else value.value

    def process_result_value(
        self, value: str | int | None, dialect: Dialect
    ) -> PermissionsAPI:
        if value is None:
            return PermissionsAPI.none
        assert isinstance(value, str | int), repr(value)
        return PermissionsAPI(int(value))


class Role(Base):
    """
    Exists to add list of `Role`s to a project.

    Typical role names are 'Developer', 'Manager' and 'Reader'
    """

    __tablename__ = "role"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(nullable=False)
    project_id: Mapped[int] = mapped_column(
        ForeignKey(Project.id, ondelete="CASCADE"), nullable=False
    )
    description: Mapped[str] = mapped_column(nullable=False, default="")
    permissions_api: Mapped[PermissionsAPI] = mapped_column(
        PermissionsAPIType, default=PermissionsAPI.none
    )
    "Access these API calls"
    permissions_git: Mapped[str] = mapped_column(default="")
    permissions_storage: Mapped[str] = mapped_column(default="")
    permissions_extra: Mapped[str] = mapped_column(default="")
    idx_uniq_name_project = UniqueConstraint(
        name, project_id, name="idx_uniq_name_project"
    )

    project: Mapped[Project] = relationship(back_populates="roles")

    members: Mapped[list[User]] = relationship(
        User,
        secondary=MemberRole.__table__,
        overlaps="member_roles,user,role",
    )

    def __repr__(self) -> str:
        return (
            f"{super().__repr__()[:-1]} name={self.name!r} "
            f"api={self.permissions_api!r} "
            f"git={self.permissions_git!r} "
            f"storage={self.permissions_storage!r} "
            f"extra={self.permissions_extra!r} "
        )


invitation_roles = Table(
    "invitation_roles",
    Base.metadata,
    Column[int](
        "invitation_id",
        ForeignKey("invitation.id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Column[int](
        "role_id", ForeignKey("role.id", ondelete="CASCADE"), primary_key=True
    ),
)


class Invitation(Base):
    __tablename__ = "invitation"

    id: Mapped[int] = mapped_column(primary_key=True)
    url_key: Mapped[str] = mapped_column(String(32), unique=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey(Project.id), nullable=False
    )
    # roles: Mapped[list[str]] = mapped_column(
    #     JSON, nullable=False
    # )  # json serialized list
    roles: Mapped[list[Role]] = relationship(secondary="invitation_roles")
    inviter_id: Mapped[User] = mapped_column(
        ForeignKey(User.id, ondelete="CASCADE"), nullable=False
    )
    prompt: Mapped[str] = mapped_column(nullable=False)
    default_username: Mapped[str] = mapped_column(nullable=False)
    default_display_name: Mapped[str] = mapped_column(nullable=False)
    default_email: Mapped[str] = mapped_column(nullable=False)
    for_new_user: Mapped[bool] = mapped_column(nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        server_default=func.now(), nullable=False
    )
    who_accepted_id: Mapped[int | None] = mapped_column(
        ForeignKey(User.id, ondelete="SET NULL"), nullable=True, index=True
    )

    who_accepted: Mapped[User | None] = relationship(
        foreign_keys=[who_accepted_id]
    )
    inviter: Mapped[User] = relationship(foreign_keys=[inviter_id])
    project: Mapped[Project] = relationship(foreign_keys=[project_id])


class PublicKey(Base):
    __tablename__ = "public_key"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey(User.id, ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(nullable=False)
    fingerprint: Mapped[str] = mapped_column(nullable=False, unique=True)
    content: Mapped[str] = mapped_column(nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        server_default=func.now(), nullable=False
    )


class SudoRole(Base):
    """
    `Managing sudoers.ldap`
    """

    __tablename__ = "sudo_role"
    id: Mapped[int] = mapped_column(primary_key=True)
    role_id: Mapped[int] = mapped_column(
        ForeignKey("role.id", ondelete="CASCADE"), nullable=False
    )
    host_match: Mapped[str] = mapped_column(index=True)
    cn: Mapped[str] = mapped_column(index=True)  # for checking uniqueness
    record: Mapped[dict[str, str | list[str]]] = mapped_column(
        JSON, nullable=False
    )


def _create_auth_for_project_stmt():
    """
    Let's say user wants to add a `Role`. We must ensure he or she have
    permissions. That's the intent of this function.
    """
    id_and_parent = select(Project.id, Project.parent_id)
    base = id_and_parent.where(Project.id == bind_project_id).cte(
        name="base", recursive=True
    )
    user_projects = base.union_all(
        id_and_parent.join(base, Project.id == base.c.parent_id),
    )
    return (
        select(func.max(Role.permissions_api))
        .join(user_projects, user_projects.c.id == Role.project_id)
        .join(MemberRole, MemberRole.role_id == Role.id)
        .where(MemberRole.user_id == bind_user_id)
    )


def _create_permissions_stmt(field: InstrumentedAttribute[str]):
    """
    Find all Roles that the users is in and aggregate specified Role's `fiend`
    using '|' delimiter

    :param field: Field of a `Role` class
    """
    return (
        select(
            func.aggregate_strings(field, "|"),
        )
        .join(MemberRole, MemberRole.role_id == Role.id)
        .where(MemberRole.user_id == bind_user_id, field != "")
    )


def _create_list_projects_stmt():
    """
    For a user `user_id` recursively select all users's projects
    """
    id_name_parent = select(
        Project.id, Project.name, Project.display_name, Project.parent_id
    )
    base = (
        id_name_parent.join(Role, Role.project_id == Project.id)
        .join(MemberRole, MemberRole.role_id == Role.id)
        .where(MemberRole.user_id == bind_user_id)
        .cte(name="base", recursive=True)
    )
    recursive_cte = base.union_all(
        id_name_parent.join(base, Project.parent_id == base.c.id),
    )
    return (
        select(recursive_cte)
        .order_by(recursive_cte.c.parent_id, recursive_cte.c.display_name)
        .distinct()
    )


def _create_get_user_for_authentication_stmt():
    """
    Fetch `User` using `login`, i.e. username or email.
    Will contain `password_hash`

    Disabled users will be returned too, and for disabled user an error
    'User is not available anymore' will be shown
    """
    login = bindparam("login", type_=String)
    return (
        select(User)
        .where((User.username == login) | (User.email == login))
        .options(
            load_only(
                User.id,
                User.username,
                User.password_hash,
                User.token_ver,
                User.disabled,
            )
        )
    )


def _create_get_user_by_username_or_email_stmt():
    username_or_email = bindparam("username_or_email", type_=String)
    return (
        select(User)
        .where(
            (
                (User.username == username_or_email)
                | (User.email == username_or_email)
            )
        )
        .options(
            load_only(User.id, User.username, User.display_name, User.email)
        )
    )


def _create_get_all_users_for_domain(field: InstrumentedAttribute[str]):
    """
    This is expected to be a scan function
    """
    return (
        select(
            User.username,
            User.display_name,
            User.email,
            func.aggregate_strings(field, "|"),
        )
        .join(MemberRole, MemberRole.user_id == User.id)
        .join(Role, MemberRole.role_id == Role.id)
        .where(field != "", ~User.disabled)
        .group_by(User.username, User.display_name, User.email)
    )


def _create_user_can_get_info_about_stmt():
    bind_user_id_for = bindparam("user_id_for", type_=Integer)

    id_and_parent = select(Project.id, Project.parent_id)
    base = (
        id_and_parent.join(Member, Member.project_id == Project.id)
        .join(Role, Role.project_id == Member.project_id)
        .join(MemberRole, MemberRole.role_id == Role.id)
        .where(
            Member.user_id == bind_user_id,
            Role.permissions_api >= PermissionsAPI.user,
        )
        .cte(name="base", recursive=True)
    )

    user_projects = base.union_all(
        id_and_parent.join(base, Project.parent_id == base.c.id),
    )
    return select(
        exists(
            select(1)
            .select_from(user_projects)
            .join(Member, Member.project_id == user_projects.c.id)
            .where(Member.user_id == bind_user_id_for)
        )
    )


def _create_select_addable_users_stmt():
    id_parent = select(Project.id)
    base = (
        id_parent.join(Role, Role.project_id == Project.id)
        .join(MemberRole, MemberRole.role_id == Role.id)
        .where(
            Role.permissions_api >= PermissionsAPI.manager,
            MemberRole.user_id == bind_user_id,
        )
        .cte(name="base", recursive=True)
    )
    stmt_projects = select(
        base.union_all(
            id_parent.join(base, Project.parent_id == base.c.id),
        )
    )
    current_users = select(Member.user_id).where(
        Member.project_id == bind_project_id
    )
    return (
        select(User)
        .join(Member)
        .where(
            Member.project_id.in_(stmt_projects),
            ~Member.user_id.in_(current_users),
            ~User.username.startswith("bot-"),
        )
        .distinct()
        .order_by(User.display_name)
    )


bind_project_id = bindparam("project_id", type_=Integer)
bind_user_id = bindparam("user_id", type_=Integer)
bind_permission = bindparam("permission", type_=Integer)
bind_username = bindparam("username", type_=String)  # match `User.username`

auth_for_project_stmt = _create_auth_for_project_stmt()
permissions_api_stmt = (
    select(func.max(Role.permissions_api))
    .join(MemberRole)
    .where(MemberRole.user_id == bind_user_id)
)
"""
For `user_id` aggregate max(Role.permissions_api)
Useful when user tries to change password, or we check whether
user is superadmin
"""

permissions_extra_stmt = _create_permissions_stmt(Role.permissions_extra)
permissions_storage_stmt = _create_permissions_stmt(Role.permissions_storage)
permissions_git_stmt = _create_permissions_stmt(Role.permissions_git)
all_users_extra_stmt = _create_get_all_users_for_domain(Role.permissions_extra)
all_users_storage_stmt = _create_get_all_users_for_domain(
    Role.permissions_storage
)
all_users_git_stmt = _create_get_all_users_for_domain(Role.permissions_git)

list_projects_stmt = _create_list_projects_stmt()
get_user_for_session_stmt = (
    select(User)
    .where(User.username == bind_username)
    .options(
        load_only(
            User.id,
            User.username,
            User.token_ver,
            User.disabled,
        )
    )
)
"""
To get user info for the session, ensuring user wasn't disables or
didn't change the password

Disabled users will be returned too, and for disabled user an error
'User is not available anymore' will be shown
"""
get_user_for_authentication_stmt = _create_get_user_for_authentication_stmt()
get_user_by_username_or_email_stmt = (
    _create_get_user_by_username_or_email_stmt()
)
select_userid_by_username_stmt = select(User.id).where(
    User.username == bind_username
)
select_roles_stmt = (
    select(Role).where(Role.project_id == bind_project_id).order_by(Role.name)
)
select_user_roles_stmt = (
    select(
        Role,
        exists()
        .where(
            MemberRole.role_id == Role.id, MemberRole.user_id == bind_user_id
        )
        .label("is_member"),
    )
    .where(
        Role.project_id == bind_project_id,
        Role.permissions_api <= bind_permission,
    )
    .order_by(Role.name)
)

update_last_login_at_stmt = (
    update(User)
    .where(User.id == bind_user_id)
    .values(last_login_at=func.now())
)
list_roles_descriptions_stmt = (
    select(Role.id, Role.name, Role.description)
    .where(
        Role.project_id == bind_project_id,
        Role.permissions_api <= bind_permission,
    )
    .order_by(Role.name)
)
"""
List all roles a user can assign for another user.
Ordered by name.
"""
user_can_get_info_about_stmt = _create_user_can_get_info_about_stmt()
select_addable_users_stmt = _create_select_addable_users_stmt()
