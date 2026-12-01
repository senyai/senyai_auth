from __future__ import annotations
from fastapi.testclient import TestClient
from fastapi import status
from unittest import TestCase, IsolatedAsyncioTestCase
from sqlalchemy.exc import IntegrityError
import logging

from .app import app, get_settings, AppSettings
from .db import Project, Role, User, PermissionsAPI
from . import db as db_module


logging.getLogger("aiosqlite").setLevel(logging.WARNING)
logging.getLogger("python_multipart.multipart").setLevel(logging.WARNING)


def fake_hash(password: str, salt: str, encoding: str, variant: str) -> bytes:
    from hashlib import blake2b

    return blake2b(f"{password}:{salt}".encode()).hexdigest().encode()


db_module.pyargon2_hash = fake_hash


def _test_get_settings():
    return AppSettings(
        db_url="sqlite+aiosqlite:///:memory:", secret_key="debug_" * 6
    )


app.dependency_overrides[get_settings] = _test_get_settings
client = TestClient(app)
client.__enter__()


class TestValidation(TestCase):
    def test_names(self):
        from .api.user import DisplayName, Annotated
        from pydantic import BaseModel, ValidationError

        class TestName(BaseModel):
            display_name: Annotated[str, *DisplayName]

        for name in ("$$$", "%%", "##", "John$Doe"):
            with self.assertRaises(ValidationError):
                TestName(display_name=name)

        for name in (
            "Арсений",
            "X Æ A-12",
            "Olive-May",
            "O’Brien",
            "John Doe",
            "123",
        ):
            TestName(display_name=name)


class UnauthorizedTest(TestCase):
    def test_all(self):
        for path, method in (
            ("/user", "get"),
            ("/", "get"),
            ("/user", "post"),
            ("/user/1", "delete"),
            ("/user/1", "patch"),
            ("/ui/project/1", "get"),
            ("/ui/main", "get"),
            ("/project", "post"),
            ("/project/1", "patch"),
        ):
            response = client.request(method, path)
            self.assertEqual(
                response.status_code, 401, msg=f"{path} must check user"
            )


class TokenFailureTest(TestCase):
    def test_invalid_method(self):
        response = client.get("/token")
        self.assertEqual(response.status_code, 405)

    def test_unprocessable_content(self):
        response = client.post("/token")
        self.assertEqual(response.status_code, 422)

    def test_unauthorized(self):
        response = client.post(
            "/token",
            data={
                "username": "xxx",
                "password": "yyy",
            },
        )
        self.assertEqual(response.status_code, 401)


authorization_str: str | None = None
invitation_str: str | None = None


class WorkflowTest(IsolatedAsyncioTestCase):
    async def create_test_user(self):
        password = "realitycheck23"
        test_admin = User(
            username="test_admin",
            display_name="Test Admin",
            password_hash=User.create_password_hash(password),
            email="test_admin@example.com",
        )
        root_project = Project(
            name="root",
            display_name="root",
            description="All projects must be ancestors of this project",
        )
        async with app.state.async_session() as session:
            # add admin
            session.add(test_admin)
            # add project
            session.add(root_project)
            # make admin a user in a project
            root_project.members.append(test_admin)
            # create role for a project
            role = Role(
                name="admin",
                project=root_project,
                permissions_api=PermissionsAPI.superadmin,  # has no restrictions on api
            )
            session.add(role)
            # add a admin admin role
            role.members.append(test_admin)
            try:
                await session.commit()
            except IntegrityError:
                pass
        return password

    async def test_00_login_admin(self):
        password = await self.create_test_user()
        response = client.post(
            "/token",
            data={
                "username": "test_admin",
                "password": password,
            },
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        token_body = response.json()
        self.assertIn("access_token", token_body)
        self.assertIn("token_type", token_body)
        global authorization_str
        authorization_str = f"{token_body['token_type'].capitalize()} {token_body['access_token']}"

    def test_01_whoami(self):
        assert isinstance(authorization_str, str), authorization_str
        response = client.get(
            "/user", headers={"Authorization": authorization_str}
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(
            response.json(),
            {
                "id": 1,
                "display_name": "Test Admin",
                "email": "test_admin@example.com",
                "username": "test_admin",
                "contacts": "",
            },
        )

    def test_02_add_project(self):
        assert isinstance(authorization_str, str), authorization_str
        project = {
            "name": "gmc",
            "display_name": "General Markup Creator",
            "description": "",
            "parent_id": 1,
        }
        response = client.post(
            "/project",
            headers={"Authorization": authorization_str},
            json=project,
        )
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertEqual(response.json(), {"project_id": 2})
        response = client.post(
            "/project",
            headers={"Authorization": authorization_str},
            json=project,
        )
        self.assertEqual(response.status_code, status.HTTP_409_CONFLICT)
        self.assertEqual(
            response.json(),
            {
                "detail": [
                    {
                        "loc": ["body", "name"],
                        "msg": "Project 'gmc' already exists",
                        "type": "Conflict",
                    }
                ]
            },
        )

    async def test_03_edit_project(self):
        assert isinstance(authorization_str, str), authorization_str
        project = {
            "description": "Customizable MDI application",
        }
        response = client.patch(
            "/project/2",
            headers={"Authorization": authorization_str},
            json=project,
        )
        self.assertEqual(response.status_code, status.HTTP_204_NO_CONTENT)
        self.assertEqual(response.content, b"")
        async with app.state.async_session() as session:
            project_db = await session.get(Project, 2)
        self.assertEqual(project_db.description, project["description"])

    async def test_04_add_role(self):
        assert isinstance(authorization_str, str), authorization_str
        role: dict[str, str | int] = {
            "name": "test_role",
            "project_id": 2,
            "permissions_api": "user",
            "permissions_git": "admin",
        }
        response = client.post(
            "/role",
            headers={"Authorization": authorization_str},
            json=role,
        )
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertEqual(response.json(), {"role_id": 2})

    async def test_04_add_role_with_the_same_name(self):
        assert isinstance(authorization_str, str), authorization_str
        role = {
            "name": "test_role",
            "project_id": 2,
            "permissions_api": "user",
            "permissions_git": "admin",
        }
        response = client.post(
            "/role",
            headers={"Authorization": authorization_str},
            json=role,
        )
        self.assertEqual(response.status_code, status.HTTP_409_CONFLICT)
        self.assertEqual(
            response.json(),
            {
                "detail": [
                    {
                        "loc": ["body", "name"],
                        "msg": "Role 'test_role' already exists",
                        "type": "Conflict",
                    }
                ]
            },
        )

    async def test_05_update_role(self):
        assert isinstance(authorization_str, str), authorization_str
        role = {
            "description": "Updated description",
        }
        response = client.patch(
            "/role/2",
            headers={"Authorization": authorization_str},
            json=role,
        )
        self.assertEqual(response.status_code, status.HTTP_204_NO_CONTENT)
        self.assertEqual(response.content, b"")
        async with app.state.async_session() as session:
            role_db = await session.get(Role, 2)
        self.assertEqual(role_db.description, role["description"])

    async def test_06_create_admin_for_project_easy_password(self):
        assert isinstance(authorization_str, str), authorization_str
        user = {
            "username": "john",
            "password": "12345678",
            "password_repeat": "12345678",
            "display_name": "John Blackpool",
            "email": "johnnyB@example.com",
            "contacts": "HQ",
        }
        response = client.post(
            "/user",
            headers={"Authorization": authorization_str},
            json=user,
        )
        self.assertEqual(
            response.json(),
            {
                "detail": [
                    {
                        "ctx": {"error": {}},
                        "input": "12345678",
                        "loc": ["body", "password"],
                        "msg": "Value error, Password is too weak This is a top-10 common "
                        "password., Add another word or two. Uncommon words are "
                        "better.",
                        "type": "value_error",
                    }
                ]
            },
        )
        self.assertEqual(
            response.status_code, status.HTTP_422_UNPROCESSABLE_CONTENT
        )

    async def test_06_create_admin_for_project(self):
        assert isinstance(authorization_str, str), authorization_str
        user = {
            "username": "john",
            "password": "jiBBerish",
            "password_repeat": "jiBBerish",
            "display_name": "John Blackpool",
            "email": "johnnyB@example.com",
            "contacts": "HQ",
        }
        response = client.post(
            "/user",
            headers={"Authorization": authorization_str},
            json=user,
        )
        self.assertEqual(response.json(), {"user_id": 2})
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)

    async def test_07_add_admin_for_project(self):
        assert isinstance(authorization_str, str), authorization_str
        users = [2]
        response = client.post(
            "/role/2/users",
            headers={"Authorization": authorization_str},
            json=users,
        )
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertEqual(response.content, b"")

    async def test_08_admin_creates_invitation(self):
        assert isinstance(authorization_str, str), authorization_str
        invitation = {
            "project_id": 2,
            "prompt": "Welcome",
            "default_username": "newuser",
            "default_email": "newuser@example.com",
            "default_display_name": "New User",
            "roles": ["non_existent", "test_role"],
            "for_new_user": True,
        }
        response = client.post(
            "/invite",
            headers={"Authorization": authorization_str},
            json=invitation,
        )
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        json = response.json()
        self.assertIn("url_key", json)
        self.assertEqual(len(json["url_key"]), 32)
        global invitation_str
        invitation_str = json["url_key"]

    async def test_08_admin_can_create_invitation_with_empty_fields(self):
        assert isinstance(authorization_str, str), authorization_str
        invitation = {
            "project_id": 2,
            "prompt": "",
            "default_username": "",
            "default_email": "",
            "default_display_name": "ABC",
            "roles": [],
            "for_new_user": True,
        }
        response = client.post(
            "/invite",
            headers={"Authorization": authorization_str},
            json=invitation,
        )
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        json = response.json()
        self.assertIn("url_key", json)
        self.assertEqual(len(json["url_key"]), 32)

        del_rest = client.delete(
            f"/invite/1",
            headers={"Authorization": authorization_str},
        )
        self.assertEqual(del_rest.status_code, 204)

    async def test_09_user_gets_invitation(self):
        response = client.get(f"/invite/{invitation_str}")
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(
            response.json(),
            {
                "default_display_name": "New User",
                "default_email": "newuser@example.com",
                "prompt": "Welcome",
                "default_username": "newuser",
                "for_new_user": True,
            },
        )

    async def test_10_user_accepts_invitation_and_uses_existing_name(self):
        user = {
            "username": "john",
            "password": "milkshape3000",
            "password_repeat": "milkshape3000",
            "display_name": "Invited User",
            "email": "ted@example.com",
            "contacts": "home address",
        }
        response = client.post(f"/register/{invitation_str}", json=user)
        self.assertEqual(response.status_code, status.HTTP_409_CONFLICT)
        self.assertEqual(
            response.json(),
            {
                "detail": [
                    {
                        "loc": ["body", "username"],
                        "msg": "Username 'john' already exists",
                        "type": "Conflict",
                    }
                ]
            },
        )

    async def test_10_user_accepts_invitation_and_uses_blocklisted_name(self):
        user = {
            "username": "root",
            "password": "12345678",
            "password_repeat": "12345678",
            "display_name": "Invited User",
            "email": "ted@example.com",
            "contacts": "home address",
        }
        response = client.post(f"/register/{invitation_str}", json=user)
        self.assertEqual(
            response.status_code, status.HTTP_422_UNPROCESSABLE_CONTENT
        )
        self.assertEqual(
            response.json(),
            {
                "detail": [
                    {
                        "ctx": {"error": {}},
                        "input": "root",
                        "loc": ["body", "user", "username"],
                        "msg": "Value error, Value in block list",
                        "type": "value_error",
                    }
                ]
            },
        )

    async def test_10_user_accepts_invitation_and_uses_uses_extra_field_and_bad_username(
        self,
    ):
        user = {
            "extra": "field",
            "username": "root",
            "password": "12345678",
            "password_repeat": "12345678",
            "display_name": "Invited User",
            "email": "ted@example.com",
            "contacts": "home address",
        }
        response = client.post(f"/register/{invitation_str}", json=user)
        self.assertEqual(
            response.status_code, status.HTTP_422_UNPROCESSABLE_CONTENT
        )
        self.assertEqual(
            response.json(),
            {
                "detail": [
                    {
                        "ctx": {"error": {}},
                        "input": "root",
                        "loc": ["body", "user", "username"],
                        "msg": "Value error, Value in block list",
                        "type": "value_error",
                    },
                    {
                        "input": "field",
                        "loc": ["body", "user", "extra"],
                        "msg": "Extra inputs are not permitted",
                        "type": "extra_forbidden",
                    },
                ]
            },
        )

    async def test_10_user_accepts_invitation_success(self):
        user = {
            "username": "invited_user",
            "password": "milkshape3000",
            "password_repeat": "milkshape3000",
            "display_name": "Invited User",
            "email": "ted@example.com",
            "contacts": "home address",
        }
        response = client.post(f"/register/{invitation_str}", json=user)
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertEqual(response.json(), {"user_id": 3})

    async def test_11_admin_lists_invitations(self):
        assert isinstance(authorization_str, str), authorization_str
        project_id = 2
        response = client.get(
            f"/invites/{project_id}",
            headers={"Authorization": authorization_str},
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(
            response.json(),
            [
                {
                    "accepted_id": 3,
                    "display_name": "New User",
                    "id": 1,
                    "url_key": invitation_str,
                }
            ],
        )

    async def test_12_admin_deletes_invitation(self):
        assert isinstance(authorization_str, str), authorization_str
        response = client.delete(
            f"/invite/1",
            headers={"Authorization": authorization_str},
        )
        self.assertEqual(response.status_code, status.HTTP_204_NO_CONTENT)
        self.assertEqual(response.content, b"")

    async def test_13_ui_main(self):
        assert isinstance(authorization_str, str), authorization_str
        response = client.get(
            f"/ui/main",
            headers={"Authorization": authorization_str},
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(
            response.json(),
            {
                "projects": [
                    {
                        "display_name": "root",
                        "id": 1,
                        "name": "root",
                        "parent": None,
                    },
                    {
                        "display_name": "General Markup Creator",
                        "id": 2,
                        "name": "gmc",
                        "parent": 1,
                    },
                ],
                "user": {
                    "contacts": "",
                    "display_name": "Test Admin",
                    "email": "test_admin@example.com",
                    "id": 1,
                    "username": "test_admin",
                },
            },
        )

    async def test_14_ui_project(self):
        assert isinstance(authorization_str, str), authorization_str
        response = client.get(
            f"/ui/project/2",
            headers={"Authorization": authorization_str},
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(
            response.json(),
            {
                "display_name": "General Markup Creator",
                "description": "Customizable MDI application",
                "name": "gmc",
                "members": [
                    {
                        "display_name": "Invited User",
                        "id": 3,
                        "username": "invited_user",
                    }
                ],
                "roles": [
                    {
                        "description": "Updated description",
                        "id": 2,
                        "name": "test_role",
                        "users": [3],
                    }
                ],
                "permission": 8,
            },
        )

    async def _test_find_user(self, username_or_email: str) -> None:
        assert isinstance(authorization_str, str), authorization_str
        response = client.get(
            "/ldap/find_user/git",
            params={
                "username_or_email": "invited_user",
            },
            headers={"Authorization": authorization_str},
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(
            response.json(),
            {
                "display_name": "Invited User",
                "email": "ted@example.com",
                "permissions": ["admin"],
                "username": "invited_user",
                "ssh_keys": [],
            },
        )

    async def test_15_ldap_find_user_by_username(self):
        await self._test_find_user("invited_user")

    async def test_16_ldap_find_user_by_email(self):
        await self._test_find_user("ted@example.com")

    async def test_17_ldap_find_user_non_existing(self):
        assert isinstance(authorization_str, str), authorization_str
        response = client.get(
            "/ldap/find_user/git",
            params={
                "username_or_email": "null",
            },
            headers={"Authorization": authorization_str},
        )
        self.assertEqual(response.status_code, status.HTTP_404_NOT_FOUND)
        self.assertEqual(response.json(), {"detail": "User not found"})

    async def test_18_ldap_find_all_git_users(self):
        assert isinstance(authorization_str, str), authorization_str
        response = client.get(
            "/ldap/users/git",
            headers={"Authorization": authorization_str},
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(
            response.json(),
            [
                {
                    "display_name": "Invited User",
                    "email": "ted@example.com",
                    "permissions": ["admin"],
                    "username": "invited_user",
                    "ssh_keys": [],
                }
            ],
        )

    async def test_19_ldap_roles(self):
        assert isinstance(authorization_str, str), authorization_str
        response = client.get(
            "/ldap/roles/git",
            params={"username": "invited_user"},
            headers={"Authorization": authorization_str},
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.json(), ["admin"])

    async def test_20_ldap_roles_for_current_user(self):
        assert isinstance(authorization_str, str), authorization_str
        response = client.get(
            "/ldap/roles/git",
            headers={"Authorization": authorization_str},
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.json(), [])

    async def test_30_delete_admin_from_project(self):
        assert isinstance(authorization_str, str), authorization_str
        users = [3]
        response = client.request(
            "DELETE",
            "/role/2/users",
            headers={"Authorization": authorization_str},
            json=users,
        )
        self.assertEqual(response.status_code, status.HTTP_204_NO_CONTENT)
        self.assertEqual(response.content, b"")


class Z_UserUpdateTest(IsolatedAsyncioTestCase):
    async def login(self, username: str, password: str) -> str:
        response = client.post(
            "/token",
            data={
                "username": username,
                "password": password,
            },
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        token_body = response.json()
        self.assertIn("access_token", token_body)
        self.assertIn("token_type", token_body)
        return f"{token_body['token_type'].capitalize()} {token_body['access_token']}"

    async def change_display_name(self, authorization_str: str) -> int:
        my_id: int = client.get(
            "/user", headers={"Authorization": authorization_str}
        ).json()["id"]
        response = client.patch(
            f"/user/{my_id}",
            json={"display_name": "Mike Buginsky"},
            headers={"Authorization": authorization_str},
        )
        self.assertEqual(response.status_code, status.HTTP_204_NO_CONTENT)
        self.assertEqual(response.content, b"")
        new_display_name = client.get(
            "/user", headers={"Authorization": authorization_str}
        ).json()["display_name"]
        self.assertEqual(new_display_name, "Mike Buginsky")
        return my_id

    async def change_password(
        self, authorization_str: str, my_id: int
    ) -> None:
        response = client.patch(
            f"/user/{my_id}",
            json={
                "password_old": "milkshape3000",
                "password_new": "milkshape3001",
                "password_repeat": "milkshape3001",
            },
            headers={"Authorization": authorization_str},
        )
        self.assertEqual(response.status_code, status.HTTP_204_NO_CONTENT)
        response = client.get(
            "/user", headers={"Authorization": authorization_str}
        )
        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)

    async def must_provide_original_password(
        self, authorization_str: str, my_id: int
    ) -> None:
        response = client.patch(
            f"/user/{my_id}",
            json={
                "password_old": "milkshape300",
                "password_new": "milkshape3001",
                "password_repeat": "milkshape3001",
            },
            headers={"Authorization": authorization_str},
        )
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(
            response.json(), {"detail": "Current password does not match"}
        )

    async def must_match_new_password(
        self, authorization_str: str, my_id: int
    ) -> None:
        response = client.patch(
            f"/user/{my_id}",
            json={
                "password_old": "milkshape300",
                "password_new": "milkshape3001",
                "password_repeat": "milkshape3002",
            },
            headers={"Authorization": authorization_str},
        )
        self.assertEqual(
            response.status_code, status.HTTP_422_UNPROCESSABLE_CONTENT
        )

    async def cant_change_username(
        self, authorization_str: str, my_id: int
    ) -> None:
        response = client.patch(
            f"/user/{my_id}",
            json={"username": "sly_fox"},
            headers={"Authorization": authorization_str},
        )
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(
            response.json(),
            {"detail": "Only Administrator can change user's username"},
        )

    async def test(self):
        authorization_str = await self.login(
            username="invited_user", password="milkshape3000"
        )
        my_id = await self.change_display_name(authorization_str)
        await self.must_provide_original_password(authorization_str, my_id)
        await self.must_match_new_password(authorization_str, my_id)
        await self.cant_change_username(authorization_str, my_id)
        await self.change_password(authorization_str, my_id)
