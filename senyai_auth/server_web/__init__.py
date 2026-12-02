from __future__ import annotations
from collections.abc import Callable
import gettext
from quart import (
    make_response,
    Quart,
    redirect,
    render_template,
    request,
    Request,
    url_for,
)
import httpx2 as httpx
import json

from .. import __version__

from .helpers import (
    API_OPTIONS,
    HXTrigger,
    parse_errors,
    parse_projects,
    PermissionsAPI,
)
from .linkify import linkify


class App(Quart):
    client: httpx.AsyncClient


app = App(__name__)

API_HOST = "http://127.0.0.1:8000"


@app.before_serving
async def startup():
    app.client = httpx.AsyncClient(base_url=API_HOST)


@app.after_serving
async def shutdown():
    await app.client.aclose()


@app.errorhandler(httpx.NetworkError)
async def handle_connect_error(error: httpx.NetworkError):
    """
    API
    """
    return (
        "",
        503,
        HXTrigger._build(
            {"errorEvent": {"errors": [f"API Backend Error: {error}"]}}
        ),
    )


@app.context_processor
async def inject_auth():
    return {
        "version": __version__,
    }


def get_authorization_str(token_type: str, access_token: str):
    return f"{token_type.capitalize()} {access_token}"


def _load_translation(locale: str):
    return gettext.translation(
        "messages",
        localedir="./senyai_auth/server_web/locale",
        languages=[locale],
    )


_translations = {
    "ru": _load_translation("ru"),
}


def _get_underscore(request: Request) -> Callable[[str], str]:
    locale = request.accept_languages.best_match(("en", "ru")) or "en"
    try:
        return _translations[locale].gettext
    except KeyError:
        return lambda text: text


@app.get("/")
async def index():
    if token := request.cookies.get("Authorization"):
        user_res = await app.client.get(
            "/ui/main",
            headers={"Authorization": token},
        )
        if user_res.status_code == 200:
            data = user_res.json()
            user = data["user"]
            projects = data["projects"]
            return await render_template(
                "user.html",
                user=user,
                projects=parse_projects(projects),
                _=_get_underscore(request),
            )
    resp = await make_response(
        await render_template("login.html", _=_get_underscore(request))
    )
    resp.delete_cookie("Authorization")
    return resp


@app.post("/")
async def login():
    form = await request.form
    api_resp = await app.client.post("/token", data=dict(form))
    if api_resp.status_code == 200:
        token = api_resp.json()
        resp = await make_response("", 200, {"HX-Redirect": url_for("index")})
        resp.set_cookie(
            "Authorization",
            get_authorization_str(token["token_type"], token["access_token"]),
            httponly=True,
        )
        return resp
    return api_resp.content, api_resp.status_code, api_resp.headers


@app.route("/logout")
async def logout():
    resp = await make_response(redirect(url_for("index")))
    resp.delete_cookie("Authorization")
    return resp


#
# INVITE
#


@app.get("/invites_table/<int:project_id>")
async def invites_table(project_id: int):
    resp = await app.client.get(
        f"/invites/{project_id}",
        headers={"Authorization": request.cookies.get("Authorization", "")},
    )
    if resp.status_code == 200:
        return await render_template(
            "partials/invites_table.html",
            invites=resp.json(),
            project_id=project_id,
            _=_get_underscore(request),
        )
    return resp.content, resp.status_code, resp.headers


@app.get("/invite")
async def invite():
    """
    New invite form
    """
    project_id = request.args.get("project_id", type=int)
    project_name = request.args.get("project_name")
    roles_resp = await app.client.get(
        f"/ui/project/{project_id}/roles",
        headers={"Authorization": request.cookies.get("Authorization", "")},
    )
    if roles_resp.status_code == 200:
        return await render_template(
            "forms/invite_form.html",
            project_id=project_id,
            project_name=project_name,
            roles=roles_resp.json(),
            _=_get_underscore(request),
        )
    return roles_resp.content, roles_resp.status_code, roles_resp.headers


@app.get("/invite/<int:invite_id>")
async def invite_form(invite_id: int):
    """
    Invite form for existing invite
    """
    resp = await app.client.get(
        f"/ui/invite/{invite_id}",
        headers={"Authorization": request.cookies.get("Authorization", "")},
    )
    if resp.status_code == 200:
        return await render_template(
            "forms/invite_form.html",
            _=_get_underscore(request),
            **resp.json(),  # :ref:`InviteInfo`
        )
    return resp.content, resp.status_code, resp.headers


@app.post("/invite")
async def invite_new():
    form = await request.form
    data = dict(form)
    data["roles"] = form.getlist("role")
    data.pop("role", None)
    data["for_new_user"] = data.get("for_new_user") == "true"
    resp = await app.client.post(
        "/invite",
        headers={"Authorization": request.cookies.get("Authorization", "")},
        json=data,
    )
    if resp.status_code == 201:
        trigger = HXTrigger()
        url = resp.json()
        trigger.add_update_project_info()
        trigger.add_success_event("Invite created!")
        return (
            await render_template(
                "invite_result.html",
                url_key=url["url_key"],
                _=_get_underscore(request),
            ),
            201,
            trigger.build(),
        )
    return resp.content, resp.status_code, resp.headers


@app.patch("/invite/<int:invite_id>")
async def invite_update(invite_id: int):
    """
    Update role
    """
    form = await request.form
    data = dict(form)
    data["roles"] = form.getlist("role")
    data.pop("role", None)
    data["for_new_user"] = data.get("for_new_user") == "true"

    resp = await app.client.patch(
        f"/invite/{invite_id}",
        headers={"Authorization": request.cookies.get("Authorization", "")},
        json=data,
    )
    if resp.status_code == 204:
        trigger = HXTrigger()
        trigger.add_success_event("Invite updated!")
        trigger.add_close_modal_event()
        trigger.add_update_invites_tab()
        return "", resp.status_code, trigger.build()
    return resp.content, resp.status_code, resp.headers


@app.delete("/invite/<key>")
async def delete_invitation(key: str):
    resp = await app.client.delete(
        f"/invite/{key}",
        headers={"Authorization": request.cookies.get("Authorization", "")},
    )
    if resp.status_code == 204:
        trigger = HXTrigger()
        trigger.add_update_invites_tab()
        trigger.add_success_event("Invitation deleted!")
        return "", resp.status_code, trigger.build()
    return resp.content, resp.status_code, resp.headers


@app.get("/register/<key>")
async def register(key: str):
    form_res = await app.client.get(f"/invite/{key}")
    form = form_res.json()
    if form_res.status_code == 200:
        return await render_template(
            "register.html", form=form, key=key, _=_get_underscore(request)
        )
    return form, 404


@app.post("/register/<key>")
async def register_post(key: str):
    form = await request.form
    api_resp = await app.client.post(
        f"/register/{key}",
        json=dict(form),
        headers={"Authorization": request.cookies.get("Authorization", "")},
    )

    if api_resp.status_code == 201:
        resp = await make_response("", 201)
        resp.headers["HX-Redirect"] = url_for("index")
        return resp
    return api_resp.content, api_resp.status_code, api_resp.headers


#
# PROJECT
#


@app.get("/project/<int:project_id>")
async def project(project_id: int):
    token = request.cookies.get("Authorization", "")
    resp = await app.client.get(
        f"/ui/project/{project_id}",
        headers={"Authorization": token},
    )
    if resp.status_code == 200:
        project_info = resp.json()
        permission = project_info.get("permission", 0)

        context = {
            "members": project_info.get("members"),
            "roles": project_info.get("roles"),
            "display_name": project_info.get("display_name"),
            "project_name": project_info.get("name"),
            "description": project_info.get("description"),
            "parent_id": project_info.get("parent_id"),
            "project_id": project_id,
        }

        return await render_template(
            "includes/project_info.html",
            is_user=permission >= PermissionsAPI.user,
            is_manager=permission >= PermissionsAPI.manager,
            is_admin=permission >= PermissionsAPI.admin,
            is_superadmin=permission >= PermissionsAPI.superadmin,
            permission=PermissionsAPI(permission).name,
            context=context,
            _=_get_underscore(request),
        )

    return resp.content, resp.status_code, resp.headers


@app.get("/project/<int:project_id>/users")
async def add_users(project_id: int):
    token = request.cookies.get("Authorization", "")
    resp = await app.client.get(
        f"/project/{project_id}/add_users",
        headers={"Authorization": token},
    )
    if resp.status_code == 200:
        users = resp.json()

        return await render_template(
            "includes/add_users.html",
            users=users,
            project_id=project_id,
            _=_get_underscore(request),
        )

    return resp.content, resp.status_code, resp.headers


@app.post("/project/<int:project_id>/users")
async def add_users_post(project_id: int):
    user_ids = (await request.form).getlist("user")
    resp = await app.client.post(
        f"/project/{project_id}/users",
        headers={"Authorization": request.cookies.get("Authorization", "")},
        json=user_ids,
    )
    if resp.status_code == 200:
        num_inserted: int = resp.json()
        trigger = HXTrigger()
        trigger.add_success_event(f"{num_inserted} Users added!")
        trigger.add_update_project_info()
        trigger.add_close_modal_event()
        return ("", 201, trigger.build())

    return resp.content, resp.status_code, resp.headers


@app.delete("/project/<int:project_id>/users")
async def delete_users(project_id: int):
    token = request.cookies.get("Authorization", "")
    user_ids = request.args.getlist("user_id")
    resp = await app.client.request(
        "DELETE",
        f"/project/{project_id}/users",
        headers={"Authorization": token},
        json=user_ids,
    )
    if resp.status_code == 200:
        num_deled: int = resp.json()
        trigger = HXTrigger()
        trigger.add_success_event(f"{num_deled} Users deleted!")
        trigger.add_update_project_info()
        return ("", 200, trigger.build())

    return resp.content, resp.status_code, resp.headers


@app.post("/project")
async def create_project():
    form = await request.form
    resp = await app.client.post(
        "/project",
        json=dict(form),
        headers={"Authorization": request.cookies.get("Authorization", "")},
    )
    if resp.status_code == 201:
        trigger = HXTrigger()
        trigger.add_update_projects_tree()
        trigger.add_success_event("Project created!")
        trigger.add_close_modal_event()
        return ("", 201, trigger.build())
    return resp.content, resp.status_code, resp.headers


@app.patch("/project/<project_id>")
async def update_project(project_id: str):
    form = await request.form
    resp = await app.client.patch(
        f"/project/{project_id}",
        json=dict(form),
        headers={"Authorization": request.cookies.get("Authorization", "")},
    )
    if resp.status_code == 204:
        trigger = HXTrigger()
        trigger.add_update_project_info()
        trigger.add_success_event("Project updated!")
        trigger.add_close_modal_event()
        return "", resp.status_code, trigger.build()
    return resp.content, resp.status_code, resp.headers


@app.delete("/project/<project_id>")
async def delete_project(project_id: str):
    resp = await app.client.delete(
        f"/project/{project_id}",
        headers={"Authorization": request.cookies.get("Authorization", "")},
    )
    if resp.status_code == 204:
        trigger = HXTrigger().add_success_event("Project deleted!")
        return "", resp.status_code, trigger.build()
    return resp.content, resp.status_code, resp.headers


#
# ROLE
#


@app.get("/role")
async def role():
    """
    New role form
    """
    project_id = request.args.get("project_id", 0, type=int)
    return await render_template(
        "forms/upsert_role_form.html",
        form={},
        project_id=project_id,
        api_options=API_OPTIONS,
        _=_get_underscore(request),
    )


@app.get("/role/<int:role_id>")
async def role_form(role_id: int):
    """
    Role form for existing role
    """
    resp = await app.client.get(
        f"/role/{role_id}",
        headers={"Authorization": request.cookies.get("Authorization", "")},
    )
    if resp.status_code == 200:
        return await render_template(
            "forms/upsert_role_form.html",
            form=resp.json(),
            role_id=role_id,
            api_options=API_OPTIONS,
            _=_get_underscore(request),
        )
    return resp.content, resp.status_code, resp.headers


@app.patch("/role/<int:role_id>")
async def role_update(role_id: int):
    """
    Update role
    """
    form = await request.form
    data = dict(form)

    resp = await app.client.patch(
        f"/role/{role_id}",
        headers={"Authorization": request.cookies.get("Authorization", "")},
        json=data,
    )
    if resp.status_code == 204:
        trigger = HXTrigger()
        trigger.add_success_event("Role updated!")
        trigger.add_update_project_info()
        trigger.add_close_modal_event()
        return "", resp.status_code, trigger.build()
    return resp.content, resp.status_code, resp.headers


@app.delete("/role/<int:role_id>")
async def role_delete(role_id: int):
    """
    Delete role
    """
    resp = await app.client.delete(
        f"/role/{role_id}",
        headers={"Authorization": request.cookies.get("Authorization", "")},
    )
    if resp.status_code == 204:
        trigger = HXTrigger()
        trigger.add_success_event("Role Deleted!")
        trigger.add_update_project_info()
        return "", resp.status_code, trigger.build()
    return resp.content, resp.status_code, resp.headers


@app.post("/role")
async def role_new():
    form = await request.form
    data = dict(form)

    resp = await app.client.post(
        "/role",
        headers={"Authorization": request.cookies.get("Authorization", "")},
        json=data,
    )
    if resp.status_code == 201:
        trigger = HXTrigger()
        trigger.add_success_event("Role created!")
        trigger.add_update_project_info()
        trigger.add_close_modal_event()
        return "", resp.status_code, trigger.build()
    return resp.content, resp.status_code, resp.headers


@app.post("/roles/<int:user_id>")
async def manage_roles(user_id: int):
    form = await request.form
    roles = json.loads(form.get("roles", {}))
    added = roles.get("added")
    removed = roles["removed"]

    trigger = HXTrigger()
    cnt = 0
    for role_id in added:
        resp = await app.client.post(
            f"/role/{role_id}/users",
            json=[user_id],
            headers={
                "Authorization": request.cookies.get("Authorization", "")
            },
        )
        if resp.status_code == 201:
            cnt += 1
        else:
            trigger.add_error_event(parse_errors(resp.json()))
    trigger.add_success_event(f"{cnt} roles added!")

    cnt = 0
    for role_id in removed:
        resp = await app.client.request(
            "DELETE",
            f"/role/{role_id}/users",
            json=[user_id],
            headers={
                "Authorization": request.cookies.get("Authorization", "")
            },
        )
        if resp.status_code == 204:
            cnt += 1
        else:
            trigger.add_error_event(parse_errors(resp.json()))
    trigger.add_success_event(f"{cnt} roles removed!")
    trigger.add_update_project_info()

    trigger.add_close_modal_event()
    return "", 201, trigger.build()


#
# UNORDERED
#


@app.get("/forms/new_project/<parent_id>")
async def get_new_project_form(parent_id: str):
    context = {"parent_id": parent_id}
    return await render_template(
        "forms/upsert_project_form.html",
        context=context,
        _=_get_underscore(request),
    )


@app.get("/forms/edit_project/<project_id>")
async def get_edit_project_form(project_id: str):
    resp = await app.client.get(
        f"/project/{project_id}",
        headers={"Authorization": request.cookies.get("Authorization", "")},
    )
    if resp.status_code == 200:
        context = {"project_id": project_id, **resp.json()}
        return await render_template(
            "forms/upsert_project_form.html",
            context=context,
            edit_mode=True,
            _=_get_underscore(request),
        )
    return resp.content, resp.status_code, resp.headers


@app.get("/forms/manage_user_roles")
async def get_manage_user_roles_form():
    user_id = request.args.get("user_id", type=int)
    project_id = request.args.get("project_id", type=int)
    resp = await app.client.get(
        f"ui/project/{project_id}/roles/{user_id}",
        headers={"Authorization": request.cookies.get("Authorization", "")},
    )
    if resp.status_code == 200:
        roles = resp.json()
        return await render_template(
            "forms/manage_user_roles_form.html",
            user_id=user_id,
            roles=roles,
            _=_get_underscore(request),
        )
    return resp.content, resp.status_code, resp.headers


@app.get("/profile")
async def get_profile_page():
    resp = await app.client.get(
        f"/ui/main",
        headers={"Authorization": request.cookies.get("Authorization", "")},
    )
    if resp.status_code == 200:
        data = resp.json()
        return await render_template(
            "includes/user_layout.html",
            user=data["user"],
            _=_get_underscore(request),
        )
    return resp.content, resp.status_code, resp.headers


@app.patch("/patch_user_info/<int:user_id>")
async def update_user_info(user_id: int):
    """
    `user_id` acts as a protection against re-login
    """
    form = await request.form
    data = dict(form)

    resp = await app.client.patch(
        f"/user/{user_id}",
        headers={"Authorization": request.cookies.get("Authorization", "")},
        json=data,
    )

    if resp.status_code == 204:
        trigger = HXTrigger().add_success_event("Profile updated!")
        return "", resp.status_code, trigger.build()

    return resp.content, resp.status_code, resp.headers


@app.patch("/patch_user_password/<int:user_id>")
async def update_user_password(user_id: int):
    """
    `user_id` acts as a protection against re-login
    """
    form = await request.form
    data = dict(form)

    resp = await app.client.patch(
        f"/user/{user_id}",
        headers={"Authorization": request.cookies.get("Authorization", "")},
        json=data,
    )

    if resp.status_code == 204:
        return await make_response("", 204, {"HX-Redirect": url_for("logout")})

    return resp.content, resp.status_code, resp.headers


@app.get("/permissions/<domain>")
async def permissions(domain: str):
    if domain not in ("git", "storage"):
        return "Not found", 404
    resp = await app.client.get(
        f"/ldap/roles/{domain}",
        headers={"Authorization": request.cookies.get("Authorization", "")},
    )
    if resp.status_code == 200:
        return await render_template(
            "includes/permissions.html",
            domain=domain,
            permissions=resp.json(),
            _=_get_underscore(request),
        )

    return resp.content, resp.status_code, resp.headers


@app.get("/details/<int:user_id>")
async def user(user_id: int):
    resp = await app.client.get(
        f"/ui/user/{user_id}",
        headers={"Authorization": request.cookies.get("Authorization", "")},
    )
    if resp.status_code == 200:
        user_info_ex = resp.json()
        return await render_template(
            "forms/user_info.html",
            user=user_info_ex["user"],
            inviters=user_info_ex["inviters"],
            _=_get_underscore(request),
            linkify=linkify,
        )

    return resp.content, resp.status_code, resp.headers


@app.delete("/user/<int:user_id>")
async def delete_current_user(user_id: int):
    """
    `user_id` acts as a protection against re-login
    """
    resp = await app.client.delete(
        f"/user",
        headers={"Authorization": request.cookies.get("Authorization", "")},
    )
    if resp.status_code == 204:
        return await make_response("", 204, {"HX-Redirect": url_for("logout")})

    return resp.content, resp.status_code, resp.headers


#
# Public Key
#


@app.get("/public_key_form")
async def public_key_form():
    return await render_template(
        "forms/public_key_form.html", _=_get_underscore(request)
    )


@app.post("/public_key")
async def public_key_create():
    form = await request.form
    resp = await app.client.post(
        f"/public_key",
        json=dict(form),
        headers={"Authorization": request.cookies.get("Authorization", "")},
    )

    if resp.status_code == 201:
        trigger = HXTrigger()
        trigger.add_update_keys_tab()
        trigger.add_close_modal_event()
        trigger.add_success_event("Public key created!")
        return "", resp.status_code, trigger.build()
    return resp.content, resp.status_code, resp.headers


@app.get("/public_key")
async def public_key_listing():
    resp = await app.client.get(
        "/public_key",
        headers={"Authorization": request.cookies.get("Authorization", "")},
    )
    if resp.status_code == 200:
        public_keys = resp.json()
        return await render_template(
            "partials/keys_table.html",
            public_keys=public_keys,
            _=_get_underscore(request),
        )

    return resp.content, resp.status_code, resp.headers


@app.delete("/public_key/<int:public_key_id>")
async def public_key_delete(public_key_id: int):
    resp = await app.client.delete(
        f"/public_key/{public_key_id}",
        headers={"Authorization": request.cookies.get("Authorization", "")},
    )
    if resp.status_code == 204:
        trigger = HXTrigger()
        trigger.add_update_keys_tab()
        trigger.add_success_event("Public key deleted!")
        return "", resp.status_code, trigger.build()
    return resp.content, resp.status_code, resp.headers
