from __future__ import annotations
from typing import Any, Literal, AsyncGenerator, Callable
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy import event
from sqlalchemy.ext.asyncio import (
    async_sessionmaker,
    AsyncSession,
    create_async_engine,
)
from starlette.requests import Request
from starlette.responses import HTMLResponse
from senyai_auth import __version__


class AppSettings(BaseModel, strict=True, frozen=True):
    db_url: str = "sqlite+aiosqlite:///./ldap_test.sqlite"
    # to get a string like this run:
    # openssl rand -base64 48
    secret_key: str
    algorithm: Literal["HS256"] = "HS256"
    access_token_expire_minutes: int = 60 * 24 * 31  # 1 month
    # arguments for `create_async_engine`, for example {"echo": True}
    engine: dict[str, bool | int] = {}
    domain: str = "Domain unset"

    def create_engine(self, *, log: Callable[[str], None] | None = None):
        """
        Notice: dispose async_engine after usage
        """
        engine_kwargs: dict[str, str | int | Callable[[Any], str]] = (
            self.engine
        )
        if self.db_url.startswith("postgresql+asyncpg://"):
            engine_kwargs = {
                "pool_size": 10,  # max DB connections in pool
                "max_overflow": 5,  # extra connections beyond pool_size
                "pool_timeout": 30,  # seconds to wait for connection from pool
                "pool_recycle": 1800,  # recycle after 30m to avoid stale conns
                "pool_pre_ping": True,  # test connections before use
                **engine_kwargs,
            }
        elif self.db_url.startswith("sqlite"):
            from json import dumps as json_dumps

            engine_kwargs = {
                "json_serializer": (
                    lambda obj: json_dumps(obj, ensure_ascii=False)
                ),
                **engine_kwargs,
            }

        async_engine = create_async_engine(self.db_url, **engine_kwargs)
        if log is not None:
            log(f"Created engine {async_engine.url} with args {engine_kwargs}")
        async_session = async_sessionmaker(
            bind=async_engine,
            autoflush=False,
            expire_on_commit=False,
            autocommit=False,
        )

        if self.db_url.startswith("sqlite"):

            def _sqlite_pragma(dbapi_connection: Any, _: Any) -> None:
                # make sqlite honor `ondelete="CASCADE"``
                dbapi_connection.execute("PRAGMA foreign_keys=ON")

            event.listen(async_engine.sync_engine, "connect", _sqlite_pragma)

        return async_engine, async_session


def get_settings():
    import os

    settings_path = os.getenv("AUTH_API_SETTINGS_PATH", "settings_api.json")
    with open(settings_path) as f:
        return AppSettings.model_validate_json(f.read())


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings: AppSettings = app.dependency_overrides.get(
        get_settings, get_settings
    )()
    async_engine, app.state.async_session = settings.create_engine()
    app.state.secret_key = settings.secret_key
    app.state.algorithm = settings.algorithm
    app.state.access_token_expire_minutes = (
        settings.access_token_expire_minutes
    )
    app.title = f"{app.title} ({settings.domain})"

    from .db import Base

    async with async_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield
    await async_engine.dispose()


async def get_async_session() -> AsyncGenerator[AsyncSession, None]:
    async with app.state.async_session() as session:
        yield session


app = FastAPI(
    version=__version__,
    title="Senyai Auth API",
    contact={
        "name": "Arseniy Terekhin",
        "url": "https://github.com/senyai/senyai_auth",
        "email": "senyai@gmail.com",
    },
    lifespan=lifespan,
    docs_url=None,
    openapi_tags=[
        {"name": "auth", "description": "First, every user must authorize"},
        {"name": "ui", "description": "Requests that only make sense in web"},
        {"name": "ldap", "description": "For GIT and STORAGE services"},
    ],
)
app.mount(
    "/static",
    StaticFiles(directory=__file__[: -len("app.py")] + "static"),
    name="static",
)


@app.get("/docs", include_in_schema=False)
async def custom_swagger_ui_html(req: Request) -> HTMLResponse:
    root_path = req.scope.get("root_path", "").rstrip("/")
    openapi_url = root_path + app.openapi_url
    oauth2_redirect_url = app.swagger_ui_oauth2_redirect_url
    if oauth2_redirect_url:
        oauth2_redirect_url = root_path + oauth2_redirect_url
    return get_swagger_ui_html(
        openapi_url=openapi_url,
        title=f"{app.title} - Swagger UI",
        oauth2_redirect_url=oauth2_redirect_url,
        init_oauth=app.swagger_ui_init_oauth,
        swagger_ui_parameters=app.swagger_ui_parameters,
        swagger_js_url="/static/swagger-ui-bundle.js",
        swagger_css_url="/static/swagger-ui.css",
        swagger_favicon_url="/static/favicon.png",
    )


from . import api as api
