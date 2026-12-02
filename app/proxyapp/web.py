from __future__ import annotations

from datetime import datetime
from pathlib import Path

from fastapi.templating import Jinja2Templates

from .config import APP_AUTHOR, APP_DEVELOPER, APP_NAME, APP_VERSION, BILIBILI_NAME, BILIBILI_URL, GITHUB_REPO, GITEE_REPO

templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent / "templates"))


def _days(value) -> str:
    try:
        dt = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return "-"
    from datetime import timezone

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    delta = dt - datetime.now(timezone.utc)
    return f"{delta.days} 天"


def _ts(value) -> str:
    try:
        from datetime import datetime

        return datetime.fromtimestamp(float(value)).strftime("%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return "-"


def _dt(value) -> str:
    try:
        return datetime.fromisoformat(str(value)).strftime("%Y-%m-%d %H:%M")
    except (TypeError, ValueError):
        return "-"


templates.env.filters["days"] = _days
templates.env.filters["dt"] = _dt
templates.env.filters["ts"] = _ts
templates.env.globals["app_name"] = APP_NAME
templates.env.globals["app_version"] = APP_VERSION
templates.env.globals["app_author"] = APP_AUTHOR
templates.env.globals["app_developer"] = APP_DEVELOPER
templates.env.globals["github_repo"] = GITHUB_REPO
templates.env.globals["gitee_repo"] = GITEE_REPO
templates.env.globals["bilibili_name"] = BILIBILI_NAME
templates.env.globals["bilibili_url"] = BILIBILI_URL


def render(request, name: str, **context):
    status_code = context.pop("_status_code", 200)
    context.setdefault("user", getattr(request.state, "user", None))
    context.setdefault("csrf", getattr(request.state, "csrf", ""))
    context.setdefault("surface", getattr(request.state, "surface", "direct"))
    context.setdefault("app_name", APP_NAME)
    return templates.TemplateResponse(request, name, context, status_code=status_code)
