from fastapi import APIRouter, HTTPException
from fastapi.responses import RedirectResponse

from app.core.config import get_settings
from app.services.system_settings import get_admin_access_path

router = APIRouter(tags=["demo"])


def _landing():
    """Redirect to the console login only where a public landing is meant to
    exist (local development, the hosted demo); otherwise the root is silent,
    like the bare /admin paths."""
    settings = get_settings()
    if not (settings.demo_landing or settings.app_env == "dev"):
        raise HTTPException(status_code=404)
    return RedirectResponse(url=f"/{get_admin_access_path()}/admin/login", status_code=302)


@router.get("/")
def home():
    return _landing()


@router.get("/help")
def help_page():
    return _landing()
