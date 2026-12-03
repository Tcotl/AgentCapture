from fastapi import APIRouter, HTTPException
from fastapi.responses import RedirectResponse

from app.core.config import get_settings
from app.services.system_settings import get_admin_access_path

router = APIRouter(tags=["demo"])


def _landing():
    """Redirect to the console login only when the deployment explicitly asks
    for a public landing (``DEMO_LANDING=1``). The root stays silent otherwise
    — a redirect would hand the console security path to anyone who asks for
    it, including scanners and a bare ``curl /``."""
    settings = get_settings()
    if not settings.demo_landing:
        raise HTTPException(status_code=404)
    return RedirectResponse(url=f"/{get_admin_access_path()}/admin/login", status_code=302)


@router.get("/")
def home():
    return _landing()


@router.get("/help")
def help_page():
    return _landing()
