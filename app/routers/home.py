from fastapi import APIRouter, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from app.templates import render_template
from config import dashboard_settings, template_settings
from dashboard import brand_logo_installed

router = APIRouter()


@router.get("/", response_class=HTMLResponse)
async def base():
    return render_template(template_settings.home_page_template)


@router.get("/health", response_model=dict, status_code=status.HTTP_200_OK)
async def health():
    return {"status": "ok"}


class BrandResponse(BaseModel):
    """What the dashboard calls itself. logo is the URL of the logo the operator installed for this
    panel, or null when it runs on the one it ships with."""

    name: str
    logo: str | None = None


@router.get("/api/brand", response_model=BrandResponse)
async def brand():
    return BrandResponse(
        name=dashboard_settings.name.strip() or "PasarGuard",
        logo="/statics/favicon/logo.png" if brand_logo_installed() else None,
    )
