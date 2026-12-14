"""FastAPI entrypoint for BlastRadius-IaC."""

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from app import __version__
from app.api import router as api_router
from app.config import get_settings
from app.mcp_http import router as mcp_router

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES = Jinja2Templates(directory=str(BASE_DIR / "templates"))


class HealthResponse(BaseModel):
    """Structured health-check payload."""

    status: str
    service: str
    version: str
    environment: str


def create_app() -> FastAPI:
    """Create and configure the BlastRadius-IaC FastAPI application."""
    settings = get_settings()
    application = FastAPI(
        title=settings.app_name,
        version=__version__,
        description=(
            "Local-first visual blast-radius, IAM/Kubernetes attack-path, "
            "and FinOps simulator."
        ),
    )
    application.mount(
        "/static",
        StaticFiles(directory=str(BASE_DIR / "static")),
        name="static",
    )
    application.include_router(api_router)
    application.include_router(mcp_router)

    @application.get("/health", response_model=HealthResponse, tags=["system"])
    def health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            service=settings.app_name,
            version=__version__,
            environment=settings.env,
        )

    @application.get("/", response_class=HTMLResponse, tags=["ui"])
    def cockpit(request: Request) -> HTMLResponse:
        return TEMPLATES.TemplateResponse(
            request=request,
            name="index.html",
            context={"app_name": settings.app_name, "version": __version__},
        )

    return application


app = create_app()
