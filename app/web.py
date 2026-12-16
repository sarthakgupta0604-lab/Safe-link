"""web.py - serves the SafeLink web app (app/web/*) from memory at GET /.

Files are read once at start-up. Only the names listed in ASSETS are ever served, so there is no directory
listing and no path-traversal surface. Responses get the strict UI Content-Security-Policy (see security.py).
"""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Response

WEB_DIR = Path(__file__).resolve().parent / "web"
ASSETS: dict[str, tuple[str, str]] = {          # URL path -> (file name, content type)
    "/": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/theme.js": ("theme.js", "text/javascript; charset=utf-8"),
    "/logo.svg": ("logo.svg", "image/svg+xml"),
}


def register_web(app: FastAPI) -> tuple[str, ...]:
    """Register the UI routes and return their paths (the security middleware gives them the UI CSP)."""
    paths: list[str] = []
    for url_path, (filename, media_type) in ASSETS.items():
        file = WEB_DIR / filename
        if not file.is_file():
            continue
        body = file.read_bytes()

        def make(body: bytes = body, media_type: str = media_type):
            async def serve() -> Response:
                return Response(content=body, media_type=media_type)
            return serve

        app.add_api_route(url_path, make(), methods=["GET"], include_in_schema=False)
        paths.append(url_path)
    return tuple(paths)
