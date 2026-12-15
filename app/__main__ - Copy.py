"""python -m app  ->  start SafeLink on 127.0.0.1 (loopback only by default).

Binding to anything other than loopback needs BOTH:
    SAFELINK_ALLOW_PUBLIC_BIND=1   and   SAFELINK_API_KEY=<16+ chars>
"""
from __future__ import annotations

import argparse
import os
import sys

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8000
LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


def check_bind(host: str, env: dict[str, str] | None = None) -> str | None:
    """Return an error message if binding to ``host`` is not allowed, else None."""
    env = os.environ if env is None else env
    if host in LOOPBACK_HOSTS:
        return None
    if env.get("SAFELINK_ALLOW_PUBLIC_BIND", "").strip() != "1":
        return (f"Refusing to bind to non-loopback host '{host}'. "
                "Set SAFELINK_ALLOW_PUBLIC_BIND=1 (and SAFELINK_API_KEY) if you really mean it.")
    if len(env.get("SAFELINK_API_KEY", "").strip()) < 16:
        return "Refusing a public bind without SAFELINK_API_KEY (16+ characters)."
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app", description="Run the SafeLink API locally.")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--reload", action="store_true", help="auto-reload on code changes (dev only)")
    args = parser.parse_args(argv)

    problem = check_bind(args.host)
    if problem:
        print(problem, file=sys.stderr)
        return 2

    import uvicorn

    uvicorn.run("app.main:app", host=args.host, port=args.port, reload=args.reload,
                server_header=False, access_log=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
