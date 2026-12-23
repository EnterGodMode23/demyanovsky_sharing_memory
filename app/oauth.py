import json
import os
import re
import secrets
import sqlite3
import time

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from app import auth, db

OAUTH_CLIENT_NAME = "chatgpt"
STABLE_REDIRECT_URI = "https://chatgpt.com/connector_platform_oauth_redirect"
ALLOWED_GRANT_TYPES = ("authorization_code", "refresh_token")
_REDIRECT_RE = re.compile(r"https://chatgpt\.com/connector/oauth/[A-Za-z0-9_-]{1,128}")

router = APIRouter()


def is_allowed_redirect_uri(uri) -> bool:
    return isinstance(uri, str) and (
        uri == STABLE_REDIRECT_URI or _REDIRECT_RE.fullmatch(uri) is not None
    )


def www_authenticate_header(public_url: str) -> str:
    return f'Bearer resource_metadata="{public_url}/.well-known/oauth-protected-resource"'


def _oauth_error(status: int, error: str, description: str) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content={"error": error, "error_description": description},
        headers={"Cache-Control": "no-store"},
    )


def _configured(request: Request) -> bool:
    if not os.environ.get("MEMORY_OAUTH_PASSWORD_HASH"):
        return False
    with db.open_db(request.app.state.db_path) as conn:
        row = conn.execute(
            "SELECT 1 FROM clients WHERE name = ?", (OAUTH_CLIENT_NAME,)
        ).fetchone()
    return row is not None


@router.get("/.well-known/oauth-protected-resource")
def protected_resource_metadata(request: Request):
    base = request.app.state.public_url
    return {
        "resource": base,
        "authorization_servers": [base],
        "scopes_supported": list(auth.PERMISSIONS),
    }


@router.get("/.well-known/oauth-authorization-server")
def authorization_server_metadata(request: Request):
    base = request.app.state.public_url
    return {
        "issuer": base,
        "authorization_endpoint": base + "/oauth/authorize",
        "token_endpoint": base + "/oauth/token",
        "registration_endpoint": base + "/oauth/register",
        "response_types_supported": ["code"],
        "grant_types_supported": list(ALLOWED_GRANT_TYPES),
        "token_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": list(auth.PERMISSIONS),
    }


@router.post("/oauth/register")
async def register_client(request: Request):
    if not _configured(request):
        return _oauth_error(503, "temporarily_unavailable", "oauth is not configured")
    try:
        data = await request.json()
    except Exception:
        return _oauth_error(400, "invalid_client_metadata", "body must be a JSON object")
    if not isinstance(data, dict):
        return _oauth_error(400, "invalid_client_metadata", "body must be a JSON object")

    redirect_uris = data.get("redirect_uris")
    if (
        not isinstance(redirect_uris, list)
        or not redirect_uris
        or not all(is_allowed_redirect_uri(uri) for uri in redirect_uris)
    ):
        return _oauth_error(400, "invalid_client_metadata", "redirect_uris are not allowed")
    if data.get("token_endpoint_auth_method", "none") != "none":
        return _oauth_error(
            400, "invalid_client_metadata", "token_endpoint_auth_method must be none"
        )
    grant_types = data.get("grant_types")
    if grant_types is not None and (
        not isinstance(grant_types, list)
        or not grant_types
        or not all(isinstance(item, str) and item in ALLOWED_GRANT_TYPES for item in grant_types)
        or "authorization_code" not in grant_types
    ):
        return _oauth_error(400, "invalid_client_metadata", "grant_types are not supported")
    if data.get("response_types") is not None and data["response_types"] != ["code"]:
        return _oauth_error(400, "invalid_client_metadata", "response_types must be ['code']")
    client_name = data.get("client_name", "ChatGPT")
    if not isinstance(client_name, str):
        return _oauth_error(400, "invalid_client_metadata", "client_name must be a string")
    client_name = client_name.strip()
    if not client_name or len(client_name) > 128:
        return _oauth_error(400, "invalid_client_metadata", "client_name is invalid")

    client_id = "oc_" + secrets.token_urlsafe(24)
    try:
        with db.open_db(request.app.state.db_path) as conn:
            conn.execute(
                "INSERT INTO oauth_clients(client_id, client_name, name, redirect_uris, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    client_id,
                    OAUTH_CLIENT_NAME,
                    client_name,
                    json.dumps(redirect_uris, ensure_ascii=False),
                    auth._now_utc(),
                ),
            )
    except sqlite3.IntegrityError:
        return _oauth_error(503, "temporarily_unavailable", "oauth is not configured")

    return JSONResponse(
        status_code=201,
        content={
            "client_id": client_id,
            "client_name": client_name,
            "redirect_uris": redirect_uris,
            "token_endpoint_auth_method": "none",
            "grant_types": list(ALLOWED_GRANT_TYPES),
            "response_types": ["code"],
            "client_id_issued_at": int(time.time()),
        },
        headers={"Cache-Control": "no-store"},
    )
