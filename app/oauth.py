import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, parse_qsl, urlencode, urlsplit, urlunsplit

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.concurrency import run_in_threadpool

from app import auth, db

OAUTH_CLIENT_NAME = "chatgpt"
STABLE_REDIRECT_URI = "https://chatgpt.com/connector_platform_oauth_redirect"
ALLOWED_GRANT_TYPES = ("authorization_code", "refresh_token")
MAX_REDIRECT_URIS = 5
MAX_OAUTH_CLIENTS = 20
LOGIN_MAX_FAILURES = 5
LOGIN_LOCK_SECONDS = 900
_REDIRECT_RE = re.compile(r"https://chatgpt\.com/connector/oauth/[A-Za-z0-9_-]{1,128}")
_CHALLENGE_RE = re.compile(r"[A-Za-z0-9_-]{43,128}")
_VERIFIER_RE = re.compile(r"[A-Za-z0-9._~-]{43,128}")

router = APIRouter()


class _OAuthFlowError(Exception):
    def __init__(self, error: str, description: str, status: int = 400):
        super().__init__(description)
        self.error = error
        self.description = description
        self.status = status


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


def _utc_after(seconds: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).strftime(
        "%Y-%m-%dT%H:%M:%S.%fZ"
    )


def _is_allowed_resource(base: str, resource) -> bool:
    return isinstance(resource, str) and resource in (base, base + "/mcp")


def _cleanup_expired(conn) -> None:
    now = auth._now_utc()
    conn.execute(
        "DELETE FROM oauth_codes WHERE expires_at <= ? OR used_at IS NOT NULL", (now,)
    )
    conn.execute("DELETE FROM oauth_tokens WHERE expires_at <= ?", (now,))


def _client_row(conn, client_id: str):
    return conn.execute(
        "SELECT client_id, client_name, name, redirect_uris FROM oauth_clients "
        "WHERE client_id = ? AND client_name = ?",
        (client_id, OAUTH_CLIENT_NAME),
    ).fetchone()


async def _read_form(request: Request) -> dict[str, str]:
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/x-www-form-urlencoded":
        raise _OAuthFlowError(
            "invalid_request", "body must be application/x-www-form-urlencoded"
        )
    try:
        body = await request.body()
    except Exception as e:
        raise _OAuthFlowError("invalid_request", "cannot read body") from e
    if not body:
        raise _OAuthFlowError("invalid_request", "request body is required")
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as e:
        raise _OAuthFlowError("invalid_request", "body must be UTF-8") from e
    parsed = parse_qs(text, keep_blank_values=True)
    if not parsed:
        raise _OAuthFlowError("invalid_request", "body is empty")
    return {key: values[0] for key, values in parsed.items()}


def _validate_authorize(request: Request, params: dict, conn):
    if params.get("response_type") != "code":
        raise _OAuthFlowError("invalid_request", "response_type must be code")
    client_id = params.get("client_id")
    if not isinstance(client_id, str) or not client_id:
        raise _OAuthFlowError("invalid_request", "client_id is required")
    client_row = _client_row(conn, client_id)
    redirect_uri = params.get("redirect_uri")
    try:
        registered_redirects = (
            json.loads(client_row["redirect_uris"]) if client_row is not None else []
        )
    except (TypeError, ValueError):
        registered_redirects = []
    if (
        client_row is None
        or not isinstance(redirect_uri, str)
        or not isinstance(registered_redirects, list)
        or redirect_uri not in registered_redirects
    ):
        raise _OAuthFlowError("invalid_request", "invalid client or redirect_uri")
    challenge = params.get("code_challenge")
    if not isinstance(challenge, str) or _CHALLENGE_RE.fullmatch(challenge) is None:
        raise _OAuthFlowError("invalid_request", "code_challenge is invalid")
    if params.get("code_challenge_method") != "S256":
        raise _OAuthFlowError("invalid_request", "code_challenge_method must be S256")
    scope_raw = params.get("scope", "")
    if scope_raw is None:
        scope_raw = ""
    if not isinstance(scope_raw, str):
        raise _OAuthFlowError("invalid_request", "scope must be a string")
    if any(scope not in auth.PERMISSIONS for scope in scope_raw.split()):
        raise _OAuthFlowError("invalid_scope", "unknown scope")
    resource = params.get("resource")
    if resource is not None and not _is_allowed_resource(request.app.state.public_url, resource):
        raise _OAuthFlowError("invalid_request", "resource is not allowed")

    clean = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    for key in ("state", "scope", "resource"):
        if key in params:
            clean[key] = params[key]
    return client_row, clean


def _render_login(params: dict, error: str | None = None, status: int = 200) -> HTMLResponse:
    hidden = "\n".join(
        '<input type="hidden" name="{name}" value="{value}">'.format(
            name=html.escape(str(key), quote=True),
            value=html.escape(str(value), quote=True),
        )
        for key, value in params.items()
    )
    error_html = f'<p role="alert">{html.escape(error)}</p>' if error else ""
    page = f"""<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Вход в память</title>
</head>
<body>
<main>
<h1>Вход в память</h1>
<p>Введите пароль владельца, чтобы разрешить доступ ChatGPT.</p>
{error_html}
<form method="post" action="/oauth/authorize">
{hidden}
<label>Пароль <input type="password" name="password" autocomplete="current-password" required autofocus></label>
<button type="submit">Войти</button>
</form>
</main>
</body>
</html>"""
    return HTMLResponse(
        page,
        status_code=status,
        headers={
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY",
        },
    )


def _random_token(prefix: str) -> str:
    return prefix + secrets.token_urlsafe(32)


def _pkce_ok(verifier, challenge: str) -> bool:
    if not isinstance(verifier, str) or _VERIFIER_RE.fullmatch(verifier) is None:
        return False
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return hmac.compare_digest(auth._b64url_encode(digest), challenge)


def _issue_tokens(conn, oauth_client_id: str, client_name: str, fingerprint: str) -> dict:
    _cleanup_expired(conn)
    row = conn.execute("SELECT scopes FROM clients WHERE name = ?", (client_name,)).fetchone()
    if row is None:
        raise _OAuthFlowError("invalid_grant", "client is not available")
    try:
        scopes = json.loads(row["scopes"])
    except (TypeError, ValueError):
        scopes = {}
    if not isinstance(scopes, dict):
        scopes = {}
    access_token = _random_token("mem_oa_")
    refresh_token = _random_token("mem_or_")
    now = auth._now_utc()
    try:
        conn.execute(
            "INSERT INTO oauth_tokens(token_hash, oauth_client_id, client_name, kind, "
            "password_fingerprint, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                auth.hash_token(access_token),
                oauth_client_id,
                client_name,
                "access",
                fingerprint,
                _utc_after(3600),
                now,
            ),
        )
        conn.execute(
            "INSERT INTO oauth_tokens(token_hash, oauth_client_id, client_name, kind, "
            "password_fingerprint, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                auth.hash_token(refresh_token),
                oauth_client_id,
                client_name,
                "refresh",
                fingerprint,
                _utc_after(30 * 86400),
                now,
            ),
        )
    except sqlite3.IntegrityError as e:
        raise _OAuthFlowError("invalid_grant", "client is not available") from e
    return {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": 3600,
        "refresh_token": refresh_token,
        "scope": " ".join(sorted(scopes)),
    }


def _exchange_code(request: Request, conn, form: dict, fingerprint: str) -> dict:
    code = form.get("code")
    client_id = form.get("client_id")
    redirect_uri = form.get("redirect_uri")
    verifier = form.get("code_verifier")
    if not all(isinstance(value, str) and value for value in (code, client_id, redirect_uri, verifier)):
        raise _OAuthFlowError("invalid_request", "missing required parameter")
    base = request.app.state.public_url
    resource = form.get("resource") or None
    if resource is not None and not _is_allowed_resource(base, resource):
        raise _OAuthFlowError("invalid_grant", "invalid authorization code")
    row = conn.execute(
        "SELECT * FROM oauth_codes WHERE code_hash = ?", (auth.hash_token(code),)
    ).fetchone()
    now = auth._now_utc()
    if (
        row is None
        or row["used_at"] is not None
        or row["expires_at"] <= now
        or row["password_fingerprint"] != fingerprint
        or row["oauth_client_id"] != client_id
        or row["redirect_uri"] != redirect_uri
        or row["client_name"] != OAUTH_CLIENT_NAME
        or (resource is not None and resource != (row["resource"] or base))
        or not _pkce_ok(verifier, row["code_challenge"])
    ):
        raise _OAuthFlowError("invalid_grant", "invalid authorization code")
    updated = conn.execute(
        "UPDATE oauth_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL",
        (now, row["code_hash"]),
    )
    if updated.rowcount != 1:
        raise _OAuthFlowError("invalid_grant", "invalid authorization code")
    return _issue_tokens(conn, row["oauth_client_id"], row["client_name"], fingerprint)


def _refresh_tokens(conn, form: dict, fingerprint: str) -> dict:
    refresh_token = form.get("refresh_token")
    client_id = form.get("client_id")
    if not isinstance(refresh_token, str) or not refresh_token or not isinstance(client_id, str) or not client_id:
        raise _OAuthFlowError("invalid_request", "missing required parameter")
    row = conn.execute(
        "SELECT * FROM oauth_tokens WHERE token_hash = ?", (auth.hash_token(refresh_token),)
    ).fetchone()
    now = auth._now_utc()
    if (
        row is None
        or row["kind"] != "refresh"
        or row["expires_at"] <= now
        or row["password_fingerprint"] != fingerprint
        or row["oauth_client_id"] != client_id
        or row["client_name"] != OAUTH_CLIENT_NAME
    ):
        raise _OAuthFlowError("invalid_grant", "invalid refresh token")
    deleted = conn.execute(
        "DELETE FROM oauth_tokens WHERE token_hash = ? AND kind = 'refresh'",
        (row["token_hash"],),
    )
    if deleted.rowcount != 1:
        raise _OAuthFlowError("invalid_grant", "invalid refresh token")
    return _issue_tokens(conn, row["oauth_client_id"], row["client_name"], fingerprint)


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


@router.get("/oauth/authorize")
def authorize_form(request: Request):
    if not _configured(request):
        return _oauth_error(503, "temporarily_unavailable", "oauth is not configured")
    params = dict(request.query_params)
    try:
        with db.open_db(request.app.state.db_path) as conn:
            _, clean = _validate_authorize(request, params, conn)
    except _OAuthFlowError as e:
        return _oauth_error(e.status, e.error, e.description)
    return _render_login(clean)


@router.post("/oauth/authorize")
async def authorize_submit(request: Request):
    if not _configured(request):
        return _oauth_error(503, "temporarily_unavailable", "oauth is not configured")
    try:
        form = await _read_form(request)
        with db.open_db(request.app.state.db_path) as conn:
            client_row, clean = _validate_authorize(request, form, conn)
    except _OAuthFlowError as e:
        return _oauth_error(e.status, e.error, e.description)

    locked_until = getattr(request.app.state, "oauth_login_locked_until", 0.0)
    if time.monotonic() < locked_until:
        response = _oauth_error(429, "slow_down", "too many failed login attempts")
        response.headers["Retry-After"] = str(max(1, int(locked_until - time.monotonic())))
        return response

    env_hash = os.environ.get("MEMORY_OAUTH_PASSWORD_HASH") or ""
    ok = await run_in_threadpool(auth.verify_password, form.get("password", ""), env_hash)
    if not ok:
        failures = getattr(request.app.state, "oauth_login_failures", 0) + 1
        if failures >= LOGIN_MAX_FAILURES:
            request.app.state.oauth_login_locked_until = time.monotonic() + LOGIN_LOCK_SECONDS
            request.app.state.oauth_login_failures = 0
        else:
            request.app.state.oauth_login_failures = failures
        return _render_login(clean, error="Неверный пароль", status=401)
    request.app.state.oauth_login_failures = 0
    fingerprint = auth.password_fingerprint()
    if fingerprint is None:
        return _oauth_error(503, "temporarily_unavailable", "oauth is not configured")
    code = _random_token("mem_oc_")
    try:
        with db.open_db(request.app.state.db_path) as conn:
            conn.execute(
                "INSERT INTO oauth_codes(code_hash, oauth_client_id, client_name, redirect_uri, "
                "code_challenge, resource, password_fingerprint, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    auth.hash_token(code),
                    client_row["client_id"],
                    client_row["client_name"],
                    clean["redirect_uri"],
                    clean["code_challenge"],
                    clean.get("resource"),
                    fingerprint,
                    _utc_after(300),
                ),
            )
    except sqlite3.IntegrityError:
        return _oauth_error(503, "temporarily_unavailable", "oauth is not configured")

    parts = urlsplit(clean["redirect_uri"])
    query = parse_qsl(parts.query, keep_blank_values=True)
    query.append(("code", code))
    if "state" in clean:
        query.append(("state", clean["state"]))
    location = urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment)
    )
    return RedirectResponse(location, status_code=302, headers={"Cache-Control": "no-store"})


@router.post("/oauth/token")
async def token(request: Request):
    try:
        form = await _read_form(request)
    except _OAuthFlowError as e:
        return _oauth_error(e.status, e.error, e.description)
    grant_type = form.get("grant_type")
    if not grant_type:
        return _oauth_error(400, "invalid_request", "grant_type is required")
    if grant_type not in ALLOWED_GRANT_TYPES:
        return _oauth_error(400, "unsupported_grant_type", "grant_type is not supported")
    if not _configured(request):
        return _oauth_error(503, "temporarily_unavailable", "oauth is not configured")
    fingerprint = auth.password_fingerprint()
    if fingerprint is None:
        return _oauth_error(503, "temporarily_unavailable", "oauth is not configured")
    try:
        with db.open_db(request.app.state.db_path) as conn:
            if grant_type == "authorization_code":
                result = _exchange_code(request, conn, form, fingerprint)
            else:
                result = _refresh_tokens(conn, form, fingerprint)
    except _OAuthFlowError as e:
        return _oauth_error(e.status, e.error, e.description)
    except sqlite3.IntegrityError:
        return _oauth_error(400, "invalid_grant", "client is not available")
    return JSONResponse(content=result, headers={"Cache-Control": "no-store"})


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
        or len(redirect_uris) > MAX_REDIRECT_URIS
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
            _cleanup_expired(conn)
            while (
                conn.execute("SELECT COUNT(*) FROM oauth_clients").fetchone()[0]
                >= MAX_OAUTH_CLIENTS
            ):
                conn.execute(
                    "DELETE FROM oauth_clients WHERE client_id = ("
                    "SELECT client_id FROM oauth_clients ORDER BY created_at, rowid LIMIT 1)"
                )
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
