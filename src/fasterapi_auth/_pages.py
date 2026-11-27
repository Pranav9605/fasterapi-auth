"""Optional HTML endpoints for the existing authentication core."""

from html import escape
from urllib.parse import parse_qsl

from fastapi import APIRouter, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, RedirectResponse

from .auth import Auth, _read_credential_body, _validate_credentials

_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'"
    ),
    "Referrer-Policy": "same-origin",
    "X-Content-Type-Options": "nosniff",
}

_STYLE = """
:root { color-scheme: light; font: 100%/1.5 system-ui, sans-serif; color: #182230; }
body { margin: 0; padding: clamp(1rem, 6vw, 4rem) 1rem; background: #f3f5f8; }
main { max-width: 24rem; margin: auto; padding: clamp(1rem, 5vw, 2rem);
       background: white; border: 1px solid #d3dbe5; border-radius: .75rem; }
h1 { margin: 0 0 1rem; font-size: 1.6rem; }
form { display: grid; gap: .6rem; }
label { font-weight: 600; }
input, button { box-sizing: border-box; width: 100%; min-height: 2.75rem;
                padding: .5rem .7rem; border-radius: .4rem; font: inherit; }
input { border: 1px solid #748196; }
button { margin-top: .5rem; border: 0; background: #1947a3; color: white;
         font-weight: 600; cursor: pointer; }
a { color: #1947a3; }
:focus-visible { outline: 3px solid #1947a3; outline-offset: 2px; }
small { display: block; color: #475568; }
[role=alert] { color: #981b27; }
"""

_FORM_ERRORS = {
    413: "The submitted form is too large.",
    415: "Submit the form from this page.",
    503: "Sign-in and registration are busy. Try again in a moment.",
}


def _page(title: str, content: str, *, error: HTTPException | None = None) -> HTMLResponse:
    message = ""
    headers = _HEADERS
    if error:
        detail = _FORM_ERRORS.get(error.status_code, str(error.detail))
        message = f'<p role="alert">{escape(detail)}</p>'
        headers = {**_HEADERS, **(error.headers or {})}
    return HTMLResponse(
        f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{escape(title)}</title>
  <style>{_STYLE}</style>
</head>
<body><main>
  <h1>{escape(title)}</h1>
  {message}
  {content}
</main></body>
</html>""",
        status_code=error.status_code if error else 200,
        headers=headers,
    )


def _sign_in(*, registered: bool = False, error: HTTPException | None = None) -> HTMLResponse:
    notice = '<p role="status">Account created. Sign in below.</p>' if registered else ""
    return _page("Sign in", notice + """
<form method="post" action="login">
  <label for="username">Username</label>
  <input id="username" name="username" autocomplete="username" required maxlength="32">
  <label for="password">Password</label>
  <input id="password" name="password" type="password" autocomplete="current-password"
         required>
  <button type="submit">Sign in</button>
</form>
<p><a href="register">Create an account</a></p>
""", error=error)


def _register(*, error: HTTPException | None = None) -> HTMLResponse:
    return _page("Create an account", """
<form method="post" action="register">
  <label for="username">Username</label>
  <input id="username" name="username" autocomplete="username" required maxlength="32"
         pattern="[a-z0-9_]{3,32}" aria-describedby="username-help">
  <small id="username-help">3 to 32 lowercase letters, digits, or underscores.</small>
  <label for="password">Password</label>
  <input id="password" name="password" type="password" autocomplete="new-password"
         required minlength="15" aria-describedby="password-help">
  <small id="password-help">Use 15 to 256 characters.</small>
  <button type="submit">Create account</button>
</form>
<p><a href="login">Back to sign in</a></p>
""", error=error)


async def _form_credentials(request: Request) -> tuple[str, bytes]:
    payload = await _read_credential_body(request, "application/x-www-form-urlencoded")
    try:
        fields = parse_qsl(
            payload.decode("ascii"), keep_blank_values=True, strict_parsing=True,
            errors="strict", max_num_fields=2,
        )
    except ValueError:
        raise HTTPException(422, "Provide one username and one password.") from None
    try:
        return _validate_credentials(dict(fields))
    except ValueError as error:
        raise HTTPException(422, str(error)) from None


def pages_router(auth: Auth) -> APIRouter:
    router = APIRouter(include_in_schema=False)

    @router.get("/login")
    def login_page(request: Request) -> HTMLResponse:
        user = auth._session_user(request)
        if user:
            return _page("Signed in", f"""
<p>Signed in as <strong>{escape(user.username)}</strong>.</p>
<form method="post" action="logout"><button type="submit">Sign out</button></form>
""")
        return _sign_in(registered=request.query_params.get("registered") == "1")

    @router.post("/login", response_model=None)
    async def login(request: Request) -> RedirectResponse | HTMLResponse:
        response = RedirectResponse("login", status_code=303, headers=_HEADERS)
        try:
            credentials = await _form_credentials(request)
            await run_in_threadpool(auth._start_session, request, response, *credentials)
        except HTTPException as error:
            return _sign_in(error=error)
        return response

    @router.get("/register")
    def registration_page() -> HTMLResponse:
        return _register()

    @router.post("/register", response_model=None)
    async def register(request: Request) -> RedirectResponse | HTMLResponse:
        try:
            credentials = await _form_credentials(request)
            await run_in_threadpool(auth._create_user, *credentials)
        except HTTPException as error:
            return _register(error=error)
        return RedirectResponse("login?registered=1", status_code=303, headers=_HEADERS)

    @router.post("/logout")
    def logout(request: Request) -> RedirectResponse:
        response = RedirectResponse("login", status_code=303, headers=_HEADERS)
        auth._end_session(request, response)
        return response

    return router
