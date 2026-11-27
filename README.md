# fasterapi-auth

Cookie-based authentication for small FastAPI apps. It handles registration, password verification, and session storage so you can start with protected routes.

- JSON endpoints for registration, login, and logout
- Argon2id password hashing and SQLite-backed sessions
- Route dependencies for signed-in users and administrators
- Optional HTML sign-in and registration pages

## Install

Requires Python 3.10 or later. Once the alpha is on PyPI, install it with Uvicorn in a virtual environment:

```sh
python -m pip install 'fasterapi-auth==0.1.0a1' uvicorn
```

For a local checkout, use `python -m pip install . uvicorn`.

## Quickstart

Save this as `app.py`:

```python
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from fastapi.concurrency import run_in_threadpool
from fasterapi_auth import Auth, User

auth = Auth("auth.sqlite3", "http://127.0.0.1:8000",
            allow_insecure_localhost=True, enable_ui=True)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await run_in_threadpool(auth.init_db)
    yield


app = FastAPI(lifespan=lifespan)
app.include_router(auth.router, prefix="/auth")


@app.get("/me")
def me(user: User = Depends(auth.current_user)):
    return user
```

Run `python -m uvicorn app:app`. Open [the registration page](http://127.0.0.1:8000/auth/ui/register), create an account, and sign in. Visit [`/me`](http://127.0.0.1:8000/me) to check your session. Sign out from [the sign-in page](http://127.0.0.1:8000/auth/ui/login).

In an existing app, put the initialization call in its current lifespan. Omit `enable_ui=True` for JSON-only use. The mounted router exposes `POST /register`, `POST /login`, and `POST /logout`. Registration and login take JSON with `username` and `password`. Login sets the session cookie. Use `Depends(auth.require_admin)` for admin-only routes.

## Deployment

- Use your app’s public HTTPS origin and a persistent SQLite file in a private directory. The loopback HTTP option is for local development. Run one auth configuration per hostname.
- Require a matching `Origin`, or a same-origin `Referer` when `Origin` is absent, on auth writes. Configure upstream rate limits and request size and time limits. Protect application writes outside the auth dependencies and restrict accepted hostnames at the app or proxy.
- Sessions expire after 24 hours. Logout revokes the presented session. A role or password-hash change revokes the account’s existing sessions. An automatic hash upgrade during login revokes older sessions and preserves the new one.
- Registration is public and reveals taken usernames. To provision an administrator, register an account you control before opening registration, then set its role to `admin` in the `tiny_auth_users` table and sign in again. Account recovery and email verification are outside this alpha.

Report suspected vulnerabilities privately to the maintainer. Keep exploit details and affected data out of public issues.

## Contributing

Bug reports and small patches are welcome. Useful areas to explore include clearer startup errors and more coverage for SQLite write contention. For broader changes, open an issue first.

## License

[MIT](LICENSE)
