import re
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager, suppress
from dataclasses import dataclass
from hashlib import sha256
from ipaddress import IPv6Address
from json import loads
from os import O_CREAT, O_EXCL, O_WRONLY, PathLike, close
from os import open as open_file
from pathlib import Path
from secrets import token_urlsafe
from threading import BoundedSemaphore
from time import time
from typing import Annotated, Literal
from urllib.parse import urlsplit

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from starlette.requests import ClientDisconnect

_SESSION_SECONDS = 24 * 60 * 60
_MAX_CREDENTIAL_BYTES = 4096
_USERNAME = re.compile(r"[a-z0-9_]{3,32}")
_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
_PASSWORD_WORK = BoundedSemaphore(2)
_CREDENTIAL_REQUEST = {
    "requestBody": {
        "required": True,
        "content": {"application/json": {"schema": {
            "type": "object",
            "required": ["username", "password"],
            "additionalProperties": False,
            "properties": {
                "username": {"type": "string"},
                "password": {"type": "string", "format": "password"},
            },
        }}},
    },
}


@dataclass(frozen=True)
class User:
    id: int
    username: str
    role: Literal["user", "admin"]


def _origin_of(url: str) -> str:
    parts = urlsplit(url)
    host = parts.hostname
    if parts.scheme not in {"http", "https"} or not host:
        raise ValueError("Expected an HTTP or HTTPS origin")
    if parts.username is not None or not host.isascii():
        raise ValueError("Expected an ASCII host without user information")
    port = parts.port
    default_port = 443 if parts.scheme == "https" else 80
    authority = f"[{IPv6Address(host).compressed}]" if ":" in host else host
    if port is not None and port != default_port:
        authority = f"{authority}:{port}"
    return f"{parts.scheme}://{authority}"


def _session_digest(request: Request, cookie_name: str) -> str | None:
    token = request.cookies.get(cookie_name, "")
    if _TOKEN.fullmatch(token):
        return sha256(token.encode("ascii")).hexdigest()
    return None


@contextmanager
def _password_slot() -> Iterator[None]:
    if not _PASSWORD_WORK.acquire(blocking=False):
        raise HTTPException(503, "Authentication temporarily busy", headers={"Retry-After": "1"})
    try:
        yield
    finally:
        _PASSWORD_WORK.release()


async def _read_credential_body(request: Request, media_type: str) -> bytearray:
    if request.headers.get("content-type", "").partition(";")[0].strip().lower() != media_type:
        raise HTTPException(415, f"Expected {media_type}")
    payload = bytearray()
    try:
        async for chunk in request.stream():
            if len(payload) + len(chunk) > _MAX_CREDENTIAL_BYTES:
                raise HTTPException(413, "Credential request too large")
            payload.extend(chunk)
    except ClientDisconnect:
        raise HTTPException(400, "Incomplete credential request") from None
    return payload


def _validate_credentials(body: object) -> tuple[str, bytes]:
    if not isinstance(body, dict) or body.keys() != {"username", "password"}:
        raise ValueError("Provide one username and one password.")
    username, password = body["username"], body["password"]
    if not isinstance(username, str) or not _USERNAME.fullmatch(username):
        raise ValueError("Use 3 to 32 lowercase letters, digits, or underscores for the username.")
    if not isinstance(password, str) or not 1 <= len(password) <= 256:
        raise ValueError("Enter a password of 1 to 256 characters.")
    try:
        return username, password.encode("utf-8")
    except UnicodeError:
        raise ValueError("The password contains an invalid character.") from None


async def _credentials(request: Request) -> tuple[str, bytes]:
    payload = await _read_credential_body(request, "application/json")
    try:
        return _validate_credentials(loads(payload))
    except (ValueError, RecursionError):
        raise HTTPException(422, "Provide a valid username and password") from None


class Auth:
    """Mount a router and protect routes with the bound auth dependencies."""

    def __init__(
        self, db_path: str | PathLike[str], origin: str, *,
        allow_insecure_localhost: bool = False,
        enable_ui: bool = False,
    ) -> None:
        if str(db_path) in {"", ":memory:"}:
            raise ValueError("A persistent SQLite file path is required")
        self._db_path = Path(db_path).absolute()

        self._origin = _origin_of(origin)
        parts = urlsplit(origin)
        if origin.rstrip("/") != parts.scheme + "://" + parts.netloc:
            raise ValueError("Use a public origin without a path, query, or fragment")
        self._secure = parts.scheme == "https"
        if not self._secure and not (
            allow_insecure_localhost
            and urlsplit(self._origin).hostname in {"localhost", "127.0.0.1", "::1"}
        ):
            raise ValueError("HTTPS is required outside explicit loopback development")
        self._cookie_name = "__Host-tiny_auth" if self._secure else "tiny_auth"
        self._hasher = PasswordHasher()
        self._dummy_hash = self._hasher.hash(token_urlsafe(32))

        self.router = APIRouter(dependencies=[Depends(self._check_origin)])
        self.router.add_api_route(
            "/register", self._register, methods=["POST"], status_code=201,
            openapi_extra=_CREDENTIAL_REQUEST,
        )
        self.router.add_api_route(
            "/login", self._login, methods=["POST"], openapi_extra=_CREDENTIAL_REQUEST,
        )
        self.router.add_api_route("/logout", self._logout, methods=["POST"], status_code=204)
        if enable_ui:
            from ._pages import pages_router

            self.router.include_router(pages_router(self), prefix="/ui")

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(self._db_path.as_uri() + "?mode=rw", uri=True)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            with db:
                yield db

    def init_db(self) -> None:
        """Create the two library-owned tables if they are missing."""
        with suppress(FileExistsError):
            close(open_file(self._db_path, O_CREAT | O_EXCL | O_WRONLY, 0o600))
        with self._connect() as db:
            db.executescript("""
                BEGIN;
                CREATE TABLE IF NOT EXISTS tiny_auth_users (
                    id INTEGER PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE CHECK (
                        length(username) BETWEEN 3 AND 32
                        AND username NOT GLOB '*[^a-z0-9_]*'
                    ),
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin'))
                );
                CREATE TABLE IF NOT EXISTS tiny_auth_sessions (
                    token_digest TEXT PRIMARY KEY NOT NULL,
                    user_id INTEGER NOT NULL REFERENCES tiny_auth_users(id) ON DELETE CASCADE,
                    expires_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS tiny_auth_sessions_expiry
                    ON tiny_auth_sessions(expires_at);
                CREATE INDEX IF NOT EXISTS tiny_auth_sessions_user
                    ON tiny_auth_sessions(user_id);
                -- Other SQLite clients may delete users with foreign keys disabled.
                CREATE TRIGGER IF NOT EXISTS tiny_auth_clear_reused_user_sessions
                    AFTER INSERT ON tiny_auth_users
                BEGIN
                    DELETE FROM tiny_auth_sessions WHERE user_id = NEW.id;
                END;
                CREATE TRIGGER IF NOT EXISTS tiny_auth_revoke_changed_user_sessions
                    AFTER UPDATE OF role, password_hash ON tiny_auth_users
                    WHEN OLD.role IS NOT NEW.role OR OLD.password_hash IS NOT NEW.password_hash
                BEGIN
                    DELETE FROM tiny_auth_sessions WHERE user_id = OLD.id;
                END;
                COMMIT;
            """)

    def _check_origin(self, request: Request) -> None:
        if request.method in _SAFE_METHODS:
            return
        origins = request.headers.getlist("origin")
        if origins == [self._origin]:
            return
        if not origins:
            referers = request.headers.getlist("referer")
            if len(referers) == 1:
                try:
                    if _origin_of(referers[0]) == self._origin:
                        return
                except ValueError:
                    pass
        raise HTTPException(403, "Untrusted request origin")

    def _register(
        self, credentials: Annotated[tuple[str, bytes], Depends(_credentials)],
        response: Response,
    ) -> User:
        response.headers["Cache-Control"] = "no-store"
        return self._create_user(*credentials)

    def _create_user(self, username: str, password: bytes) -> User:
        if len(password.decode("utf-8")) < 15:
            raise HTTPException(422, "Use a password of at least 15 characters")
        with _password_slot():
            password_hash = self._hasher.hash(password)
        with self._connect() as db:
            cursor = db.execute(
                """INSERT INTO tiny_auth_users (username, password_hash)
                   VALUES (?, ?) ON CONFLICT(username) DO NOTHING""",
                (username, password_hash),
            )
            if cursor.rowcount == 0:
                raise HTTPException(409, "Username unavailable")
            user_id = cursor.lastrowid
            if user_id is None:
                raise RuntimeError("SQLite did not return the new user ID")
        return User(user_id, username, "user")

    def _login(
        self, request: Request, response: Response,
        credentials: Annotated[tuple[str, bytes], Depends(_credentials)],
    ) -> User:
        return self._start_session(request, response, *credentials)

    def _start_session(
        self, request: Request, response: Response, username: str, password: bytes,
    ) -> User:
        with self._connect() as db:
            user = db.execute(
                "SELECT id, password_hash FROM tiny_auth_users WHERE username = ?",
                (username,),
            ).fetchone()
        password_hash = user["password_hash"] if user else self._dummy_hash
        with _password_slot():
            try:
                self._hasher.verify(password_hash, password)
            except (VerificationError, InvalidHashError):
                raise HTTPException(401, "Invalid username or password") from None
            if user is None:
                raise HTTPException(401, "Invalid username or password")
            replacement_hash = (
                self._hasher.hash(password) if self._hasher.check_needs_rehash(password_hash) else None
            )
        token = token_urlsafe(32)
        previous_digest = _session_digest(request, self._cookie_name)
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            # Password verification ran outside the write transaction.
            user = db.execute(
                """SELECT id, username, role FROM tiny_auth_users
                   WHERE id = ? AND username = ? AND password_hash = ?""",
                (user["id"], username, password_hash),
            ).fetchone()
            if user is None:
                raise HTTPException(401, "Invalid username or password")
            if replacement_hash is not None:
                db.execute(
                    "UPDATE tiny_auth_users SET password_hash = ? WHERE id = ?",
                    (replacement_hash, user["id"]),
                )
            now = int(time())
            db.execute("DELETE FROM tiny_auth_sessions WHERE expires_at <= ?", (now,))
            if previous_digest is not None:
                db.execute("DELETE FROM tiny_auth_sessions WHERE token_digest = ?", (previous_digest,))
            db.execute(
                "INSERT INTO tiny_auth_sessions VALUES (?, ?, ?)",
                (sha256(token.encode("ascii")).hexdigest(), user["id"], now + _SESSION_SECONDS),
            )

        response.headers["Cache-Control"] = "no-store"
        response.set_cookie(
            self._cookie_name, token, max_age=_SESSION_SECONDS, path="/",
            secure=self._secure, httponly=True, samesite="lax",
        )
        return User(user["id"], user["username"], user["role"])

    def _logout(self, request: Request) -> Response:
        response = Response(status_code=204, headers={"Cache-Control": "no-store"})
        self._end_session(request, response)
        return response

    def _end_session(self, request: Request, response: Response) -> None:
        digest = _session_digest(request, self._cookie_name)
        if digest is not None:
            with self._connect() as db:
                db.execute("DELETE FROM tiny_auth_sessions WHERE token_digest = ?", (digest,))
        response.delete_cookie(
            self._cookie_name, path="/", secure=self._secure, httponly=True, samesite="lax"
        )

    def current_user(self, request: Request, response: Response) -> User:
        self._check_origin(request)
        user = self._session_user(request)
        if user:
            response.headers["Cache-Control"] = "no-store"
            return user
        raise HTTPException(401, "Authentication required", headers={"Cache-Control": "no-store"})

    def _session_user(self, request: Request) -> User | None:
        digest = _session_digest(request, self._cookie_name)
        if digest is not None:
            with self._connect() as db:
                user = db.execute(
                    """SELECT users.id, users.username, users.role
                       FROM tiny_auth_sessions AS sessions
                       JOIN tiny_auth_users AS users ON users.id = sessions.user_id
                       WHERE sessions.token_digest = ?
                         AND sessions.expires_at > CAST(strftime('%s', 'now') AS INTEGER)""",
                    (digest,),
                ).fetchone()
            if user:
                return User(user["id"], user["username"], user["role"])
        return None

    def require_admin(self, request: Request, response: Response) -> User:
        user = self.current_user(request, response)
        if user.role != "admin":
            raise HTTPException(403, "Admin access required", headers={"Cache-Control": "no-store"})
        return user
