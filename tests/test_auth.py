import asyncio
import json
import os
import sqlite3
import stat
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from argon2 import PasswordHasher
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from fasterapi_auth import Auth, User
from fasterapi_auth.auth import _password_slot

ORIGIN = "https://example.test"
ORIGIN_HEADER = {"Origin": ORIGIN}
COOKIE = "__Host-tiny_auth"
CREDENTIALS = {"username": "alice", "password": "correct horse battery staple"}


class AuthTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        temp = stack.enter_context(TemporaryDirectory())
        self.path = Path(temp) / "auth.sqlite3"
        self.auth = Auth(self.path, ORIGIN)
        self.auth.init_db()
        self.auth.init_db()
        self.app = FastAPI()
        self.app.include_router(self.auth.router, prefix="/auth")

        @self.app.get("/me")
        @self.app.post("/me")
        def me(user: User = Depends(self.auth.current_user)):
            return user

        @self.app.get("/admin")
        def admin(user: User = Depends(self.auth.require_admin)):
            return user

        self.client = stack.enter_context(TestClient(self.app, base_url=ORIGIN))

    def post(self, route, credentials=CREDENTIALS):
        return self.client.post(f"/auth/{route}", json=credentials, headers=ORIGIN_HEADER)

    def test_complete_flow_and_role_changes(self):
        self.assertEqual(self.client.get("/me").status_code, 401)
        self.assertEqual(self.client.get("/admin").status_code, 401)
        registration = self.post("register")
        self.assertEqual(registration.status_code, 201)
        user = {"id": 1, "username": "alice", "role": "user"}
        self.assertEqual(registration.json(), user)
        self.assertNotIn(COOKIE, self.client.cookies)
        login = self.post("login")
        self.assertEqual(login.status_code, 200)
        self.assertEqual(login.json(), user)
        cookie = login.headers["set-cookie"].lower()
        for flag in ("secure", "httponly", "samesite=lax", "path=/", "max-age=86400"):
            self.assertIn(flag, cookie)
        self.assertNotIn("domain=", cookie)
        self.assertEqual(self.client.get("/me").json(), user)
        self.assertEqual(self.client.get("/admin").status_code, 403)

        token = self.client.cookies[COOKIE]
        with closing(sqlite3.connect(self.path)) as db, db:
            stored = db.execute("SELECT password_hash FROM tiny_auth_users").fetchone()[0]
            self.assertTrue(stored.startswith("$argon2id$"))
            self.assertTrue(PasswordHasher().verify(stored, CREDENTIALS["password"]))
            digest = db.execute("SELECT token_digest FROM tiny_auth_sessions").fetchone()[0]
            self.assertEqual(digest, sha256(token.encode()).hexdigest())
            db.execute("UPDATE tiny_auth_users SET role = role, password_hash = password_hash")
        self.assertEqual(self.client.get("/me").status_code, 200)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE tiny_auth_users SET role = 'admin' WHERE username = 'alice'")
        self.assertEqual(self.client.get("/me").status_code, 401)
        self.assertEqual(self.client.get("/admin").status_code, 401)
        self.assertEqual(self.post("login").status_code, 200)
        self.assertEqual(self.client.get("/admin").json()["role"], "admin")
        token = self.client.cookies[COOKIE]

        logout = self.client.post("/auth/logout", headers=ORIGIN_HEADER)
        self.assertEqual(logout.status_code, 204)
        self.assertEqual(logout.content, b"")
        self.assertIn("Max-Age=0", logout.headers["set-cookie"])
        self.assertNotIn(COOKIE, self.client.cookies)
        self.assertEqual(self.client.get("/me", headers={"Cookie": f"{COOKIE}={token}"}).status_code, 401)
        self.assertEqual(self.client.post("/auth/logout", headers=ORIGIN_HEADER).status_code, 204)

    def test_concurrent_registration_enforces_unique_username(self):
        def register(_):
            with TestClient(self.app, base_url=ORIGIN) as client:
                return client.post("/auth/register", json=CREDENTIALS, headers=ORIGIN_HEADER).status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(register, range(2))), [201, 409])

    def test_invalid_credentials_do_not_leak(self):
        self.post("register")
        wrong = self.post("login", {**CREDENTIALS, "password": "wrong"})
        unknown = self.post("login", {**CREDENTIALS, "username": "unknown"})
        self.assertEqual(wrong.status_code, 401)
        self.assertEqual(unknown.status_code, 401)
        self.assertEqual(wrong.json(), unknown.json())
        self.assertNotIn(COOKIE, self.client.cookies)

        for invalid in (
            {**CREDENTIALS, "role": "admin"},
            {**CREDENTIALS, "username": "Alice"},
            {**CREDENTIALS, "password": "x" * 257},
            {**CREDENTIALS, "password": "too short"},
            {**CREDENTIALS, "password": "\ud800"},
        ):
            with self.subTest(invalid=invalid.keys()):
                # Send ASCII JSON so an isolated surrogate reaches server validation.
                response = self.client.post(
                    "/auth/register", content=json.dumps(invalid),
                    headers={**ORIGIN_HEADER, "Content-Type": "application/json"},
                )
                self.assertEqual(response.status_code, 422)
                self.assertNotIn('"input"', response.text)
                self.assertNotIn(CREDENTIALS["password"], response.text)

    def test_credential_body_size_and_media_type_are_limited(self):
        operation = self.app.openapi()["paths"]["/auth/login"]["post"]
        schema = operation["requestBody"]["content"]["application/json"]["schema"]
        self.assertEqual(set(schema["required"]), {"username", "password"})
        headers = {**ORIGIN_HEADER, "Content-Type": "application/json"}
        too_large = self.client.post("/auth/register", content=" " * 4097, headers=headers)
        self.assertEqual(too_large.status_code, 413)
        wrong_type = self.client.post("/auth/login", content="{}", headers=ORIGIN_HEADER)
        self.assertEqual(wrong_type.status_code, 415)

    def test_client_disconnect_does_not_surface_as_a_server_error(self):
        messages = iter((
            {"type": "http.request", "body": b'{"username":"alice",', "more_body": True},
            {"type": "http.disconnect"},
        ))
        sent = []

        async def receive():
            return next(messages)

        async def send(message):
            sent.append(message)

        scope = {
            "type": "http", "http_version": "1.1", "scheme": "https",
            "method": "POST", "path": "/auth/register", "query_string": b"",
            "headers": [
                (b"origin", ORIGIN.encode()),
                (b"content-type", b"application/json"),
            ],
        }
        asyncio.run(self.app(scope, receive, send))
        self.assertEqual(sent[0]["status"], 400)
        self.assertEqual(self.post("register").status_code, 201)

    def test_password_work_rejects_overload_and_recovers(self):
        self.assertEqual(self.post("register").status_code, 201)
        with _password_slot(), _password_slot():
            for route in ("login", "register"):
                response = self.post(route)
                self.assertEqual(response.status_code, 503)
                self.assertEqual(response.headers["Retry-After"], "1")
            self.assertNotIn(COOKIE, self.client.cookies)
        self.assertEqual(self.post("login").status_code, 200)

    def test_login_rejects_password_changed_during_verification(self):
        self.assertEqual(self.post("register").status_code, 201)
        verify = PasswordHasher.verify
        new_hash = PasswordHasher().hash("a different private password")

        def verify_and_change(hasher, password_hash, password):
            result = verify(hasher, password_hash, password)
            with closing(sqlite3.connect(self.path)) as db, db:
                db.execute("UPDATE tiny_auth_users SET password_hash = ?", (new_hash,))
            return result

        with patch.object(PasswordHasher, "verify", verify_and_change):
            self.assertEqual(self.post("login").status_code, 401)
        self.assertNotIn(COOKIE, self.client.cookies)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM tiny_auth_sessions").fetchone()[0], 0)
        self.assertEqual(self.post("login", {
            **CREDENTIALS, "password": "a different private password",
        }).status_code, 200)

    def test_restart_retains_sessions_and_database_is_created_privately(self):
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode) & 0o077, 0)
        self.assertEqual(self.post("register").status_code, 201)
        self.assertEqual(self.post("login").status_code, 200)
        restarted = Auth(self.path, ORIGIN)
        restarted.init_db()
        app = FastAPI()
        app.add_api_route("/me", lambda: None, dependencies=[Depends(restarted.current_user)])
        with TestClient(app, base_url=ORIGIN, cookies=self.client.cookies) as client:
            self.assertEqual(client.get("/me").status_code, 200)

    def test_deleted_account_session_cannot_authenticate_as_replacement_admin(self):
        original = self.post("register").json()
        self.assertEqual(self.post("login").status_code, 200)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("PRAGMA foreign_keys = OFF")
            db.execute("DELETE FROM tiny_auth_users WHERE id = ?", (original["id"],))
        replacement = self.post("register", {**CREDENTIALS, "username": "bob"}).json()
        self.assertEqual(replacement["id"], original["id"])
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE tiny_auth_users SET role = 'admin' WHERE id = ?", (replacement["id"],))
        self.assertEqual(self.client.get("/admin").status_code, 401)

    def test_origin_protects_auth_and_application_writes(self):
        for route in ("register", "login", "logout"):
            for headers in (
                {}, {"Origin": "null", "Referer": ORIGIN + "/"},
                {"Origin": ORIGIN + ".evil.test"}, {"Origin": ORIGIN + ":444"},
                {"Referer": "https://evil.test/"},
                [("Origin", ORIGIN), ("Origin", ORIGIN)],
            ):
                with self.subTest(route=route, headers=headers):
                    self.assertEqual(
                        self.client.post(f"/auth/{route}", json=CREDENTIALS, headers=headers).status_code,
                        403,
                    )
        registration = self.client.post(
            "/auth/register", json=CREDENTIALS, headers={"Referer": ORIGIN + "/signup"}
        )
        self.assertEqual(registration.status_code, 201)
        self.assertEqual(self.post("login").status_code, 200)
        self.assertEqual(self.client.post("/me").status_code, 403)
        self.assertEqual(self.client.post("/me", headers=ORIGIN_HEADER).status_code, 200)
        self.assertEqual(self.client.post("/auth/logout").status_code, 403)
        self.assertEqual(self.client.get("/me").status_code, 200)

    def test_login_rotates_session_and_prunes_expired_rows(self):
        self.post("register")
        self.post("login")
        original = self.client.cookies[COOKIE]
        self.post("login")
        updated = self.client.cookies[COOKIE]
        self.assertNotEqual(original, updated)
        with TestClient(self.app, base_url=ORIGIN) as other:
            self.assertEqual(other.get("/me", headers={"Cookie": f"{COOKIE}={original}"}).status_code, 401)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE tiny_auth_sessions SET expires_at = 0")
        self.assertEqual(self.client.get("/me").status_code, 401)
        self.client.cookies.clear()
        self.assertEqual(self.post("login").status_code, 200)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM tiny_auth_sessions").fetchone()[0], 1)

    def test_password_hash_change_revokes_existing_session(self):
        self.assertEqual(self.post("register").status_code, 201)
        self.assertEqual(self.post("login").status_code, 200)
        new_password = "a different private password"
        new_hash = PasswordHasher().hash(new_password)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE tiny_auth_users SET password_hash = ?", (new_hash,))
        self.assertEqual(self.client.get("/me").status_code, 401)
        self.assertEqual(self.post("login").status_code, 401)
        self.assertEqual(self.post("login", {**CREDENTIALS, "password": new_password}).status_code, 200)

    def test_failed_session_rotation_preserves_prior_state(self):
        self.assertEqual(self.post("register").status_code, 201)
        older = PasswordHasher(time_cost=2).hash(CREDENTIALS["password"])
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE tiny_auth_users SET password_hash = ?", (older,))
        with patch.object(PasswordHasher, "check_needs_rehash", return_value=False):
            self.assertEqual(self.post("login").status_code, 200)
        token = self.client.cookies[COOKIE]
        with closing(sqlite3.connect(self.path)) as db, db:
            before = db.execute("SELECT * FROM tiny_auth_sessions").fetchall()
            db.execute("""
                CREATE TRIGGER reject_session_insert BEFORE INSERT ON tiny_auth_sessions
                BEGIN
                    SELECT RAISE(ABORT, 'injected session insert failure');
                END
            """)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "injected session insert failure"):
            self.post("login")
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT * FROM tiny_auth_sessions").fetchall(), before)
            self.assertEqual(db.execute("SELECT password_hash FROM tiny_auth_users").fetchone()[0], older)
        self.assertEqual(self.client.cookies[COOKIE], token)
        self.assertEqual(self.client.get("/me").status_code, 200)

    def test_login_rehash_revokes_other_sessions_and_preserves_new_session(self):
        self.post("register")
        older = PasswordHasher(time_cost=2).hash(CREDENTIALS["password"])
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE tiny_auth_users SET password_hash = ?", (older,))
        with patch.object(PasswordHasher, "check_needs_rehash", return_value=False):
            self.assertEqual(self.post("login").status_code, 200)
        old_token = self.client.cookies[COOKIE]
        self.client.cookies.clear()
        self.assertEqual(self.post("login").status_code, 200)
        self.assertEqual(self.client.get("/me").status_code, 200)
        self.assertEqual(
            self.client.get("/me", headers={"Cookie": f"{COOKIE}={old_token}"}).status_code, 401
        )
        with closing(sqlite3.connect(self.path)) as db:
            stored = db.execute("SELECT password_hash FROM tiny_auth_users").fetchone()[0]
        self.assertFalse(PasswordHasher().check_needs_rehash(stored))

    def test_http_requires_explicit_loopback_opt_in(self):
        for origin, opt_in in (("http://localhost", False), ("http://example.test", True)):
            with self.assertRaises(ValueError):
                Auth(self.path, origin, allow_insecure_localhost=opt_in)
        origin = "http://[::1]:8000"
        auth = Auth(
            self.path, "http://[0:0:0:0:0:0:0:1]:8000", allow_insecure_localhost=True
        )
        app = FastAPI()
        app.include_router(auth.router)
        self.post("register")
        # Older Starlette test transports cannot parse an IPv6 base URL.
        with TestClient(app, base_url="http://127.0.0.1:8000") as client:
            response = client.post("/login", json=CREDENTIALS, headers={"Origin": origin})
            self.assertEqual(response.status_code, 200)
            self.assertIn("tiny_auth", client.cookies)
            self.assertNotIn("secure", response.headers["set-cookie"].lower())
