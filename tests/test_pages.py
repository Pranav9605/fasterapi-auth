import unittest
from contextlib import ExitStack, asynccontextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi import Depends, FastAPI
from fastapi.concurrency import run_in_threadpool
from fastapi.testclient import TestClient

from fasterapi_auth import Auth

ORIGIN = "https://example.test"
HEADERS = {"Origin": ORIGIN}
AUTH_PREFIX = "/tools/accounts"
UI = AUTH_PREFIX + "/ui"
ACCOUNT = {"username": "alice", "password": "a long password + & café"}
COOKIE = "__Host-tiny_auth"


class BrowserTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        path = Path(stack.enter_context(TemporaryDirectory())) / "auth.sqlite3"
        auth = Auth(path, ORIGIN, enable_ui=True)
        app = FastAPI()
        app.include_router(auth.router, prefix="/accounts")

        @app.get("/me")
        def me(user=Depends(auth.current_user)):
            return user

        @asynccontextmanager
        async def lifespan(root):
            await run_in_threadpool(auth.init_db)
            root.state.ready = True
            yield
            root.state.ready = False

        root = FastAPI(lifespan=lifespan)
        root.mount("/tools", app)
        self.client = stack.enter_context(
            TestClient(root, base_url=ORIGIN, follow_redirects=False)
        )
        self.assertTrue(root.state.ready)
        self.assertTrue(path.is_file())

    def test_form_flow_and_json_share_accounts_and_sessions(self):
        page = self.client.get(UI + "/register")
        self.assertEqual(page.status_code, 200)
        self.assertIn('name="password"', page.text)
        self.assertIn("form-action 'self'", page.headers["Content-Security-Policy"])
        self.assertIn("frame-ancestors 'none'", page.headers["Content-Security-Policy"])
        self.assertEqual(page.headers["Cache-Control"], "no-store")

        registration = self.client.post(
            UI + "/register?next=https://attacker.test", data=ACCOUNT, headers=HEADERS,
            follow_redirects=True,
        )
        self.assertEqual(registration.history[0].status_code, 303)
        self.assertEqual(registration.url.path, UI + "/login")
        self.assertIn("Account created.", registration.text)
        self.assertNotIn(COOKIE, self.client.cookies)

        self.assertEqual(
            self.client.post(AUTH_PREFIX + "/login", headers=HEADERS, json=ACCOUNT).status_code, 200
        )
        old_token = self.client.cookies[COOKIE]
        login = self.client.post(
            UI + "/login?next=//attacker.test", data=ACCOUNT, headers=HEADERS,
            follow_redirects=True,
        )
        self.assertEqual(login.history[0].status_code, 303)
        self.assertEqual(login.url.path, UI + "/login")
        self.assertIn("Signed in as <strong>alice</strong>", login.text)
        self.assertNotEqual(self.client.cookies[COOKIE], old_token)
        self.assertEqual(self.client.get("/tools/me").json()["username"], "alice")
        self.assertEqual(self.client.get(UI + "/logout").status_code, 405)

        token = self.client.cookies[COOKIE]
        logout = self.client.post(UI + "/logout", headers=HEADERS, follow_redirects=True)
        self.assertEqual(logout.history[0].status_code, 303)
        self.assertIn("Create an account", logout.text)
        self.assertNotIn(COOKIE, self.client.cookies)
        for replay in (old_token, token):
            response = self.client.get("/tools/me", headers={"Cookie": f"{COOKIE}={replay}"})
            self.assertEqual(response.status_code, 401)

    def test_origin_is_required_for_every_form_and_logout(self):
        for route in ("register", "login", "logout"):
            for headers in ({}, {"Origin": "https://untrusted.example.test"}):
                with self.subTest(route=route, headers=headers):
                    response = self.client.post(UI + "/" + route, data=ACCOUNT, headers=headers)
                    self.assertEqual(response.status_code, 403)

        referer = {"Referer": ORIGIN + UI + "/register"}
        self.assertEqual(self.client.post(UI + "/register", data=ACCOUNT, headers=referer).status_code, 303)
        self.assertEqual(self.client.post(UI + "/login", data=ACCOUNT, headers=HEADERS).status_code, 303)
        self.assertEqual(self.client.post(UI + "/logout").status_code, 403)
        self.assertEqual(self.client.get("/tools/me").status_code, 200)

    def test_form_errors_are_clear_and_do_not_reflect_input(self):
        input_with_markup = "<script>alert(1)</script>"
        response = self.client.post(
            UI + "/register", data={"username": input_with_markup, "password": input_with_markup},
            headers=HEADERS,
        )
        self.assertEqual(response.status_code, 422)
        self.assertIn('role="alert"', response.text)
        self.assertIn("lowercase letters", response.text)
        self.assertNotIn(input_with_markup, response.text)
        self.assertEqual(response.headers["Cache-Control"], "no-store")

        short_password = {**ACCOUNT, "password": "too short"}
        response = self.client.post(UI + "/register", data=short_password, headers=HEADERS)
        self.assertEqual(response.status_code, 422)
        self.assertIn("at least 15 characters", response.text)
        self.assertNotIn(short_password["password"], response.text)

        self.assertEqual(self.client.post(UI + "/register", data=ACCOUNT, headers=HEADERS).status_code, 303)
        duplicate = self.client.post(UI + "/register", data=ACCOUNT, headers=HEADERS)
        self.assertEqual(duplicate.status_code, 409)
        self.assertIn("Username unavailable", duplicate.text)
        denied = self.client.post(UI + "/login", data=short_password, headers=HEADERS)
        self.assertEqual(denied.status_code, 401)
        self.assertIn("Invalid username or password", denied.text)
        self.assertNotIn(short_password["password"], denied.text)
        self.assertNotIn(COOKIE, self.client.cookies)

    def test_form_parser_rejects_ambiguous_oversize_and_unexpected_bodies(self):
        urlencoded = {**HEADERS, "Content-Type": "application/x-www-form-urlencoded"}
        for payload, status in (
            ("username=alice&username=bob", 422),
            ("username=alice&password=%FF", 422),
            ("username=alice&password=" + "x" * 4096, 413),
        ):
            with self.subTest(status=status, length=len(payload)):
                response = self.client.post(UI + "/register", content=payload, headers=urlencoded)
                self.assertEqual(response.status_code, status)
        response = self.client.post(UI + "/register", json=ACCOUNT, headers=HEADERS)
        self.assertEqual(response.status_code, 415)
        self.assertEqual(self.client.post(UI + "/register", data=ACCOUNT, headers=HEADERS).status_code, 303)

    def test_default_router_does_not_expose_browser_pages(self):
        app = FastAPI()
        app.include_router(Auth("unused.sqlite3", ORIGIN).router)
        with TestClient(app, base_url=ORIGIN) as client:
            self.assertEqual(client.get("/ui/login").status_code, 404)
            self.assertEqual(client.post("/ui/register", data=ACCOUNT, headers=HEADERS).status_code, 404)
            self.assertIn("/login", app.openapi()["paths"])
