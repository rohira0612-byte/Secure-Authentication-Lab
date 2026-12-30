import http.client, json, sys, tempfile, threading, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import app

GOOD = {"username": "test_user", "password": "correct-horse-42"}


class Quiet(app.Handler):
    def log_message(self, *args):
        pass


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.server = app.AuthServer(0, Path(self.tmp.name) / "t.db")
        self.server.RequestHandlerClass = Quiet
        self.now = 1000.0
        self.server.clock = lambda: self.now
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def call(self, path, body=None, cookie=None, headers=None):
        con = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
        h = {"Content-Type": "application/json", **(headers or {})}
        if cookie:
            h["Cookie"] = cookie
        con.request("GET" if body is None else "POST", path,
                    None if body is None else json.dumps(body), h)
        r = con.getresponse()
        result = r.status, json.loads(r.read()), r.getheader("Set-Cookie")
        con.close()
        return result

    def login(self):
        self.call("/register", GOOD)
        return self.call("/login", GOOD)[2]

    def test_password_is_hashed_with_salt(self):
        self.call("/register", GOOD)
        salt, digest = self.server.query("SELECT salt, hash FROM users")
        self.assertNotIn(GOOD["password"].encode(), digest)
        self.assertNotEqual(app.hash_password(GOOD["password"])[1], digest)

    def test_bad_input_rejected(self):
        for body in ({"username": "a", "password": "correct-horse-42"},
                     {"username": "test_user", "password": "short1"},
                     {"username": 5, "password": None}, []):
            self.assertEqual(self.call("/register", body)[0], 400)

    def test_cross_origin_rejected(self):
        self.assertEqual(self.call("/login", GOOD, headers={"Origin": "http://evil.example"})[0], 403)

    def test_cookie_flags(self):
        cookie = self.login()
        for flag in ("HttpOnly", "Secure", "SameSite=Strict", "Max-Age=900"):
            self.assertIn(flag, cookie)

    def test_logout_invalidates_session(self):
        cookie = self.login().split(";")[0]
        self.assertEqual(self.call("/me", cookie=cookie)[0], 200)
        self.call("/logout", {}, cookie)
        self.assertEqual(self.call("/me", cookie=cookie)[0], 401)

    def test_session_expires(self):
        cookie = self.login().split(";")[0]
        self.now += app.SESSION_SECONDS + 1
        self.assertEqual(self.call("/me", cookie=cookie)[0], 401)

    def test_errors_are_generic(self):
        self.call("/register", GOOD)
        wrong = self.call("/login", {**GOOD, "password": "wrong-password-1"})
        unknown = self.call("/login", {**GOOD, "username": "nobody"})
        self.assertEqual(wrong[:2], unknown[:2])

    def test_rate_limit_and_reset(self):
        self.call("/register", GOOD)
        bad = {**GOOD, "password": "wrong-password-1"}
        for _ in range(app.USER_LIMIT):
            self.assertEqual(self.call("/login", bad)[0], 401)
        self.assertEqual(self.call("/login", GOOD)[0], 429)
        self.now += app.WINDOW + 1
        self.assertEqual(self.call("/login", GOOD)[0], 200)


if __name__ == "__main__":
    unittest.main()
