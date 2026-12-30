"""Secure Authentication Lab - Python standard library only. Run: python app.py"""
import hashlib, hmac, json, re, secrets, sqlite3, threading, time
from contextlib import closing
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).parent
ITERATIONS = 600_000
SESSION_SECONDS = 15 * 60
WINDOW = 5 * 60
USER_LIMIT, IP_LIMIT = 5, 20
USERNAME = re.compile(r"[a-z0-9_]{3,20}")


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
    return salt, digest


def valid(username, password):
    return (isinstance(username, str) and isinstance(password, str)
            and USERNAME.fullmatch(username) is not None
            and 12 <= len(password) <= 128
            and any(c.isalpha() for c in password)
            and any(c.isdigit() for c in password)
            and password.isprintable())


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


class AuthServer(ThreadingHTTPServer):
    def __init__(self, port=8000, db=ROOT / "users.db"):
        super().__init__(("127.0.0.1", port), Handler)
        self.db = str(db)
        self.clock = time.time
        self.hits = {}
        self.lock = threading.Lock()
        self.dummy = hash_password("dummy-password-1")
        self.query("CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, salt BLOB, hash BLOB)")
        self.query("CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, name TEXT, expires REAL)")

    def query(self, sql, args=()):
        with closing(sqlite3.connect(self.db)) as con, con:
            return con.execute(sql, args).fetchone()

    def allow(self, key, limit):
        """Count this attempt; False once the limit for the window is used up."""
        with self.lock:
            now = self.clock()
            recent = [t for t in self.hits.get(key, []) if now - t < WINDOW]
            ok = len(recent) < limit
            if ok:
                recent.append(now)
            self.hits[key] = recent
            return ok


class Handler(BaseHTTPRequestHandler):
    timeout = 10

    def reply(self, status, body, cookie=None, kind="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)

    def cookie(self, value, age):
        return f"session={value}; Max-Age={age}; Path=/; HttpOnly; Secure; SameSite=Strict"

    def token(self):
        try:
            item = SimpleCookie(self.headers.get("Cookie", "")).get("session")
        except CookieError:
            return ""
        return item.value if item else ""

    def local_host(self):
        port = self.server.server_port
        return self.headers.get("Host") in (f"localhost:{port}", f"127.0.0.1:{port}")

    def do_GET(self):
        if not self.local_host():
            return self.reply(400, {"error": "Bad request"})
        files = {"/": ("index.html", "text/html; charset=utf-8"),
                 "/app.js": ("app.js", "text/javascript"),
                 "/style.css": ("style.css", "text/css")}
        if self.path in files:
            name, kind = files[self.path]
            return self.reply(200, (ROOT / "static" / name).read_bytes(), kind=kind)
        if self.path == "/me":
            row = self.server.query("SELECT name, expires FROM sessions WHERE token=?",
                                    (token_hash(self.token()),))
            if row and row[1] > self.server.clock():
                return self.reply(200, {"username": row[0]})
            return self.reply(401, {"error": "Not signed in"})
        self.reply(404, {"error": "Not found"})

    def do_POST(self):
        origin = self.headers.get("Origin")
        if (not self.local_host()
                or (origin and origin != f"http://{self.headers.get('Host')}")
                or self.headers.get("Content-Type") != "application/json"):
            return self.reply(403, {"error": "Request refused"})
        try:
            length = int(self.headers.get("Content-Length", 0))
            if not 0 < length <= 2048:
                raise ValueError
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict):
                raise ValueError
        except (ValueError, RecursionError):
            return self.reply(400, {"error": "Invalid input"})

        if self.path == "/logout":
            self.server.query("DELETE FROM sessions WHERE token=?", (token_hash(self.token()),))
            return self.reply(200, {"message": "Signed out"}, self.cookie("", 0))
        if self.path not in ("/register", "/login"):
            return self.reply(404, {"error": "Not found"})

        username, password = data.get("username"), data.get("password")
        ip = self.client_address[0]
        if not self.server.allow(("ip", self.path, ip), IP_LIMIT):
            return self.reply(429, {"error": "Too many attempts. Try again later."})
        if not valid(username, password):
            if self.path == "/login":
                return self.reply(401, {"error": "Invalid username or password"})
            return self.reply(400, {"error": "Invalid input"})

        if self.path == "/register":
            salt, digest = hash_password(password)
            try:
                self.server.query("INSERT INTO users VALUES(?,?,?)", (username, salt, digest))
            except sqlite3.IntegrityError:
                return self.reply(400, {"error": "Registration failed"})
            return self.reply(201, {"message": "Account created. You can sign in."})

        key = ("user", ip, username)
        if not self.server.allow(key, USER_LIMIT):
            return self.reply(429, {"error": "Too many attempts. Try again later."})
        row = self.server.query("SELECT salt, hash FROM users WHERE name=?", (username,))
        salt, expected = row or self.server.dummy
        match = hmac.compare_digest(hash_password(password, salt)[1], expected)
        if not (row and match):
            return self.reply(401, {"error": "Invalid username or password"})
        with self.server.lock:
            self.server.hits.pop(key, None)
        token = secrets.token_urlsafe(32)
        self.server.query("DELETE FROM sessions WHERE token=?", (token_hash(self.token()),))
        self.server.query("INSERT INTO sessions VALUES(?,?,?)",
                          (token_hash(token), username, self.server.clock() + SESSION_SECONDS))
        self.reply(200, {"message": "Signed in"}, self.cookie(token, SESSION_SECONDS))


if __name__ == "__main__":
    server = AuthServer()
    print("Open http://localhost:8000  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()
