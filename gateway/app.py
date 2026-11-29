"""Login gateway for the SIEM Assistant (Python standard library only).

- GET  /login, POST /login   themed sign-in page, sets a signed HttpOnly session cookie
- GET  /logout               clears the cookie
- GET  /                     the chat UI (only when signed in)
- POST /api/chat             forwards the question to the n8n chat webhook (only when signed in)
n8n is never exposed to the browser, and chat requests are rate limited to protect the model key.
"""
import base64, hashlib, hmac, json, os, time, urllib.error, urllib.request
from collections import defaultdict, deque
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))
UI_DIR = os.environ.get("UI_DIR", os.path.join(HERE, "ui"))
LOGIN_HTML = open(os.path.join(HERE, "login.html"), encoding="utf-8").read()

USER = os.environ["AUTH_USER"]
PW_HASH = os.environ["AUTH_PASSWORD_HASH"]
SECRET = os.environ["SESSION_SECRET"].encode()
CHAT_URL = os.environ["CHAT_WEBHOOK_URL"]
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
TRUST_PROXY = os.environ.get("TRUST_PROXY", "false").lower() == "true"
SESSION_HOURS = float(os.environ.get("SESSION_HOURS", "8"))
CHAT_PER_MIN = int(os.environ.get("CHAT_PER_MIN", "20"))
MAX_FAILS, FAIL_WINDOW = 5, 600  # 5 bad logins per 10 minutes per IP
COOKIE = "siem_session"

fails = defaultdict(deque)
chats = defaultdict(deque)

def b64(b): return base64.urlsafe_b64encode(b).decode().rstrip("=")
def unb64(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def verify_password(password, stored):
    try:
        algo, iters, salt, want = stored.split(":")
        got = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(iters)).hex()
        return algo == "pbkdf2" and hmac.compare_digest(got, want)
    except Exception:
        return False

def make_token(user):
    payload = b64(json.dumps({"u": user, "exp": int(time.time() + SESSION_HOURS * 3600)}).encode())
    return payload + "." + b64(hmac.new(SECRET, payload.encode(), hashlib.sha256).digest())

def read_token(token):
    try:
        payload, sig = token.split(".")
        good = b64(hmac.new(SECRET, payload.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, good):
            return None
        data = json.loads(unb64(payload))
        return data["u"] if data["exp"] > time.time() else None
    except Exception:
        return None

class Handler(BaseHTTPRequestHandler):
    server_version = "siem-gateway"

    def log_message(self, fmt, *args):
        print("%s %s" % (self.address_string(), fmt % args), flush=True)

    def client_ip(self):
        if TRUST_PROXY and self.headers.get("X-Forwarded-For"):
            return self.headers["X-Forwarded-For"].split(",")[0].strip()
        return self.client_address[0]

    def current_user(self):
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        c = SimpleCookie(); c.load(raw)
        return read_token(c[COOKIE].value) if COOKIE in c else None

    def send(self, code, body=b"", ctype="text/html; charset=utf-8", headers=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in headers: self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def redirect(self, to, code=302, headers=()):
        self.send(code, b"", headers=[("Location", to)] + list(headers))

    def cookie_header(self, value, max_age):
        s = f"{COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}"
        return ("Set-Cookie", s + ("; Secure" if COOKIE_SECURE else ""))

    def login_page(self, error="", code=200):
        box = f'<div class="err" role="alert">{error}</div>' if error else ""
        self.send(code, LOGIN_HTML.replace("<!--ERROR-->", box))

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/healthz":
            return self.send(200, "ok", "text/plain")
        if path == "/login":
            return self.redirect("/") if self.current_user() else self.login_page()
        if path == "/logout":
            return self.redirect("/login", headers=[self.cookie_header("", 0)])
        if path in ("/", "/index.html"):
            if not self.current_user():
                return self.redirect("/login")
            with open(os.path.join(UI_DIR, "index.html"), "rb") as f:
                return self.send(200, f.read())
        self.send(404, "Not found", "text/plain")

    def do_POST(self):
        path = self.path.split("?")[0]
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = 0
        if n > 16384:
            return self.send(413, "Too large", "text/plain")
        raw = self.rfile.read(n)
        if path == "/login":
            return self.handle_login(raw)
        if path == "/api/chat":
            return self.handle_chat(raw)
        self.send(404, "Not found", "text/plain")

    def handle_login(self, raw):
        ip, now = self.client_ip(), time.time()
        q = fails[ip]
        while q and now - q[0] > FAIL_WINDOW: q.popleft()
        if len(q) >= MAX_FAILS:
            return self.login_page("Too many attempts. Try again in a few minutes.", 429)
        form = parse_qs(raw.decode(errors="ignore"))
        u = (form.get("username") or [""])[0]
        p = (form.get("password") or [""])[0]
        user_ok = hmac.compare_digest(u.encode(), USER.encode())
        pass_ok = verify_password(p, PW_HASH)  # always run, so timing doesn't reveal the username
        if user_ok and pass_ok:
            fails.pop(ip, None)
            return self.redirect("/", 303, [self.cookie_header(make_token(u), int(SESSION_HOURS * 3600))])
        q.append(now)
        self.login_page("Incorrect username or password.", 401)

    def handle_chat(self, raw):
        user = self.current_user()
        if not user:
            return self.send(401, json.dumps({"error": "Session expired. Please sign in again."}), "application/json")
        now, q = time.time(), chats[user]
        while q and now - q[0] > 60: q.popleft()
        if len(q) >= CHAT_PER_MIN:
            return self.send(429, json.dumps({"error": "Too many questions. Wait a moment and try again."}), "application/json")
        q.append(now)
        try:
            data = json.loads(raw)
            text, sid = str(data["chatInput"])[:2000], str(data["sessionId"])[:100]
            if not text.strip(): raise ValueError
        except Exception:
            return self.send(400, json.dumps({"error": "Bad request."}), "application/json")
        body = json.dumps({"action": "sendMessage", "sessionId": sid, "chatInput": text}).encode()
        req = urllib.request.Request(CHAT_URL, data=body, method="POST", headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=180) as r:
                return self.send(200, r.read(), "application/json")
        except urllib.error.HTTPError as e:
            return self.send(502, json.dumps({"error": f"The agent returned HTTP {e.code}. Check that the n8n workflow is published."}), "application/json")
        except Exception:
            return self.send(504, json.dumps({"error": "The agent did not respond. Check that n8n is running."}), "application/json")

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    print(f"SIEM gateway listening on :{port}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()