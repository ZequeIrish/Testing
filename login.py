"""Local login screen with password reset.

Credentials live in users.txt (tab-separated, one user per line):
    username <TAB> pwd_salt <TAB> pwd_hash <TAB> ans_salt <TAB> ans_hash <TAB> question

Passwords and security answers are PBKDF2-SHA256 hashes, never plaintext -- a txt file
is readable by anything on the machine, so storing the real password there would
leak every account the moment someone opens it.
"""

import hashlib
import html
import http.server
import os
import secrets
import urllib.parse
import webbrowser
from pathlib import Path

STORE = Path(__file__).with_name("users.txt")
SEP = "\t"


# ponytail: pbkdf2_hmac from hashlib -- no bcrypt/passlib dependency, and unlike
# hashlib.scrypt it needs no OpenSSL build flags, so it runs on stock macOS Python.
# Raise ITERATIONS as hardware gets faster; existing hashes keep working only if
# you also store the count per user.
ITERATIONS = 600_000


def _hash(secret: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", secret.encode(), bytes.fromhex(salt), ITERATIONS
    ).hex()


def _load() -> dict:
    if not STORE.exists():
        return {}
    users = {}
    for line in STORE.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        name, psalt, pwd, asalt, ans, question = line.split(SEP)
        users[name] = {
            "psalt": psalt, "pwd": pwd,
            "asalt": asalt, "ans": ans, "question": question,
        }
    return users


def _save(users: dict) -> None:
    STORE.write_text(
        "".join(
            SEP.join([n, u["psalt"], u["pwd"], u["asalt"], u["ans"], u["question"]]) + "\n"
            for n, u in users.items()
        ),
        encoding="utf-8",
    )
    os.chmod(STORE, 0o600)  # owner-only; the file holds password hashes


def _norm(answer: str) -> str:
    return answer.strip().casefold()


def register(username: str, password: str, question: str, answer: str) -> None:
    """Create a user. Raises ValueError on bad input or a name already taken."""
    username = username.strip()
    if not username or SEP in username or "\n" in username:
        raise ValueError("Username must be non-empty and contain no tabs or newlines.")
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters.")
    if not question.strip() or not _norm(answer):
        raise ValueError("Security question and answer are both required.")
    if SEP in question or "\n" in question:
        raise ValueError("Security question must contain no tabs or newlines.")

    users = _load()
    if username in users:
        raise ValueError(f"User {username!r} already exists.")

    psalt, asalt = secrets.token_hex(16), secrets.token_hex(16)
    users[username] = {
        "psalt": psalt, "pwd": _hash(password, psalt),
        "asalt": asalt, "ans": _hash(_norm(answer), asalt),
        "question": question.strip(),
    }
    _save(users)


def verify(username: str, password: str) -> bool:
    user = _load().get(username.strip())
    if user is None:
        # ponytail: still hash, so a missing user costs the same time as a wrong
        # password and the response can't be used to enumerate accounts.
        _hash(password, secrets.token_hex(16))
        return False
    return secrets.compare_digest(_hash(password, user["psalt"]), user["pwd"])


def get_question(username: str) -> "str | None":
    user = _load().get(username.strip())
    return user["question"] if user else None


def reset_password(username: str, answer: str, new_password: str) -> bool:
    """Set a new password if the security answer matches. False if it doesn't."""
    users = _load()
    user = users.get(username.strip())
    if user is None:
        _hash(_norm(answer), secrets.token_hex(16))
        return False
    if not secrets.compare_digest(_hash(_norm(answer), user["asalt"]), user["ans"]):
        return False
    if len(new_password) < 8:
        raise ValueError("Password must be at least 8 characters.")

    psalt = secrets.token_hex(16)
    user["psalt"], user["pwd"] = psalt, _hash(new_password, psalt)
    _save(users)
    return True


# --- UI --------------------------------------------------------------------
# ponytail: a local web page via http.server, not tkinter. The system Tk 8.5
# shipped with macOS Python 3.9 does not paint labels or entry fields on this OS
# version (only buttons render), and there is no code-side fix. stdlib http.server
# plus the browser needs no install and renders everywhere.

PAGE = """<!doctype html>
<meta charset="utf-8"><title>Log in</title>
<style>
  body {{ font: 15px/1.5 -apple-system, system-ui, sans-serif; background: #f4f5f7;
         display: flex; justify-content: center; padding: 48px 16px; margin: 0; }}
  main {{ background: #fff; padding: 28px 32px; border-radius: 12px;
          box-shadow: 0 1px 3px rgba(0,0,0,.12); width: 320px; }}
  h1 {{ font-size: 20px; margin: 0 0 18px; }}
  label {{ display: block; font-size: 13px; color: #444; margin: 12px 0 4px; }}
  input {{ width: 100%; padding: 9px 10px; font-size: 15px; border: 1px solid #c7ccd4;
           border-radius: 6px; box-sizing: border-box; background: #fff; }}
  input:focus {{ outline: 2px solid #2962ff; outline-offset: -1px; border-color: #2962ff; }}
  button {{ margin-top: 16px; width: 100%; padding: 10px; font-size: 15px; border: 0;
            border-radius: 6px; background: #2962ff; color: #fff; cursor: pointer; }}
  button.secondary {{ background: #e8eaed; color: #202124; }}
  .msg {{ padding: 10px 12px; border-radius: 6px; font-size: 14px; margin-bottom: 16px; }}
  .ok {{ background: #e6f4ea; color: #137333; }}
  .err {{ background: #fce8e6; color: #c5221f; }}
  hr {{ border: 0; border-top: 1px solid #e8eaed; margin: 22px 0; }}
  details summary {{ cursor: pointer; font-size: 13px; color: #2962ff; }}
</style>
<main>
  <h1>Log in</h1>
  {message}
  <form method="post">
    <input type="hidden" name="action" value="login">
    <label>Username<input name="username" value="{username}" autofocus required></label>
    <label>Password<input name="password" type="password" required></label>
    <button type="submit">Log in</button>
  </form>
  <hr>
  <details{register_open}>
    <summary>Create an account</summary>
    <form method="post">
      <input type="hidden" name="action" value="register">
      <label>Username<input name="username" required></label>
      <label>Password (8+ characters)<input name="password" type="password" required></label>
      <label>Security question<input name="question" placeholder="First pet?" required></label>
      <label>Answer<input name="answer" type="password" required></label>
      <button type="submit" class="secondary">Register</button>
    </form>
  </details>
  <details{reset_open}>
    <summary>Forgot password</summary>
    {reset_body}
  </details>
</main>
"""

RESET_LOOKUP = """<form method="post">
      <input type="hidden" name="action" value="reset_lookup">
      <label>Username<input name="username" required></label>
      <button type="submit" class="secondary">Continue</button>
    </form>"""

RESET_ANSWER = """<form method="post">
      <input type="hidden" name="action" value="reset_submit">
      <input type="hidden" name="username" value="{username}">
      <label>{question}<input name="answer" type="password" autofocus required></label>
      <label>New password (8+ characters)<input name="password" type="password" required></label>
      <button type="submit" class="secondary">Reset password</button>
    </form>"""


def render(message=("", ""), username="", reset_body=None, open_panel=""):
    kind, text = message
    return PAGE.format(
        message=f'<div class="msg {kind}">{html.escape(text)}</div>' if text else "",
        username=html.escape(username, quote=True),
        reset_body=reset_body or RESET_LOOKUP,
        register_open=" open" if open_panel == "register" else "",
        reset_open=" open" if open_panel == "reset" else "",
    ).encode("utf-8")


class Handler(http.server.BaseHTTPRequestHandler):
    def _send(self, body):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(render())

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > 8192:  # nothing legitimate on this form is anywhere near this
            self._send(render(("err", "Request too large.")))
            return
        form = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8"))
        get = lambda key: form.get(key, [""])[0]
        action, username = get("action"), get("username")

        try:
            if action == "login":
                if verify(username, get("password")):
                    self._send(render(("ok", f"Welcome back, {username}."), username))
                else:
                    # One message either way, so it reveals nothing about which users exist.
                    self._send(render(("err", "Incorrect username or password."), username))

            elif action == "register":
                register(username, get("password"), get("question"), get("answer"))
                self._send(render(("ok", f"Account created for {username}. You can log in now."), username))

            elif action == "reset_lookup":
                question = get_question(username)
                if question is None:
                    self._send(render(("err", "No account with that username."), open_panel="reset"))
                else:
                    body = RESET_ANSWER.format(
                        username=html.escape(username, quote=True), question=html.escape(question)
                    )
                    self._send(render(username=username, reset_body=body, open_panel="reset"))

            elif action == "reset_submit":
                if reset_password(username, get("answer"), get("password")):
                    self._send(render(("ok", "Password updated. Log in with the new one."), username))
                else:
                    self._send(render(("err", "That answer is incorrect."), open_panel="reset"))

            else:
                self._send(render(("err", "Unknown action.")))

        except ValueError as err:
            self._send(render(("err", str(err)), username,
                              open_panel="register" if action == "register" else ""))

    def log_message(self, *args):
        pass  # keep the console quiet


def main():
    # 127.0.0.1 only: the server is never reachable from the network, and port 0
    # lets the OS pick a free port so repeated runs never collide.
    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    url = f"http://127.0.0.1:{server.server_port}/"
    print(f"Login screen at {url}  (Ctrl+C to stop)")
    webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
