"""Local login screen with password reset.

Credentials live in users.txt (tab-separated, one user per line):
    username <TAB> pwd_salt <TAB> pwd_hash <TAB> ans_salt <TAB> ans_hash <TAB> question

Passwords and security answers are PBKDF2-SHA256 hashes, never plaintext -- a txt file
is readable by anything on the machine, so storing the real password there would
leak every account the moment someone opens it.
"""

import hashlib
import os
import secrets
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, simpledialog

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


# --- UI -------------------------------------------------------------------

class LoginWindow(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Log in")
        self.resizable(False, False)

        frame = tk.Frame(self, padx=24, pady=20)
        frame.pack()

        tk.Label(frame, text="Username").grid(row=0, column=0, sticky="w", pady=4)
        self.username = tk.Entry(frame, width=26)
        self.username.grid(row=0, column=1, pady=4)

        tk.Label(frame, text="Password").grid(row=1, column=0, sticky="w", pady=4)
        self.password = tk.Entry(frame, width=26, show="•")
        self.password.grid(row=1, column=1, pady=4)

        buttons = tk.Frame(frame, pady=12)
        buttons.grid(row=2, column=0, columnspan=2)
        tk.Button(buttons, text="Log in", width=10, command=self.on_login).pack(side="left", padx=4)
        tk.Button(buttons, text="Register", width=10, command=self.on_register).pack(side="left", padx=4)

        tk.Button(
            frame, text="Forgot password?", relief="flat", fg="#2962ff",
            cursor="hand2", command=self.on_reset,
        ).grid(row=3, column=0, columnspan=2)

        self.bind("<Return>", lambda _event: self.on_login())
        self.username.focus_set()

    def _credentials(self):
        return self.username.get().strip(), self.password.get()

    def on_login(self):
        name, pwd = self._credentials()
        if not name or not pwd:
            messagebox.showwarning("Log in", "Enter a username and password.")
            return
        if verify(name, pwd):
            messagebox.showinfo("Log in", f"Welcome back, {name}.")
        else:
            # One message for both cases, so it reveals nothing about which users exist.
            messagebox.showerror("Log in", "Incorrect username or password.")
        self.password.delete(0, "end")

    def on_register(self):
        name, pwd = self._credentials()
        if not name or not pwd:
            messagebox.showwarning("Register", "Enter a username and password first.")
            return
        question = simpledialog.askstring(
            "Register", "Security question (used to reset your password):", parent=self
        )
        if not question:
            return
        answer = simpledialog.askstring("Register", "Answer:", parent=self, show="•")
        if not answer:
            return
        try:
            register(name, pwd, question, answer)
        except ValueError as err:
            messagebox.showerror("Register", str(err))
            return
        messagebox.showinfo("Register", f"Account created for {name}. You can log in now.")
        self.password.delete(0, "end")

    def on_reset(self):
        name = self.username.get().strip()
        if not name:
            messagebox.showwarning("Reset password", "Enter your username first.")
            return
        question = get_question(name)
        if question is None:
            # Same wording whether or not the user exists.
            messagebox.showinfo("Reset password", "If that account exists, its security question will be shown.")
            return
        answer = simpledialog.askstring("Reset password", question, parent=self, show="•")
        if not answer:
            return
        new_password = simpledialog.askstring(
            "Reset password", "New password (8+ characters):", parent=self, show="•"
        )
        if not new_password:
            return
        try:
            ok = reset_password(name, answer, new_password)
        except ValueError as err:
            messagebox.showerror("Reset password", str(err))
            return
        if ok:
            messagebox.showinfo("Reset password", "Password updated. Log in with the new one.")
        else:
            messagebox.showerror("Reset password", "That answer is incorrect.")
        self.password.delete(0, "end")


if __name__ == "__main__":
    LoginWindow().mainloop()
