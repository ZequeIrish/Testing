"""Self-check for the auth logic. Run: python3 test_auth.py"""

import tempfile
from pathlib import Path

import login


def main():
    with tempfile.TemporaryDirectory() as tmp:
        login.STORE = Path(tmp) / "users.txt"

        login.register("ada", "hunter2hunter2", "First pet?", "  Lovelace ")

        assert login.verify("ada", "hunter2hunter2")
        assert not login.verify("ada", "wrong-password")
        assert not login.verify("nobody", "hunter2hunter2")
        assert login.get_question("ada") == "First pet?"
        assert login.get_question("nobody") is None

        # Stored file must not contain the password or the answer in plaintext.
        stored = login.STORE.read_text()
        assert "hunter2hunter2" not in stored, stored
        assert "lovelace" not in stored.casefold(), stored

        # Duplicate name, short password, blank answer all rejected.
        for bad in [
            lambda: login.register("ada", "another-password", "Q?", "a"),
            lambda: login.register("bob", "short", "Q?", "a"),
            lambda: login.register("bob", "long-enough-pw", "Q?", "   "),
        ]:
            try:
                bad()
            except ValueError:
                pass
            else:
                raise AssertionError("expected ValueError")

        # Reset: wrong answer refused, right answer (case/space-insensitive) works.
        assert not login.reset_password("ada", "babbage", "newpassword1")
        assert login.verify("ada", "hunter2hunter2")

        assert login.reset_password("ada", "lovelace", "newpassword1")
        assert login.verify("ada", "newpassword1")
        assert not login.verify("ada", "hunter2hunter2")
        assert not login.reset_password("nobody", "lovelace", "newpassword1")

    print("ok")


if __name__ == "__main__":
    main()
