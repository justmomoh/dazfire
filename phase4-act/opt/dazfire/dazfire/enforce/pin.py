"""Approval PIN: PBKDF2-SHA256 hash in a root-only file, with lockout."""
import hashlib
import hmac
import os
import secrets
import time

ITERATIONS = 300_000
MAX_FAILS, LOCKOUT_S = 5, 300


def make_hash(pin, iterations=ITERATIONS):
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pin.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"


def check_hash(pin, stored):
    try:
        algo, iters, salt, digest = stored.strip().split("$")
        assert algo == "pbkdf2_sha256"
        dk = hashlib.pbkdf2_hmac("sha256", pin.encode(), bytes.fromhex(salt), int(iters))
    except (ValueError, AssertionError):
        return False
    return hmac.compare_digest(dk.hex(), digest)


class PinGuard:
    def __init__(self, path):
        self.path, self.fails, self.locked_until = path, 0, 0.0

    def is_set(self):
        try:
            return os.path.getsize(self.path) > 0
        except OSError:
            return False

    def verify(self, pin):
        """Return (ok, message)."""
        now = time.time()
        if now < self.locked_until:
            return False, f"Too many wrong PINs. Try again in {int(self.locked_until - now) + 1} s."
        if not self.is_set():
            return False, "No approval PIN set. On dazfire-fw run: sudo dazfire-set-pin"
        if not isinstance(pin, str) or not pin or len(pin) > 64:
            return False, "Enter your approval PIN."
        with open(self.path) as f:
            stored = f.read()
        if check_hash(pin, stored):
            self.fails = 0
            return True, "ok"
        self.fails += 1
        if self.fails >= MAX_FAILS:
            self.fails, self.locked_until = 0, now + LOCKOUT_S
            return False, f"Wrong PIN. Locked for {LOCKOUT_S // 60} minutes."
        return False, f"Wrong PIN ({MAX_FAILS - self.fails} tries left)."
