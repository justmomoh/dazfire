"""
Dashboard login (0.9). Stdlib only.

  * One dashboard password, separate from the approval PIN: seeing the dashboard
    and changing the firewall stay two different secrets.
  * Stored as a salted PBKDF2-SHA256 hash (same format as the PIN) in a file the
    web user can read but not write: /etc/dazfire/dashboard.pass (root:dazfire 0640).
  * Sessions: 256-bit random tokens in an HttpOnly, SameSite=Strict cookie, kept in
    memory only (restarting the dashboard logs everyone out). 12 h idle timeout,
    7 days at most.
  * Brute force: 5 wrong passwords from one address in 10 minutes locks that
    address out for 10 minutes; 30 wrong passwords from anywhere locks logins
    for 5 minutes. Hash checks run one at a time.
"""
import os
import secrets
import threading
import time

from .enforce.pin import check_hash

IDLE = 12 * 3600
ABSOLUTE = 7 * 86400
PER_IP_FAILS, PER_IP_WINDOW, PER_IP_LOCK = 5, 600, 600
GLOBAL_FAILS, GLOBAL_WINDOW, GLOBAL_LOCK = 30, 600, 300
MAX_SESSIONS = 200


class LoginRefused(Exception):
    def __init__(self, msg, code=401, retry_after=None):
        super().__init__(msg)
        self.code, self.retry_after = code, retry_after


class Auth:
    def __init__(self, path, clock=time.time):
        self.path = path
        self.clock = clock
        self.sessions = {}          # token -> [created, last_used]
        self.fails = {}             # ip -> [timestamps]
        self.global_fails = []
        self.locked_until = {}      # ip -> ts
        self.global_locked_until = 0.0
        self.lock = threading.Lock()
        self.hash_lock = threading.Lock()
        self._stored, self._mtime = None, None

    # ---------------- password file ----------------
    def _hash(self):
        try:
            m = os.stat(self.path).st_mtime
        except OSError:
            self._stored, self._mtime = None, None
            return None
        if m != self._mtime:
            try:
                with open(self.path) as f:
                    self._stored = f.read().strip() or None
            except OSError:
                self._stored = None
            self._mtime = m
            with self.lock:                  # password changed: everyone logs in again
                self.sessions.clear()
        return self._stored

    def configured(self):
        return self._hash() is not None

    # ---------------- login ----------------
    def login(self, ip, password):
        now = self.clock()
        stored = self._hash()
        if not stored:
            raise LoginRefused("No dashboard password is set. On the Dazfire box run: "
                               "sudo dazfire-set-dashboard-password", 503)
        if not isinstance(password, str) or not 1 <= len(password) <= 128:
            raise LoginRefused("Wrong password")
        with self.lock:
            if now < self.global_locked_until:
                raise LoginRefused("Too many wrong passwords on this network. Try again in a few minutes.", 429,
                                   int(self.global_locked_until - now) + 1)
            until = self.locked_until.get(ip, 0)
            if now < until:
                raise LoginRefused("Too many wrong passwords from this device. Try again in a few minutes.", 429,
                                   int(until - now) + 1)
        with self.hash_lock:
            ok = check_hash(password, stored)
        with self.lock:
            if not ok:
                f = [t for t in self.fails.get(ip, []) if now - t < PER_IP_WINDOW] + [now]
                self.fails[ip] = f
                self.global_fails = [t for t in self.global_fails if now - t < GLOBAL_WINDOW] + [now]
                if len(f) >= PER_IP_FAILS:
                    self.locked_until[ip] = now + PER_IP_LOCK
                    self.fails[ip] = []
                if len(self.global_fails) >= GLOBAL_FAILS:
                    self.global_locked_until = now + GLOBAL_LOCK
                    self.global_fails = []
                raise LoginRefused("Wrong password")
            self.fails.pop(ip, None)
            self._expire(now)
            if len(self.sessions) >= MAX_SESSIONS:      # drop the oldest
                oldest = min(self.sessions, key=lambda t: self.sessions[t][1])
                self.sessions.pop(oldest)
            token = secrets.token_urlsafe(32)
            self.sessions[token] = [now, now]
            return token

    def _expire(self, now):
        for t in [t for t, (c, l) in self.sessions.items() if now - l > IDLE or now - c > ABSOLUTE]:
            self.sessions.pop(t, None)

    def check(self, token):
        if not token or not isinstance(token, str) or len(token) > 100:
            return False
        if not self.configured():
            return False
        now = self.clock()
        with self.lock:
            s = self.sessions.get(token)
            if not s:
                return False
            if now - s[1] > IDLE or now - s[0] > ABSOLUTE:
                self.sessions.pop(token, None)
                return False
            s[1] = now
            return True

    def logout(self, token):
        with self.lock:
            self.sessions.pop(token, None)


def cookie_token(header):
    """The dz_session value from a Cookie header, or None."""
    for part in (header or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == "dz_session" and v:
            return v
    return None
