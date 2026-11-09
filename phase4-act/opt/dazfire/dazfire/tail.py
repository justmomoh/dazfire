"""Rotation-safe file tailer whose position survives restarts (stored in DB state)."""
import os

from . import db

MAX_READ = 4 * 1024 * 1024  # bytes per poll per file


class FileTailer:
    def __init__(self, conn, path, key):
        self.conn = conn
        self.path = path
        self.key = f"tail:{key}"
        self.fh = None
        self.buf = b""

    def _open(self):
        try:
            self.fh = open(self.path, "rb")
        except OSError:
            self.fh = None
            return
        st = os.fstat(self.fh.fileno())
        saved = db.get_state(self.conn, self.key, "")
        try:
            ino, off = (int(x) for x in saved.split(":"))
        except ValueError:
            ino, off = None, 0
        if ino == st.st_ino and off <= st.st_size:
            self.fh.seek(off)
        else:
            self.fh.seek(0)  # new or rotated file: read from start
        self.buf = b""

    def _save(self):
        if self.fh:
            st = os.fstat(self.fh.fileno())
            db.set_state(self.conn, self.key, f"{st.st_ino}:{self.fh.tell() - len(self.buf)}")

    def lines(self):
        """Return newly completed lines (bytes, without newline)."""
        if self.fh is None:
            self._open()
            if self.fh is None:
                return []
        out = []
        # Truncated in place (copytruncate)?
        if os.fstat(self.fh.fileno()).st_size < self.fh.tell():
            self.fh.seek(0)
            self.buf = b""
        chunk = self.fh.read(MAX_READ)
        if chunk:
            self.buf += chunk
            *complete, self.buf = self.buf.split(b"\n")
            out.extend(c for c in complete if c.strip())
        # Rotated (path now points to a different file)? Drain old, reopen next poll.
        try:
            rotated = os.stat(self.path).st_ino != os.fstat(self.fh.fileno()).st_ino
        except FileNotFoundError:
            rotated = True
        if rotated and not chunk:
            if self.buf.strip():
                out.append(self.buf)
            self.fh.close()
            self.fh = None
            self.buf = b""
            db.set_state(self.conn, self.key, "")
            return out
        self._save()
        return out
