"""Bounded, process-local SQLite sandboxes for anonymous public demo visitors."""
from collections import OrderedDict
import secrets
import sqlite3
import threading
import time


class PublicSessions:
    """Caller holds lock while a request uses a session DB. No files or user accounts."""
    def __init__(self, capacity=64, lifetime=3600):
        self.capacity = capacity
        self.lifetime = lifetime
        self.lock = threading.RLock()
        self.template = self.connection()
        self.sessions = OrderedDict()

    @staticmethod
    def connection():
        conn = sqlite3.connect(":memory:", check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def discard(self, key):
        item = self.sessions.pop(key, None)
        if item:
            item[1].close()

    def expire(self):
        now = time.monotonic()
        for key, (created, _) in list(self.sessions.items()):
            if now - created >= self.lifetime:
                self.discard(key)

    def get(self, key):
        self.expire()
        if not isinstance(key, str) or key not in self.sessions:
            return None
        self.sessions.move_to_end(key)
        return self.sessions[key][1]

    def create(self):
        self.expire()
        while len(self.sessions) >= self.capacity:
            self.discard(next(iter(self.sessions)))
        key = secrets.token_urlsafe(24)
        conn = self.connection()
        self.template.backup(conn)
        self.sessions[key] = (time.monotonic(), conn)
        return key, conn
