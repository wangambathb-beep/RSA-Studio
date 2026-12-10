"""Small SQLite storage layer for the local RSA Studio demonstration."""

import os
import sqlite3
from datetime import datetime, timezone


DATABASE_PATH = os.path.join(os.path.dirname(__file__), "instance", "rsa_studio.db")


def connect():
    os.makedirs(os.path.dirname(DATABASE_PATH), exist_ok=True)
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize_database():
    with connect() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS owner_key (
            id INTEGER PRIMARY KEY CHECK (id = 1), p INTEGER NOT NULL, q INTEGER NOT NULL,
            n INTEGER NOT NULL, phi INTEGER NOT NULL, e INTEGER NOT NULL, d INTEGER NOT NULL,
            created_at TEXT NOT NULL)""")
        db.execute("""CREATE TABLE IF NOT EXISTS friends (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL COLLATE NOCASE UNIQUE,
            e INTEGER NOT NULL, n INTEGER NOT NULL, created_at TEXT NOT NULL)""")


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def save_owner_key(key):
    with connect() as db:
        db.execute("""INSERT INTO owner_key (id,p,q,n,phi,e,d,created_at)
            VALUES (1,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
            p=excluded.p,q=excluded.q,n=excluded.n,phi=excluded.phi,e=excluded.e,
            d=excluded.d,created_at=excluded.created_at""",
                   (key["p"], key["q"], key["n"], key["phi"], key["e"], key["d"], now()))


def get_owner_key():
    with connect() as db:
        row = db.execute("SELECT * FROM owner_key WHERE id=1").fetchone()
    return dict(row) if row else None


def list_friends():
    with connect() as db:
        return [dict(row) for row in db.execute("SELECT * FROM friends ORDER BY name COLLATE NOCASE")]


def get_friend(friend_id):
    with connect() as db:
        row = db.execute("SELECT * FROM friends WHERE id=?", (friend_id,)).fetchone()
    return dict(row) if row else None


def save_friend(name, e, n, friend_id=None):
    with connect() as db:
        if friend_id is None:
            cursor = db.execute("INSERT INTO friends(name,e,n,created_at) VALUES(?,?,?,?)",
                                (name, e, n, now()))
            friend_id = cursor.lastrowid
        else:
            db.execute("UPDATE friends SET name=?,e=?,n=? WHERE id=?", (name, e, n, friend_id))
    return get_friend(friend_id)


def delete_friend(friend_id):
    with connect() as db:
        cursor = db.execute("DELETE FROM friends WHERE id=?", (friend_id,))
    return cursor.rowcount > 0


def reset_demo_data():
    with connect() as db:
        db.execute("DELETE FROM friends")
        db.execute("DELETE FROM owner_key")
