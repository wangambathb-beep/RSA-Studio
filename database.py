"""Small SQLite storage layer for the local RSA Studio demonstration."""

import os
import sqlite3
import secrets
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone


DATABASE_PATH = os.path.join(os.path.dirname(__file__), "instance", "rsa_studio.db")
SECRET_PATH = os.path.join(os.path.dirname(__file__), "instance", "flask.secret")


def load_session_secret():
    """Use a deployment secret, or persist a private local-development secret."""
    configured = os.environ.get("RSA_STUDIO_SECRET_KEY")
    if configured:
        return configured
    os.makedirs(os.path.dirname(SECRET_PATH), exist_ok=True)
    try:
        with open(SECRET_PATH, "x", encoding="ascii") as secret_file:
            secret_file.write(secrets.token_urlsafe(48))
    except FileExistsError:
        pass
    with open(SECRET_PATH, "r", encoding="ascii") as secret_file:
        return secret_file.read().strip()


@contextmanager
def connect():
    os.makedirs(os.path.dirname(DATABASE_PATH), exist_ok=True)
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def initialize_database():
    with connect() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS owner_key (
            id INTEGER PRIMARY KEY CHECK (id = 1), p INTEGER NOT NULL, q INTEGER NOT NULL,
            n INTEGER NOT NULL, phi INTEGER NOT NULL, e INTEGER NOT NULL, d INTEGER NOT NULL,
            created_at TEXT NOT NULL)""")
        db.execute("""CREATE TABLE IF NOT EXISTS friends (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL COLLATE NOCASE UNIQUE,
            e INTEGER NOT NULL, n INTEGER NOT NULL, created_at TEXT NOT NULL)""")
        # Add the account-based archive alongside the original local demo tables.
        # Legacy records are deliberately left untouched until the user chooses
        # how to migrate them.
        db.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL COLLATE NOCASE UNIQUE,
            email TEXT NOT NULL COLLATE NOCASE UNIQUE,
            password_hash TEXT NOT NULL,
            session_version INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL)""")
        user_columns = {row[1] for row in db.execute("PRAGMA table_info(users)")}
        if "session_version" not in user_columns:
            db.execute("ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 1")
        db.execute("""CREATE TABLE IF NOT EXISTS rsa_keys (
            key_id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            status TEXT NOT NULL CHECK(status IN ('active','archived')),
            e INTEGER NOT NULL,
            n INTEGER NOT NULL,
            private_blob BLOB NOT NULL,
            private_salt BLOB NOT NULL,
            created_at TEXT NOT NULL)""")
        db.execute("CREATE INDEX IF NOT EXISTS rsa_keys_user_created ON rsa_keys(user_id, created_at)")
        db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS rsa_keys_one_active_per_user
            ON rsa_keys(user_id) WHERE status='active'""")
        db.execute("""CREATE TABLE IF NOT EXISTS contacts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            name TEXT NOT NULL COLLATE NOCASE,
            key_id TEXT,
            e INTEGER NOT NULL,
            n INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(user_id, name))""")
        db.execute("""CREATE TABLE IF NOT EXISTS work_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            mode TEXT NOT NULL CHECK(mode IN ('encrypt','decrypt')),
            recipient_key_id TEXT,
            label TEXT NOT NULL,
            input_text TEXT NOT NULL,
            output_text TEXT NOT NULL,
            created_at TEXT NOT NULL)""")
        db.execute("CREATE INDEX IF NOT EXISTS work_log_user_created ON work_log(user_id, created_at DESC)")
        db.execute("""CREATE TABLE IF NOT EXISTS application_state (
            name TEXT PRIMARY KEY,
            value TEXT NOT NULL)""")
        db.execute("""CREATE TABLE IF NOT EXISTS issued_key_ids (
            key_id TEXT PRIMARY KEY,
            issued_at TEXT NOT NULL)""")


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _new_key_id():
    return "K" + uuid.uuid4().hex.upper()


def create_user(username, email, password_hash):
    with connect() as db:
        cursor = db.execute("INSERT INTO users(username,email,password_hash,created_at) VALUES(?,?,?,?)",
                            (username, email, password_hash, now()))
        user_id = cursor.lastrowid
        count = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        decided = db.execute("SELECT value FROM application_state WHERE name='legacy_migration'").fetchone()
        if count == 1 and not decided:
            owner_exists = db.execute("SELECT 1 FROM owner_key WHERE id=1").fetchone() is not None
            friend_count = db.execute("SELECT COUNT(*) FROM friends").fetchone()[0]
            if owner_exists or friend_count:
                return user_id, {"available": True, "owner_key": owner_exists,
                                 "public_keys": friend_count}
            db.execute("INSERT INTO application_state(name,value) VALUES('legacy_migration','no_data')")
    return user_id, {"available": False, "owner_key": False, "public_keys": 0}


def get_user_by_login(identifier):
    with connect() as db:
        row = db.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE",
                         (identifier, identifier)).fetchone()
    return dict(row) if row else None


def get_user(user_id):
    with connect() as db:
        row = db.execute("SELECT id,username,email,created_at FROM users WHERE id=?", (user_id,)).fetchone()
    return dict(row) if row else None


def get_user_password_hash(user_id):
    with connect() as db:
        row = db.execute("SELECT password_hash FROM users WHERE id=?", (user_id,)).fetchone()
    return row[0] if row else None


def get_user_session_version(user_id):
    with connect() as db:
        row = db.execute("SELECT session_version FROM users WHERE id=?", (user_id,)).fetchone()
    return int(row[0]) if row else None


def rotate_account_password(user_id, old_password, new_password, new_password_hash, password_check, open_key, seal_key):
    """Re-encrypt every archived key and update the verifier in one transaction."""
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        user = db.execute("SELECT password_hash FROM users WHERE id=?", (user_id,)).fetchone()
        if not user or not password_check(user[0], old_password):
            raise ValueError("The current password is incorrect.")
        rows = db.execute("SELECT * FROM rsa_keys WHERE user_id=?", (user_id,)).fetchall()
        for row in rows:
            key = open_key(row["private_blob"], row["private_salt"], old_password, user_id, row["key_id"])
            blob, salt_nonce = seal_key(key, new_password, user_id, row["key_id"])
            db.execute("UPDATE rsa_keys SET private_blob=?,private_salt=? WHERE user_id=? AND key_id=?",
                       (blob, salt_nonce, user_id, row["key_id"]))
        db.execute("UPDATE users SET password_hash=?,session_version=session_version+1 WHERE id=?",
                   (new_password_hash, user_id))


def registration_blocked_by_legacy_decision():
    with connect() as db:
        users = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        decision = db.execute("SELECT 1 FROM application_state WHERE name='legacy_migration'").fetchone()
    if users == 0 or decision:
        return False
    with connect() as db:
        owner = db.execute("SELECT 1 FROM owner_key WHERE id=1").fetchone() is not None
        friends = db.execute("SELECT 1 FROM friends LIMIT 1").fetchone() is not None
    return owner or friends


def list_confirmed_keys(user_id):
    with connect() as db:
        return [dict(row) for row in db.execute(
            "SELECT key_id AS id,user_id,status,e,n,created_at FROM rsa_keys WHERE user_id=? ORDER BY created_at,key_id",
            (user_id,))]


def get_confirmed_key(user_id, key_id):
    with connect() as db:
        row = db.execute("SELECT * FROM rsa_keys WHERE user_id=? AND key_id=?", (user_id, key_id)).fetchone()
    return dict(row) if row else None


def save_confirmed_key_batch(user_id, candidates, active_candidate_id, password, seal_key):
    """Add a selected candidate batch and switch the active key atomically."""
    if not candidates or not active_candidate_id:
        raise ValueError("Choose one selected key pair to make active.")
    ids = {candidate["candidate_id"] for candidate in candidates}
    if active_candidate_id not in ids:
        raise ValueError("The active key must be one of the selected candidates.")
    prepared = []
    for candidate in candidates:
        key_id = _new_key_id()
        blob, salt_nonce = seal_key(candidate["key"], password, user_id, key_id)
        prepared.append((candidate, key_id, blob, salt_nonce))
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        user = db.execute("SELECT password_hash FROM users WHERE id=?", (user_id,)).fetchone()
        if not user:
            raise ValueError("Account not found.")
        count = db.execute("SELECT COUNT(*) FROM rsa_keys WHERE user_id=?", (user_id,)).fetchone()[0]
        if count + len(candidates) > 10:
            raise OverflowError("The key archive limit is 10 confirmed key pairs.")
        db.execute("UPDATE rsa_keys SET status='archived' WHERE user_id=? AND status='active'", (user_id,))
        active_key_id = None
        for candidate, key_id, blob, salt_nonce in prepared:
            status = "active" if candidate["candidate_id"] == active_candidate_id else "archived"
            db.execute("""INSERT INTO rsa_keys(key_id,user_id,status,e,n,private_blob,private_salt,created_at)
                VALUES(?,?,?,?,?,?,?,?)""", (key_id, user_id, status, candidate["key"]["e"],
                candidate["key"]["n"], blob, salt_nonce, now()))
            db.execute("INSERT INTO issued_key_ids(key_id,issued_at) VALUES(?,?)", (key_id, now()))
            if status == "active": active_key_id = key_id
    return active_key_id


def activate_confirmed_key(user_id, key_id):
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        target = db.execute("SELECT status FROM rsa_keys WHERE user_id=? AND key_id=?", (user_id, key_id)).fetchone()
        if not target:
            return False
        if target["status"] == "active":
            return True
        db.execute("UPDATE rsa_keys SET status='archived' WHERE user_id=? AND status='active'", (user_id,))
        db.execute("UPDATE rsa_keys SET status='active' WHERE user_id=? AND key_id=?", (user_id, key_id))
    return True


def delete_archived_key(user_id, key_id):
    with connect() as db:
        cursor = db.execute("DELETE FROM rsa_keys WHERE user_id=? AND key_id=? AND status='archived'", (user_id, key_id))
    return cursor.rowcount > 0


def get_active_public_key(user_id):
    with connect() as db:
        row = db.execute("SELECT key_id AS id,e,n,status FROM rsa_keys WHERE user_id=? AND status='active'", (user_id,)).fetchone()
    return dict(row) if row else None


def list_contacts(user_id):
    with connect() as db:
        return [dict(row) for row in db.execute("SELECT * FROM contacts WHERE user_id=? ORDER BY name COLLATE NOCASE", (user_id,))]


def get_contact(user_id, contact_id):
    with connect() as db:
        row = db.execute("SELECT * FROM contacts WHERE user_id=? AND id=?", (user_id, contact_id)).fetchone()
    return dict(row) if row else None


def save_contact(user_id, name, e, n, key_id=None, contact_id=None):
    with connect() as db:
        if contact_id is None:
            cursor = db.execute("INSERT INTO contacts(user_id,name,key_id,e,n,created_at) VALUES(?,?,?,?,?,?)",
                                (user_id, name, key_id, e, n, now()))
            contact_id = cursor.lastrowid
        else:
            cursor = db.execute("UPDATE contacts SET name=?,key_id=?,e=?,n=? WHERE user_id=? AND id=?",
                                (name, key_id, e, n, user_id, contact_id))
            if not cursor.rowcount:
                return None
    return get_contact(user_id, contact_id)


def delete_contact(user_id, contact_id):
    with connect() as db:
        cursor = db.execute("DELETE FROM contacts WHERE user_id=? AND id=?", (user_id, contact_id))
    return cursor.rowcount > 0


def add_work_log_entry(user_id, mode, recipient_key_id, label, input_text, output_text):
    with connect() as db:
        cursor = db.execute("""INSERT INTO work_log(user_id,mode,recipient_key_id,label,input_text,output_text,created_at)
            VALUES(?,?,?,?,?,?,?)""", (user_id, mode, recipient_key_id, label, input_text, output_text, now()))
        row = db.execute("SELECT id,mode,recipient_key_id,label,input_text,output_text,created_at FROM work_log WHERE id=? AND user_id=?",
                         (cursor.lastrowid, user_id)).fetchone()
    return dict(row)


def list_work_log(user_id, mode=None, limit=100):
    with connect() as db:
        if mode:
            rows = db.execute("""SELECT id,mode,recipient_key_id,label,input_text,output_text,created_at
                FROM work_log WHERE user_id=? AND mode=? ORDER BY id DESC LIMIT ?""", (user_id, mode, limit)).fetchall()
        else:
            rows = db.execute("""SELECT id,mode,recipient_key_id,label,input_text,output_text,created_at
                FROM work_log WHERE user_id=? ORDER BY id DESC LIMIT ?""", (user_id, limit)).fetchall()
    return [dict(row) for row in rows]


def legacy_import_status(user_id):
    with connect() as db:
        first_user = db.execute("SELECT MIN(id) FROM users").fetchone()[0]
        decision = db.execute("SELECT value FROM application_state WHERE name='legacy_migration'").fetchone()
        if decision or first_user != user_id:
            return {"available": False, "owner_key": False, "public_keys": 0}
        owner = db.execute("SELECT 1 FROM owner_key WHERE id=1").fetchone() is not None
        friends = db.execute("SELECT COUNT(*) FROM friends").fetchone()[0]
    return {"available": owner or bool(friends), "owner_key": owner, "public_keys": friends}


def complete_legacy_import(user_id, password, import_data, password_check, seal_key):
    """One-time explicit move; rollback leaves every legacy row untouched."""
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        first_user = db.execute("SELECT MIN(id) FROM users").fetchone()[0]
        if first_user != user_id:
            raise ValueError("Only the first account can decide how to handle existing local keys.")
        if db.execute("SELECT 1 FROM application_state WHERE name='legacy_migration'").fetchone():
            raise ValueError("The existing local data migration has already been completed.")
        user = db.execute("SELECT password_hash FROM users WHERE id=?", (user_id,)).fetchone()
        if not user or not password_check(user[0], password):
            raise ValueError("The password is incorrect.")
        owner = db.execute("SELECT * FROM owner_key WHERE id=1").fetchone()
        friends = db.execute("SELECT * FROM friends ORDER BY id").fetchall()
        imported_key_id = None
        if import_data:
            if db.execute("SELECT COUNT(*) FROM rsa_keys WHERE user_id=?", (user_id,)).fetchone()[0]:
                raise ValueError("Import requires an empty key archive.")
            if owner:
                key = {name: int(owner[name]) for name in ("p", "q", "n", "phi", "e", "d")}
                imported_key_id = _new_key_id()
                blob, salt_nonce = seal_key(key, password, user_id, imported_key_id)
                db.execute("""INSERT INTO rsa_keys(key_id,user_id,status,e,n,private_blob,private_salt,created_at)
                    VALUES(?,?,'active',?,?,?,?,?)""",
                    (imported_key_id, user_id, key["e"], key["n"], blob, salt_nonce, owner["created_at"]))
                db.execute("INSERT INTO issued_key_ids(key_id,issued_at) VALUES(?,?)", (imported_key_id, now()))
            for friend in friends:
                db.execute("""INSERT INTO contacts(user_id,name,e,n,created_at)
                    VALUES(?,?,?,?,?)""", (user_id, friend["name"], friend["e"], friend["n"], friend["created_at"]))
            db.execute("DELETE FROM owner_key WHERE id=1")
            db.execute("DELETE FROM friends")
            decision = "imported"
        else:
            decision = "kept_legacy"
        db.execute("INSERT INTO application_state(name,value) VALUES('legacy_migration',?)", (decision,))
    return {"imported_key_id": imported_key_id, "public_keys": len(friends) if import_data else 0,
            "imported": bool(import_data)}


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
