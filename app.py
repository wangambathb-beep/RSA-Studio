"""Flask application for the local RSA Studio learning tool."""

from flask import Flask, jsonify, render_template, request, session
from math import isqrt
from functools import wraps
import os
import re
import secrets
import sqlite3
import time
import uuid
from datetime import timedelta
from werkzeug.security import check_password_hash, generate_password_hash

import database
from rsa_engine import (GENERATE_KEYS_CONTROLLER, GCD, IS_PRIME, KEY_GENERATION_LOG,
                       RSAError, RUN_EXECUTION_CONTROLLER, VALIDATE_KEYS)
from key_vault import open_private_key, seal_private_key

app = Flask(__name__)
app.secret_key = database.load_session_secret()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=os.environ.get("RSA_STUDIO_HTTPS", "").lower() == "true",
                  PERMANENT_SESSION_LIFETIME=timedelta(hours=12))
database.initialize_database()
temporary_candidates = {}


@app.before_request
def require_csrf_token():
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        expected = session.get("csrf_token")
        supplied = request.headers.get("X-CSRF-Token")
        if not expected or not supplied or not secrets.compare_digest(expected, supplied):
            return api_error("Your session token is missing or expired. Refresh the page and try again.", 403)


def body():
    return request.get_json(silent=True) or {}


def api_error(error, status=400):
    return jsonify({"error": str(error)}), status


def current_user_id():
    return session.get("user_id")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user_id = current_user_id()
        if not user_id:
            return api_error("Please sign in to continue.", 401)
        if session.get("auth_version") != database.get_user_session_version(user_id):
            session.clear()
            return api_error("Please sign in to continue.", 401)
        return view(*args, **kwargs)
    return wrapped


def candidate_list(user_id):
    now = time.time()
    for owner_id, bucket in list(temporary_candidates.items()):
        for cid in [cid for cid, candidate in bucket.items() if candidate["expires"] < now]:
            del bucket[cid]
        if not bucket:
            temporary_candidates.pop(owner_id, None)
    bucket = temporary_candidates.get(user_id, {})
    return bucket


@app.get("/")
def home():
    return render_template("index.html")


@app.get("/auth/state")
def auth_state():
    user_id = current_user_id()
    if user_id and session.get("auth_version") != database.get_user_session_version(user_id):
        session.clear()
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    user_id = current_user_id()
    user = database.get_user(user_id) if user_id else None
    migration = database.legacy_import_status(user_id) if user_id else {"available": False}
    return jsonify({"user": user, "csrf_token": session["csrf_token"],
                    "legacy_migration": migration})


@app.post("/auth/register")
def register():
    data = body()
    username = str(data.get("username", "")).strip()
    email = str(data.get("email", "")).strip().lower()
    password = data.get("password")
    confirmation = data.get("confirm_password")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
        return api_error("Username must be 3–32 characters using letters, numbers, dots, underscores or hyphens.")
    if len(email) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        return api_error("Enter a valid email address.")
    if not isinstance(password, str) or len(password) < 10 or len(password) > 1024:
        return api_error("Choose a password with at least 10 characters.")
    if password != confirmation:
        return api_error("Password and confirmation do not match.")
    if database.registration_blocked_by_legacy_decision():
        return api_error("The first account must decide whether to import existing local keys before another account can register.", 409)
    try:
        user_id, migration = database.create_user(username, email, generate_password_hash(password, method="scrypt:32768:8:1"))
    except Exception as error:
        if "UNIQUE constraint failed" in str(error):
            return api_error("That username or email address is already registered.", 409)
        if isinstance(error, sqlite3.Error):
            return api_error("The account database is temporarily unavailable. Please retry.", 503)
        raise
    session.clear()
    session["user_id"] = user_id
    session["auth_version"] = database.get_user_session_version(user_id)
    session["csrf_token"] = secrets.token_urlsafe(32)
    session.permanent = True
    return jsonify({"user": database.get_user(user_id), "csrf_token": session["csrf_token"],
                    "legacy_migration": migration}), 201


@app.post("/auth/login")
def login():
    data = body()
    identifier = str(data.get("identifier", "")).strip()
    password = data.get("password")
    try:
        user = database.get_user_by_login(identifier) if identifier else None
    except sqlite3.Error:
        return api_error("The account database is temporarily unavailable. Please retry.", 503)
    if not user or not isinstance(password, str) or len(password) > 1024 or not check_password_hash(user["password_hash"], password):
        return api_error("The username/email or password is incorrect.", 401)
    session.clear()
    session["user_id"] = user["id"]
    session["auth_version"] = user["session_version"]
    session["csrf_token"] = secrets.token_urlsafe(32)
    session.permanent = True
    return jsonify({"user": database.get_user(user["id"]), "csrf_token": session["csrf_token"],
                    "legacy_migration": database.legacy_import_status(user["id"])})


@app.post("/auth/logout")
@login_required
def logout():
    temporary_candidates.pop(current_user_id(), None)
    session.clear()
    return jsonify({"message": "Signed out."})


@app.post("/auth/password")
@login_required
def change_password():
    data = body()
    user_id = current_user_id()
    old_password = data.get("current_password", "")
    new_password = data.get("new_password", "")
    if not isinstance(old_password, str) or len(old_password) > 1024:
        return api_error("Enter your current account password.")
    if not isinstance(new_password, str) or len(new_password) < 10 or len(new_password) > 1024:
        return api_error("Choose a new password with at least 10 characters.")
    new_hash = generate_password_hash(new_password, method="scrypt:32768:8:1")
    try:
        database.rotate_account_password(user_id, old_password, new_password, new_hash,
                                         check_password_hash, open_private_key, seal_private_key)
    except ValueError as error:
        return api_error(error, 401 if "current password" in str(error) else 400)
    session.clear()
    session["user_id"] = user_id
    session["auth_version"] = database.get_user_session_version(user_id)
    session["csrf_token"] = secrets.token_urlsafe(32)
    session.permanent = True
    return jsonify({"csrf_token": session["csrf_token"], "message": "Password changed and archived private keys re-encrypted."})


@app.post("/auth/legacy-migration")
@login_required
def legacy_migration():
    data = body()
    if not isinstance(data.get("import"), bool):
        return api_error("Choose whether to import the existing local data.")
    password = data.get("password", "")
    if not isinstance(password, str) or len(password) > 1024:
        return api_error("Enter your account password to authorize the migration.")
    try:
        result = database.complete_legacy_import(current_user_id(), password, data["import"],
                                                 check_password_hash, seal_private_key)
        return jsonify({"message": "Existing local data imported." if result["imported"] else "The legacy data was left untouched.",
                        **result})
    except ValueError as error:
        return api_error(error)


@app.post("/generate-keys")
@login_required
def generate_keys():
    try:
        user_id = current_user_id()
        if database.legacy_import_status(user_id)["available"]:
            raise RSAError("Choose whether to import existing local keys before generating new candidates.")
        bucket = candidate_list(user_id)
        if len(bucket) >= 20:
            raise RSAError("You have 20 temporary candidates. Remove or clear candidates before generating more.")
        result = GENERATE_KEYS_CONTROLLER()
        candidate_id = uuid.uuid4().hex
        bucket[candidate_id] = {"candidate_id": candidate_id, "key": result["key"],
                                "calculations": result["calculations"], "expires": time.time() + 1800}
        temporary_candidates[user_id] = bucket
        return jsonify({"candidate": {"candidate_id": candidate_id, "public_key": result["public_key"],
                                       "calculations": result["calculations"]},
                        "message": "Temporary key candidate generated. Confirm it to save it to your archive."})
    except RSAError as error:
        return api_error(error)


@app.get("/keys/candidates")
@login_required
def list_candidates():
    candidates = candidate_list(current_user_id())
    return jsonify({"candidates": [{"candidate_id": cid,
                                    "public_key": {"e": item["key"]["e"], "n": item["key"]["n"]},
                                    "calculations": item["calculations"]}
                                   for cid, item in candidates.items()]})


@app.delete("/keys/candidates/<candidate_id>")
@login_required
def delete_candidate(candidate_id):
    bucket = candidate_list(current_user_id())
    if candidate_id not in bucket:
        return api_error("Temporary candidate not found.", 404)
    del bucket[candidate_id]
    return jsonify({"message": "Temporary candidate removed."})


@app.delete("/keys/candidates")
@login_required
def clear_candidates():
    temporary_candidates.pop(current_user_id(), None)
    return jsonify({"message": "Temporary candidates cleared."})


@app.post("/keys/confirm")
@login_required
def confirm_candidates():
    data = body()
    selected = data.get("candidate_ids")
    password = data.get("password", "")
    active_candidate_id = data.get("active_candidate_id")
    if (not isinstance(selected, list) or not selected or len(selected) > 20
            or any(not isinstance(candidate_id, str) or not re.fullmatch(r"[a-f0-9]{32}", candidate_id) for candidate_id in selected)
            or len(set(selected)) != len(selected)):
        return api_error("Select one or more distinct temporary candidates.")
    if not isinstance(active_candidate_id, str) or not re.fullmatch(r"[a-f0-9]{32}", active_candidate_id):
        return api_error("Choose which selected candidate should become active.")
    if not isinstance(password, str) or len(password) > 1024 or not check_password_hash(database.get_user_password_hash(current_user_id()) or "", password):
        return api_error("The account password is incorrect.", 401)
    bucket = candidate_list(current_user_id())
    if any(candidate_id not in bucket for candidate_id in selected):
        return api_error("A selected temporary candidate is missing or expired.", 409)
    candidates = [bucket[candidate_id] for candidate_id in selected]
    try:
        active_id = database.save_confirmed_key_batch(current_user_id(), candidates,
                    active_candidate_id, password, seal_private_key)
    except OverflowError as error:
        return api_error(error, 409)
    except ValueError as error:
        return api_error(error)
    temporary_candidates.pop(current_user_id(), None)
    return jsonify({"active_key_id": active_id, "keys": database.list_confirmed_keys(current_user_id()),
                    "message": "Selected key pairs saved. Other temporary candidates were discarded."})


@app.post("/run-execution")
@login_required
def run_execution():
    data = body()
    mode = data.get("mode", "encrypt")
    try:
        user_id = current_user_id()
        recipient = None
        recipient_id = data.get("recipient_id") or ("owner" if mode == "encrypt" else None)
        if mode == "encrypt" and recipient_id:
            if str(recipient_id) == "owner":
                recipient = database.get_active_public_key(user_id)
                if not recipient:
                    raise RSAError("Confirm a key pair and activate it before encrypting for yourself.")
                recipient["name"] = "My Key (You)"
                recipient["key_id"] = recipient["id"]
            else:
                recipient = database.get_contact(user_id, int(recipient_id))
                if not recipient:
                    raise RSAError("That saved recipient could not be found.")
        if mode == "decrypt":
            key_id = data.get("key_id")
            if key_id is not None and (not isinstance(key_id, str) or not re.fullmatch(r"K[0-9A-F]{32}", key_id)):
                raise RSAError("The message contains an invalid recipient Key ID.")
            if not key_id:
                key = database.get_active_public_key(user_id)
                key_id = key["id"] if key else None
            record = database.get_confirmed_key(user_id, key_id) if key_id else None
            if not record:
                raise RSAError("The requested private key was not found in your archive.")
            supplied_public = data.get("recipient_public_key")
            if supplied_public is not None:
                if (not isinstance(supplied_public, dict)
                        or supplied_public.get("e") != record["e"]
                        or supplied_public.get("n") != record["n"]):
                    raise RSAError("This package's public key does not match the selected private key.")
            password = data.get("password", "")
            if not isinstance(password, str) or len(password) > 1024:
                raise RSAError("Enter the account password to unlock this private key.")
            try:
                owner_key = open_private_key(record["private_blob"], record["private_salt"], password, user_id, key_id)
            except Exception:
                raise RSAError("The private-key password is incorrect or the protected key could not be opened.")
        else:
            owner_key = None
        if mode == "encrypt" and recipient is None:
            raise RSAError("Choose a recipient public key before encrypting.")
        result = RUN_EXECUTION_CONTROLLER(mode, data, owner_key=owner_key, recipient_key=recipient)
        if recipient:
            result["recipient"] = {"id": recipient["id"], "name": recipient["name"],
                                   # For contacts this must be the original owner's Key ID.
                                   # Never substitute the local contact row ID.
                                   "key_id": recipient.get("key_id"),
                                   "e": recipient["e"], "n": recipient["n"]}
        else:
            result["recipient"] = {"id": recipient_id, "name": "My Key (You)",
                                   "key_id": recipient.get("id"), "e": recipient["e"], "n": recipient["n"]} if mode == "encrypt" else None
        if mode == "decrypt":
            result["key_id"] = record["key_id"]
            result["key_status"] = record["status"]
        return jsonify(result)
    except RSAError as error:
        return api_error(error)
    except (KeyError, TypeError, ValueError):
        return api_error("The request contained invalid values.")


@app.get("/work-log")
@login_required
def get_work_log():
    mode = request.args.get("mode")
    if mode not in (None, "encrypt", "decrypt"):
        return api_error("Unknown work-log mode.")
    return jsonify({"entries": database.list_work_log(current_user_id(), mode)})


@app.post("/work-log")
@login_required
def add_work_log():
    data = body()
    mode = data.get("mode")
    label = str(data.get("label", "")).strip()
    input_text = data.get("input_text")
    output_text = data.get("output_text")
    key_id = data.get("recipient_key_id")
    if mode not in ("encrypt", "decrypt"):
        return api_error("Unknown work-log mode.")
    if (not label or len(label) > 80 or not isinstance(input_text, str)
            or not isinstance(output_text, str) or len(input_text) > 100000
            or len(output_text) > 100000):
        return api_error("The work-log entry is invalid or too large.")
    if key_id is not None and (not isinstance(key_id, str) or not re.fullmatch(r"K[0-9A-F]{32}", key_id)):
        return api_error("The work-log Key ID is invalid.")
    return jsonify(database.add_work_log_entry(current_user_id(), mode, key_id, label, input_text, output_text)), 201


@app.get("/keys")
@login_required
def keys():
    user_id = current_user_id()
    owner = database.get_active_public_key(user_id)
    return jsonify({"owner": owner, "keys": database.list_confirmed_keys(user_id),
                    "friends": database.list_contacts(user_id),
                    "archive": {"count": len(database.list_confirmed_keys(user_id)), "limit": 10},
                    "calculations": []})


@app.put("/keys/<key_id>/activate")
@login_required
def activate_key(key_id):
    if not database.activate_confirmed_key(current_user_id(), key_id):
        return api_error("Key not found in your archive.", 404)
    return jsonify({"keys": database.list_confirmed_keys(current_user_id()), "message": "Key activated."})


@app.delete("/keys/<key_id>")
@login_required
def delete_key(key_id):
    if not database.delete_archived_key(current_user_id(), key_id):
        return api_error("Only an archived key in your account can be deleted.", 409)
    return jsonify({"message": "Archived key permanently deleted.", "keys": database.list_confirmed_keys(current_user_id())})


@app.post("/keys/<key_id>/generation-log")
@login_required
def key_generation_log(key_id):
    if not re.fullmatch(r"K[0-9A-F]{32}", key_id):
        return api_error("Key ID is not valid.")
    data = body()
    password = data.get("password", "")
    if not isinstance(password, str) or len(password) > 1024:
        return api_error("Enter the account password to unlock this key.")
    record = database.get_confirmed_key(current_user_id(), key_id)
    if not record:
        return api_error("Key not found in your archive.", 404)
    try:
        key = open_private_key(record["private_blob"], record["private_salt"], password,
                               current_user_id(), key_id)
    except Exception:
        return api_error("The password is incorrect or the protected key could not be opened.", 401)
    return jsonify({"calculations": KEY_GENERATION_LOG(key)})


def validate_friend(data):
    name = str(data.get("name", "")).strip()
    if not name or len(name) > 50:
        raise RSAError("Enter a friend name from 1 to 50 characters.")
    key = VALIDATE_KEYS({"e": data.get("e"), "n": data.get("n")})
    key_id = data.get("key_id")
    if key_id and not re.fullmatch(r"K[0-9A-F]{32}", str(key_id)):
        raise RSAError("The recipient Key ID is not valid.")
    if key["e"] <= 1 or key["e"] >= key["n"]:
        raise RSAError("The public exponent must be greater than 1 and smaller than the modulus.")
    if key["n"] > 250000:
        raise RSAError("This teaching version accepts friend moduli up to 250,000.")
    # Friends share only (e, n). For this small-key demo, factor n to check that
    # it is a product of two distinct primes and that e is coprime to φ(n).
    p = next((factor for factor in range(2, isqrt(key["n"]) + 1)
              if key["n"] % factor == 0), None)
    if p is None or not IS_PRIME(p) or not IS_PRIME(key["n"] // p) or p == key["n"] // p:
        raise RSAError("The modulus must be the product of two distinct primes.")
    phi = (p - 1) * (key["n"] // p - 1)
    if GCD(key["e"], phi) != 1:
        raise RSAError("The public exponent must be coprime to the modulus totient.")
    return name, key["e"], key["n"]


@app.post("/friends")
@login_required
def add_friend():
    try:
        name, e, n = validate_friend(body())
        return jsonify(database.save_contact(current_user_id(), name, e, n, body().get("key_id"))), 201
    except RSAError as error:
        return api_error(error)
    except Exception as error:
        if "UNIQUE constraint failed" in str(error):
            return api_error("A friend with that name already exists.", 409)
        raise


@app.put("/friends/<int:friend_id>")
@login_required
def update_friend(friend_id):
    if not database.get_contact(current_user_id(), friend_id):
        return api_error("Friend not found.", 404)
    try:
        name, e, n = validate_friend(body())
        return jsonify(database.save_contact(current_user_id(), name, e, n, body().get("key_id"), friend_id))
    except RSAError as error:
        return api_error(error)
    except Exception as error:
        if "UNIQUE constraint failed" in str(error):
            return api_error("A friend with that name already exists.", 409)
        raise


@app.delete("/friends/<int:friend_id>")
@login_required
def remove_friend(friend_id):
    if not database.delete_contact(current_user_id(), friend_id):
        return api_error("Friend not found.", 404)
    return jsonify({"message": "Friend public key removed."})


@app.post("/settings/reset")
@login_required
def reset_data():
    return api_error("Resetting all account data is disabled. Manage individual contacts and archived keys instead.", 403)


if __name__ == "__main__":
    app.run(debug=os.environ.get("RSA_STUDIO_DEBUG", "").lower() == "true")
