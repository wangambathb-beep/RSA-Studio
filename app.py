"""Flask application for the local RSA Studio learning tool."""

from flask import Flask, jsonify, render_template, request
from math import isqrt

import database
from rsa_engine import (GENERATE_KEYS_CONTROLLER, GCD, IS_PRIME, KEY_GENERATION_LOG,
                       RSAError, RUN_EXECUTION_CONTROLLER, VALIDATE_KEYS)

app = Flask(__name__)
database.initialize_database()


def body():
    return request.get_json(silent=True) or {}


def api_error(error, status=400):
    return jsonify({"error": str(error)}), status


@app.get("/")
def home():
    return render_template("index.html")


@app.post("/generate-keys")
def generate_keys():
    try:
        result = GENERATE_KEYS_CONTROLLER()
        database.save_owner_key(result["key"])
        return jsonify({**result, "message": "Keys generated and saved on this device."})
    except RSAError as error:
        return api_error(error, 500)


@app.post("/run-execution")
def run_execution():
    data = body()
    mode = data.get("mode", "encrypt")
    try:
        owner_key = database.get_owner_key()
        recipient = None
        recipient_id = data.get("recipient_id")
        if mode == "encrypt" and recipient_id:
            if str(recipient_id) == "owner":
                if not owner_key:
                    raise RSAError("Generate your keys before encrypting for yourself.")
                recipient = {"id": "owner", "name": "My Key (You)",
                             "e": owner_key["e"], "n": owner_key["n"]}
            else:
                recipient = database.get_friend(recipient_id)
                if not recipient:
                    raise RSAError("That saved recipient could not be found.")
        result = RUN_EXECUTION_CONTROLLER(mode, data, owner_key=owner_key,
                                         recipient_key=recipient)
        if recipient:
            result["recipient"] = {"id": recipient["id"], "name": recipient["name"],
                                   "e": recipient["e"], "n": recipient["n"]}
        else:
            result["recipient"] = {"id": "owner", "name": "My Key (You)",
                                   **result.get("public_key", {})} if mode == "encrypt" else None
        return jsonify(result)
    except RSAError as error:
        return api_error(error)
    except (KeyError, TypeError, ValueError):
        return api_error("The request contained invalid values.")


@app.get("/keys")
def keys():
    owner = database.get_owner_key()
    friends = database.list_friends()
    # Owner keys are returned only to this local educational application.
    return jsonify({"owner": owner, "friends": friends,
                    "calculations": KEY_GENERATION_LOG(owner) if owner else []})


def validate_friend(data):
    name = str(data.get("name", "")).strip()
    if not name or len(name) > 50:
        raise RSAError("Enter a friend name from 1 to 50 characters.")
    key = VALIDATE_KEYS({"e": data.get("e"), "n": data.get("n")})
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
def add_friend():
    try:
        name, e, n = validate_friend(body())
        return jsonify(database.save_friend(name, e, n)), 201
    except RSAError as error:
        return api_error(error)
    except Exception as error:
        if "UNIQUE constraint failed" in str(error):
            return api_error("A friend with that name already exists.", 409)
        raise


@app.put("/friends/<int:friend_id>")
def update_friend(friend_id):
    if not database.get_friend(friend_id):
        return api_error("Friend not found.", 404)
    try:
        name, e, n = validate_friend(body())
        return jsonify(database.save_friend(name, e, n, friend_id))
    except RSAError as error:
        return api_error(error)
    except Exception as error:
        if "UNIQUE constraint failed" in str(error):
            return api_error("A friend with that name already exists.", 409)
        raise


@app.delete("/friends/<int:friend_id>")
def remove_friend(friend_id):
    if not database.delete_friend(friend_id):
        return api_error("Friend not found.", 404)
    return jsonify({"message": "Friend public key removed."})


@app.post("/settings/reset")
def reset_data():
    database.reset_demo_data()
    return jsonify({"message": "Local demonstration data reset."})


if __name__ == "__main__":
    app.run(debug=True)
