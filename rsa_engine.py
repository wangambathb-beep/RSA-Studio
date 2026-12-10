"""Beginner-friendly RSA routines with calculation traces for RSA Studio."""

import secrets


class RSAError(ValueError):
    """An input or key cannot be processed by the demonstration engine."""


def IS_PRIME(number):
    if number < 2:
        return False
    if number % 2 == 0:
        return number == 2
    divisor = 3
    while divisor * divisor <= number:
        if number % divisor == 0:
            return False
        divisor += 2
    return True


def GENERATE_PRIMES(minimum=17, maximum=500):
    """Pick distinct small primes whose product can encode standard ASCII."""
    candidates = [number for number in range(minimum, maximum + 1) if IS_PRIME(number)]
    for _ in range(3000):
        p, q = secrets.choice(candidates), secrets.choice(candidates)
        if p != q and p * q > 127:
            return p, q
    raise RSAError("Could not generate suitable primes. Try again.")


def GCD(a, b):
    while b:
        a, b = b, a % b
    return abs(a)


def EXTENDED_GCD(a, b):
    """Return gcd and Bezout coefficients, plus the Euclidean trace."""
    old_r, r, old_s, s, old_t, t = a, b, 1, 0, 0, 1
    rows = []
    while r:
        quotient = old_r // r
        rows.append({"a": old_r, "b": r, "quotient": quotient,
                     "remainder": old_r % r})
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t
    return old_r, old_s, old_t, rows


def EULER_TOTIENT(p, q):
    return (p - 1) * (q - 1)


def MODULAR_INVERSE(e, phi):
    gcd, x, _, steps = EXTENDED_GCD(e, phi)
    if gcd != 1:
        raise RSAError("The public exponent has no modular inverse.")
    return x % phi, steps


def MODULAR_POWER(base, exponent, modulus):
    """Square-and-multiply modular power with each real operation recorded."""
    if modulus <= 0 or exponent < 0:
        raise RSAError("Modular exponentiation needs a positive modulus and nonnegative exponent.")
    original_base, original_exponent = base, exponent
    result, power, bit_index, steps = 1, base % modulus, 0, []
    while exponent:
        bit = exponent & 1
        before = result
        if bit:
            result = (result * power) % modulus
        steps.append({"bit_index": bit_index, "bit": bit, "power": power,
                      "accumulator_before": before, "accumulator_after": result,
                      "operation": (f"result = ({before} × {power}) mod {modulus} = {result}"
                                    if bit else f"Bit is 0; result remains {result}")})
        exponent >>= 1
        if exponent:
            power = (power * power) % modulus
            steps[-1]["squared_power"] = power
        bit_index += 1
    return result, {
        "base": original_base, "exponent": original_exponent, "modulus": modulus,
        "binary": bin(original_exponent)[2:] or "0", "steps": steps,
        "result": result,
    }


def VALIDATE_KEYS(key, private=False):
    required = ("e", "n", "d") if private else ("e", "n")
    try:
        values = {name: int(key[name]) for name in required}
    except (KeyError, TypeError, ValueError):
        raise RSAError("A valid public key is required." if not private else "Generate your keys before decrypting.")
    if values["n"] <= 127 or values["e"] <= 1 or values["e"] >= values["n"] or (private and values["d"] <= 0):
        raise RSAError("Key is invalid or too small for standard ASCII.")
    # When the key includes its generation parameters, validate every relation
    # from the specification. A friend public key intentionally contains only
    # (e, n), so its factors are checked when it is added in app.py.
    if all(name in key for name in ("p", "q", "phi")):
        p, q, phi = int(key["p"]), int(key["q"]), int(key["phi"])
        if not IS_PRIME(p) or not IS_PRIME(q) or p == q:
            raise RSAError("Key validation failed: p and q must be distinct primes.")
        if values["n"] != p * q or phi != (p - 1) * (q - 1):
            raise RSAError("Key validation failed: n or φ(n) does not match p and q.")
        if GCD(values["e"], phi) != 1:
            raise RSAError("Key validation failed: e must be coprime to φ(n).")
        if private and (values["e"] * values["d"]) % phi != 1:
            raise RSAError("Key validation failed: e and d are not modular inverses.")
    return values


def VALIDATE_PLAINTEXT(text, modulus=None):
    if not isinstance(text, str) or not text:
        raise RSAError("Enter a message before running RSA.")
    if any(ord(char) > 127 for char in text):
        raise RSAError("Only ASCII characters (code points 0–127) are supported in this demonstration.")
    numbers = [ord(char) for char in text]
    if modulus is not None and any(value >= modulus for value in numbers):
        raise RSAError("The key modulus must be larger than every ASCII character value.")
    return numbers


def TEXT_TO_NUMBERS(text, modulus=None):
    return VALIDATE_PLAINTEXT(text, modulus)


def NUMBERS_TO_TEXT(numbers):
    try:
        if any(int(value) < 0 or int(value) > 127 for value in numbers):
            raise RSAError("Recovered values must be standard ASCII (0–127).")
        return "".join(chr(int(value)) for value in numbers)
    except (ValueError, TypeError):
        raise RSAError("Recovered values could not be decoded as ASCII.")


def VALIDATE_CIPHERTEXT(values, n):
    if not isinstance(values, list) or not values:
        raise RSAError("Enter comma-separated ciphertext values.")
    try:
        numbers = [int(str(value).strip()) for value in values]
    except (ValueError, TypeError):
        raise RSAError("Ciphertext must contain whole numbers separated by commas.")
    if any(value < 0 or value >= n for value in numbers):
        raise RSAError(f"Every ciphertext value must be between 0 and {n - 1}.")
    return numbers


def ENCRYPT(plaintext, public_key):
    key = VALIDATE_KEYS(public_key)
    messages = TEXT_TO_NUMBERS(plaintext, key["n"])
    results, calculations = [], []
    for index, message in enumerate(messages, 1):
        cipher, trace = MODULAR_POWER(message, key["e"], key["n"])
        results.append(cipher)
        calculations.append({"index": index, "character": chr(message), "input": message,
                             "output": cipher, "power": trace})
    return results, calculations


def DECRYPT(ciphertext, private_key):
    key = VALIDATE_KEYS(private_key, private=True)
    values = VALIDATE_CIPHERTEXT(ciphertext, key["n"])
    numbers, calculations = [], []
    for index, cipher in enumerate(values, 1):
        message, trace = MODULAR_POWER(cipher, key["d"], key["n"])
        if message > 127:
            raise RSAError(f"Value {index} decrypted to {message}, which is outside standard ASCII.")
        numbers.append(message)
        calculations.append({"index": index, "character": chr(message), "input": cipher,
                             "output": message, "power": trace})
    return numbers, NUMBERS_TO_TEXT(numbers), calculations


def GENERATE_KEYS_CONTROLLER():
    p, q = GENERATE_PRIMES()
    n, phi = p * q, EULER_TOTIENT(p, q)
    # A modest exponent keeps examples readable; random fallbacks handle small phi.
    e = next((candidate for candidate in (65537, 257, 17, 5, 3)
              if candidate < phi and GCD(candidate, phi) == 1), None)
    if e is None:
        possible = [candidate for candidate in range(3, phi) if GCD(candidate, phi) == 1]
        e = secrets.choice(possible)
    d, inverse_steps = MODULAR_INVERSE(e, phi)
    key = {"p": p, "q": q, "n": n, "phi": phi, "e": e, "d": d}
    try:
        VALIDATE_KEYS(key, private=True)
    except RSAError as error:
        raise RSAError(f"Generated key validation failed: {error}")
    log = [
        {"number": "01", "title": "Select distinct prime numbers", "formula": f"p = {p}, q = {q}"},
        {"number": "02", "title": "Compute modulus", "formula": f"n = p × q = {p} × {q} = {n}"},
        {"number": "03", "title": "Compute Euler's totient", "formula": f"φ(n) = ({p} − 1) × ({q} − 1) = {phi}"},
        {"number": "04", "title": "Choose public exponent", "formula": f"e = {e}; gcd({e}, {phi}) = 1"},
        {"number": "05", "title": "Compute private exponent", "formula": f"d = {e}⁻¹ mod {phi} = {d}", "steps": inverse_steps},
    ]
    return {"key": key, "public_key": {"e": e, "n": n},
            "private_key": {"d": d, "n": n}, "calculations": log}


def KEY_GENERATION_LOG(key):
    """Rebuild the owner's key trace from persisted parameters on page reload."""
    p, q, n, phi, e, d = (int(key[name]) for name in ("p", "q", "n", "phi", "e", "d"))
    _, _, _, inverse_steps = EXTENDED_GCD(e, phi)
    return [
        {"number": "01", "title": "Select distinct prime numbers", "formula": f"p = {p}, q = {q}"},
        {"number": "02", "title": "Compute modulus", "formula": f"n = p × q = {p} × {q} = {n}"},
        {"number": "03", "title": "Compute Euler's totient", "formula": f"φ(n) = ({p} − 1) × ({q} − 1) = {phi}"},
        {"number": "04", "title": "Choose public exponent", "formula": f"e = {e}; gcd({e}, {phi}) = 1"},
        {"number": "05", "title": "Compute private exponent", "formula": f"d = {e}⁻¹ mod {phi} = {d}", "steps": inverse_steps},
    ]


def RUN_EXECUTION_CONTROLLER(mode, data, owner_key=None, recipient_key=None):
    if mode == "encrypt":
        chosen_key = recipient_key or owner_key
        if not chosen_key:
            raise RSAError("Generate your keys first or select a saved public key.")
        ciphers, calculations = ENCRYPT(data.get("plaintext", ""), chosen_key)
        return {"mode": mode, "values": ciphers, "calculations": calculations,
                "public_key": {"e": int(chosen_key["e"]), "n": int(chosen_key["n"])}}
    if mode == "decrypt":
        if not owner_key:
            raise RSAError("Generate your own key pair before decrypting.")
        numbers, text, calculations = DECRYPT(data.get("ciphertext", []), owner_key)
        return {"mode": mode, "values": numbers, "text": text, "calculations": calculations}
    raise RSAError("Choose encrypt or decrypt.")


def GENERATE_RESULT(mode, data, **keys):
    return RUN_EXECUTION_CONTROLLER(mode, data, **keys)


def HANDLE_ERROR(error):
    return {"error": str(error)}
