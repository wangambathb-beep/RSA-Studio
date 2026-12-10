# RSA Studio

RSA Studio is a local, educational RSA workbench built with Flask, SQLite, HTML, CSS, and plain JavaScript. It demonstrates key generation, character-by-character encryption and decryption, and the actual modular exponentiation steps returned by the Python backend.

> **Educational use only:** This uses small primes and textbook RSA without padding. It is not suitable for protecting real messages or keys.

## Run locally

1. Install Python 3.10 or newer.
2. In this folder, create and activate a virtual environment:

   ```powershell
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

3. Install the dependency and start the server:

   ```powershell
   pip install -r requirements.txt
   python app.py
   ```

4. Open <http://127.0.0.1:5000>.

The SQLite database is created automatically at `instance/rsa_studio.db`. Stop the server with Ctrl+C. Do not expose the development server to the public internet.

## Project structure

```text
app.py                 Flask routes and JSON communication
rsa_engine.py          RSA algorithms, validation, and calculation traces
database.py            SQLite persistence for owner and friend keys
templates/index.html   Encrypt, Decrypt, and Key Management views
static/css/style.css   Responsive interface styles
static/js/main.js      UI events, rendering, and execution playback
requirements.txt       Flask dependency
instance/              Created at runtime; contains the local database
```

## How the demonstration works

- Generate My Keys creates distinct primes, computes `n`, `φ(n)`, `e`, and `d`, validates the pair, and saves it locally.
- Encrypt targets either the owner's public key or a saved friend's `(e, n)` key.
- Decrypt always uses the owner's private key. For a friend to decrypt a message, they need to run their own RSA Studio with the corresponding private key.
- Each input character is converted to its ASCII number, then encrypted/decrypted by Python's square-and-multiply modular exponentiation. The operation sequence is returned as structured JSON and animated in the browser.
- Ciphertext accepts decimal or hexadecimal numbers. Output can be displayed in either format.
- Only ASCII code points 0–127 are supported; input is rejected rather than silently changed. Generated moduli are always greater than 127.
- Friend records contain only a name and public key. The owner key pair is stored in local SQLite in readable form because this is a local teaching demo, not secure key storage.

## Main routes

- `POST /generate-keys` — create and persist the owner's key pair.
- `POST /run-execution` — encrypt or decrypt and return calculation traces.
- `GET /keys` — retrieve the owner's local key pair and saved public keys.
- `POST /friends`, `PUT /friends/<id>`, `DELETE /friends/<id>` — manage friend public keys.
- `POST /settings/reset` — clear local demonstration data.

