# RSA Studio

RSA Studio is an educational RSA workbench built with Flask, SQLite, HTML, CSS, and plain JavaScript. It demonstrates key generation, character-by-character encryption/decryption, and the modular exponentiation trace produced by the existing Python RSA engine.

> **Educational use only:** RSA Studio uses small demonstration primes and textbook RSA without padding or authenticated encryption. It is not suitable for protecting real communications or production accounts.

## Run locally

1. Install Python 3.10 or newer.
2. Create and activate a virtual environment:

   ```powershell
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

3. Install dependencies and start the server:

   ```powershell
   pip install -r requirements.txt
   python app.py
   ```

4. Open <http://127.0.0.1:5000>.

The SQLite database is created at `instance/rsa_studio.db`. A local Flask signing secret is written to the ignored file `instance/flask.secret`; deployments should set `RSA_STUDIO_SECRET_KEY` and set `RSA_STUDIO_HTTPS=true` behind HTTPS. Do not expose Flask's development server to the public internet.

## Account and key lifecycle

- Register with a unique username, email, and password (minimum 10 characters). No email verification is performed.
- The first account sees a one-time choice to import the legacy local key and saved public contacts or start fresh. Import preserves the old RSA values, protects the private key, assigns a random permanent Key ID, and moves the public contacts. Start fresh leaves the legacy rows untouched and prevents later accounts from claiming them.
- New RSA pairs are temporary candidates held in server memory for up to 30 minutes, with a 20-candidate pending cap. Select candidates and choose exactly one to activate before confirming with the account password. Confirmed archives contain at most ten keys, with one active key; previous active keys become archived.
- Confirmed private-key components are stored as AES-GCM ciphertext. A password-derived scrypt key unlocks the private key only for a requested decrypt operation. Changing the account password re-encrypts all archived private keys in one transaction.
- Archived keys can decrypt older packages by Key ID. Active keys cannot be deleted. Deleted Key IDs remain reserved.
- Saved contacts contain public values only. Pasting the owner's public-key package preserves the original Key ID and exact public values. A contact without an owner Key ID cannot produce an automatically-decryptable package.
- Completed operations are stored in an account-scoped work log and fetched only for the signed-in account. The log includes plaintext/decrypted text and ciphertext; protect the local database accordingly.

## Portable messages

Completed encryption can be copied as a versioned JSON package, copied as ciphertext only, or downloaded as TXT. Share links encode smaller packages into a URL fragment, which is not sent in the HTTP request. Links over 6,000 encoded characters are declined; use the package or TXT export instead. The work log records completed operations for the account, but RSA Studio does not provide server-side message delivery.

Packages carry the recipient's original Key ID and public (e, n) values, ciphertext integer array, version and algorithm fields, and an unkeyed SHA-256 checksum for accidental corruption detection. Decryption looks up the Key ID in the recipient's own archive (including archived keys) and checks that the included public values match. The checksum and Key ID do not authenticate the sender or prove the claimed human identity. The URL fragment and Base64URL encoding are transport mechanisms, not security measures.

## Security and limitations

- Passwords are hashed with Werkzeug's scrypt implementation.
- Protected private keys use a per-key salt, scrypt derivation, AES-GCM authenticated encryption, and associated data bound to the account and Key ID.
- Mutating routes require a session-bound CSRF token. Sensitive routes derive ownership from the authenticated Flask session.
- The local demo secret file and SQLite database are not a hardened deployment setup. Use HTTPS, a managed secret, secure deployment settings, backups, and additional operational controls before any broader deployment.
- Email addresses are identifiers only and are not verified. There is no password recovery; losing the account password makes encrypted private keys unrecoverable. This app does not provide sender signatures or authenticated messaging.
- Choosing “Start fresh” intentionally keeps the old legacy key row in its original readable form so existing local data is not silently discarded. It remains outside the account system and should be handled locally by the database owner.

## Project structure

```text
app.py                 Flask routes, authentication, session and API handling
database.py            SQLite schema, ownership, archive and migration operations
key_vault.py           scrypt key derivation and AES-GCM private-key storage
rsa_engine.py          Existing RSA algorithms, validation and calculation traces
templates/index.html   Account, Encryption, Decryption and Key Management views
static/css/style.css   Responsive interface styles
static/js/main.js      Browser UI, execution playback and portable package handling
requirements.txt       Flask and cryptography dependencies
instance/              Runtime SQLite database and ignored local signing secret
```

## Main routes

- `GET /auth/state`, `POST /auth/register`, `POST /auth/login`, `POST /auth/logout`, `POST /auth/password` — account and session lifecycle.
- `POST /auth/legacy-migration` — explicit one-time import or start-fresh choice.
- `POST /generate-keys`, `GET /keys/candidates`, `POST /keys/confirm` — temporary generation and authenticated confirmation.
- `GET /keys`, `PUT /keys/<key_id>/activate`, `DELETE /keys/<key_id>` — current user's archive.
- `POST /run-execution` — existing RSA engine for encryption or Key-ID-based decryption.
- `POST /friends`, `PUT /friends/<id>`, `DELETE /friends/<id>` — current user's saved public contacts.
