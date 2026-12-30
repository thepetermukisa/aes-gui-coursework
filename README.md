# AES Encryption & Decryption GUI (Coursework Implementation)

A clean, lightweight Python desktop application implementing **AES-GCM** encryption and decryption using **Tkinter** and **PyCryptodome**.

## Features
- Accepts any UTF-8 **plaintext message** as input.
- Accepts a user-supplied **secret key** with a strict **128-bit (16-byte) minimum** enforced live in the UI and backend.
- **Zero hard-coded keys** — enter your own key or click **Generate Key** (backed by `Crypto.Random.get_random_bytes`).
- Encrypts plaintext using **AES-256-GCM** with a fresh 96-bit random nonce and 128-bit authentication tag on every encryption.
- Decrypts Base64 ciphertext packages (`nonce + tag + ciphertext`) back to the original plaintext and rejects wrong keys or tampered ciphertexts.

## Project Files
- `aes_crypto.py` — Pure cryptographic module (`generate_key`, `prepare_key`, `encrypt_text`, `decrypt_text`).
- `app.py` — Tkinter graphical user interface (`AESApp`).
- `tests/test_aes_crypto.py` — Automated unit test suite.
- `WALKTHROUGH_SCRIPT.md` — Line-by-line YouTube demonstration script.

## Running the App

### Using the included virtual environment (Windows PowerShell)
```powershell
cd C:\Users\ben\.gemini\antigravity\scratch\aes-gui-coursework
.\.venv\Scripts\python.exe app.py
```

### Fresh setup on another computer
```powershell
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

## Running Tests
```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```
