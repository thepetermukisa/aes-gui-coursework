# YouTube Demonstration & Code Walkthrough Script

Use this concise guide to record your walkthrough video and explain every part of your code and GUI clearly.

---

## Part 1: Live Interface Demonstration (~2–3 min)

Run `.\.venv\Scripts\python.exe app.py` and demonstrate:

1. **No Hard-Coded Keys & 128-Bit Minimum Check**
   - Point out that the **Secret Key** field starts empty.
   - Type a short key like `abc123` (48 bits) -> show the live red warning (`minimum 128 bits / 16 bytes required`) and click **Encrypt ↓** to show encryption is blocked.
2. **Generate Key & Encrypt**
   - Click **Generate Key** (explaining it calls `get_random_bytes(16)` for a fresh random key) or type your own key of at least 16 characters.
   - Type a plaintext message and click **Encrypt ↓** -> point out the Base64 ciphertext containing `nonce (12B) + tag (16B) + ciphertext`.
   - Click **Encrypt ↓** a second time -> point out the ciphertext changes every time because a new random nonce is generated on every encryption.
3. **Decrypt Round-Trip**
   - Delete the text in the **Plaintext Message** box, then click **Decrypt ↑** -> show the exact original message returns.
4. **Wrong Key & Tamper Detection**
   - Change 1 character in the **Secret Key** and click **Decrypt ↑** -> show AES-GCM rejects it (`Decryption failed: wrong secret key or tampered ciphertext.`).
   - Restore the key, change 1 character in the **Ciphertext**, and click **Decrypt ↑** -> show GCM catches tampering via its 128-bit authentication tag.

---

## Part 2: Code & PyCryptodome Function Walkthrough (~3 min)

### `aes_crypto.py` (4 functions)
Explain every PyCryptodome function used:

| Function | Library Module | What It Does |
|---|---|---|
| `get_random_bytes(n)` | `Crypto.Random` | Reads `n` cryptographically secure random bytes from the OS. Used to generate random keys (`16` bytes) and fresh AES-GCM nonces (`12` bytes). |
| `SHA256.new(key_bytes).digest()` | `Crypto.Hash` | After verifying the user's key is at least 16 bytes (128 bits), hashes it into an exact 32-byte (256-bit) key required by AES-256. |
| `AES.new(aes_key, AES.MODE_GCM, nonce=nonce)` | `Crypto.Cipher` | Creates an AES cipher object in **Galois/Counter Mode (GCM)** using the secret key and random 96-bit nonce. |
| `cipher.encrypt_and_digest(plaintext_bytes)` | `AES` (GCM) | Encrypts the UTF-8 plaintext and produces a 128-bit authentication `tag` in one step. We combine `nonce + tag + ciphertext` and Base64-encode it for display. |
| `cipher.decrypt_and_verify(ciphertext, tag)` | `AES` (GCM) | Splits the Base64 bytes back into `nonce[:12]`, `tag[12:28]`, and `ciphertext[28:]`, decrypts, and verifies the tag. Raises `ValueError` if the key is wrong or any byte was altered. |

### `app.py` (`AESApp`)
- Built with Python's standard `tkinter` library (`tk.Tk`).
- `self.key_var.trace_add("write", ...)` triggers `_update_key_status()` on every keystroke so users immediately see whether their key meets the 128-bit minimum.
- `_on_generate_key()`, `_on_encrypt()`, and `_on_decrypt()` call the functions in `aes_crypto.py` and display clear status messages and error popups.

---

## Part 3: Automated Tests & Submission Checklist (~30 sec)

- Run `.\.venv\Scripts\python.exe -m unittest discover -s tests -v` to show all 6 tests pass.
- Upload your recording to YouTube (**Unlisted** or **Public**, not Private).
- Open the YouTube link in an Incognito browser window to verify it plays, then submit **only the link** on Vclass.
