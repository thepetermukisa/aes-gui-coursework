"""
AES Encryption & Decryption GUI (Tkinter)
=========================================
Clean desktop interface allowing any user to test AES-GCM encryption and decryption
with a user-supplied or randomly generated secret key (>= 128 bits, no hard-coded keys).
"""

import tkinter as tk
from tkinter import messagebox

from aes_crypto import MIN_KEY_BYTES, decrypt_text, encrypt_text, generate_key


class AESApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("AES Encryption & Decryption (AES-GCM)")
        self.geometry("700x580")
        self.minsize(600, 500)
        self.configure(bg="#F1F5F9")

        self.key_var = tk.StringVar()
        self.hide_key_var = tk.BooleanVar(value=False)

        self._build_ui()
        self.key_var.trace_add("write", lambda *_: self._update_key_status())
        self._update_key_status()

    def _build_ui(self) -> None:
        # Header
        header = tk.Frame(self, bg="#0F172A", padx=18, pady=12)
        header.pack(fill="x")
        tk.Label(
            header, text="AES Encryption & Decryption",
            bg="#0F172A", fg="white", font=("Segoe UI", 14, "bold"),
        ).pack(anchor="w")
        tk.Label(
            header, text="AES-256-GCM (PyCryptodome)  •  128-bit minimum key  •  No hard-coded keys",
            bg="#0F172A", fg="#94A3B8", font=("Segoe UI", 9),
        ).pack(anchor="w")

        body = tk.Frame(self, bg="#F1F5F9", padx=18, pady=14)
        body.pack(fill="both", expand=True)

        # --- Secret Key Section ---
        tk.Label(body, text="Secret Key (minimum 16 characters / 128 bits):",
                 bg="#F1F5F9", fg="#0F172A", font=("Segoe UI", 10, "bold")).pack(anchor="w")

        key_row = tk.Frame(body, bg="#F1F5F9")
        key_row.pack(fill="x", pady=(4, 2))

        self.key_entry = tk.Entry(key_row, textvariable=self.key_var, font=("Consolas", 10))
        self.key_entry.pack(side="left", fill="x", expand=True, ipady=4, padx=(0, 8))

        tk.Checkbutton(
            key_row, text="Hide", variable=self.hide_key_var, command=self._toggle_key,
            bg="#F1F5F9", activebackground="#F1F5F9", font=("Segoe UI", 9),
        ).pack(side="left", padx=(0, 8))

        tk.Button(
            key_row, text="Generate Key", command=self._on_generate_key,
            bg="#E0E7FF", fg="#3730A3", relief="flat", padx=10, pady=4,
            font=("Segoe UI", 9, "bold"), cursor="hand2",
        ).pack(side="left")

        self.key_status = tk.Label(body, text="", bg="#F1F5F9", font=("Segoe UI", 9), anchor="w")
        self.key_status.pack(fill="x", pady=(0, 10))

        # --- Plaintext Section ---
        tk.Label(body, text="Plaintext Message:",
                 bg="#F1F5F9", fg="#0F172A", font=("Segoe UI", 10, "bold")).pack(anchor="w")
        self.plaintext_box = tk.Text(body, height=6, wrap="word", font=("Segoe UI", 10), padx=8, pady=6)
        self.plaintext_box.pack(fill="both", expand=True, pady=(4, 10))

        # --- Action Buttons ---
        btn_row = tk.Frame(body, bg="#F1F5F9")
        btn_row.pack(pady=4)

        tk.Button(
            btn_row, text="Encrypt ↓", command=self._on_encrypt,
            bg="#4F46E5", fg="white", relief="flat", padx=18, pady=7,
            font=("Segoe UI", 10, "bold"), cursor="hand2",
        ).pack(side="left", padx=6)

        tk.Button(
            btn_row, text="Decrypt ↑", command=self._on_decrypt,
            bg="#0D9488", fg="white", relief="flat", padx=18, pady=7,
            font=("Segoe UI", 10, "bold"), cursor="hand2",
        ).pack(side="left", padx=6)

        tk.Button(
            btn_row, text="Clear All", command=self._on_clear,
            bg="#E2E8F0", fg="#334155", relief="flat", padx=14, pady=7,
            font=("Segoe UI", 10, "bold"), cursor="hand2",
        ).pack(side="left", padx=6)

        # --- Ciphertext Section ---
        ct_header = tk.Frame(body, bg="#F1F5F9")
        ct_header.pack(fill="x", pady=(8, 0))
        tk.Label(ct_header, text="Ciphertext (Base64: Nonce + Tag + Encrypted Data):",
                 bg="#F1F5F9", fg="#0F172A", font=("Segoe UI", 10, "bold")).pack(side="left")
        tk.Button(
            ct_header, text="Copy", command=self._copy_ciphertext,
            bg="#E2E8F0", fg="#334155", relief="flat", padx=8, pady=1,
            font=("Segoe UI", 8, "bold"), cursor="hand2",
        ).pack(side="right")

        self.ciphertext_box = tk.Text(body, height=6, wrap="char", font=("Consolas", 9), padx=8, pady=6)
        self.ciphertext_box.pack(fill="both", expand=True, pady=(4, 0))

        # --- Status Bar ---
        self.status_label = tk.Label(
            self, text="Ready. Enter or generate a secret key (>= 128 bits), type a message, and click Encrypt.",
            bg="#EFF6FF", fg="#1D4ED8", font=("Segoe UI", 9, "bold"), anchor="w", padx=16, pady=7,
        )
        self.status_label.pack(fill="x", side="bottom")

    # --- Event Handlers ---
    def _toggle_key(self) -> None:
        self.key_entry.configure(show="•" if self.hide_key_var.get() else "")

    def _update_key_status(self) -> None:
        key_bytes = len(self.key_var.get().encode("utf-8"))
        bits = key_bytes * 8
        if key_bytes == 0:
            self.key_status.configure(text="Enter a secret key or click 'Generate Key'.", fg="#64748B")
        elif key_bytes < MIN_KEY_BYTES:
            self.key_status.configure(
                text=f"✗ Too short: {bits} bits ({key_bytes} bytes) — minimum 128 bits (16 bytes) required.",
                fg="#DC2626",
            )
        else:
            self.key_status.configure(
                text=f"✓ Valid secret key: {bits} bits ({key_bytes} bytes) — meets 128-bit minimum.",
                fg="#059669",
            )

    def _set_status(self, message: str, ok: bool = True) -> None:
        bg, fg = ("#ECFDF5", "#047857") if ok else ("#FEF2F2", "#B91C1C")
        self.status_label.configure(text=message, bg=bg, fg=fg)

    def _on_generate_key(self) -> None:
        self.key_var.set(generate_key())
        self._set_status("✓ Generated a fresh random secret key using get_random_bytes().", ok=True)

    def _on_encrypt(self) -> None:
        plaintext = self.plaintext_box.get("1.0", "end-1c")
        try:
            ciphertext = encrypt_text(plaintext, self.key_var.get())
        except ValueError as err:
            self._set_status(f"✗ {err}", ok=False)
            messagebox.showwarning("Encryption Error", str(err))
            return

        self.ciphertext_box.delete("1.0", "end")
        self.ciphertext_box.insert("1.0", ciphertext)
        self._set_status("✓ Message encrypted with AES-GCM (fresh 96-bit nonce + 128-bit auth tag).", ok=True)

    def _on_decrypt(self) -> None:
        ciphertext = self.ciphertext_box.get("1.0", "end-1c")
        try:
            plaintext = decrypt_text(ciphertext, self.key_var.get())
        except ValueError as err:
            self._set_status(f"✗ {err}", ok=False)
            messagebox.showerror("Decryption Failed", str(err))
            return

        self.plaintext_box.delete("1.0", "end")
        self.plaintext_box.insert("1.0", plaintext)
        self._set_status("✓ Ciphertext decrypted and GCM authentication tag verified.", ok=True)

    def _on_clear(self) -> None:
        self.plaintext_box.delete("1.0", "end")
        self.ciphertext_box.delete("1.0", "end")
        self._set_status("Cleared plaintext and ciphertext.", ok=True)

    def _copy_ciphertext(self) -> None:
        ct = self.ciphertext_box.get("1.0", "end-1c").strip()
        if not ct:
            self._set_status("✗ Nothing to copy: ciphertext is empty.", ok=False)
            return
        self.clipboard_clear()
        self.clipboard_append(ct)
        self._set_status("✓ Ciphertext copied to clipboard.", ok=True)


if __name__ == "__main__":
    AESApp().mainloop()
