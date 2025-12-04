"""
Simple, syllabus-friendly password manager (no external packages).

Features:
- Master password gate (stored as salted PBKDF2 hash)
- Add, list (masked), search, edit, delete entries
- Basic password generator
- File-based storage using JSON with XOR+PBKDF2-derived key (illustrative encryption)

This script leans on core Python topics from the syllabus: control flow, 
functions with default/keyword args, lists/dicts, file handling, exception 
handling, and simple classes/objects.
"""

import json
import os
import random
import string
import sys
import hashlib
from getpass import getpass
from datetime import datetime


VAULT_FILE = os.path.join(os.path.dirname(__file__), "second_vault.json")
DEFAULT_ITERATIONS = 200_000


def derive_key(master_password: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> bytes:
    """Derive a key using PBKDF2-HMAC-SHA256."""
    return hashlib.pbkdf2_hmac("sha256", master_password.encode("utf-8"), salt, iterations)


def xor_bytes(data: bytes, key: bytes) -> bytes:
    """Simple XOR with repeating key bytes (illustrative symmetric step)."""
    if not key:
        raise ValueError("Key cannot be empty")
    key_len = len(key)
    return bytes(b ^ key[i % key_len] for i, b in enumerate(data))


def encrypt_entries(entries, key: bytes) -> str:
    raw = json.dumps(entries, ensure_ascii=False).encode("utf-8")
    return xor_bytes(raw, key).hex()


def decrypt_entries(hex_data: str, key: bytes):
    if not hex_data:
        return []
    raw = bytes.fromhex(hex_data)
    plain = xor_bytes(raw, key)
    return json.loads(plain.decode("utf-8"))


def mask_password(pw: str, show_last: int = 0) -> str:
    """Return a masked version of the password."""
    if not pw:
        return ""
    if show_last <= 0 or len(pw) <= show_last:
        return "*" * max(8, len(pw))
    return ("*" * (len(pw) - show_last)) + pw[-show_last:]


def generate_password(
    length: int = 12,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
) -> str:
    """Generate a password using the selected character sets."""
    if length < 6:
        raise ValueError("Length must be at least 6 characters")

    pools = []
    if use_upper:
        pools.append(string.ascii_uppercase)
    if use_lower:
        pools.append(string.ascii_lowercase)
    if use_digits:
        pools.append(string.digits)
    if use_symbols:
        pools.append("!@#$%^&*()-_=+[]{};:,.?")

    if not pools:
        raise ValueError("Choose at least one character set")

    all_chars = "".join(pools)
    password_chars = []

    # Ensure at least one from each selected pool
    for pool in pools:
        password_chars.append(random.choice(pool))

    # Fill remaining places
    for _ in range(length - len(password_chars)):
        password_chars.append(random.choice(all_chars))

    random.shuffle(password_chars)
    return "".join(password_chars)


def input_non_empty(prompt: str) -> str:
    while True:
        value = input(prompt).strip()
        if value:
            return value
        print("Value cannot be empty.")


class PasswordManager:
    def __init__(self, path: str):
        self.path = path
        self.master_key = b""
        self.vault = self._load_or_init_vault()
        self.entries = self._load_entries_from_vault()

    # ---------- Master password helpers ----------
    def _hash_master(self, password: str, salt: bytes, iterations: int) -> bytes:
        return derive_key(password, salt, iterations)

    def _create_master(self):
        while True:
            pwd1 = getpass("Create master password: ")
            pwd2 = getpass("Confirm master password: ")
            if not pwd1:
                print("Master password cannot be empty.")
                continue
            if pwd1 != pwd2:
                print("Passwords do not match; try again.")
                continue
            return pwd1

    def _build_new_vault(self) -> dict:
        print("No vault found. Let's create one.")
        master = self._create_master()
        salt = os.urandom(16)
        iterations = DEFAULT_ITERATIONS
        self.master_key = derive_key(master, salt, iterations)
        master_hash = self.master_key.hex()
        return {
            "version": 2,
            "salt": salt.hex(),
            "iterations": iterations,
            "master_hash": master_hash,
            "data": encrypt_entries([], self.master_key),
        }

    def _load_or_init_vault(self) -> dict:
        if not os.path.exists(self.path):
            vault = self._build_new_vault()
            self._write_vault(vault)
            print("Vault created.")
            return vault

        try:
            with open(self.path, "r", encoding="utf-8") as f:
                vault = json.load(f)
        except Exception:
            print("Vault file unreadable; creating new vault.")
            vault = self._build_new_vault()
            self._write_vault(vault)
            return vault

        if "master_hash" not in vault or "salt" not in vault:
            print("Vault missing master password info; creating new vault.")
            vault = self._build_new_vault()
            self._write_vault(vault)
            return vault

        salt = bytes.fromhex(vault["salt"])
        iterations = int(vault.get("iterations", DEFAULT_ITERATIONS))

        for attempt in range(1, 6):
            master = getpass("Enter master password: ")
            derived = self._hash_master(master, salt, iterations)
            candidate = derived.hex()
            if candidate == vault.get("master_hash", ""):
                print("Unlocked.")
                self.master_key = derived
                return vault
            print(f"Incorrect password (attempt {attempt}/5).")
        print("Too many failed attempts.")
        sys.exit(1)

    def _write_vault(self, vault: dict):
        try:
            with open(self.path, "w", encoding="utf-8") as f:
                json.dump(vault, f, indent=2)
            return True
        except Exception as exc:
            print(f"Failed to save vault: {exc}")
            return False

    def _load_entries_from_vault(self):
        # Version 2 encrypted data
        if "data" in self.vault:
            try:
                return decrypt_entries(self.vault.get("data", ""), self.master_key)
            except Exception:
                print("Could not decrypt entries; starting empty.")
                return []
        # Fallback for legacy plain entries
        return self.vault.get("entries", [])

    def save(self):
        if not self.master_key:
            print("Cannot save: master key missing.")
            return
        self.vault["data"] = encrypt_entries(self.entries, self.master_key)
        self.vault.pop("entries", None)
        if self._write_vault(self.vault):
            print("Saved.")

    def list_entries(self):
        if not self.entries:
            print("No entries yet.")
            return
        print("\n#  Service                Username               Password    Updated")
        print("-  --------------------  --------------------  ----------  ------------------")
        for idx, entry in enumerate(self.entries, start=1):
            service = entry.get("service", "")[:20].ljust(20)
            username = entry.get("username", "")[:20].ljust(20)
            masked = mask_password(entry.get("password", ""), show_last=0)[:10].ljust(10)
            updated = entry.get("updated", "")[:18].ljust(18)
            print(f"{str(idx).rjust(2)}  {service}  {username}  {masked}  {updated}")

    def add_entry(self):
        print("\nAdd Entry")
        service = input_non_empty("Service/site: ")
        username = input_non_empty("Username/email: ")

        choice = input("Generate password automatically? (y/n): ").strip().lower()
        if choice == "y":
            try:
                password = generate_password()
                print(f"Generated password: {password}")
            except Exception as exc:
                print(f"Generator error: {exc}")
                password = input_non_empty("Enter password manually: ")
        else:
            password = input_non_empty("Password: ")

        now = datetime.now().isoformat(timespec="seconds")
        entry = {
            "service": service,
            "username": username,
            "password": password,
            "updated": now,
        }
        self.entries.append(entry)
        print("Entry added.")

    def _select_index(self):
        if not self.entries:
            print("No entries available.")
            return None
        self.list_entries()
        try:
            choice = int(input("Select entry # (0 to cancel): ").strip())
        except Exception:
            print("Invalid number.")
            return None
        if choice == 0:
            return None
        if 1 <= choice <= len(self.entries):
            return choice - 1
        print("Choice out of range.")
        return None

    def reveal_password(self):
        idx = self._select_index()
        if idx is None:
            return
        entry = self.entries[idx]
        print(f"Service : {entry['service']}")
        print(f"Username: {entry['username']}")
        print(f"Password: {entry['password']}")

    def edit_entry(self):
        idx = self._select_index()
        if idx is None:
            return
        entry = self.entries[idx]
        print("Leave blank to keep current value.")
        new_service = input(f"Service [{entry['service']}]: ").strip() or entry["service"]
        new_username = input(f"Username [{entry['username']}]: ").strip() or entry["username"]
        change_pw = input("Change password? (y/n): ").strip().lower() == "y"
        if change_pw:
            method = input("Generate new password? (y/n): ").strip().lower()
            if method == "y":
                try:
                    new_password = generate_password()
                    print(f"Generated: {new_password}")
                except Exception as exc:
                    print(f"Generator error: {exc}")
                    new_password = input_non_empty("Password: ")
            else:
                new_password = input_non_empty("Password: ")
        else:
            new_password = entry["password"]

        entry.update(
            {
                "service": new_service,
                "username": new_username,
                "password": new_password,
                "updated": datetime.now().isoformat(timespec="seconds"),
            }
        )
        print("Entry updated.")

    def delete_entry(self):
        idx = self._select_index()
        if idx is None:
            return
        entry = self.entries[idx]
        confirm = input(f"Delete {entry['service']} ({entry['username']})? (y/n): ").strip().lower()
        if confirm == "y":
            self.entries.pop(idx)
            print("Entry deleted.")
        else:
            print("Delete cancelled.")

    def search(self):
        term = input("Search term: ").strip().lower()
        if not term:
            print("Empty search.")
            return
        matches = [e for e in self.entries if term in e.get("service", "").lower() or term in e.get("username", "").lower()]
        if not matches:
            print("No matches.")
            return
        for e in matches:
            masked = mask_password(e.get("password", ""), show_last=0)
            print(f"- {e['service']} ({e['username']}): {masked}")


def main():
    manager = PasswordManager(VAULT_FILE)
    actions = {
        "1": manager.list_entries,
        "2": manager.add_entry,
        "3": manager.reveal_password,
        "4": manager.edit_entry,
        "5": manager.delete_entry,
        "6": manager.search,
        "7": manager.save,
        "8": lambda: exit(0),
    }

    while True:
        print("\nPassword Manager")
        print("1) List entries (masked)")
        print("2) Add entry")
        print("3) Reveal a password")
        print("4) Edit an entry")
        print("5) Delete an entry")
        print("6) Search entries")
        print("7) Save")
        print("8) Exit")
        choice = input("Choose an option: ").strip()
        action = actions.get(choice)
        if action:
            action()
        else:
            print("Invalid choice.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nExiting.")
