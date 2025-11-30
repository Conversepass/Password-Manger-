# Password Manager (Second.py)

A lightweight, syllabus-friendly CLI password manager using only standard Python. Data is stored locally in `second_vault.json` with a master-password gate (salted PBKDF2 hash). No third-party packages required.

## Setup
- Ensure Python 3 is installed.
- Place `Second.py` and `second_vault.json` (auto-created) in the same folder.

## Run
- Windows: `py Second.py` (or `python Second.py`)
- macOS/Linux: `python3 Second.py`

## First Launch
- You will be prompted to create and confirm a master password.
- The vault file `second_vault.json` is created; keep it with `Second.py`.

## Menu Options
- `1` List entries (passwords masked)
- `2` Add entry (option to auto-generate password)
- `3` Reveal a password (shows plain text for the chosen entry)
- `4` Edit an entry (service, username, password)
- `5` Delete an entry
- `6` Search entries (by service or username)
- `7` Save (writes changes to `second_vault.json`)
- `8` Exit

## Notes
- The master password is required every time you start the manager. It is not stored in plain text; only a salted PBKDF2 hash is kept.
- Passwords inside the vault are stored in plain text (no encryption). Protect access to the vault file and your machine.
- Back up `second_vault.json` if you need to move machines; the master password remains the same.
