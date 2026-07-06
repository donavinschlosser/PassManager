<div align="center">

<img src="Screenshots/PassMan Promo.png" alt="PassManager - Secure. Private. Your Passwords." width="100%">

# PassManager: Simple, Secure Password Vault with 2FA Support

**PassManager** is a native, offline, and encrypted password management solution for **Windows and Linux**. It provides a simple, dedicated application for generating and securely storing your sensitive credentials, managing 2FA tokens, and analyzing your password security — all without ever connecting to the internet.

</div>

---

## Screenshots

### Vault Logins
![Vault Logins](Screenshots/Passwords.png)

### Password Generator
![Password Generator](Screenshots/PasswordGen.png)

### 2FA Token Manager
![2FA Tokens](Screenshots/2FA.png)

### Security Score
![Security Score](Screenshots/SecurityScore.png)

---

## What's New in v1.2.1

This release adds search and category organization for 2FA tokens, drag-and-drop reordering, and a built-in update checker that checks Codeberg for new versions.

### New Features
- **2FA Token Search** — Filter tokens by issuer or label in real-time. Find the token you need instantly.
- **2FA Categories** — Create custom categories to organize your 2FA tokens. Assign, filter, and manage categories. Categories are stored in a separate encrypted file.
- **Drag-and-Drop Reordering** — Drag rows in the 2FA token table to rearrange them. Order is saved and persists across sessions.
- **Update Checker** — Check for new versions directly from the About page. Queries the Codeberg releases API, shows changelogs, and can download .deb, .AppImage, or .exe updates with a progress bar.

### Fixes
- **2FA Button Layout** — Buttons split into two rows with smaller text to prevent squishing on smaller windows.
- **Password Generator Minimum** — Minimum length corrected from 8 to 12 characters to match the app's security policy. Previously users could set 8 characters even though the UI implied a minimum of 16.

### Backward Compatibility
- Existing v1.2 TOTP entries are automatically loaded with an empty category field.
- PassManager JSON export/import now includes the category field.
- Ente Auth and Aegis export formats unchanged.

## What's New in v1.2

This release fixes the critical performance issue that made editing passwords slow, adds 2FA token management, a security score analyzer, separate backup/restore for passwords and 2FA tokens, and now includes a **Windows installer**.

### Critical Fixes
- **Debounced Autosave** — Vault no longer re-encrypts on every keystroke. Edits are batched with a 2-second debounce timer.
- **Transactional Vault Writes** — Vault is written to a .tmp file first, then atomically renamed to prevent corruption.
- **Password Change Verification** — Fixed broken verification logic for v1.1 format vaults.
- **Memory Leak Fixes** — EVP_CIPHER_CTX properly freed on all error paths.
- **UTF-8 Key Derivation** — PBKDF2 now uses correct byte count for non-ASCII passwords.

### New Features
- **2FA Token Manager** — Generate TOTP codes (RFC 6238) for your accounts. Add entries manually or by scanning a QR code image from a file (Linux). Codes auto-refresh every second with countdown timers.
- **Security Score** — Analyze your vault's security. Scores are broken down by uniqueness (no reused passwords), complexity (character variety, length), and estimated brute-force time. Educational tips help users understand how to improve.
- **Separate Backup/Restore** — Export and import passwords as CSV and 2FA tokens as JSON. Two separate files (Passwords.csv and 2FATOKENS.json) so you know what each contains.
- **Multi-Format 2FA Import/Export** — Compatible with Ente Auth, Aegis, and PassManager JSON formats.
- **Multi-Language Word Lists** — Preloaded word lists for Spanish, German, French, Tagalog, Swedish, and Italian (English is the default). Users can import their own word lists and mix and match languages.
- **Windows Support** — Native Windows build with NSIS installer. PassManager now runs on Windows 10/11 (64-bit) alongside Linux.

### UI
- **Autobahn Defender Theme** — Dark blue theme matching Autobahn Defender for consistent branding.

### v1.1 Highlights
- PBKDF2 iterations increased to 600,000 (OWASP 2023 standard)
- HMAC-SHA256 vault integrity verification
- Secure memory clearing for sensitive data after use
- Rate limiting on login attempts (progressive delays)
- Clipboard auto-clear after 30 seconds
- HiDPI scaling support
- Multi-language/custom word list support
- Capitalization style options (none, random, first, last, both)
- Extended password length (12-45 characters)

---

## Installation

### Windows

**Download** the `PassManager-Setup-v1.2.exe` installer from the [Releases page](https://codeberg.org/donavinschlosser/PassManager/releases).

1. Run `PassManager-Setup-v1.2.exe`.
2. Follow the installation wizard.
3. PassManager will be available in your Start Menu and on your Desktop.

The installer bundles all required libraries (Qt6, OpenSSL) — no additional dependencies needed. The application is fully portable within its install directory.

**Note:** On Windows, QR code image scanning for 2FA entries is not available (the zbar library has no prebuilt Windows DLL). You can still add 2FA entries by pasting the secret key or otpauth:// URI manually using the "Add Manually" button.

### Linux

#### Option 1: Debian Package (.deb)

**Download** the `.deb` file from the [Releases page](https://codeberg.org/donavinschlosser/PassManager/releases).

```bash
sudo dpkg -i passmanager_1.2-1_amd64.deb
sudo apt --fix-broken install
```

Dependencies will be pulled in automatically: `libqt6widgets6`, `libssl3`, `libzbar0`, `libqrencode4`.

After installation, search for "PassManager" in your desktop environment's menu.

#### Option 2: AppImage (via Gear Lever)

**Download** the `PassManager-v1.2-x86_64.AppImage` file from the [Releases page](https://codeberg.org/donavinschlosser/PassManager/releases).

**Using Gear Lever (recommended on Linux Mint / Ubuntu / ZorinOS):**

1. Install Gear Lever from your distribution's software manager or via Flatpak:
   ```bash
   flatpak install flathub it.mijora.gearlever
   ```
2. Open Gear Lever.
3. Drag and drop the downloaded `.AppImage` file into the Gear Lever window.
4. Gear Lever will integrate it into your application menu automatically — no manual permission changes needed.

**Manual method (without Gear Lever):**

```bash
chmod +x PassManager-v1.2-x86_64.AppImage
./PassManager-v1.2-x86_64.AppImage
```

The AppImage bundles all required libraries (OpenSSL, zbar, qrencode, Qt6 plugins) and runs on any modern x86_64 Linux distribution without installation.

#### Option 3: Compiling from Source (Arch Linux and others)

#### Prerequisites

**Debian / Ubuntu / Linux Mint / ZorinOS:**
```bash
sudo apt install build-essential qt6-base-dev libssl-dev libzbar-dev libqrencode-dev
```

**Arch Linux:**
```bash
sudo pacman -S base-devel qt6-base openssl libqrencode zbar
```

**Fedora:**
```bash
sudo dnf install gcc-c++ qt6-qtbase-devel openssl-devel zbar-devel qrencode-devel
```

#### Build and Run

```bash
git clone https://codeberg.org/donavinschlosser/PassManager.git
cd PassManager
qmake6
make -j$(nproc)
./PassManager
```

#### Build .deb Package (Debian-based only)

Requires `debhelper-compat`:
```bash
sudo apt install debhelper
dpkg-buildpackage -us -uc -b
sudo dpkg -i ../passmanager_1.2-1_amd64.deb
```

#### Arch Linux AUR Note

There is no official AUR package yet. To use PassManager on Arch, compile from source as shown above. If you'd like to create and maintain an AUR package, contributions are welcome.

---

## Features

- **Offline Security:** Stores all data locally, never connects to the internet.
- **Encrypted Vault:** AES-256 encryption with PBKDF2 (600K iterations) and HMAC-SHA256 integrity.
- **2FA Token Manager:** TOTP code generation with QR code image scanning (Linux).
- **Security Score:** Analyze password uniqueness, complexity, and brute-force resistance.
- **Secure Generation:** Character passwords and memorable passphrases with multi-language support.
- **Multi-Language Passphrases:** Preloaded word lists for English, Spanish, German, French, Tagalog, Swedish, and Italian. Import your own word lists and mix languages for stronger, unique passphrases.
- **Multi-Format 2FA Compatibility:** Import/export 2FA tokens in Ente Auth, Aegis, or PassManager JSON format.
- **Separate Backups:** Export/import passwords (CSV) and 2FA tokens (JSON) independently.
- **Cross-Platform:** Native builds for Windows 10/11 (64-bit) and Linux (x86_64).
- **Native Feel:** Developed using Qt6 for a responsive desktop experience.

---

## Usage

### 2FA Tokens
1. Go to the "2FA Tokens" tab
2. Click "+ Add Manually" to enter a secret key, or "Scan QR from Image" to open a QR code screenshot (Linux only)
3. Codes generate automatically and refresh every second
4. Double-click a code to copy it to clipboard (auto-clears in 30s)

### Security Score
1. Go to the "Security Score" tab
2. Click "Analyze Vault" to calculate your scores
3. Review the breakdown for areas to improve

### Backup and Restore
- **Backup Passwords** — Exports passwords as unencrypted CSV (Passwords.csv)
- **Restore Passwords** — Imports passwords from a CSV backup
- **Backup 2FA Tokens** — Exports 2FA secrets as unencrypted JSON (2FATOKENS.json)
- **Restore 2FA Tokens** — Imports 2FA entries from a JSON backup (Ente Auth, Aegis, or PassManager format)

---

## File Locations

### Linux

| File | Location |
|------|----------|
| Binary | `/usr/bin/PassManager` |
| Icon | `/usr/share/icons/hicolor/512x512/apps/PassManagerIcon.png` |
| Desktop Entry | `/usr/share/applications/passmanager.desktop` |
| Word List | `/usr/share/passmanager/words.txt` |
| Multi-Language Word Lists | `/usr/share/passmanager/wordlists/` |
| User Word Lists | `~/.config/PassManager/wordlists/` |
| Encrypted Password Vault | `~/PassManager/vault.dat` |
| Encrypted 2FA Tokens | `~/PassManager/totp.dat` |

### Windows

| File | Location |
|------|----------|
| Binary | `C:\Program Files\PassManager\PassManager.exe` |
| Word List | `C:\Program Files\PassManager\words.txt` |
| Word Lists | `C:\Program Files\PassManager\wordlists\` |
| User Word Lists | `%APPDATA%\PassManager\wordlists\` |
| Encrypted Password Vault | `C:\Users\<username>\PassManager\vault.dat` |
| Encrypted 2FA Tokens | `C:\Users\<username>\PassManager\totp.dat` |

---

## Security

- **AES-256-CBC** for vault and 2FA encryption
- **PBKDF2** with 600,000 iterations (OWASP 2023)
- **HMAC-SHA256** for integrity verification
- **TOTP** (RFC 6238) for 2FA code generation
- **Secure memory clearing** after sensitive operations
- **Rate limiting** to prevent brute-force attacks
- **Transactional writes** to prevent corruption
- All data stored locally, never transmitted

---

## Contact

**Developer:** Donavin Schlosser  
**Email:** donavinschlosser@live.com  
**Repository:** https://codeberg.org/donavinschlosser/PassManager

## Version 1.2.1 Downloads

**[Releases page](https://codeberg.org/donavinschlosser/PassManager/releases)**

Available downloads:
- `PassManager-Setup-v1.2.1.exe` — Windows installer (Windows 10/11 64-bit)
- `passmanager_1.2.1-1_amd64.deb` — Debian/Ubuntu/Mint package
- `PassManager-v1.2.1-x86_64.AppImage` — Universal Linux AppImage