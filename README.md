# 🔒 PassManager: Simple, Secure Password Vault for Linux

**PassManager** is a native, offline, and encrypted password management solution designed for Linux distributions like ZorinOS, Ubuntu, and Debian. It provides a simple, dedicated application for generating and securely storing your sensitive credentials. Along with various ways to generate random passwords in unique ways!

![PassMan Logo](passmanager.png)


---

## 🆕 What's New in v1.1

This is a **major update** focused on passphrase improvements and backward compatibility:

- **Full Multi-Language / Custom Word List Support** — Load custom word lists in any language for passphrase generation via `~/.config/PassManager/wordlists/`
- **New Capitalization Options** — Choose from 5 styles: None, Random, First letter, Last letter, First & Last
- **Extended Passphrase Word Length** — Now adjustable from **4 to 45 WORDS!** (previously 5-20)
- **Major UI Improvements** — Better passphrase generator layout, high-DPI scaling fixes, proper QScrollArea integration
- **Full Backward Compatibility** — v1.0 password vaults now work seamlessly; automatic migration on first open
- **AppImage Packaging** — Portable Linux package alongside the existing .deb
- **Security Hardening** — PBKDF2 600,000 iterations, HMAC-SHA256 integrity verification, secure memory clearing, rate limiting, and more
- **Various Usability Improvements** — Search debouncing, password strength meter, clipboard auto-clear

![PassMan Password Phrase Generator](PassManWordphrasegen.png)

## Version 1.1 Downloads (Linux ONLY for right now, Windows in future)

**[Releases page Version 1.1](https://codeberg.org/donavinschlosser/PassManager/releases/tag/v1.1)**

---

## ✨ Features

* **Offline Security:** Stores all data locally, never connects to the internet.
* **Encrypted Vault:** Uses strong AES-256 encryption to protect your saved passwords.
* **Secure Generation:** Includes tools for creating complex, randomized passwords and long, memorable passphrases.
* **Multi-language Word Lists:** Support for custom word lists in multiple languages for passphrase generation.
* **Capitalization Options:** Choose from 5 capitalization styles for passphrases.
* **Extended Password Length:** Generate character passwords from 4 to 45 characters.
* **Native Feel:** Developed using Qt for a responsive, clean, native desktop experience.

## 📋 Changelog

### Version 1.1 (Current) - Security Hardening Release
* **SECURITY: PBKDF2 600,000 iterations** - OWASP 2023 recommended minimum
* **SECURITY: 16-byte salt** - Increased from 8 bytes for stronger key derivation
* **SECURITY: HMAC-SHA256 integrity verification** - Detects vault tampering
* **SECURITY: Secure memory clearing** - Passwords cleared from memory after use
* **SECURITY: Minimum 12-character passwords** - Enforced for master password
* **SECURITY: Rate limiting on login** - 5s/1min/5min delays after failed attempts
* **SECURITY: Password strength meter** - Shows entropy bits during setup
* **SECURITY: Clipboard auto-clear** - Clears after 30 seconds
* **SECURITY: Password change verification** - Requires current password
* **SECURITY: CSV export warning** - Prominent plaintext warning + restrictive file permissions
* **PERFORMANCE: Search debouncing** - 200ms delay for large vaults
* **Backward compatible** - Automatically migrates v1.0/v1.1 vaults

### Version 1.1
* **Multi-language Word Lists:** Support for custom word lists in `~/.config/PassManager/wordlists/`
* **Capitalization Options:** None, Random, First letter, Last letter, or Both first & last
* **Extended Password Length:** Character passwords now support 4-45 characters
* **Word List Management:** Add custom word lists, refresh available lists from the UI
* **AppImage Support:** Now available as a portable AppImage
* **Auto-setup:** Automatically creates wordlists directory on first launch

### Version 1.0
* Initial release
* Encrypted vault with AES-256 encryption
* Character password generator (5-20 chars)
* Passphrase generator with separator options
* CSV import/export support

## ⬇️ Installation

### Option 1: Debian Package (.deb)
For Debian-based systems (Ubuntu, Linux Mint, ZorinOS, etc.):

1. **Download the Release:** Download the latest `.deb` package from the **[Releases page](https://codeberg.org/donavinschlosser/PassManager/releases/latest)**.
2. **Install:** Double-click the downloaded file or use the command line:
   ```bash
   sudo dpkg -i passmanager_1.1-1_amd64.deb
   sudo apt --fix-broken install
   ```

### Option 2: AppImage
For any Linux distribution:

1. **Download the Release:** Download `PassManager-1.1-x86_64.AppImage` from the **[Releases page](https://codeberg.org/donavinschlosser/PassManager/releases/latest)**.
2. **Make executable:**
   ```bash
   chmod +x PassManager-1.1-x86_64.AppImage
   ```
3. **Run:**
   ```bash
   ./PassManager-1.1-x86_64.AppImage
   ```

## 💻 Usage

After installation, the application can be launched by searching for "PassManager" in your desktop environment's Start Menu.

### Custom Word Lists
PassManager v1.1 supports custom word lists for passphrase generation:
- Place `.txt` files (one word per line) in `~/.config/PassManager/wordlists/`
- Select one or more word lists in the "Language / Word Lists" section
- Mix languages by selecting multiple word lists

## 🔧 Building from Source

### Prerequisites
- `build-essential`
- `qtbase5-dev`
- `libssl-dev`
- `dpkg-dev` (for .deb packaging)
- `wget` (for AppImage)

### Build Debian Package (.deb)
```bash
# Clone the repository
git clone https://codeberg.org/donavinschlosser/PassManager.git
cd PassManager

# Build the .deb package
make clean
qmake
make
sudo make install  # Optional: install to /usr/bin
dpkg-buildpackage -us -uc

# The .deb will be in the parent directory
sudo dpkg -i ../passmanager_1.1-1_amd64.deb
```

### Build AppImage
```bash
# Clone the repository
git clone https://codeberg.org/donavinschlosser/PassManager.git
cd PassManager

# Build the application
make clean
qmake
make

# Create AppImage using linuxdeploy-qt
./build-appimage.sh

# The AppImage will be: PassManager-1.1-x86_64.AppImage
```

## 📁 File Locations

| File | Location |
|------|----------|
| Binary | `/usr/bin/PassManager` |
| Icon | `/usr/share/icons/hicolor/512x512/apps/passmanager.png` |
| Desktop Entry | `/usr/share/applications/passmanager.desktop` |
| Word List | `/usr/share/passmanager/words.txt` |
| User Word Lists | `~/.config/PassManager/wordlists/` |
| Encrypted Vault | `./vault.dat` (working directory) |

## 🔐 Security

PassManager uses industry-standard encryption:
- **AES-256-CBC** for vault encryption
- **PBKDF2** with 600,000 iterations (OWASP 2023 recommended minimum)
- **HMAC-SHA256** for vault integrity verification
- **16-byte salt** for key derivation
- **OpenSSL** library for cryptographic operations
- **Secure memory clearing** after sensitive operations
- **Rate limiting** to prevent brute-force attacks

All data is stored locally and never transmitted over the network.

## 📜 License

This project is open source. See the repository for license details.

## 🤝 Contributing

Contributions are welcome! Please visit the official repository:
**https://codeberg.org/donavinschlosser/PassManager**

## 📧 Contact

**Developer:** Kristopher  
**Email:** donavinschlosser@live.com