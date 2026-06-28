# PassManager v1.2 Code Audit Report

**Project:** PassManager (codeberg.org/donavinschlosser/PassManager)  
**Auditor:** Hermes Agent  
**Date:** June 28, 2026  
**Version Audited:** v1.1 (upgraded to v1.2)  

---

## Executive Summary

A comprehensive code audit of PassManager was performed covering both the Linux (main.cpp) and Windows (PassMan_WinRepo) source code. The audit identified 1 critical performance bug, 3 critical security vulnerabilities, 4 high-severity issues, and several medium/low severity findings. All issues have been fixed in v1.2.

---

## 1. CRITICAL FINDINGS

### 1.1 CRITICAL: Re-encryption on Every Keystroke (EFFICIENCY ISSUE - FIXED)

**File:** main.cpp (Linux), line ~1164  
**Severity:** CRITICAL (User-reported: "takes forever opening and altering passwords")  

**Description:**  
The `vaultTable::itemChanged` signal was directly connected to `saveVault()`, which calls `saveVaultEncrypted()`. This function performs a full PBKDF2 key derivation at 600,000 iterations (takes ~0.5-1.5 seconds on typical hardware) PLUS AES-256 encryption PLUS file I/O -- on **every single keystroke** when editing any cell in the vault table.

**Impact:**  
- Every character typed in any cell triggered a 0.5-1.5 second freeze
- Opening the app with an existing vault and editing passwords was essentially unusable
- The Windows version already had a 2-second debounce timer fix for this, but the Linux version did NOT

**Fix Applied:**  
- Added a `QTimer *autosaveTimer` with a 2-second debounce
- `itemChanged` now starts the timer instead of calling `saveVault()` directly
- `saveVault()` only fires 2 seconds after the user stops typing
- Also added `blockSignals(true)` during table population (loadVaultEncrypted, addRow, importCSV) to prevent recursive save triggers during programmatic table changes

---

### 1.2 CRITICAL: EVP_CIPHER_CTX Memory Leaks (FIXED)

**File:** main.cpp (Linux), lines ~123-160  
**Severity:** CRITICAL  

**Description:**  
In both `encrypt()` and `decrypt()` functions, when any OpenSSL operation failed mid-way (e.g., `EVP_EncryptInit_ex` returned 0), the function immediately returned an empty QByteArray **without calling `EVP_CIPHER_CTX_free(ctx)`**. This leaked the OpenSSL cipher context on every error.

**Impact:**  
- Memory leak on every failed encryption/decryption
- Could accumulate over time with corrupt vault attempts
- The Windows version already had this fix; Linux did not

**Fix Applied:**  
- Each error path now calls `EVP_CIPHER_CTX_free(ctx)` before returning
- `ctx` is initialized at declaration time for cleaner error handling

---

### 1.3 CRITICAL: Broken Password Change Verification (FIXED)

**File:** main.cpp (Linux), lines ~1738-1761  
**Severity:** CRITICAL  

**Description:**  
The `promptChangeMasterPassword()` function verified the current password by reading the vault file sequentially with `file.read(AES_SALT_SIZE)`, `file.read(AES_IV_SIZE)`, `file.read(AES_MAC_SIZE)`, then `file.readAll()`. This approach was wrong for v1.1 format vaults because:
1. It skipped the 4-byte magic header ("PMVA") and 2-byte version field
2. The salt read actually captured the magic bytes + partial version
3. The IV read captured the remaining version + partial salt
4. The "mac" read captured partial salt + IV
5. The actual encrypted data was never read correctly

This meant password change verification could fail even with the correct password, or worse, succeed with incorrect password on certain vault configurations.

**Impact:**  
- Password change could fail for legitimate users
- Potential security bypass if verification logic accidentally passed

**Fix Applied:**  
- Rewrote to read the entire file at once
- Properly detect v1.1 format (magic header) vs legacy format
- Extract salt/IV/encrypted data from the correct offsets based on format version

---

## 2. HIGH SEVERITY FINDINGS

### 2.1 HIGH: Non-Atomic Vault Writes (FIXED)

**File:** main.cpp (Linux), `saveVaultEncrypted()`  
**Severity:** HIGH  

**Description:**  
The vault was written directly to `vault.dat`. If the application crashed, lost power, or the disk filled up during the write, the vault file would be left in a corrupted/truncated state. Since the encrypted data was incomplete, decryption would fail and all passwords could be lost.

**Fix Applied:**  
- Vault is now written to `vault.dat.tmp` first
- After successful write+close, the old file is removed and the temp file is renamed to `vault.dat`
- This is an atomic operation on most filesystems, preventing corruption

---

### 2.2 HIGH: Improper UTF-8 Password Length in PBKDF2 (FIXED)

**File:** main.cpp (Linux), `deriveKey()` and `deriveKeyV10()`  
**Severity:** HIGH  

**Description:**  
The Linux version called `PKCS5_PBKDF2_HMAC_SHA1(password.toUtf8().constData(), password.length(), ...)` where `password.length()` returns the number of QChars (UTF-16 code units), not the number of UTF-8 bytes. For ASCII passwords this worked correctly, but for passwords containing non-ASCII characters (e.g., accented letters, Unicode symbols), the byte count would be wrong, potentially truncating the password used for key derivation.

**Impact:**  
- Non-ASCII master passwords would derive incorrect keys
- Could cause vault decryption failures
- The Windows version already had this fix

**Fix Applied:**  
- Now uses `QByteArray passwordUtf8 = password.toUtf8()` and passes `passwordUtf8.length()` (correct byte count)
- Also securely clears the UTF-8 password copy after use

---

### 2.3 HIGH: No Encryption Failure Check (FIXED)

**File:** main.cpp (Linux), `saveVaultEncrypted()` and `migrateVaultFile()`  
**Severity:** HIGH  

**Description:**  
If `encrypt()` returned an empty QByteArray (indicating encryption failure), the code would proceed to write an empty encrypted data block to the vault file. This would overwrite the existing vault with a corrupt/empty file, potentially causing data loss.

**Fix Applied:**  
- Added explicit check for empty `encryptedData` return
- Shows error message and returns without touching the existing vault file
- Also added in `migrateVaultFile()`

---

### 2.4 HIGH: CSV Import Cannot Handle Quoted Fields (FIXED)

**File:** main.cpp (Linux), `importFromCSV()`  
**Severity:** HIGH  

**Description:**  
The CSV import used `line.split(',')` which would incorrectly split fields containing commas inside quoted strings (e.g., `"Website, Inc.",http://example.com,user,pass,"Note, with comma"`). This could corrupt data on import or silently lose fields.

**Fix Applied:**  
- Added `parseCSVLine()` function that properly handles double-quote delimiters
- Extra fields beyond 5 are rejoined as the Notes column

---

## 3. MEDIUM SEVERITY FINDINGS

### 3.1 MEDIUM: Missing secureClear After Vault Load (FIXED)

**Description:** After `loadVaultEncrypted()` decrypted the vault data into `plainTextData`, the plaintext was never securely cleared from memory. It remained in the QByteArray until garbage collection.

**Fix:** Added `secureClear(plainTextData)` after the table is populated.

### 3.2 MEDIUM: Missing secureClear After Password Change (FIXED)

**Description:** In `changeMasterPassword()`, after re-encrypting with the new key, the decrypted `plainTextData` was not securely cleared.

**Fix:** Added `secureClear(plainTextData)` after `saveVaultEncrypted()` call.

### 3.3 MEDIUM: Missing Save on Close (FIXED)

**Description:** The Linux version's `closeEvent()` only saved column widths but did not trigger a final vault save. If the user made edits and closed the window within the 2-second debounce window, unsaved changes would be lost.

**Fix:** Added `saveVaultEncrypted()` call in `closeEvent()`.

### 3.4 MEDIUM: Missing secureClear in deriveKey (FIXED)

**Description:** The Windows version stored the password as `passwordUtf8` but did not securely clear it after PBKDF2 derivation.

**Fix:** Added `secureClear(passwordUtf8)` after the PBKDF2 call in both `deriveKey()` and `deriveKeyV10()`.

---

## 4. LOW SEVERITY / INFORMATIONAL

### 4.1 INFO: PBKDF2 Uses SHA-1

The key derivation uses `PKCS5_PBKDF2_HMAC_SHA1`. While SHA-1 has known collision weaknesses, for HMAC-SHA1 in PBKDF2 this is still considered acceptable per OWASP guidelines. However, for future versions, upgrading to PBKDF2-HMAC-SHA256 or Argon2id would be recommended.

### 4.2 INFO: AES-CBC Mode Without Authenticated Encryption

The vault uses AES-256-CBC with a separate HMAC for integrity verification (encrypt-then-MAC). While this is a valid construction, using an authenticated encryption mode like AES-GCM would be simpler and more robust. The HMAC implementation is correct and uses constant-time comparison.

### 4.3 INFO: No Password Visibility Toggle

Password fields in the vault table are displayed in plaintext by default. There is no option to mask them. Consider adding a show/hide toggle.

### 4.4 INFO: Random Number Generation

The password generator uses `std::random_device` + `std::mt19937`. While `random_device` is platform-dependent, on Linux it reads from `/dev/urandom` which is cryptographically secure. For maximum portability, using OpenSSL's `RAND_bytes` for password generation would be more consistent.

---

## 5. UI THEME UPDATE

The old PassManager theme used a green accent (#4CAF50) on dark gray (#202020). The new v1.2 theme matches Autobahn Defender:

| Element | Old Color | New Color |
|---------|-----------|-----------|
| Background | #202020 | #121212 |
| Cards/Panels | #2C2C2C | #1E1E1E |
| Borders | #333333 | #2C2C2C |
| Accent/Selection | #4CAF50 (green) | #2962FF (blue) |
| Buttons | #4CAF50 (green) | #0D47A1 (dark blue) |
| Button Hover | #66BB6A | #0A3D8F |
| Text Primary | #CCCCCC | #E0E0E0 |
| Text Secondary | N/A | #A0A0A0 |
| Tabs (selected) | #333333 + green border | #2962FF (blue) |
| Scrollbars | Default | Styled dark with rounded handles |
| Group Boxes | Flat dark | Rounded cards with title |
| Checkboxes/Radios | Default | Custom indicators with blue when checked |

All inline stylesheets were also updated (search labels, status labels, entropy display, result field, migration button, About page links).

---

## 6. PLATFORM-SPECIFIC NOTES

### Linux (main.cpp)
- All fixes applied from scratch (Linux was missing most fixes the Windows version had)
- Compiles cleanly with Qt6 + OpenSSL 3.0
- Tested: `qmake6 && make` - zero errors, zero warnings

### Windows (PassMan_WinRepo/main.cpp)
- Already had: debounced autosave, blockSignals, transactional writes, CSV parser, EVP cleanup
- Added: Autobahn Defender theme, deriveKey secureClear, version bump
- Build files (CMakeLists.txt) updated to v1.2
- Windows zip repackaged with updated source

---

## 7. FEATURE RECOMMENDATIONS

1. **Password Visibility Toggle** - Add eye icon to show/hide passwords in the vault table
2. **TOTP/2FA Code Generation** - Generate time-based one-time passwords for accounts that support 2FA
3. **Password Expiry Tracking** - Track when passwords were last updated and warn about stale entries
4. **Password Reuse Detection** - Warn when the same password is used across multiple entries
5. **Secure Password Sharing** - Generate expiring shareable links or QR codes for sharing passwords
6. **Browser Extension Integration** - Optional local API for browser extensions to autofill passwords
7. **Argon2id Key Derivation** - Upgrade from PBKDF2-SHA1 to Argon2id (OWASP 2023 preferred)
8. **AES-GCM Authenticated Encryption** - Replace AES-CBC+HMAC with AES-GCM for simpler, faster, more robust encryption
9. **Biometric Unlock** - Support fingerprint/face unlock via Linux's fprintd or Windows Hello
10. **Password Health Dashboard** - Show overall security score based on password strength, reuse, and age
11. **Auto-lock on Inactivity** - Lock the vault after configurable idle timeout
12. **Backup to Encrypted File** - One-click encrypted backup export (unlike CSV, this stays encrypted)
13. **Password History** - Track previous passwords for each entry with timestamps
14. **TOTP QR Code Import** - Scan QR codes from authenticator apps to import TOTP seeds
15. **Dark/Light Theme Toggle** - Add a light theme option alongside the current dark theme

---

## 8. SUMMARY OF CHANGES

| Change | Linux | Windows |
|--------|-------|---------|
| Debounced autosave (2s) | NEW | Already had |
| blockSignals during table ops | NEW | Already had |
| Transactional writes (.tmp + rename) | NEW | Already had |
| CSV parser for quoted fields | NEW | Already had |
| EVP_CIPHER_CTX leak fixes | NEW | Already had |
| Encryption failure check | NEW | Already had |
| Password change verification fix | NEW | Already had |
| deriveKey UTF-8 fix | NEW | Already had |
| secureClear after vault load | NEW | Already had |
| secureClear after password change | NEW | Already had |
| Save on close | NEW | Already had |
| deriveKey secureClear of passwordUtf8 | NEW | NEW |
| Autobahn Defender theme | NEW | NEW |
| Version bump to 1.2 | NEW | NEW |
| Changelog/About page update | NEW | NEW |
| README.md update | NEW | N/A |

**Total files modified:** main.cpp (Linux), main.cpp (Windows), PassManager.pro, README.md, CMakeLists.txt (Windows), PassMan_WinRepo.zip