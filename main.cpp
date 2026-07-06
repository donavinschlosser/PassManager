/**
 * PassManager v1.2.1 - Secure Password & Passphrase Generator with Encrypted Vault
 * 
 * New in v1.2.1 (2FA Search, Categories & Update Checker):
 * - NEW: Search bar for 2FA tokens (filter by issuer or label)
 * - NEW: Categories for organizing 2FA tokens (assign, filter, and manage)
 * - NEW: Drag-and-drop reordering of 2FA tokens
 * - NEW: Update checker button on About page (checks Codeberg releases)
 * 
 * New in v1.2 (Performance & Reliability Update):
 * - CRITICAL FIX: Debounced autosave (2s delay) - no more re-encrypting on every keystroke
 * - CRITICAL FIX: blockSignals during table population prevents recursive save triggers
 * - CRITICAL FIX: Transactional vault writes (.tmp + rename) prevent corruption on crash
 * - CRITICAL FIX: Password change verification now correctly parses v1.1 vault format
 * - SECURITY: Fixed EVP_CIPHER_CTX memory leaks on all error paths in encrypt/decrypt
 * - SECURITY: deriveKey now uses proper UTF-8 byte length (fixes non-ASCII passwords)
 * - SECURITY: secureClear of plaintext after vault load and password change
 * - SECURITY: Encryption failure check prevents writing empty vault files
 * - SECURITY: CSV import now handles quoted fields with embedded commas
 * - SECURITY: Save on close ensures no data loss
 * - UI: Applied Autobahn Defender dark theme for consistent branding
 * - UI: Enhanced spinbox styling for better touch targets
 * - NEW: 2FA Token Manager tab - TOTP code generation with manual entry and QR image scanning
 * - NEW: Security Score tab - analyzes vault for uniqueness, complexity, and brute-force resistance
 * - NEW: Separate backup/restore for passwords (CSV) and 2FA tokens (JSON)
 * 
 * New in v1.1 (Security & Usability Update):
 * - CRITICAL: Increased PBKDF2 iterations from 2000 to 600,000 (OWASP 2023 standard)
 * - CRITICAL: Increased salt size from 8 to 16 bytes
 * - CRITICAL: Added secure memory clearing for sensitive data
 * - CRITICAL: Master password change now requires current password verification
 * - HIGH: Added password strength meter with entropy calculation
 * - HIGH: Added CSV export warning about plaintext passwords
 * - HIGH: Added clipboard auto-clear after 30 seconds
 * - HIGH: Added HIGH-DPI scaling support for Linux AppImages
 * - MEDIUM: Added rate limiting on login attempts
 * - MEDIUM: Set restrictive file permissions on vault file
 * - MEDIUM: Minimum password length increased to 12 characters
 * - MEDIUM: Added HMAC integrity verification to vault
 * - MEDIUM: Fixed UI layout issues on high-DPI displays
 * - PERFORMANCE: Cached word lists to avoid repeated disk I/O
 * - PERFORMANCE: Added search debouncing
 * - UI: Multi-language/custom word list support for passphrase generation
 * - UI: Capitalization style options for passphrases (none, random, first, last, both)
 * - UI: Extended character password length (12-45 characters)
 * - UI: Auto-creation of ~/.config/PassManager/wordlists/ directory
 * - UI: Word list management UI with add/refresh functionality
 * - UI: AppImage build support
 * 
 * Official Repository: https://codeberg.org/donavinschlosser/PassManager
 */

#include <QApplication>
#include <QWidget>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QPushButton>
#include <QLineEdit>
#include <QLabel>
#include <QTableWidget>
#include <QHeaderView>
#include <QSpinBox>
#include <QCheckBox>
#include <QFileDialog>
#include <QTextStream>
#include <QMessageBox>
#include <QFile>
#include <QDialog>
#include <QByteArray>
#include <QTabWidget>
#include <QInputDialog> 
#include <QValidator> 
#include <QScrollArea>  // v1.1: For scrollable word passphrase options
#include <QFrame>       // v1.1: For QFrame::NoFrame in scroll area
#include <random>
#include <vector>
#include <QStringList>
#include <QDir> 
#include <QTextEdit> 
#include <sstream> 
#include <fstream>   
#include <QRadioButton> 
#include <QGroupBox>    
#include <QDateTime> 
#include <algorithm> 
#include <QIcon>
#include <QListWidget>
#include <QStandardPaths>
#include <QTimer>
#include <QProgressBar>
#include <QClipboard>
#include <QRegularExpressionValidator>  // v1.2: Qt6 compatibility
#include <QRegularExpression>          // v1.2: Qt6 compatibility
#include <cmath>                      // v1.2: For log2 in entropy calculation
#include <QSysInfo>
#include <QImage>                     // v1.2: For QR code image loading
#include <QPixmap>                     // v1.2: For QR code display
#include <QLabel>
#include <QDialog>
#include <QFormLayout>
#include <QComboBox>
#include <QSpinBox>
#include <QDialogButtonBox>
#include <QElapsedTimer>
#include <QUrl>                       // v1.2: For URL decoding in otpauth URI parsing
#include <QSet>                       // v1.2: For uniqueness counting in security score
#include <QRegularExpression>          // Already included, but needed for JSON import parsing
#include <QUuid>                     // v1.2: For generating UUIDs in Aegis export format
#include <QInputDialog>             // v1.2: For format selection dialog in 2FA export
#include <QNetworkAccessManager>    // v1.2.1: For update checker
#include <QNetworkRequest>          // v1.2.1: For update checker
#include <QNetworkReply>            // v1.2.1: For update checker
#include <QJsonDocument>            // v1.2.1: For parsing Codeberg API response
#include <QJsonObject>              // v1.2.1: For parsing Codeberg API response
#include <QJsonArray>               // v1.2.1: For parsing Codeberg API response
#include <QDropEvent>               // v1.2.1: For drag-and-drop reordering
#include <QMimeData>                // v1.2.1: For drag-and-drop reordering
#include <QDesktopServices>         // v1.2.1: For opening URLs in browser
#include <QProgressDialog>          // v1.2.1: For download progress dialog

// v1.2: TOTP support - HMAC-SHA1 based time-based one-time passwords
#include <openssl/hmac.h>
#include <openssl/sha.h>
// v1.2: QR code scanning via zbar (Linux only - not available on Windows)
#ifndef Q_OS_WIN
#include <zbar.h>
#endif
// v1.2: QR code generation for display (Linux only - not available on Windows)
#ifndef Q_OS_WIN
#include <qrencode.h>
#endif

// --- OPENSSL HEADERS ---
#include <openssl/evp.h>
#include <openssl/aes.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <openssl/pkcs12.h>
#include <openssl/hmac.h>  // v1.2: HMAC functions

// --- GLOBAL CONSTANTS ---
// v1.1: Vault format versioning for backward compatibility
const char VAULT_MAGIC[] = "PMVA";  // Magic bytes: "PMVA" = PassManager Vault
const int VAULT_VERSION_10 = 0x0100;  // v1.0 format: 8-byte salt, no HMAC, 2000 iterations
const int VAULT_VERSION_11 = 0x0101;  // v1.1 format: 16-byte salt, HMAC-SHA256, 600k iterations

const int AES_KEY_SIZE = 32;
const int AES_IV_SIZE = 16;
const int AES_SALT_SIZE = 16;  // v1.1: Increased from 8 to 16 bytes (128 bits)
const int AES_SALT_SIZE_V10 = 8;  // v1.0: Old salt size for backward compatibility
const int AES_MAC_SIZE = 32;    // v1.1: HMAC-SHA256 output size
const int PBKDF2_ITERATIONS = 600000;  // v1.1: OWASP 2023 recommended minimum
const int PBKDF2_ITERATIONS_V10 = 2000;  // v1.0: Old iteration count for backward compatibility

// v1.1: Vault storage in user's home directory for easy access
const QString VAULT_DIR = QDir::homePath() + "/PassManager";
const QString VAULT_FILENAME = VAULT_DIR + "/vault.dat";
const QString CONFIG_FILENAME = VAULT_DIR + "/vault_config.dat";
const QString VAULT_BACKUP_DIR = VAULT_DIR + "/backups";

// --- VERSION 1.2.1 ---
const QString APP_VERSION = "1.2.1";
const QString DEVELOPER_NAME = "Donavin Schlosser";
const QString DEVELOPER_EMAIL = "Donavinschlosser@live.com";

// --- BRANDING ---
const QString APP_NAME = "PassManager";
const QString APP_DESCRIPTION = "A simple, offline, and encrypted password manager featuring secure password and passphrase generation with multi-language word list support.";

// v1.2.1: Codeberg API for update checking
const QString CODEBERG_API_URL = "https://codeberg.org/api/v1/repos/donavinschlosser/PassManager/releases/latest";
const QString CODEBERG_RELEASES_URL = "https://codeberg.org/donavinschlosser/PassManager/releases";

// --- DATA PATHS (v1.2.1: Cross-platform) ---
#ifdef Q_OS_WIN
// Windows: Look for words.txt in the application directory (where NSIS installs it)
const QString DICTIONARY_PATH = QDir::currentPath() + "/words.txt";
const QString SYSTEM_WORDLIST_DIR = QDir::currentPath() + "/wordlists/";
#else
// Linux: System-wide installation paths
const QString DICTIONARY_PATH = "/usr/share/passmanager/words.txt";
const QString SYSTEM_WORDLIST_DIR = "/usr/share/passmanager/wordlists/";
#endif
const QString USER_WORDLISTS_DIR = QDir::homePath() + "/.config/PassManager/wordlists/";

#ifdef AES_BLOCK_SIZE
#undef AES_BLOCK_SIZE
#endif
const int AES_BLOCK_SIZE = 16; 

// Forward Declaration
class LoginDialog;

// --- 1. OPENSSL CRYPTO FUNCTIONS ---
QByteArray encrypt(const QByteArray& plainText, const QByteArray& key, const QByteArray& iv) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len;
    int ciphertext_len;
    QByteArray ciphertext(plainText.size() + AES_BLOCK_SIZE, '\0');

    if (!ctx) return QByteArray();
    if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, (const unsigned char*)key.constData(), (const unsigned char*)iv.constData())) {
        EVP_CIPHER_CTX_free(ctx); return QByteArray();
    }
    if (1 != EVP_EncryptUpdate(ctx, (unsigned char*)ciphertext.data(), &len, (const unsigned char*)plainText.constData(), plainText.size())) {
        EVP_CIPHER_CTX_free(ctx); return QByteArray();
    }
    ciphertext_len = len;
    if (1 != EVP_EncryptFinal_ex(ctx, (unsigned char*)ciphertext.data() + len, &len)) {
        EVP_CIPHER_CTX_free(ctx); return QByteArray();
    }
    ciphertext_len += len;
    EVP_CIPHER_CTX_free(ctx);

    ciphertext.resize(ciphertext_len);
    return ciphertext;
}

QByteArray decrypt(const QByteArray& cipherText, const QByteArray& key, const QByteArray& iv) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len;
    int plaintext_len;
    QByteArray plaintext(cipherText.size(), '\0');

    if (!ctx) return QByteArray();
    if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, (const unsigned char*)key.constData(), (const unsigned char*)iv.constData())) {
        EVP_CIPHER_CTX_free(ctx); return QByteArray();
    }
    if (1 != EVP_DecryptUpdate(ctx, (unsigned char*)plaintext.data(), &len, (const unsigned char*)cipherText.constData(), cipherText.size())) {
        EVP_CIPHER_CTX_free(ctx); return QByteArray();
    }
    plaintext_len = len;
    if (1 != EVP_DecryptFinal_ex(ctx, (unsigned char*)plaintext.data() + len, &len)) {
        EVP_CIPHER_CTX_free(ctx);
        return QByteArray(); 
    }
    plaintext_len += len;
    EVP_CIPHER_CTX_free(ctx);

    plaintext.resize(plaintext_len);
    return plaintext;
}

// v1.2: Secure memory clearing function
void secureClear(QByteArray& data) {
    if (data.isEmpty()) return;
    volatile char* ptr = data.data();
    for (int i = 0; i < data.size(); i++) {
        ptr[i] = 0;
    }
    data.clear();
}

void secureClear(QString& str) {
    if (str.isEmpty()) return;
    // QString uses UTF-16 internally - v1.2: Use QByteArray approach for Qt6 compatibility
    QByteArray utf8 = str.toUtf8();
    secureClear(utf8);
    str.clear();
}

// v1.1: Derive key with current (secure) iterations
QByteArray deriveKey(const QString& password, const QByteArray& salt) {
    QByteArray derivedKey(AES_KEY_SIZE, '\0');
    QByteArray passwordUtf8 = password.toUtf8();
    PKCS5_PBKDF2_HMAC_SHA1(passwordUtf8.constData(), passwordUtf8.length(),
                           (const unsigned char*)salt.constData(), salt.size(),
                           PBKDF2_ITERATIONS, AES_KEY_SIZE, (unsigned char*)derivedKey.data());
    secureClear(passwordUtf8);
    return derivedKey;
}

// v1.1: Derive key with old (v1.0) iterations for backward compatibility
QByteArray deriveKeyV10(const QString& password, const QByteArray& salt) {
    QByteArray derivedKey(AES_KEY_SIZE, '\0');
    QByteArray passwordUtf8 = password.toUtf8();
    PKCS5_PBKDF2_HMAC_SHA1(passwordUtf8.constData(), passwordUtf8.length(),
                           (const unsigned char*)salt.constData(), salt.size(),
                           PBKDF2_ITERATIONS_V10, AES_KEY_SIZE, (unsigned char*)derivedKey.data());
    secureClear(passwordUtf8);
    return derivedKey;
}

// v1.2: Generate HMAC for integrity verification (OpenSSL 3.0+ compatible)
QByteArray generateHMAC(const QByteArray& data, const QByteArray& key) {
    unsigned char mac[EVP_MAX_MD_SIZE];
    size_t macLen = 0;
    
    // v1.2: Use OpenSSL 3.0 EVP_MAC API
    OSSL_PARAM params[2];
    EVP_MAC *evpMac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(evpMac);
    
    params[0] = OSSL_PARAM_construct_utf8_string("digest", (char*)"SHA256", 0);
    params[1] = OSSL_PARAM_construct_end();
    
    EVP_MAC_init(ctx, (const unsigned char*)key.constData(), key.size(), params);
    EVP_MAC_update(ctx, (const unsigned char*)data.constData(), data.size());
    EVP_MAC_final(ctx, mac, &macLen, sizeof(mac));
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(evpMac);
    
    return QByteArray((const char*)mac, (int)macLen);
}

// v1.2: Verify HMAC
bool verifyHMAC(const QByteArray& data, const QByteArray& receivedMac, const QByteArray& key) {
    QByteArray computedMac = generateHMAC(data, key);
    if (computedMac.size() != receivedMac.size()) return false;
    // Constant-time comparison to prevent timing attacks
    volatile int result = 0;
    for (int i = 0; i < computedMac.size(); i++) {
        result |= (computedMac[i] ^ receivedMac[i]);
    }
    return result == 0;
}

// v1.2: TOTP generation (RFC 6238) - HMAC-SHA1 based time-based one-time passwords
// Based on HOTP (RFC 4226) with time as the counter
QString generateTOTP(const QString& secret, int period, int digits) {
    // TOTP secrets are almost always base32-encoded (RFC 6238 / Google Authenticator standard)
    // Try base32 FIRST, only fall back to raw bytes if base32 fails
    QByteArray key;
    QByteArray base32Chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    int buffer = 0, bitsLeft = 0;
    bool base32Success = false;
    
    for (QChar c : secret.toUpper()) {
        if (c == ' ' || c == '=' || c == '\n' || c == '\r') continue;
        int val = base32Chars.indexOf(c.toLatin1());
        if (val < 0) {
            // Not a valid base32 character -- this isn't a base32 secret
            base32Success = false;
            break;
        }
        base32Success = true;
        buffer = (buffer << 5) | val;
        bitsLeft += 5;
        if (bitsLeft >= 8) {
            bitsLeft -= 8;
            key.append((char)((buffer >> bitsLeft) & 0xFF));
        }
    }
    
    if (!base32Success || key.isEmpty()) {
        // Not base32 -- try using the raw secret bytes as-is (some apps store hex or raw)
        key = secret.toUtf8();
        // Remove any whitespace
        key = key.trimmed();
        if (key.isEmpty()) return "Error: Invalid secret";
    }
    
    // Get current time counter
    quint64 currentTime = QDateTime::currentDateTime().toSecsSinceEpoch();
    quint64 counter = currentTime / period;
    
    // Convert counter to big-endian bytes
    unsigned char counterBytes[8];
    for (int i = 7; i >= 0; i--) {
        counterBytes[i] = counter & 0xFF;
        counter >>= 8;
    }
    
    // HMAC-SHA1
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int macLen;
    HMAC(EVP_sha1(), key.constData(), key.size(), counterBytes, 8, mac, &macLen);
    
    // Dynamic truncation (RFC 4226)
    int offset = mac[macLen - 1] & 0x0F;
    int binary = ((mac[offset] & 0x7F) << 24) |
                 ((mac[offset + 1] & 0xFF) << 16) |
                 ((mac[offset + 2] & 0xFF) << 8) |
                 (mac[offset + 3] & 0xFF);
    
    int otp = binary % (digits == 6 ? 1000000 : (digits == 7 ? 10000000 : 100000000));
    
    // Format with leading zeros
    return QString("%1").arg(otp, digits, 10, QChar('0'));
}

// v1.2: Parse otpauth:// URI from QR code
// Format: otpauth://totp/LABEL?secret=XXX&issuer=YYY&period=30&digits=6
struct TOTPEntry {
    QString issuer;
    QString label;
    QString secret;
    int period;
    int digits;
};

TOTPEntry parseOtpAuthURI(const QString& uri) {
    TOTPEntry entry;
    entry.period = 30;
    entry.digits = 6;
    
    if (!uri.startsWith("otpauth://totp/", Qt::CaseInsensitive)) return entry;
    
    // Extract the part after "otpauth://totp/"
    QString rest = uri.mid(16); // skip "otpauth://totp/"
    
    // Split on "?" to get label and parameters
    int qmarkPos = rest.indexOf('?');
    QString labelPart = (qmarkPos >= 0) ? rest.left(qmarkPos) : rest;
    QString paramsPart = (qmarkPos >= 0) ? rest.mid(qmarkPos + 1) : "";
    
    // Parse label (URL decoded, may contain issuer:label or just label)
    QString labelDecoded = QUrl::fromPercentEncoding(labelPart.toUtf8());
    int colonPos = labelDecoded.indexOf(':');
    if (colonPos >= 0) {
        entry.issuer = labelDecoded.left(colonPos).trimmed();
        entry.label = labelDecoded.mid(colonPos + 1).trimmed();
    } else {
        entry.label = labelDecoded.trimmed();
    }
    
    // Parse parameters
    QStringList params = paramsPart.split('&');
    for (const QString& param : params) {
        int eqPos = param.indexOf('=');
        if (eqPos < 0) continue;
        QString key = param.left(eqPos).toLower();
        QString value = QUrl::fromPercentEncoding(param.mid(eqPos + 1).toUtf8());
        
        if (key == "secret") entry.secret = value;
        else if (key == "issuer") entry.issuer = value;
        else if (key == "period") entry.period = value.toInt();
        else if (key == "digits") entry.digits = value.toInt();
    }
    
    return entry;
}

// v1.2: Scan a QR code from an image file using zbar (Linux only)
// v1.2.1: Windows stub - QR scanning not available (zbar not available on Windows)
#ifdef Q_OS_WIN
QString scanQRCodeFromFile(const QString& filePath) {
    Q_UNUSED(filePath)
    // Windows: zbar library not available - return empty string
    // Users can still add 2FA entries manually by pasting the secret key
    return "";
}
#else
QString scanQRCodeFromFile(const QString& filePath) {
    QImage image(filePath);
    if (image.isNull()) return "";
    
    // Convert to 8-bit grayscale (zbar requires Y800 = 8-bit grayscale, tightly packed)
    QImage grayImage = image.convertToFormat(QImage::Format_Grayscale8);
    if (grayImage.isNull()) return "";
    
    // zbar needs contiguous grayscale data (Y800 format)
    // QImage may have padding bytes per line, so we need to handle that
    int width = grayImage.width();
    int height = grayImage.height();
    int bytesPerLine = grayImage.bytesPerLine();
    
    // If bytesPerLine == width, data is already tightly packed
    // If not, we need to copy line by line to create tightly packed data
    unsigned char *rawData = nullptr;
    bool allocated = false;
    
    if (bytesPerLine == width) {
        // Data is already contiguous
        rawData = (unsigned char*)grayImage.bits();
    } else {
        // Need to copy to a tightly packed buffer
        rawData = new unsigned char[width * height];
        allocated = true;
        const unsigned char *src = grayImage.bits();
        for (int y = 0; y < height; y++) {
            memcpy(rawData + y * width, src + y * bytesPerLine, width);
        }
    }
    
    zbar::ImageScanner scanner;
    scanner.set_config(zbar::ZBAR_NONE, zbar::ZBAR_CFG_ENABLE, 1);
    
    zbar::Image zbarImage(width, height, "Y800", (void*)rawData, width * height);
    
    int result = scanner.scan(zbarImage);
    QString decodedText = "";
    
    if (result > 0) {
        for (zbar::Image::SymbolIterator it = zbarImage.symbol_begin();
             it != zbarImage.symbol_end(); ++it) {
            decodedText = QString::fromStdString(it->get_data());
            break;
        }
    }
    
    zbarImage.set_data(NULL, 0);
    if (allocated) delete[] rawData;
    return decodedText;
}
#endif // Q_OS_WIN


// --- 2. MASTER LOGIN DIALOG ---
class LoginDialog : public QDialog {
    Q_OBJECT 

public:
    LoginDialog(QWidget *parent = nullptr); 
    bool isAuthenticated() const { return authenticated; }
    QString getMasterPassword() const { return masterPassEdit->text(); }
    bool needsMigration = false;  // v1.1: Flag for vault migration from v1.0

private slots: 
    void checkPassword();
    void updateStrengthMeter(const QString& password);
    void checkPasswordWithRateLimit();

private:
    QLineEdit *masterPassEdit = nullptr; 
    QLineEdit *confirmPassEdit = nullptr;
    QPushButton *actionBtn = nullptr;
    QProgressBar *strengthBar = nullptr;
    QLabel *strengthLabel = nullptr;
    bool authenticated = false;
    bool isFirstRun;
    
    // v1.1: Rate limiting for login attempts
    int failedAttempts = 0;
    QDateTime lastFailedAttempt;
    QTimer *lockoutTimer = nullptr;
    bool isLocked = false;

    // v1.2: Calculate password entropy
    int calculateEntropy(const QString& password) {
        int entropy = 0;
        bool hasLower = false, hasUpper = false, hasDigit = false, hasSpecial = false;
        
        for (const QChar &c : password) {
            if (c.isLower()) hasLower = true;
            else if (c.isUpper()) hasUpper = true;
            else if (c.isDigit()) hasDigit = true;
            else hasSpecial = true;
        }
        
        // Calculate character set size
        int poolSize = 0;
        if (hasLower) poolSize += 26;
        if (hasUpper) poolSize += 26;
        if (hasDigit) poolSize += 10;
        if (hasSpecial) poolSize += 32; // Common special chars
        
        if (poolSize == 0) poolSize = 26; // Default to lowercase
        
        // Entropy = length * log2(poolSize)
        entropy = (int)(password.length() * std::log2(poolSize));
        return entropy;
    }

    void setupUI(bool isFirstRun) {
        this->isFirstRun = isFirstRun;
        QVBoxLayout *layout = new QVBoxLayout(this);
        
        QLabel *titleLabel = new QLabel(isFirstRun ? "<h2>Create Master Password (12-100 Chars)</h2>" : "<h2>Enter Master Password to Unlock</h2>");
        layout->addWidget(titleLabel);
        
        layout->addWidget(new QLabel(isFirstRun ? "New Password:" : "Master Password:"));
        masterPassEdit = new QLineEdit();
        masterPassEdit->setEchoMode(QLineEdit::Password);
        
        QRegularExpressionValidator *passwordValidator = new QRegularExpressionValidator(QRegularExpression(".{12,100}"), this); // v1.2: Min 12 chars, Qt6 compatible
        masterPassEdit->setValidator(passwordValidator);
        masterPassEdit->setMaxLength(100); 
        layout->addWidget(masterPassEdit);

        // v1.2: Password strength meter (only for first run)
        if (isFirstRun) {
            strengthBar = new QProgressBar();
            strengthBar->setRange(0, 100);
            strengthBar->setValue(0);
            strengthBar->setTextVisible(false);
            strengthBar->setStyleSheet("QProgressBar { border: 1px solid #333; border-radius: 3px; background-color: #333; }"
                                       "QProgressBar::chunk { background-color: #ff4444; border-radius: 3px; }");
            layout->addWidget(strengthBar);
            
            strengthLabel = new QLabel("Entropy: 0 bits - Very Weak");
            strengthLabel->setStyleSheet("QLabel { color: #ff4444; font-weight: bold; }");
            layout->addWidget(strengthLabel);
            
            connect(masterPassEdit, &QLineEdit::textChanged, this, &LoginDialog::updateStrengthMeter);
            
            layout->addWidget(new QLabel("Confirm New Password:"));
            confirmPassEdit = new QLineEdit();
            confirmPassEdit->setEchoMode(QLineEdit::Password);
            confirmPassEdit->setValidator(passwordValidator);
            confirmPassEdit->setMaxLength(100);
            layout->addWidget(confirmPassEdit);
            actionBtn = new QPushButton("Create Vault & Unlock");
        } else {
            actionBtn = new QPushButton("Unlock Vault");
        }
        
        layout->addWidget(actionBtn);

        connect(actionBtn, &QPushButton::clicked, this, &LoginDialog::checkPasswordWithRateLimit);
        connect(masterPassEdit, &QLineEdit::returnPressed, this, &LoginDialog::checkPasswordWithRateLimit);
        if (confirmPassEdit) {
            connect(confirmPassEdit, &QLineEdit::returnPressed, this, &LoginDialog::checkPasswordWithRateLimit);
        }
        
        setStyleSheet("QDialog { background-color: #121212; color: #E0E0E0; }"
                      "h2 { color: #E0E0E0; }"
                      "QLabel { color: #E0E0E0; background: transparent; }" 
                      "QLineEdit { background-color: #1E1E1E; border: 1px solid #2C2C2C; border-radius: 6px; color: #E0E0E0; padding: 6px 12px; font-size: 14px; }"
                      "QLineEdit:focus { border-color: #2962FF; }"
                      "QPushButton { background-color: #0D47A1; color: white; border: 1px solid #093680; border-radius: 8px; padding: 8px 18px; font-weight: bold; min-width: 90px; min-height: 36px; }"
                      "QPushButton:hover { background-color: #0A3D8F; }");
    }
};

LoginDialog::LoginDialog(QWidget *parent) : QDialog(parent), failedAttempts(0), isLocked(false) {
    setWindowTitle(APP_NAME + " - Master Password");
    
    bool isFirstRun = !QFile::exists(VAULT_FILENAME);
    setupUI(isFirstRun);
    
    setModal(true);
    exec(); 
}

// v1.2: Update password strength meter
void LoginDialog::updateStrengthMeter(const QString& password) {
    if (!strengthBar || !strengthLabel) return;
    
    int entropy = calculateEntropy(password);
    int percent = qMin(100, entropy); // Cap at 100
    
    strengthBar->setValue(percent);
    
    QString color, text;
    if (entropy < 40) {
        color = "#ff4444"; text = QString("Entropy: %1 bits - Very Weak").arg(entropy);
    } else if (entropy < 60) {
        color = "#ffaa00"; text = QString("Entropy: %1 bits - Weak").arg(entropy);
    } else if (entropy < 80) {
        color = "#ffff00"; text = QString("Entropy: %1 bits - Moderate").arg(entropy);
    } else if (entropy < 100) {
        color = "#aaff00"; text = QString("Entropy: %1 bits - Strong").arg(entropy);
    } else {
        color = "#00ff00"; text = QString("Entropy: %1 bits - Very Strong").arg(entropy);
    }
    
    strengthBar->setStyleSheet(QString("QProgressBar { border: 1px solid #333; border-radius: 3px; background-color: #333; }"
                                       "QProgressBar::chunk { background-color: %1; border-radius: 3px; }").arg(color));
    strengthLabel->setStyleSheet(QString("QLabel { color: %1; font-weight: bold; }").arg(color));
    strengthLabel->setText(text);
}

// v1.2: Rate-limited password check
void LoginDialog::checkPasswordWithRateLimit() {
    if (isLocked) {
        QMessageBox::warning(this, "Locked", "Please wait before trying again.");
        return;
    }
    
    // Check rate limiting
    if (failedAttempts >= 3) {
        qint64 msSinceLast = lastFailedAttempt.msecsTo(QDateTime::currentDateTime());
        int requiredDelay = 0;
        
        if (failedAttempts >= 10) requiredDelay = 300000; // 5 minutes
        else if (failedAttempts >= 5) requiredDelay = 60000;  // 1 minute
        else requiredDelay = 5000;  // 5 seconds
        
        if (msSinceLast < requiredDelay) {
            isLocked = true;
            int waitSec = (requiredDelay - msSinceLast) / 1000;
            QMessageBox::warning(this, "Rate Limited", 
                QString("Too many failed attempts. Please wait %1 seconds.").arg(waitSec));
            
            // Auto-unlock after delay
            QTimer::singleShot(requiredDelay - msSinceLast, [this]() {
                isLocked = false;
            });
            return;
        }
    }
    
    checkPassword();
}


void LoginDialog::checkPassword() {
    QString masterPass = masterPassEdit->text();

    if (isFirstRun) {
        if (masterPass.length() < 12) {  // v1.1: Changed from 5 to 12
            QMessageBox::critical(this, "Error", "Master Password must be at least 12 characters long.");
            return;
        }
        if (masterPass != confirmPassEdit->text()) {
            QMessageBox::critical(this, "Error", "Passwords do not match.");
            return;
        }
        // v1.1: Warn about weak passwords
        int entropy = calculateEntropy(masterPass);
        if (entropy < 60) {
            QMessageBox::StandardButton reply = QMessageBox::warning(this, "Weak Password",
                QString("Your password has only %1 bits of entropy. This is considered weak.\n\nDo you want to continue anyway?").arg(entropy),
                QMessageBox::Yes | QMessageBox::No);
            if (reply != QMessageBox::Yes) return;
        }
        authenticated = true;
        accept();

    } else {
        QFile file(VAULT_FILENAME);
        if (!file.open(QIODevice::ReadOnly)) {
             QMessageBox::critical(this, "Error", "Vault file exists but is unreadable.");
             return;
        }
        
        // v1.1: Read vault file and detect format version
        QByteArray fullData = file.readAll();
        file.close();
        
        bool vaultUpgraded = false;  // Track if we need to migrate v1.0 vault
        QByteArray plainTextData;
        
        // v1.1: Check for magic header (new v1.1 format)
        if (fullData.size() >= 6 && fullData.left(4) == VAULT_MAGIC) {
            // === v1.1 FORMAT: Magic(4) + Version(2) + Salt(16) + IV(16) + HMAC(32) + EncryptedData ===
            QDataStream stream(fullData);
            stream.setByteOrder(QDataStream::BigEndian);
            
            char magic[4];
            stream.readRawData(magic, 4);  // Read magic
            quint16 version;
            stream >> version;  // Read version
            
            QByteArray salt = fullData.mid(6, AES_SALT_SIZE);
            QByteArray iv = fullData.mid(6 + AES_SALT_SIZE, AES_IV_SIZE);
            QByteArray mac = fullData.mid(6 + AES_SALT_SIZE + AES_IV_SIZE, AES_MAC_SIZE);
            QByteArray encryptedData = fullData.mid(6 + AES_SALT_SIZE + AES_IV_SIZE + AES_MAC_SIZE);
            
            if (salt.size() != AES_SALT_SIZE || iv.size() != AES_IV_SIZE || encryptedData.isEmpty()) {
                QMessageBox::critical(this, "Error", "Vault file structure corrupted.");
                return;
            }
            
            // v1.1: Verify HMAC first
            QByteArray derivedKey = deriveKey(masterPass, salt);
            if (!verifyHMAC(encryptedData, mac, derivedKey)) {
                failedAttempts++;
                lastFailedAttempt = QDateTime::currentDateTime();
                QTimer::singleShot(100, [this]() {
                    QMessageBox::critical(this, "Login Failed", "Incorrect Master Password.");
                });
                secureClear(derivedKey);
                return;
            }
            
            plainTextData = decrypt(encryptedData, derivedKey, iv);
            secureClear(derivedKey);
            
        } else {
            // === LEGACY v1.0 FORMAT DETECTION ===
            // v1.0 format: Salt(8) + IV(16) + EncryptedData (no HMAC, no magic header)
            // v1.0 file is smaller: 8 + 16 + encryptedData
            
            // First try v1.1 format without header (salt=16, IV=16, HMAC=32)
            // This handles v1.1 files that were created before the header was added
            QByteArray salt11 = fullData.left(AES_SALT_SIZE);
            QByteArray iv11 = fullData.mid(AES_SALT_SIZE, AES_IV_SIZE);
            QByteArray mac11 = fullData.mid(AES_SALT_SIZE + AES_IV_SIZE, AES_MAC_SIZE);
            QByteArray enc11 = fullData.mid(AES_SALT_SIZE + AES_IV_SIZE + AES_MAC_SIZE);
            
            bool v11Success = false;
            if (salt11.size() == AES_SALT_SIZE && iv11.size() == AES_IV_SIZE && enc11.size() > 0) {
                QByteArray derivedKey11 = deriveKey(masterPass, salt11);
                if (mac11.size() == AES_MAC_SIZE && verifyHMAC(enc11, mac11, derivedKey11)) {
                    plainTextData = decrypt(enc11, derivedKey11, iv11);
                    if (!plainTextData.isEmpty()) {
                        v11Success = true;
                        vaultUpgraded = true;  // Upgrade to header format
                    }
                }
                secureClear(derivedKey11);
            }
            
            // If v1.1 failed, try v1.0 format (8-byte salt, no HMAC, 2000 iterations)
            if (!v11Success) {
                QByteArray salt10 = fullData.left(AES_SALT_SIZE_V10);
                QByteArray iv10 = fullData.mid(AES_SALT_SIZE_V10, AES_IV_SIZE);
                QByteArray enc10 = fullData.mid(AES_SALT_SIZE_V10 + AES_IV_SIZE);
                
                if (salt10.size() == AES_SALT_SIZE_V10 && iv10.size() == AES_IV_SIZE && enc10.size() > 0) {
                    // v1.0: Use old iteration count
                    QByteArray derivedKey10 = deriveKeyV10(masterPass, salt10);
                    plainTextData = decrypt(enc10, derivedKey10, iv10);
                    secureClear(derivedKey10);
                    
                    if (!plainTextData.isEmpty()) {
                        vaultUpgraded = true;  // Signal migration needed
                    }
                }
            }
        }

        if (plainTextData.isEmpty()) {
            failedAttempts++;
            lastFailedAttempt = QDateTime::currentDateTime();
            // v1.1: Add timing attack protection
            QTimer::singleShot(100, [this]() {
                QMessageBox::critical(this, "Login Failed", "Incorrect Master Password.");
            });
            authenticated = false;
        } else {
            authenticated = true;
            
            // v1.1: Store migration flag for PasswordApp to handle
            if (vaultUpgraded) {
                // Set a flag that the vault needs to be re-saved in new format
                this->needsMigration = true;
            }
            accept(); 
        }
    }
}


// --- 3. MAIN APPLICATION CLASS ---
class PasswordApp : public QWidget {
    Q_OBJECT

public:
    PasswordApp(const QString& masterKey, bool vaultNeedsMigration = false, QWidget *parent = nullptr) : QWidget(parent) {
        setWindowTitle(APP_NAME + " v" + APP_VERSION);
        // v1.2: Use new application icon
        setWindowIcon(QIcon("PassManagerIcon.png"));
        
        // v1.2.1: Initialize network manager for update checking
        networkManager = new QNetworkAccessManager(this);
        connect(networkManager, &QNetworkAccessManager::finished, this, &PasswordApp::handleUpdateReply);
        
        // v1.1: Ensure vault directory exists in home folder
        ensureVaultDirectory();
        
        // v1.1: Increased minimum size for high-DPI displays to prevent text cut-off
        // v1.2: Reduced minimum size for low-resolution displays
        setMinimumSize(720, 480);  // Works on 1024x768 and smaller VMs
        resize(960, 640);  // Reasonable default that fits most screens
        
        this->masterKey = masterKey;
        
        // v1.1: Initialize word lists directory and copy default English list
        initializeWordListsDirectory();
        
        loadAllWordLists(); 
        setupUI();
        applyDarkTheme();
        loadVaultEncrypted();
        loadColumnWidths(); 
        
        // v1.1: Handle vault migration from v1.0 format
        if (vaultNeedsMigration) {
            saveVaultEncrypted();  // Re-save with new secure format
            QMessageBox::information(this, "Vault Upgraded", 
                "Your vault has been upgraded to the new secure format.\n\n"
                "Security improvements applied:\n"
                "• PBKDF2 iterations: 2000 → 600,000 (OWASP 2023)\n"
                "• Salt size: 8 → 16 bytes\n"
                "• Added HMAC-SHA256 integrity verification\n\n"
                "Your passwords are now protected with modern security standards.");
        }
    }
    
    void closeEvent(QCloseEvent *event) override {
        saveColumnWidths();
        saveVaultEncrypted();  // Ensure vault is saved before closing
        saveTOTPEntries();     // v1.2: Save 2FA entries before closing
        saveTOTPCategories();  // v1.2.1: Save 2FA categories before closing
        QWidget::closeEvent(event);
    }

public slots:
    void saveVault() {
        saveVaultEncrypted();
    }


private slots:
    void performSearch();
    void highlightCurrentResult(int direction);
    // v1.2: copyToClipboard handled inline in generator
    // v1.2: TOTP, Security Score, and Backup/Restore methods defined inline below

private:
    QTableWidget *vaultTable;
    
    // v1.2: 2FA/TOTP tab
    QTableWidget *totpTable;
    QTimer *totpRefreshTimer;
    QLabel *totpStatusLabel;
    
    // v1.2.1: TOTP search and category filtering
    QLineEdit *totpSearchField;
    QComboBox *totpCategoryFilter;
    QString totpCurrentSearchText;
    QString totpCurrentCategoryFilter;
    
    // v1.2.1: TOTP categories list
    QStringList totpCategories;
    QString totpCategoriesFilename;
    
    // v1.2.1: Update checker
    QNetworkAccessManager *networkManager;
    QString pendingDownloadUrl;
    QString pendingDownloadDest;
    
    // v1.2: Security Score tab
    QLabel *scoreOverallLabel;
    QProgressBar *scoreOverallBar;
    QLabel *scoreUniquenessLabel;
    QProgressBar *scoreUniquenessBar;
    QLabel *scoreComplexityLabel;
    QProgressBar *scoreComplexityBar;
    QLabel *scoreBreakdownLabel;
    QPushButton *scoreRefreshBtn;
    
    // v1.2: 2FA data storage (stored encrypted in vault)
    // Each entry: issuer|label|secret|period|digits|category (v1.2.1: category added)
    QList<QStringList> totpEntries;
    
    // v1.2: 2FA file paths (separate from password vault)
    QString totpFilename;
    
    // v1.2: Backup/restore paths
    QString backupPasswordsPath;
    QString backupTOTPPath;
    QSpinBox *charLengthSpin, *wordCountSpin;
    QCheckBox *useUpper, *useNums, *useSpecial;
    QTextEdit *resultField; 
    QRadioButton *sepSpace, *sepConsistent, *sepRandom; 
    QLabel *saveStatusLabel; 
    QLabel *charLengthLabel; // v1.1: Length display label
    
    QLineEdit *searchField;
    QPushButton *searchNextBtn;
    QPushButton *searchPrevBtn;
    QLabel *searchStatusLabel;
    
    QTimer *searchDebounceTimer;  // v1.1: Search debouncing for performance
    QTimer *autosaveTimer;        // v1.2: Debounced autosave to avoid re-encrypting on every edit
    
    QList<int> searchResultsRows;
    int currentResultIndex = -1;

    // v1.1: Multi-language word list support
    std::vector<QString> dictionary; // Default English words (for backward compatibility)
    QMap<QString, std::vector<QString>> wordLists; // Map of word list name -> words
    QListWidget *wordListSelector; // Multi-select list widget
    QLabel *wordListCountLabel; // Shows number of selected lists/total words
    
    // v1.1: Capitalization style options
    QRadioButton *capNone, *capRandom, *capFirst, *capLast, *capBoth;
    
    QString masterKey;
    
    // v1.1: Ensure vault directory exists in home folder
    void ensureVaultDirectory() {
        QDir dir(VAULT_DIR);
        if (!dir.exists()) {
            dir.mkpath(".");
            qDebug() << "Created vault directory:" << VAULT_DIR;
        }
        QDir backupDir(VAULT_BACKUP_DIR);
        if (!backupDir.exists()) {
            backupDir.mkpath(".");
        }
    }
    
    // v1.1: Migrate an old v1.0 vault file to v1.1 format
    void migrateVaultFile(const QString& oldFilePath, const QString& password) {
        QFile oldFile(oldFilePath);
        if (!oldFile.open(QIODevice::ReadOnly)) {
            QMessageBox::critical(this, "Migration Failed", 
                QString("Could not read file:\n%1").arg(oldFilePath));
            return;
        }
        
        QByteArray fullData = oldFile.readAll();
        oldFile.close();
        
        // Check if it's already v1.1 format
        if (fullData.size() >= 6 && fullData.left(4) == VAULT_MAGIC) {
            QMessageBox::information(this, "Already Upgraded", 
                "This vault is already in v1.1 format.\nNo migration needed.");
            return;
        }
        
        // Try v1.0 decryption (8-byte salt, no HMAC, 2000 iterations)
        QByteArray salt10 = fullData.left(AES_SALT_SIZE_V10);
        QByteArray iv10 = fullData.mid(AES_SALT_SIZE_V10, AES_IV_SIZE);
        QByteArray enc10 = fullData.mid(AES_SALT_SIZE_V10 + AES_IV_SIZE);
        
        if (salt10.size() != AES_SALT_SIZE_V10 || iv10.size() != AES_IV_SIZE || enc10.isEmpty()) {
            QMessageBox::critical(this, "Migration Failed", 
                "Invalid vault file format.\nCould not read v1.0 vault structure.");
            return;
        }
        
        QByteArray derivedKey10 = deriveKeyV10(password, salt10);
        QByteArray plainTextData = decrypt(enc10, derivedKey10, iv10);
        secureClear(derivedKey10);
        
        if (plainTextData.isEmpty()) {
            QMessageBox::critical(this, "Migration Failed", 
                "Could not decrypt the vault.\n\nIncorrect password or corrupted file.");
            return;
        }
        
        // Create backup of old file
        QFileInfo fileInfo(oldFilePath);
        QString backupPath = VAULT_BACKUP_DIR + "/" + fileInfo.baseName() + "_v10_backup_" + 
                            QDateTime::currentDateTime().toString("yyyyMMdd_hhmmss") + ".dat";
        QFile::copy(oldFilePath, backupPath);
        
        // Re-encrypt with v1.1 format
        ensureVaultDirectory();
        
        QByteArray salt(AES_SALT_SIZE, '\0');
        QByteArray iv(AES_IV_SIZE, '\0');
        RAND_bytes((unsigned char*)salt.data(), salt.size());
        RAND_bytes((unsigned char*)iv.data(), iv.size());
        
        QByteArray derivedKey = deriveKey(password, salt);
        QByteArray encryptedData = encrypt(plainTextData, derivedKey, iv);
        if (encryptedData.isEmpty()) {
            QMessageBox::critical(this, "Migration Failed", "Encryption failed during migration.");
            secureClear(derivedKey);
            secureClear(plainTextData);
            return;
        }
        QByteArray mac = generateHMAC(encryptedData, derivedKey);
        
        // Save as new v1.1 vault in user's PassManager folder
        QString newFilePath = VAULT_DIR + "/" + fileInfo.baseName() + "_v11.dat";
        QFile newFile(newFilePath);
        if (!newFile.open(QIODevice::WriteOnly)) {
            QMessageBox::critical(this, "Migration Failed", 
                QString("Could not create new vault file:\n%1").arg(newFilePath));
            secureClear(derivedKey);
            secureClear(plainTextData);
            return;
        }
        
        newFile.setPermissions(QFile::ReadOwner | QFile::WriteOwner);
        newFile.write(VAULT_MAGIC, 4);
        QDataStream versionStream(&newFile);
        versionStream.setByteOrder(QDataStream::BigEndian);
        versionStream << (quint16)VAULT_VERSION_11;
        newFile.write(salt);
        newFile.write(iv);
        newFile.write(mac);
        newFile.write(encryptedData);
        newFile.close();
        
        secureClear(derivedKey);
        secureClear(plainTextData);
        
        QMessageBox::information(this, "Migration Successful", 
            QString("Vault successfully migrated to v1.1 format!\n\n"
                    "New vault saved to:\n%1\n\n"
                    "Original file backed up to:\n%2\n\n"
                    "Security improvements applied:\n"
                    "• PBKDF2: 2,000 → 600,000 iterations\n"
                    "• Salt: 8 → 16 bytes\n"
                    "• Added HMAC-SHA256 integrity verification")
            .arg(newFilePath).arg(backupPath));
    }
    
    // v1.1: Initialize the wordlists directory and copy default English list
    void initializeWordListsDirectory() {
        QDir userDir(USER_WORDLISTS_DIR);
        if (!userDir.exists()) {
            userDir.mkpath(USER_WORDLISTS_DIR);
        }
        
        // Copy default English word list if it doesn't exist
        QString englishPath = USER_WORDLISTS_DIR + "english.txt";
        if (!QFile::exists(englishPath)) {
            // Try to copy from system location first
            if (QFile::exists(DICTIONARY_PATH)) {
                QFile::copy(DICTIONARY_PATH, englishPath);
            } else {
                // Try to copy from local words.txt if it exists
                QString localWords = QDir::currentPath() + "/words.txt";
                if (QFile::exists(localWords)) {
                    QFile::copy(localWords, englishPath);
                }
            }
        }
        
        // v1.2: Copy pre-loaded multi-language word lists from system directory
        // English is the only one checked by default; others are available but unchecked
        // v1.2.1: Cross-platform system wordlist directory
        QDir systemWordlistDir(SYSTEM_WORDLIST_DIR);
        if (systemWordlistDir.exists()) {
            QStringList filters;
            filters << "*.txt";
            systemWordlistDir.setNameFilters(filters);
            QStringList files = systemWordlistDir.entryList();
            for (const QString &fileName : files) {
                QString userPath = USER_WORDLISTS_DIR + fileName;
                if (!QFile::exists(userPath)) {
                    QFile::copy(SYSTEM_WORDLIST_DIR + fileName, userPath);
                }
            }
        }
    }
    
    // v1.2: Load all word lists from the user wordlists directory only
    // Multi-language lists are copied from system dir to user dir on first run
    void loadAllWordLists() {
        wordLists.clear();
        dictionary.clear();
        
        // Load from user wordlists directory
        QDir userDir(USER_WORDLISTS_DIR);
        if (userDir.exists()) {
            QStringList filters;
            filters << "*.txt";
            userDir.setNameFilters(filters);
            QStringList files = userDir.entryList();
            
            for (const QString &fileName : files) {
                QString filePath = USER_WORDLISTS_DIR + fileName;
                loadWordListFromFile(filePath, fileName);
            }
        }
        
        // If no word lists found, try to load default system dictionary
        if (wordLists.isEmpty()) {
            QFile file(DICTIONARY_PATH);
            if (file.open(QIODevice::ReadOnly | QIODevice::Text)) {
                QTextStream in(&file);
                std::vector<QString> words;
                while (!in.atEnd()) {
                    QString word = in.readLine().trimmed();
                    if (!word.isEmpty()) words.push_back(word);
                }
                file.close();
                wordLists["english"] = words;
                dictionary = words; // Backward compatibility
            }
        }
        
        // Set default dictionary for backward compatibility
        if (wordLists.contains("english.txt")) {
            dictionary = wordLists["english.txt"];
        } else if (!wordLists.isEmpty()) {
            dictionary = wordLists.first();
        }
    }
    
    // v1.1: Load a single word list file
    void loadWordListFromFile(const QString &filePath, const QString &listName) {
        QFile file(filePath);
        if (file.open(QIODevice::ReadOnly | QIODevice::Text)) {
            QTextStream in(&file);
            std::vector<QString> words;
            while (!in.atEnd()) {
                QString word = in.readLine().trimmed();
                if (!word.isEmpty() && word.length() <= 20) { // Limit word length
                    words.push_back(word.toLower());
                }
            }
            file.close();
            if (!words.empty()) {
                wordLists[listName] = words;
            }
        }
    }
    
    // v1.1: Refresh the word list selector widget
    void refreshWordListSelector() {
        loadAllWordLists();
        
        wordListSelector->clear();
        for (const QString &listName : wordLists.keys()) {
            QListWidgetItem *item = new QListWidgetItem(listName);
            item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
            item->setCheckState(Qt::Unchecked);
            item->setToolTip(QString("%1 words").arg(wordLists[listName].size()));
            wordListSelector->addItem(item);
        }
        
        // Check english.txt by default if it exists
        for (int i = 0; i < wordListSelector->count(); ++i) {
            if (wordListSelector->item(i)->text() == "english.txt") {
                wordListSelector->item(i)->setCheckState(Qt::Checked);
                break;
            }
        }
        
        updateWordListCountLabel();
    }
    
    // v1.1: Update the word list count label
    void updateWordListCountLabel() {
        int selectedLists = 0;
        int totalWords = 0;
        
        for (int i = 0; i < wordListSelector->count(); ++i) {
            if (wordListSelector->item(i)->checkState() == Qt::Checked) {
                selectedLists++;
                QString listName = wordListSelector->item(i)->text();
                if (wordLists.contains(listName)) {
                    totalWords += wordLists[listName].size();
                }
            }
        }
        
        wordListCountLabel->setText(QString("Selected: %1 list(s) | %2 total words").arg(selectedLists).arg(totalWords));
    }
    
    // v1.1: Get words from selected word lists
    std::vector<QString> getSelectedWords() {
        std::vector<QString> selectedWords;
        
        for (int i = 0; i < wordListSelector->count(); ++i) {
            if (wordListSelector->item(i)->checkState() == Qt::Checked) {
                QString listName = wordListSelector->item(i)->text();
                if (wordLists.contains(listName)) {
                    const std::vector<QString> &words = wordLists[listName];
                    selectedWords.insert(selectedWords.end(), words.begin(), words.end());
                }
            }
        }
        
        // Fallback to default dictionary if nothing selected
        if (selectedWords.empty()) {
            selectedWords = dictionary;
        }
        
        return selectedWords;
    }
    
    // v1.1: Add a custom word list
    void addCustomWordList() {
        QString fileName = QFileDialog::getOpenFileName(this, "Select Word List File",
                                                        QDir::homePath(),
                                                        "Text Files (*.txt)");
        if (fileName.isEmpty()) return;
        
        QFileInfo fileInfo(fileName);
        QString destPath = USER_WORDLISTS_DIR + fileInfo.fileName();
        
        // Check if file already exists
        if (QFile::exists(destPath)) {
            QMessageBox::StandardButton reply = QMessageBox::question(this,
                "Overwrite?", 
                QString("A word list named '%1' already exists. Overwrite?").arg(fileInfo.fileName()),
                QMessageBox::Yes | QMessageBox::No);
            if (reply != QMessageBox::Yes) return;
            
            QFile::remove(destPath);
        }
        
        if (QFile::copy(fileName, destPath)) {
            refreshWordListSelector();
            QMessageBox::information(this, "Success", QString("Word list '%1' added successfully!").arg(fileInfo.fileName()));
        } else {
            QMessageBox::critical(this, "Error", "Failed to copy word list file.");
        }
    }
    
    // v1.1: Apply capitalization style to a word
    QString applyCapitalization(QString word) {
        if (word.isEmpty()) return word;
        
        std::random_device rd;
        std::mt19937 gen(rd());
        
        // None - return lowercase
        if (capNone->isChecked()) {
            return word.toLower();
        }
        
        // Random capitalization (1-3 random letters)
        if (capRandom->isChecked()) {
            std::uniform_int_distribution<> posDis(0, word.length() - 1);
            std::uniform_int_distribution<> countDis(1, qMin(3, (int)word.length()));
            int numCaps = countDis(gen);
            
            for (int i = 0; i < numCaps; ++i) {
                int pos = posDis(gen);
                word[pos] = word[pos].toUpper();
            }
            return word;
        }
        
        // First letter only
        if (capFirst->isChecked()) {
            word[0] = word[0].toUpper();
            return word;
        }
        
        // Last letter only
        if (capLast->isChecked()) {
            word[word.length() - 1] = word[word.length() - 1].toUpper();
            return word;
        }
        
        // Both first and last
        if (capBoth->isChecked()) {
            word[0] = word[0].toUpper();
            if (word.length() > 1) {
                word[word.length() - 1] = word[word.length() - 1].toUpper();
            }
            return word;
        }
        
        return word.toLower();
    }
    
    void loadColumnWidths() {
        QFile file(CONFIG_FILENAME);
        if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
            vaultTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
            return;
        }

        QTextStream in(&file);
        QStringList widths = in.readLine().split(',');
        file.close();

        if (widths.size() == vaultTable->columnCount()) {
            for (int i = 0; i < widths.size(); ++i) {
                bool ok;
                int width = widths[i].toInt(&ok);
                if (ok && width > 0) {
                    vaultTable->horizontalHeader()->setSectionResizeMode(i, QHeaderView::Fixed);
                    vaultTable->setColumnWidth(i, width);
                } else {
                    vaultTable->horizontalHeader()->setSectionResizeMode(i, QHeaderView::Stretch);
                }
            }
        } else {
             vaultTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        }
    }
    
    void saveColumnWidths() {
        QFile file(CONFIG_FILENAME);
        if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
            return;
        }

        QTextStream out(&file);
        QStringList widths;
        QHeaderView *header = vaultTable->horizontalHeader();
        
        for (int i = 0; i < vaultTable->columnCount(); ++i) {
            widths << QString::number(header->sectionSize(i));
        }
        
        out << widths.join(',');
        file.close();
    }
    
    QString generateCharacterPassword() {
        int len = charLengthSpin->value();
        std::string charset = "abcdefghijklmnopqrstuvwxyz";
        if (useUpper->isChecked()) charset += "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        if (useNums->isChecked()) charset += "0123456789";
        if (useSpecial->isChecked()) charset += "!@#$%^&*()-_=+";

        std::random_device rd;
        std::mt19937 generator(rd());
        std::uniform_int_distribution<int> distribution(0, charset.length() - 1);

        QString password = "";
        for (int i = 0; i < len; ++i) {
            password += charset[distribution(generator)];
        }
        return password;
    }

    QString generatePassphrase() {
        // v1.1: Use selected word lists
        std::vector<QString> selectedWords = getSelectedWords();
        
        if (selectedWords.empty()) return "Error: No word lists selected!";
        
        std::random_device rd;
        std::mt19937 gen(rd());
        std::uniform_int_distribution<> dis(0, selectedWords.size() - 1);
        
        QStringList phrase;
        QStringList separators = {"-", "_", ".", "!", "$", "7", "4"};
        std::uniform_int_distribution<> sepDis(0, separators.size() - 1);

        for (int i = 0; i < wordCountSpin->value(); ++i) {
            QString word = selectedWords[dis(gen)];
            // v1.1: Apply capitalization style
            word = applyCapitalization(word);
            phrase << word;
        }
        
        if (sepSpace->isChecked()) {
            return phrase.join(" "); 
        }
        
        if (sepConsistent->isChecked()) {
            QString consistentSeparator = separators[sepDis(gen)];
            return phrase.join(consistentSeparator);
        }

        if (sepRandom->isChecked()) {
            QString result = "";
            for (int i = 0; i < phrase.size(); ++i) {
                result += phrase[i];
                if (i < phrase.size() - 1) result += separators[sepDis(gen)];
            }
            return result;
        }

        return phrase.join(" ");
    }
    
    QString getSystemInfo() {
        QString osName = "Unknown Linux OS";
        QString kernelVersion = "Unknown Kernel";
        
        std::ifstream osReleaseFile("/etc/os-release");
        if (osReleaseFile.is_open()) {
            std::string line;
            while (std::getline(osReleaseFile, line)) {
                if (line.rfind("PRETTY_NAME=", 0) == 0) {
                    osName = QString::fromStdString(line.substr(13)).trimmed().remove('"');
                    break;
                }
                if (line.rfind("NAME=", 0) == 0) {
                    osName = QString::fromStdString(line.substr(5)).trimmed().remove('"');
                }
            }
            osReleaseFile.close();
        }
        
        std::ifstream kernelFile("/proc/version");
        if (kernelFile.is_open()) {
            std::string line;
            if (std::getline(kernelFile, line)) {
                std::stringstream ss(line);
                std::string token;
                ss >> token; 
                ss >> token; 
                ss >> token; 
                kernelVersion = QString::fromStdString(token);
            }
            kernelFile.close();
        }
        
        return QString("<b>OS Version:</b> %1<br>"
                       "<b>Linux Kernel:</b> %2").arg(osName, kernelVersion);
    }
    
    QWidget* createVaultPage() {
        QWidget *vaultPage = new QWidget();
        QVBoxLayout *mainLayout = new QVBoxLayout(vaultPage);
        mainLayout->setSpacing(6);
        mainLayout->setContentsMargins(8, 8, 8, 8);
        
        QLabel *vaultLabel = new QLabel("<h2>Vault Management</h2>");
        
        QHBoxLayout *searchLayout = new QHBoxLayout();
        searchField = new QLineEdit();
        searchField->setPlaceholderText("Search Website, URL, or Username...");
        searchNextBtn = new QPushButton("Next ↓");
        searchPrevBtn = new QPushButton("Prev ↑");
        searchStatusLabel = new QLabel("Ready");
        searchStatusLabel->setStyleSheet("QLabel { color: #A0A0A0; font-size: 10pt; padding-left: 10px; background: transparent; }");

        searchLayout->addWidget(searchField);
        searchLayout->addWidget(searchPrevBtn);
        searchLayout->addWidget(searchNextBtn);
        searchLayout->addWidget(searchStatusLabel);

        saveStatusLabel = new QLabel("Vault status: Not yet saved since launch.");
        saveStatusLabel->setStyleSheet("QLabel { color: #A0A0A0; font-size: 10pt; padding-bottom: 5px; background: transparent; }");
        
        vaultTable = new QTableWidget(0, 5);
        vaultTable->setHorizontalHeaderLabels({"Website", "URL", "User/Email", "Password", "Notes"});
        vaultTable->horizontalHeader()->setSectionsMovable(true);
        vaultTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        vaultTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        
        // v1.2: Debounced autosave - avoids re-encrypting (600k PBKDF2) on every keystroke
        autosaveTimer = new QTimer(this);
        autosaveTimer->setSingleShot(true);
        autosaveTimer->setInterval(2000);  // 2 second debounce
        connect(autosaveTimer, &QTimer::timeout, this, &PasswordApp::saveVault);
        connect(vaultTable, &QTableWidget::itemChanged, [this]() { autosaveTimer->start(); });
        // v1.1: Search debouncing for performance
        searchDebounceTimer = new QTimer(this);
        searchDebounceTimer->setSingleShot(true);
        searchDebounceTimer->setInterval(200);  // 200ms delay
        connect(searchDebounceTimer, &QTimer::timeout, this, &PasswordApp::performSearch);
        connect(searchField, &QLineEdit::textChanged, [this]() { searchDebounceTimer->start(); });
        connect(searchField, &QLineEdit::returnPressed, [=](){ highlightCurrentResult(1); });
        connect(searchNextBtn, &QPushButton::clicked, [=](){ highlightCurrentResult(1); });
        connect(searchPrevBtn, &QPushButton::clicked, [=](){ highlightCurrentResult(-1); });

        QHBoxLayout *vaultActionLayout = new QHBoxLayout();
        QPushButton *addRowBtn = new QPushButton("+ Add New Login Row (Auto-Saves)");
        QPushButton *deleteRowBtn = new QPushButton("- Delete Selected Row(s) (Auto-Saves)");
        QPushButton *changeMasterPassBtn = new QPushButton("🔒 Change Master Password");
        
        vaultActionLayout->addWidget(addRowBtn);
        vaultActionLayout->addWidget(deleteRowBtn);
        vaultActionLayout->addWidget(changeMasterPassBtn);

        connect(addRowBtn, &QPushButton::clicked, [=]() {
            vaultTable->blockSignals(true);
            vaultTable->insertRow(vaultTable->rowCount());
            for(int i=0; i<5; ++i) vaultTable->setItem(vaultTable->rowCount()-1, i, new QTableWidgetItem(""));
            vaultTable->blockSignals(false);
            saveVault(); 
        });
        connect(deleteRowBtn, &QPushButton::clicked, this, &PasswordApp::deleteSelectedRows); 
        connect(changeMasterPassBtn, &QPushButton::clicked, this, &PasswordApp::promptChangeMasterPassword);
        
        QHBoxLayout *fileActionLayout = new QHBoxLayout();
        QPushButton *saveBtn = new QPushButton("Manual Save (Optional)"); 
        QPushButton *exportBtn = new QPushButton("Export as Plain CSV (Backup)");
        QPushButton *importBtn = new QPushButton("Import from CSV (Migration)");
        
        fileActionLayout->addWidget(saveBtn);
        fileActionLayout->addWidget(exportBtn);
        fileActionLayout->addWidget(importBtn);
        
        // v1.2: Backup/Restore buttons for separate password and 2FA backups
        QHBoxLayout *backupLayout = new QHBoxLayout();
        QPushButton *backupPasswordsBtn = new QPushButton("Backup Passwords");
        QPushButton *restorePasswordsBtn = new QPushButton("Restore Passwords");
        QPushButton *backupTOTPBtn = new QPushButton("Backup 2FA Tokens");
        QPushButton *restoreTOTPBtn = new QPushButton("Restore 2FA Tokens");
        backupPasswordsBtn->setToolTip("Export passwords as unencrypted CSV (for syncing with other apps)");
        restorePasswordsBtn->setToolTip("Import passwords from a previously exported CSV backup");
        backupTOTPBtn->setToolTip("Export 2FA tokens as unencrypted JSON (for syncing with other 2FA apps)");
        restoreTOTPBtn->setToolTip("Import 2FA tokens from a previously exported JSON backup");
        
        backupLayout->addWidget(backupPasswordsBtn);
        backupLayout->addWidget(restorePasswordsBtn);
        backupLayout->addWidget(backupTOTPBtn);
        backupLayout->addWidget(restoreTOTPBtn);

        connect(saveBtn, &QPushButton::clicked, this, &PasswordApp::saveVault); 
        connect(exportBtn, &QPushButton::clicked, this, &PasswordApp::exportToCSV);
        connect(importBtn, &QPushButton::clicked, this, &PasswordApp::importFromCSV);
        
        // v1.2: Connect backup/restore buttons
        connect(backupPasswordsBtn, &QPushButton::clicked, this, &PasswordApp::exportPasswordsBackup);
        connect(restorePasswordsBtn, &QPushButton::clicked, this, &PasswordApp::importPasswordsBackup);
        connect(backupTOTPBtn, &QPushButton::clicked, this, &PasswordApp::exportTOTPBackup);
        connect(restoreTOTPBtn, &QPushButton::clicked, this, &PasswordApp::importTOTPBackup);
        
        mainLayout->addWidget(vaultLabel);
        mainLayout->addLayout(searchLayout); 
        mainLayout->addWidget(saveStatusLabel); 
        mainLayout->addLayout(vaultActionLayout); 
        mainLayout->addWidget(vaultTable);
        mainLayout->addLayout(fileActionLayout); 
        mainLayout->addLayout(backupLayout);  // v1.2: Backup/restore buttons
        
        return vaultPage;
    }

    void clearHighlighting() {
        for (int row : searchResultsRows) {
            for (int col = 0; col < vaultTable->columnCount(); ++col) {
                QTableWidgetItem *item = vaultTable->item(row, col);
                if (item) {
                    item->setBackground(Qt::transparent);
                }
            }
        }
    }
    
    QWidget* createGeneratorPage() {
        QWidget *generatorPage = new QWidget();
        // v1.1: Use generous spacing and margins for high-DPI displays
        QVBoxLayout *mainLayout = new QVBoxLayout(generatorPage);
        mainLayout->setSpacing(10);  // v1.1: Comfortable spacing between elements
        mainLayout->setContentsMargins(12, 12, 12, 12);  // v1.1: Adequate padding
        
        QLabel *genLabel = new QLabel("<h2>Password & Passphrase Generator</h2>");
        
        resultField = new QTextEdit(); 
        resultField->setPlaceholderText("Generated Result Appears Here...");
        resultField->setReadOnly(true);
        resultField->setMaximumHeight(100); 
        resultField->setStyleSheet("QTextEdit { background-color: #1E1E1E; border: 1px solid #2C2C2C; border-radius: 6px; padding: 10px; color: #E0E0E0; font-size: 16px; font-family: 'Monospace'; }");
        
        // v1.2: Add copy button with auto-clear
        QHBoxLayout *resultLayout = new QHBoxLayout();
        QPushButton *copyBtn = new QPushButton("📋 Copy (auto-clears in 30s)");
        QLabel *copyStatusLabel = new QLabel("");
        copyStatusLabel->setStyleSheet("QLabel { color: #A0A0A0; font-size: 10pt; background: transparent; }");
        resultLayout->addWidget(resultField);
        QVBoxLayout *resultBtnLayout = new QVBoxLayout();
        resultBtnLayout->addWidget(copyBtn);
        resultBtnLayout->addWidget(copyStatusLabel);
        resultBtnLayout->addStretch();
        resultLayout->addLayout(resultBtnLayout);
        
        connect(copyBtn, &QPushButton::clicked, [=]() {
            QString text = resultField->toPlainText();
            if (!text.isEmpty()) {
                QApplication::clipboard()->setText(text);
                copyStatusLabel->setText("✓ Copied! Auto-clears in 30s...");
                
                // v1.2: Auto-clear clipboard after 30 seconds
                QTimer::singleShot(30000, []() {
                    QApplication::clipboard()->clear();
                });
                
                // v1.2: Update status after clear
                QTimer::singleShot(31000, [=]() {
                    copyStatusLabel->setText("Clipboard cleared for security");
                });
            }
        });

        QTabWidget *generatorTabs = new QTabWidget(); 
        
        // === Character Password Tab (v1.2: Extended to 12-45 chars, minimum increased for security) ===
        QWidget *charGenWidget = new QWidget();
        QVBoxLayout *charLayout = new QVBoxLayout(charGenWidget);
        QHBoxLayout *charControlsLayout = new QHBoxLayout();
        
        // v1.2.1: Minimum 12 characters (security policy), default 16, max 45
        charLengthSpin = new QSpinBox();
        charLengthSpin->setRange(12, 45); 
        charLengthSpin->setValue(16);
        charLengthSpin->setToolTip("Password length (12-45 characters)");
        
        // v1.2: Add entropy display for generated passwords
        QLabel *entropyLabel = new QLabel("Entropy: ~0 bits");
        entropyLabel->setStyleSheet("QLabel { color: #A0A0A0; font-size: 10pt; background: transparent; }");
        
        useUpper = new QCheckBox("Uppercase");
        useNums = new QCheckBox("Numbers");
        useSpecial = new QCheckBox("Special Chars");
        useUpper->setChecked(true); 
        useNums->setChecked(true);
        useSpecial->setChecked(true);
        
        // v1.1: Length display label
        charLengthLabel = new QLabel(QString("Length: %1 / 45").arg(charLengthSpin->value()));
        charLengthLabel->setStyleSheet("QLabel { color: #A0A0A0; font-weight: bold; background: transparent; }");
        
        connect(charLengthSpin, QOverload<int>::of(&QSpinBox::valueChanged), [=](int value) {
            charLengthLabel->setText(QString("Length: %1 / 45").arg(value));
        });
        
        QPushButton *genCharBtn = new QPushButton("Generate Character Password");
        genCharBtn->setToolTip("Generate a random character-based password");
        
        charControlsLayout->addWidget(new QLabel("Password Length:"));
        charControlsLayout->addWidget(charLengthSpin);
        charControlsLayout->addWidget(charLengthLabel);
        charControlsLayout->addStretch();
        charControlsLayout->addWidget(useUpper);
        charControlsLayout->addWidget(useNums);
        charControlsLayout->addWidget(useSpecial);
        
        charLayout->addLayout(charControlsLayout);
        charLayout->addWidget(genCharBtn);
        connect(genCharBtn, &QPushButton::clicked, [=]() { 
            QString password = generateCharacterPassword();
            resultField->setText(password);
            // v1.2: Show entropy
            int entropy = (int)(password.length() * std::log2(26 + (useUpper->isChecked() ? 26 : 0) + (useNums->isChecked() ? 10 : 0) + (useSpecial->isChecked() ? 32 : 0)));
            entropyLabel->setText(QString("Entropy: ~%1 bits").arg(entropy));
        });
        
        // === Word Passphrase Tab (v1.1: Enhanced with scroll area for small windows) ===
        QWidget *wordGenWidget = new QWidget();
        QVBoxLayout *wordLayout = new QVBoxLayout(wordGenWidget);
        wordLayout->setSpacing(10);  // v1.1: Comfortable spacing
        wordLayout->setContentsMargins(12, 12, 12, 12);  // v1.1: Adequate padding
        
        // Word count control
        QHBoxLayout *wordControlsLayout = new QHBoxLayout();
        wordCountSpin = new QSpinBox();
        wordCountSpin->setRange(3, 35); 
        wordCountSpin->setValue(6);
        wordCountSpin->setToolTip("Number of words in the passphrase (3-35)");
        
        wordControlsLayout->addWidget(new QLabel("Words (3-35):"));
        wordControlsLayout->addWidget(wordCountSpin);
        wordControlsLayout->addStretch();
        wordLayout->addLayout(wordControlsLayout);
        
        // v1.1: Wrap options in a scroll area for small windows
        QScrollArea *optionsScrollArea = new QScrollArea();
        optionsScrollArea->setWidgetResizable(true);  // v1.1: Allow content to resize
        optionsScrollArea->setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded);  // v1.1: Scroll if needed
        optionsScrollArea->setFrameShape(QFrame::NoFrame);  // v1.1: Clean look
        QWidget *optionsContainer = new QWidget();
        QVBoxLayout *optionsLayout = new QVBoxLayout(optionsContainer);
        optionsLayout->setSpacing(10);  // v1.1: Comfortable spacing
        optionsLayout->setContentsMargins(0, 0, 0, 0);  // v1.1: No extra margins (scroll area has its own)
        
        // v1.1: Language / Word Lists Group Box
        QGroupBox *wordListGroup = new QGroupBox("Language / Word Lists");
        wordListGroup->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);  // v1.1: Expand horizontally
        QVBoxLayout *wordListLayout = new QVBoxLayout(wordListGroup);
        
        QHBoxLayout *wordListButtonsLayout = new QHBoxLayout();
        QPushButton *refreshListsBtn = new QPushButton("🔄 Refresh Lists");
        QPushButton *addListBtn = new QPushButton("+ Add Custom Word List");
        refreshListsBtn->setToolTip("Rescan wordlists directory for new files");
        addListBtn->setToolTip("Add a custom .txt word list file");
        
        wordListButtonsLayout->addWidget(refreshListsBtn);
        wordListButtonsLayout->addWidget(addListBtn);
        wordListButtonsLayout->addStretch();
        
        wordListSelector = new QListWidget();
        wordListSelector->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);  // v1.1: Expand horizontally
        wordListSelector->setSelectionMode(QAbstractItemView::MultiSelection);
        wordListSelector->setMaximumHeight(120);
        wordListSelector->setToolTip("Check one or more word lists to use for passphrase generation");
        
        wordListCountLabel = new QLabel("Selected: 0 list(s) | 0 total words");
        wordListCountLabel->setStyleSheet("QLabel { color: #A0A0A0; font-size: 10pt; background: transparent; }");
        
        wordListLayout->addLayout(wordListButtonsLayout);
        wordListLayout->addWidget(wordListSelector);
        wordListLayout->addWidget(wordListCountLabel);
        
        // Connect word list signals
        connect(refreshListsBtn, &QPushButton::clicked, this, [this]() { refreshWordListSelector(); });
        connect(addListBtn, &QPushButton::clicked, this, &PasswordApp::addCustomWordList);
        connect(wordListSelector, &QListWidget::itemChanged, this, [this]() { updateWordListCountLabel(); });
        
        // v1.1: Add to scrollable options container (not directly to wordLayout)
        optionsLayout->addWidget(wordListGroup);
        
        // v1.1: Capitalization Style Group Box (improved layout for high-DPI)
        QGroupBox *capGroup = new QGroupBox("Capitalization Style");
        capGroup->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);  // v1.1: Expand horizontally
        QVBoxLayout *capLayout = new QVBoxLayout(capGroup);
        capLayout->setSpacing(8);  // v1.1: Comfortable spacing between radio buttons
        capLayout->setContentsMargins(12, 12, 12, 12);  // v1.1: Adequate padding
        
        // v1.1: Shortened labels to prevent text cut-off on high-DPI displays
        capNone = new QRadioButton("None (all lowercase)");
        capNone->setToolTip("Words will be entirely lowercase");
        capRandom = new QRadioButton("Random (1-3 letters per word)");
        capRandom->setToolTip("Randomly capitalize 1-3 letters in each word");
        capFirst = new QRadioButton("First letter only");
        capFirst->setToolTip("Capitalize only the first letter of each word (e.g., Word)");
        capLast = new QRadioButton("Last letter only");
        capLast->setToolTip("Capitalize only the last letter of each word (e.g., worD)");
        capBoth = new QRadioButton("First & Last");
        capBoth->setToolTip("Capitalize both first and last letters of each word (e.g., WorD)");
        
        capNone->setChecked(true); // Default
        
        capLayout->addWidget(capNone);
        capLayout->addWidget(capRandom);
        capLayout->addWidget(capFirst);
        capLayout->addWidget(capLast);
        capLayout->addWidget(capBoth);
        
        // v1.1: Add to scrollable options container (not directly to wordLayout)
        optionsLayout->addWidget(capGroup);
        
        // Separator Options Group Box (improved layout for high-DPI)
        QGroupBox *sepGroup = new QGroupBox("Word Separator Options");
        sepGroup->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);  // v1.1: Expand horizontally
        QVBoxLayout *sepLayout = new QVBoxLayout(sepGroup);
        sepLayout->setSpacing(8);  // v1.1: Comfortable spacing
        sepLayout->setContentsMargins(12, 12, 12, 12);  // v1.1: Adequate padding
        
        // v1.1: Shortened labels to prevent text cut-off on high-DPI displays
        sepSpace = new QRadioButton("Space separator");
        sepSpace->setToolTip("Separate words with spaces (word word word)");
        sepConsistent = new QRadioButton("Consistent separator");
        sepConsistent->setToolTip("Use a single random separator character for all words (word-word-word)");
        sepRandom = new QRadioButton("Mixed separators");
        sepRandom->setToolTip("Use different random separator characters between each word (word.word-word)");
        
        sepSpace->setChecked(true); 
        
        sepLayout->addWidget(sepSpace);
        sepLayout->addWidget(sepConsistent);
        sepLayout->addWidget(sepRandom);
        
        // v1.1: Add separator group to scrollable options container
        optionsLayout->addWidget(sepGroup);
        optionsLayout->addStretch();  // v1.1: Push content to top
        
        // v1.1: Set the container as the scroll area's widget
        optionsScrollArea->setWidget(optionsContainer);
        wordLayout->addWidget(optionsScrollArea);
        
        QPushButton *genPhraseBtn = new QPushButton("Generate Word Passphrase");
        genPhraseBtn->setToolTip("Generate a passphrase using selected word lists and styles");
        wordLayout->addWidget(genPhraseBtn);
        connect(genPhraseBtn, &QPushButton::clicked, [=]() { resultField->setText(generatePassphrase()); });

        generatorTabs->addTab(charGenWidget, "Character Password");
        generatorTabs->addTab(wordGenWidget, "Word Passphrase");
        
        mainLayout->addWidget(genLabel);
        mainLayout->addLayout(resultLayout);  // v1.2: Use resultLayout instead of just resultField
        mainLayout->addWidget(generatorTabs); 
        mainLayout->addStretch();
        
        // Initialize word list selector after UI is created
        refreshWordListSelector();
        
        return generatorPage;
    }
    
    QWidget* createAboutPage() {
        QWidget *aboutPage = new QWidget();
        
        // v1.2: Wrap in scroll area for low-resolution displays
        QScrollArea *scrollArea = new QScrollArea();
        scrollArea->setWidgetResizable(true);
        scrollArea->setFrameShape(QFrame::NoFrame);
        
        QWidget *contentWidget = new QWidget();
        QVBoxLayout *layout = new QVBoxLayout(contentWidget);
        layout->setSpacing(8);
        layout->setContentsMargins(12, 12, 12, 12);
        
        // v1.2: App icon at the top of the About page
        QLabel *iconLabel = new QLabel();
        QPixmap iconPixmap("PassManagerIcon.png");
        if (iconPixmap.isNull()) {
            // v1.2.1: Try platform-specific system paths
#ifdef Q_OS_WIN
            iconPixmap.load(QDir::currentPath() + "/PassManagerIcon.png");
#else
            iconPixmap.load("/usr/share/icons/hicolor/512x512/apps/passmanager.png");
#endif
        }
        if (!iconPixmap.isNull()) {
            iconPixmap = iconPixmap.scaled(128, 128, Qt::KeepAspectRatio, Qt::SmoothTransformation);
            iconLabel->setPixmap(iconPixmap);
        }
        iconLabel->setAlignment(Qt::AlignCenter);
        layout->addWidget(iconLabel);
        
        QLabel *title = new QLabel(QString("<h2>%1 v%2</h2>").arg(APP_NAME).arg(APP_VERSION));
        title->setAlignment(Qt::AlignCenter);
        layout->addWidget(title);
        
        QLabel *descriptionLabel = new QLabel(QString("<i>%1</i>").arg(APP_DESCRIPTION));
        descriptionLabel->setWordWrap(true);
        layout->addWidget(descriptionLabel);
        layout->addSpacing(10);
        
        // v1.2: Updated changelog
        QLabel *changelogHeader = new QLabel("<h3>What's New in v1.2.1</h3>");
        layout->addWidget(changelogHeader);
        
        QString changelog = QString(
            "<ul>"
            "<li><b>NEW: 2FA Token Search</b> - Filter tokens by issuer or label in real-time</li>"
            "<li><b>NEW: 2FA Categories</b> - Organize tokens into custom categories for easy browsing</li>"
            "<li><b>NEW: Drag-and-Drop Reordering</b> - Drag rows to rearrange your 2FA tokens</li>"
            "<li><b>NEW: Update Checker</b> - Check for new versions from the About page (Codeberg releases)</li>"
            "</ul>"
            "<h3>What's New in v1.2</h3>"
            "<ul>"
            "<li><b>CRITICAL FIX: Debounced autosave</b> - No more freezing on every keystroke!</li>"
            "<li><b>CRITICAL FIX: Transactional vault writes</b> - Prevents corruption on crash</li>"
            "<li><b>CRITICAL FIX: Password change verification</b> - Now correctly parses v1.1 format</li>"
            "<li><b>SECURITY: Fixed memory leaks</b> in encrypt/decrypt error paths</li>"
            "<li><b>SECURITY: Proper UTF-8 handling</b> in key derivation for non-ASCII passwords</li>"
            "<li><b>SECURITY: Secure memory clearing</b> after vault load and password change</li>"
            "<li><b>SECURITY: CSV import</b> now handles quoted fields with embedded commas</li>"
            "<li><b>UI: Autobahn Defender theme</b> - Consistent dark blue branding</li>"
            "<li><b>NEW: 2FA Token Manager</b> - TOTP code generation with manual entry and QR image scanning</li>"
            "<li><b>NEW: Security Score</b> - Analyzes vault for uniqueness, complexity, and brute-force resistance</li>"
            "<li><b>NEW: Separate Backup/Restore</b> - Passwords (CSV) and 2FA tokens (JSON) as separate files</li>"
            "</ul>"
            "<h3>What's New in v1.1</h3>"
            "<ul>"
            "<li><b>SECURITY: PBKDF2 600,000 iterations</b> (OWASP 2023 standard)</li>"
            "<li><b>SECURITY: 16-byte salt</b> - Increased from 8 bytes</li>"
            "<li><b>SECURITY: HMAC-SHA256 integrity verification</b></li>"
            "<li><b>SECURITY: Secure memory clearing</b></li>"
            "<li><b>SECURITY: Minimum 12-character passwords</b></li>"
            "<li><b>SECURITY: Rate limiting on login</b> - Progressive delays</li>"
            "<li><b>SECURITY: Password strength meter</b> - Shows entropy bits</li>"
            "<li><b>SECURITY: Clipboard auto-clear</b> - Clears after 30s</li>"
            "<li><b>SECURITY: Password change verification</b></li>"
            "<li><b>SECURITY: CSV export warning</b> + restrictive permissions</li>"
            "<li><b>UI: HIGH-DPI scaling support</b> - Crisp rendering on HiDPI</li>"
            "<li><b>UI: Fixed layout issues</b> - No more text cut-off</li>"
            "<li><b>PERFORMANCE: Search debouncing</b> (200ms delay)</li>"
            "<li><b>Multi-language Word Lists</b> - Custom word lists support</li>"
            "<li><b>Capitalization Options</b> - None, Random, First, Last, Both</li>"
            "<li><b>Extended Password Length</b> - 12 to 45 characters</li>"
            "<li><b>AppImage Support</b> - Portable Linux package</li>"
            "<li>Backward compatible with v1.0 vaults</li>"
            "</ul>"
        );
        QLabel *changelogLabel = new QLabel(changelog);
        changelogLabel->setWordWrap(true);
        layout->addWidget(changelogLabel);
        layout->addSpacing(20);

        QString appInfo = QString("<b>Developer:</b> %1<br>"
                                  "<b>Contact:</b> <a style=\"color: #2962FF;\" href=\"mailto:%2\">%2</a><br>"
                                  "<b>Repository:</b> <a style=\"color: #2962FF;\" href=\"https://codeberg.org/donavinschlosser/PassManager\">Codeberg</a>")
                                  .arg(DEVELOPER_NAME, DEVELOPER_EMAIL);

        QLabel *appInfoLabel = new QLabel(appInfo);
        appInfoLabel->setTextInteractionFlags(Qt::TextBrowserInteraction);
        appInfoLabel->setOpenExternalLinks(true);
        layout->addWidget(appInfoLabel);
        
        // v1.2.1: Check for Updates button
        layout->addSpacing(10);
        QPushButton *updateBtn = new QPushButton("Check for Updates");
        updateBtn->setStyleSheet(
            "QPushButton { background-color: #0D47A1; color: white; padding: 8px 18px; "
            "border: 1px solid #093680; border-radius: 8px; font-weight: bold; min-height: 36px; }"
            "QPushButton:hover { background-color: #0A3D8F; }"
        );
        updateBtn->setToolTip("Check Codeberg for a newer version of PassManager");
        layout->addWidget(updateBtn);
        
        connect(updateBtn, &QPushButton::clicked, this, [this]() {
            checkForUpdates();
        });
        
        // v1.2.1: Update status label (for showing check results)
        QLabel *updateStatusLabel = new QLabel("");
        updateStatusLabel->setStyleSheet("QLabel { color: #A0A0A0; font-size: 10pt; background: transparent; }");
        updateStatusLabel->setObjectName("updateStatusLabel");
        layout->addWidget(updateStatusLabel);
        
        QLabel *systemHeader = new QLabel("<h3>System Information</h3>");
        layout->addWidget(systemHeader);

        QLabel *systemInfoLabel = new QLabel(getSystemInfo());
        systemInfoLabel->setTextInteractionFlags(Qt::TextSelectableByMouse); 
        layout->addWidget(systemInfoLabel);
        
        // v1.1: Word list directory info
        QLabel *wordListDirLabel = new QLabel(QString("<br><b>Word Lists Directory:</b><br><i>%1</i>").arg(USER_WORDLISTS_DIR));
        wordListDirLabel->setWordWrap(true);
        wordListDirLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        layout->addWidget(wordListDirLabel);
        
        // v1.1: Vault storage location info
        QLabel *vaultDirLabel = new QLabel(QString("<b>Vault Storage:</b><br><i>%1</i>").arg(VAULT_DIR));
        vaultDirLabel->setWordWrap(true);
        vaultDirLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        layout->addWidget(vaultDirLabel);
        
        layout->addSpacing(20);
        
        // v1.1: Vault Migration Tool
        QLabel *migrationHeader = new QLabel("<h3>Vault Migration Tool</h3>");
        layout->addWidget(migrationHeader);
        
        QLabel *migrationDesc = new QLabel(
            "Import and convert old v1.0 vault files to the new secure v1.1 format.\n"
            "Supports vault.dat files created with PassManager v1.0 or earlier.");
        migrationDesc->setWordWrap(true);
        layout->addWidget(migrationDesc);
        
        QPushButton *migrateBtn = new QPushButton("Select Old Vault to Migrate...");
        migrateBtn->setStyleSheet(
            "QPushButton { background-color: #0D47A1; color: white; padding: 8px 18px; "
            "border: 1px solid #093680; border-radius: 8px; font-weight: bold; min-height: 36px; }"
            "QPushButton:hover { background-color: #0A3D8F; }"
        );
        layout->addWidget(migrateBtn);
        
        // Connect migration button
        connect(migrateBtn, &QPushButton::clicked, this, [this]() {
            QString oldVaultPath = QFileDialog::getOpenFileName(
                this,
                "Select Old Vault File to Migrate",
                QDir::homePath(),
                "Vault Files (*.dat);;All Files (*)"
            );
            
            if (oldVaultPath.isEmpty()) return;  // User cancelled
            
            // Verify file exists
            if (!QFile::exists(oldVaultPath)) {
                QMessageBox::critical(this, "Error", "Selected file does not exist.");
                return;
            }
            
            // Get password for the old vault
            bool ok;
            QString password = QInputDialog::getText(
                this,
                "Enter Vault Password",
                "Enter the master password for the selected vault:\n"
                "(This is the password used to create the vault)",
                QLineEdit::Password,
                "",
                &ok
            );
            
            if (!ok || password.isEmpty()) return;  // User cancelled
            
            // Perform migration
            migrateVaultFile(oldVaultPath, password);
        });

        layout->addStretch();
        
        // v1.2: Set content in scroll area, then add scroll area to the page
        scrollArea->setWidget(contentWidget);
        QVBoxLayout *pageLayout = new QVBoxLayout(aboutPage);
        pageLayout->setContentsMargins(0, 0, 0, 0);
        pageLayout->addWidget(scrollArea);
        
        return aboutPage;
    }

    void setupUI() {
        QVBoxLayout *mainLayout = new QVBoxLayout(this);
        
        QTabWidget *mainTabs = new QTabWidget();
        
        mainTabs->addTab(createVaultPage(), "Vault Logins");
        mainTabs->addTab(createGeneratorPage(), "Password Generator");
        mainTabs->addTab(createTOTPPage(), "2FA Tokens");
        mainTabs->addTab(createSecurityScorePage(), "Security Score");
        mainTabs->addTab(createAboutPage(), "About");
        
        mainLayout->addWidget(mainTabs);
    }
    
    void changeMasterPassword(const QString& newPass) {
        QByteArray plainTextData = getRawVaultData();

        if (plainTextData.isEmpty()) {
            QMessageBox::critical(this, "Security Error", "Could not decrypt vault with current master key. Cannot change password.");
            return;
        }
        
        this->masterKey = newPass;
        saveVaultEncrypted(plainTextData);
        secureClear(plainTextData);

        QMessageBox::information(this, "Success", "Master Password successfully changed! The entire vault was re-encrypted.");
    }

    QByteArray getRawVaultData() {
        QFile file(VAULT_FILENAME);
        if (!file.open(QIODevice::ReadOnly)) return QByteArray();
        
        QByteArray fullData = file.readAll();
        file.close();
        
        // v1.1: Check for magic header (new v1.1 format)
        if (fullData.size() >= 6 && fullData.left(4) == VAULT_MAGIC) {
            // === v1.1 FORMAT ===
            QByteArray salt = fullData.mid(6, AES_SALT_SIZE);
            QByteArray iv = fullData.mid(6 + AES_SALT_SIZE, AES_IV_SIZE);
            QByteArray mac = fullData.mid(6 + AES_SALT_SIZE + AES_IV_SIZE, AES_MAC_SIZE);
            QByteArray encryptedData = fullData.mid(6 + AES_SALT_SIZE + AES_IV_SIZE + AES_MAC_SIZE);
            
            if (salt.size() != AES_SALT_SIZE || iv.size() != AES_IV_SIZE || encryptedData.isEmpty()) {
                return QByteArray();
            }
            
            QByteArray derivedKey = deriveKey(masterKey, salt);
            QByteArray result = decrypt(encryptedData, derivedKey, iv);
            secureClear(derivedKey);
            return result;
        }
        
        // v1.1: Try v1.1 format without header (salt=16, IV=16, HMAC=32)
        QByteArray salt11 = fullData.left(AES_SALT_SIZE);
        QByteArray iv11 = fullData.mid(AES_SALT_SIZE, AES_IV_SIZE);
        QByteArray mac11 = fullData.mid(AES_SALT_SIZE + AES_IV_SIZE, AES_MAC_SIZE);
        QByteArray enc11 = fullData.mid(AES_SALT_SIZE + AES_IV_SIZE + AES_MAC_SIZE);
        
        if (salt11.size() == AES_SALT_SIZE && iv11.size() == AES_IV_SIZE && enc11.size() > 0) {
            QByteArray derivedKey11 = deriveKey(masterKey, salt11);
            if (mac11.size() == AES_MAC_SIZE && verifyHMAC(enc11, mac11, derivedKey11)) {
                QByteArray result = decrypt(enc11, derivedKey11, iv11);
                secureClear(derivedKey11);
                return result;
            }
            secureClear(derivedKey11);
        }
        
        // v1.1: Try v1.0 format (8-byte salt, no HMAC, 2000 iterations)
        QByteArray salt10 = fullData.left(AES_SALT_SIZE_V10);
        QByteArray iv10 = fullData.mid(AES_SALT_SIZE_V10, AES_IV_SIZE);
        QByteArray enc10 = fullData.mid(AES_SALT_SIZE_V10 + AES_IV_SIZE);
        
        if (salt10.size() == AES_SALT_SIZE_V10 && iv10.size() == AES_IV_SIZE && enc10.size() > 0) {
            QByteArray derivedKey10 = deriveKeyV10(masterKey, salt10);
            QByteArray result = decrypt(enc10, derivedKey10, iv10);
            secureClear(derivedKey10);
            return result;
        }
        
        return QByteArray();
    }

    void loadVaultEncrypted() {
        QByteArray plainTextData = getRawVaultData();

        if (plainTextData.isEmpty()) {
            if (QFile::exists(VAULT_FILENAME)) {
                vaultTable->setRowCount(0); 
            }
            return;
        }

        QTextStream stream(&plainTextData, QIODevice::ReadOnly);
        QString line = stream.readLine();
        bool ok;
        int rowCount = line.toInt(&ok);

        if (!ok) return;
        
        vaultTable->setSortingEnabled(false); 
        vaultTable->blockSignals(true);
        vaultTable->setRowCount(0); 
        
        for (int i = 0; i < rowCount; ++i) {
            QString rowLine = stream.readLine();
            QStringList fields = rowLine.split('|');

            if (fields.size() == 5) {
                int row = vaultTable->rowCount();
                vaultTable->insertRow(row);
                vaultTable->setItem(row, 0, new QTableWidgetItem(fields[0]));
                vaultTable->setItem(row, 1, new QTableWidgetItem(fields[1]));
                vaultTable->setItem(row, 2, new QTableWidgetItem(fields[2]));
                vaultTable->setItem(row, 3, new QTableWidgetItem(fields[3]));
                vaultTable->setItem(row, 4, new QTableWidgetItem(fields[4]));
            }
        }
        
        vaultTable->setSortingEnabled(true);
        vaultTable->blockSignals(false);
        
        secureClear(plainTextData);
    }

    void promptChangeMasterPassword() {
        // v1.2: Require current password verification
        QInputDialog dialog;
        dialog.setMinimumWidth(400);

        // Step 1: Verify current password
        QString currentPass = dialog.getText(this, "Verify Current Password",
                                          "Enter CURRENT Master Password:",
                                          QLineEdit::Password);
        
        if (currentPass.isEmpty()) return;
        
        // Verify the current password is correct
        QByteArray testData = getRawVaultData();
        if (testData.isEmpty() && QFile::exists(VAULT_FILENAME)) {
            QMessageBox::critical(this, "Error", "Could not verify current password.");
            return;
        }
        
        // Test decryption with current password
        QFile verifyFile(VAULT_FILENAME);
        if (verifyFile.open(QIODevice::ReadOnly)) {
            QByteArray verifyFullData = verifyFile.readAll();
            verifyFile.close();

            QByteArray verifySalt, verifyIv, verifyEncData;
            if (verifyFullData.size() >= 6 && verifyFullData.left(4) == VAULT_MAGIC) {
                // v1.1 format: Magic(4) + Version(2) + Salt(16) + IV(16) + HMAC(32) + Encrypted
                verifySalt = verifyFullData.mid(6, AES_SALT_SIZE);
                verifyIv = verifyFullData.mid(6 + AES_SALT_SIZE, AES_IV_SIZE);
                verifyEncData = verifyFullData.mid(6 + AES_SALT_SIZE + AES_IV_SIZE + AES_MAC_SIZE);
            } else {
                // Legacy format: Salt + IV + Encrypted
                verifySalt = verifyFullData.left(AES_SALT_SIZE);
                verifyIv = verifyFullData.mid(AES_SALT_SIZE, AES_IV_SIZE);
                verifyEncData = verifyFullData.mid(AES_SALT_SIZE + AES_IV_SIZE);
            }

            if (!verifySalt.isEmpty() && !verifyIv.isEmpty() && !verifyEncData.isEmpty()) {
                QByteArray verifyDerivedKey = deriveKey(currentPass, verifySalt);
                QByteArray verifyPlainText = decrypt(verifyEncData, verifyDerivedKey, verifyIv);

                if (verifyPlainText.isEmpty()) {
                    QMessageBox::critical(this, "Error", "Incorrect current password. Password change cancelled.");
                    secureClear(verifyDerivedKey);
                    return;
                }
                secureClear(verifyDerivedKey);
                secureClear(verifyPlainText);
            }
        }
        
        // Step 2: Get new password
        QString newPass = dialog.getText(this, "Change Master Password",
                                      "Enter NEW Master Password (12-100 Chars):",
                                      QLineEdit::Password);

        if (newPass.isEmpty()) return;
        if (newPass.length() < 12 || newPass.length() > 100) {
            QMessageBox::critical(this, "Error", "New password must be between 12 and 100 characters.");
            return;
        }
        
        // v1.2: Warn about weak passwords
        int entropy = 0;
        bool hasLower = false, hasUpper = false, hasDigit = false, hasSpecial = false;
        for (const QChar &c : newPass) {
            if (c.isLower()) hasLower = true;
            else if (c.isUpper()) hasUpper = true;
            else if (c.isDigit()) hasDigit = true;
            else hasSpecial = true;
        }
        int poolSize = 0;
        if (hasLower) poolSize += 26;
        if (hasUpper) poolSize += 26;
        if (hasDigit) poolSize += 10;
        if (hasSpecial) poolSize += 32;
        if (poolSize > 0) entropy = (int)(newPass.length() * std::log2(poolSize));
        
        if (entropy < 60) {
            QMessageBox::StandardButton reply = QMessageBox::warning(this, "Weak Password",
                QString("Your new password has only %1 bits of entropy. This is considered weak.\n\nDo you want to continue anyway?").arg(entropy),
                QMessageBox::Yes | QMessageBox::No);
            if (reply != QMessageBox::Yes) return;
        }

        QString confirmPass = dialog.getText(this, "Confirm New Password",
                                            "Confirm NEW Master Password:",
                                            QLineEdit::Password);

        if (newPass != confirmPass) {
            QMessageBox::critical(this, "Error", "Passwords do not match. Change cancelled.");
            return;
        }

        changeMasterPassword(newPass);
        
        // v1.2: Securely clear passwords from memory
        QString clearPass = currentPass;
        secureClear(clearPass);
        clearPass = newPass;
        secureClear(clearPass);
        clearPass = confirmPass;
        secureClear(clearPass);
    }
    
    void deleteSelectedRows() {
        QModelIndexList selection = vaultTable->selectionModel()->selectedRows();
        
        if (selection.isEmpty()) {
            QMessageBox::warning(this, "Action Required", "Please select one or more rows to delete.");
            return;
        }

        QList<int> rowsToDelete;
        for (const QModelIndex &index : selection) {
            rowsToDelete.append(index.row());
        }
        
        std::sort(rowsToDelete.begin(), rowsToDelete.end(), std::greater<int>());

        QMessageBox::StandardButton reply;
        reply = QMessageBox::question(this, "Confirm Deletion", 
                                      QString("Are you sure you want to delete %1 selected row(s)? This cannot be undone.").arg(rowsToDelete.size()),
                                      QMessageBox::Yes | QMessageBox::No);

        if (reply == QMessageBox::Yes) {
            vaultTable->setSortingEnabled(false); 
            for (int row : rowsToDelete) {
                vaultTable->removeRow(row);
            }
            vaultTable->setSortingEnabled(true);
            
            QMessageBox::information(this, "Success", "Selected row(s) deleted. Vault auto-saved.");
            saveVault(); 
        }
    }
    
    // v1.2: Parse a single CSV line respecting quoted fields (handles commas inside quotes)
    QStringList parseCSVLine(const QString &line) const {
        QStringList fields;
        QString field;
        bool inQuotes = false;
        for (int i = 0; i < line.size(); ++i) {
            QChar c = line[i];
            if (c == '"') {
                inQuotes = !inQuotes;
            } else if (c == ',' && !inQuotes) {
                fields << field.trimmed();
                field.clear();
            } else {
                field += c;
            }
        }
        fields << field.trimmed();
        return fields;
    }

    void importFromCSV() {
        QString fileName = QFileDialog::getOpenFileName(this, "Import CSV File", QDir::homePath(), "CSV Files (*.csv *.CSV);;All Files (*)");
        if (fileName.isEmpty()) return;

        QFile file(fileName);
        if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
            QMessageBox::critical(this, "Error", "Could not open file for reading.");
            return;
        }

        QTextStream in(&file);
        int rowsAdded = 0;
        
        if (!in.atEnd()) in.readLine(); // Skip header
        
        vaultTable->setSortingEnabled(false);
        vaultTable->blockSignals(true);

        while (!in.atEnd()) {
            QString line = in.readLine();
            QStringList fields = parseCSVLine(line);

            if (fields.size() >= 5) {
                int row = vaultTable->rowCount();
                vaultTable->insertRow(row);
                
                vaultTable->setItem(row, 0, new QTableWidgetItem(fields[0].trimmed()));
                vaultTable->setItem(row, 1, new QTableWidgetItem(fields[1].trimmed()));
                vaultTable->setItem(row, 2, new QTableWidgetItem(fields[2].trimmed()));
                vaultTable->setItem(row, 3, new QTableWidgetItem(fields[3].trimmed()));
                // Rejoin remaining fields as notes if CSV has extra commas
                QString notes = fields[4];
                for (int f = 5; f < fields.size(); ++f) notes += "," + fields[f];
                vaultTable->setItem(row, 4, new QTableWidgetItem(notes.trimmed()));

                rowsAdded++;
            }
        }
        file.close();
        
        vaultTable->setSortingEnabled(true);
        vaultTable->blockSignals(false);
        
        QMessageBox::information(this, "Import Complete", QString("%1 logins successfully imported from CSV. Vault auto-saved.").arg(rowsAdded));
        saveVault(); 
    }

    void exportToCSV() {
        // v1.2: Add prominent security warning
        QMessageBox::StandardButton reply = QMessageBox::warning(this, 
            "SECURITY WARNING",
            "<b>WARNING:</b> Exporting to CSV creates a <b>PLAINTEXT</b> file containing all your passwords!\n\n"
            "This file will NOT be encrypted and anyone with access to it can read your passwords.\n\n"
            "Please ensure you:\n"
            "1. Store the exported file in a secure location\n"
            "2. Delete the file after use\n"
            "3. Do NOT upload to cloud storage or email\n\n"
            "Do you want to continue with the export?",
            QMessageBox::Yes | QMessageBox::No);
        
        if (reply != QMessageBox::Yes) return;
        
        // v1.2: Force .csv extension in the default filename
        QString fileName = QFileDialog::getSaveFileName(this, "Export CSV", "Passwords.csv", "CSV Files (*.csv)");
        if (fileName.isEmpty()) return;
        
        // Ensure the filename ends with .csv
        if (!fileName.endsWith(".csv", Qt::CaseInsensitive)) {
            fileName += ".csv";
        }

        QFile file(fileName);
        if (file.open(QIODevice::WriteOnly | QIODevice::Text)) {
            file.setPermissions(QFile::ReadOwner | QFile::WriteOwner);
            
            QTextStream out(&file);
            
            out << "Website,URL,Username,Password,Notes\n"; 
            
            for (int i = 0; i < vaultTable->rowCount(); ++i) {
                QStringList fields;
                for(int j=0; j<5; ++j) {
                    QTableWidgetItem *item = vaultTable->item(i, j);
                    QString text = item ? item->text() : "";
                    // Quote fields containing commas or quotes
                    if (text.contains(',') || text.contains('"')) {
                        text.replace('"', "\"\"");
                        text = "\"" + text + "\"";
                    }
                    fields << text;
                }
                out << fields.join(",") << "\n";
            }
            file.close();
            
            QMessageBox::information(this, "Export Complete",
                QString("Exported %1 entries to:\n%2\n\nREMEMBER: This file contains plaintext passwords!\nDelete it when no longer needed.").arg(vaultTable->rowCount()).arg(fileName));
        }
    }

    void saveVaultEncrypted(const QByteArray& rawData = QByteArray()) {
        QByteArray vaultData = rawData;
        
        if (vaultData.isEmpty()) {
            QTextStream stream(&vaultData, QIODevice::WriteOnly);
            stream << vaultTable->rowCount() << "\n";
            for (int i = 0; i < vaultTable->rowCount(); ++i) {
                QTableWidgetItem *w = vaultTable->item(i, 0);
                QTableWidgetItem *u = vaultTable->item(i, 1);
                QTableWidgetItem *x = vaultTable->item(i, 2);
                QTableWidgetItem *y = vaultTable->item(i, 3);
                QTableWidgetItem *z = vaultTable->item(i, 4);
                
                stream << (w ? w->text() : "") << "|"
                       << (u ? u->text() : "") << "|"
                       << (x ? x->text() : "") << "|"
                       << (y ? y->text() : "") << "|"
                       << (z ? z->text() : "") << "\n";
            }
            stream.flush();
        }

        QByteArray salt(AES_SALT_SIZE, '\0');
        QByteArray iv(AES_IV_SIZE, '\0');
        RAND_bytes((unsigned char*)salt.data(), salt.size());
        RAND_bytes((unsigned char*)iv.data(), iv.size());

        QByteArray derivedKey = deriveKey(masterKey, salt);

        QByteArray encryptedData = encrypt(vaultData, derivedKey, iv);
        
        // v1.2: Check for encryption failure
        if (encryptedData.isEmpty()) {
            QMessageBox::critical(this, "Error", "Encryption failed. Vault was NOT saved.");
            secureClear(derivedKey);
            secureClear(vaultData);
            return;
        }
        
        // v1.1: Generate HMAC for integrity
        QByteArray mac = generateHMAC(encryptedData, derivedKey);
        
        // v1.2: Transactional write - write to .tmp then rename to prevent corruption
        QString vaultPath = VAULT_FILENAME;
        QString tmpPath = vaultPath + ".tmp";
        QFile file(tmpPath);
        if (file.open(QIODevice::WriteOnly)) {
            // v1.1: Set restrictive file permissions
            file.setPermissions(QFile::ReadOwner | QFile::WriteOwner);
            
            // v1.1: Write vault header with magic bytes and version
            // Format: "PMVA" (4 bytes) + version (2 bytes big-endian) + salt + iv + hmac + encrypted
            file.write(VAULT_MAGIC, 4);
            QDataStream versionStream(&file);
            versionStream.setByteOrder(QDataStream::BigEndian);
            versionStream << (quint16)VAULT_VERSION_11;  // Write v1.1 version number
            
            file.write(salt);
            file.write(iv);
            file.write(mac);  // v1.1: Write HMAC
            file.write(encryptedData);
            file.close();
            
            // v1.2: Atomic rename to prevent vault corruption
            QFile::remove(vaultPath);
            if (!QFile::rename(tmpPath, vaultPath)) {
                QMessageBox::critical(this, "Error", "Could not save vault file.");
                QFile::remove(tmpPath);
                secureClear(derivedKey);
                secureClear(vaultData);
                return;
            }
            
            // v1.2: Clear sensitive data from memory
            secureClear(derivedKey);
            secureClear(vaultData);
            
            QDateTime now = QDateTime::currentDateTime();
            saveStatusLabel->setText(QString("Vault status: **SAVED** (Last Update: %1)").arg(now.toString("MMM dd, yyyy - hh:mm:ss AP")));
            
        } else {
            QMessageBox::critical(this, "Error", "Could not open file for writing.");
        }
    }

private slots:
    // v1.2: ===== TOTP / 2FA PAGE =====
    QWidget* createTOTPPage() {
        QWidget *totpPage = new QWidget();
        QVBoxLayout *mainLayout = new QVBoxLayout(totpPage);
        mainLayout->setSpacing(10);
        mainLayout->setContentsMargins(12, 12, 12, 12);
        
        QLabel *headerLabel = new QLabel("<h2>2FA Token Manager</h2>");
        mainLayout->addWidget(headerLabel);
        
        QLabel *descLabel = new QLabel("Store and generate time-based one-time passwords (TOTP). "
                                       "Add entries manually or by scanning a QR code image from a file. "
                                       "Search, categorize, and drag rows to reorder.");
        descLabel->setWordWrap(true);
        descLabel->setStyleSheet("QLabel { color: #A0A0A0; font-size: 11pt; background: transparent; }");
        mainLayout->addWidget(descLabel);
        
        // v1.2.1: Search bar and category filter row
        QHBoxLayout *searchLayout = new QHBoxLayout();
        searchLayout->setSpacing(6);
        QLabel *searchLabel = new QLabel("Search:");
        searchLabel->setStyleSheet("QLabel { font-size: 9pt; background: transparent; }");
        totpSearchField = new QLineEdit();
        totpSearchField->setPlaceholderText("Filter by issuer or label...");
        totpSearchField->setClearButtonEnabled(true);
        totpSearchField->setStyleSheet("QLineEdit { font-size: 9pt; }");
        
        QLabel *catFilterLabel = new QLabel("Category:");
        catFilterLabel->setStyleSheet("QLabel { font-size: 9pt; background: transparent; }");
        totpCategoryFilter = new QComboBox();
        totpCategoryFilter->addItem("All", "");
        totpCategoryFilter->setMinimumWidth(120);
        totpCategoryFilter->setStyleSheet("QComboBox { font-size: 9pt; }");
        
        searchLayout->addWidget(searchLabel);
        searchLayout->addWidget(totpSearchField, 1);
        searchLayout->addSpacing(10);
        searchLayout->addWidget(catFilterLabel);
        searchLayout->addWidget(totpCategoryFilter);
        mainLayout->addLayout(searchLayout);
        
        // v1.2.1: Button row 1 - token management (split into two rows to prevent squishing)
        QHBoxLayout *btnLayout = new QHBoxLayout();
        btnLayout->setSpacing(4);
        QPushButton *addManualBtn = new QPushButton("+ Add");
        QPushButton *addQRBtn = new QPushButton("Scan QR");
        QPushButton *deleteBtn = new QPushButton("- Delete");
        addManualBtn->setToolTip("Add a 2FA entry by typing the secret key manually");
        addQRBtn->setToolTip("Open a QR code image file to scan the otpauth:// URI");
        deleteBtn->setToolTip("Delete the selected 2FA entry");
        
        // v1.2.1: Smaller font and padding for TOTP buttons to prevent squishing
        QString totpBtnStyle =
            "QPushButton { padding: 4px 8px; font-size: 9pt; "
            "border: 1px solid #093680; border-radius: 6px; min-height: 28px; }";
        addManualBtn->setStyleSheet(totpBtnStyle);
        addQRBtn->setStyleSheet(totpBtnStyle);
        deleteBtn->setStyleSheet(totpBtnStyle);
        
        btnLayout->addWidget(addManualBtn);
        btnLayout->addWidget(addQRBtn);
        btnLayout->addWidget(deleteBtn);
        btnLayout->addStretch();
        mainLayout->addLayout(btnLayout);
        
        // v1.2.1: Button row 2 - category management
        QHBoxLayout *catBtnLayout = new QHBoxLayout();
        catBtnLayout->setSpacing(4);
        QPushButton *assignCatBtn = new QPushButton("Set Category");
        QPushButton *addCatBtn = new QPushButton("+ Category");
        QPushButton *removeCatBtn = new QPushButton("- Category");
        assignCatBtn->setToolTip("Assign a category to the selected token");
        addCatBtn->setToolTip("Create a new category for organizing tokens");
        removeCatBtn->setToolTip("Remove a category (tokens will become uncategorized)");
        
        assignCatBtn->setStyleSheet(totpBtnStyle);
        addCatBtn->setStyleSheet(totpBtnStyle);
        removeCatBtn->setStyleSheet(totpBtnStyle);
        
        catBtnLayout->addWidget(assignCatBtn);
        catBtnLayout->addWidget(addCatBtn);
        catBtnLayout->addWidget(removeCatBtn);
        catBtnLayout->addStretch();
        mainLayout->addLayout(catBtnLayout);
        
        // v1.2.1: TOTP table with 6 columns (added Category)
        totpTable = new QTableWidget(0, 6);
        totpTable->setHorizontalHeaderLabels({"Issuer", "Label", "Current Code", "Period", "Time Left", "Category"});
        totpTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        totpTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        totpTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        totpTable->setColumnWidth(2, 150); // Code column wider
        
        // v1.2.1: Enable drag-and-drop reordering
        totpTable->setDragEnabled(true);
        totpTable->setAcceptDrops(true);
        totpTable->setDragDropMode(QAbstractItemView::InternalMove);
        totpTable->setDropIndicatorShown(true);
        totpTable->setDefaultDropAction(Qt::MoveAction);
        
        mainLayout->addWidget(totpTable);
        
        // Status label
        totpStatusLabel = new QLabel("Codes refresh automatically every second. Drag rows to reorder.");
        totpStatusLabel->setStyleSheet("QLabel { color: #A0A0A0; font-size: 10pt; background: transparent; }");
        mainLayout->addWidget(totpStatusLabel);
        
        // Connect buttons
        connect(addManualBtn, &QPushButton::clicked, this, &PasswordApp::addTOTPEntry);
        connect(addQRBtn, &QPushButton::clicked, this, &PasswordApp::addTOTPFromQR);
        connect(deleteBtn, &QPushButton::clicked, this, &PasswordApp::deleteTOTPEntry);
        connect(assignCatBtn, &QPushButton::clicked, this, &PasswordApp::assignTOTPCategory);
        connect(addCatBtn, &QPushButton::clicked, this, &PasswordApp::addTOTPCategory);
        connect(removeCatBtn, &QPushButton::clicked, this, &PasswordApp::removeTOTPCategory);
        
        // v1.2.1: Connect search and category filter
        connect(totpSearchField, &QLineEdit::textChanged, this, &PasswordApp::onTOTPSearchChanged);
        connect(totpCategoryFilter, QOverload<int>::of(&QComboBox::currentIndexChanged),
                this, &PasswordApp::onTOTPCategoryFilterChanged);
        
        // Double-click to copy code
        connect(totpTable, &QTableWidget::cellDoubleClicked, this, &PasswordApp::copyTOTPCode);
        
        // v1.2.1: Handle drag-and-drop reordering
        totpTable->installEventFilter(this);
        
        // Auto-refresh timer (every 1 second)
        totpRefreshTimer = new QTimer(this);
        totpRefreshTimer->setInterval(1000);
        connect(totpRefreshTimer, &QTimer::timeout, this, &PasswordApp::refreshTOTPCodes);
        totpRefreshTimer->start();
        
        // Load TOTP entries and categories from encrypted storage
        totpFilename = VAULT_DIR + "/totp.dat";
        totpCategoriesFilename = VAULT_DIR + "/totp_categories.dat";
        loadTOTPEntries();
        loadTOTPCategories();
        refreshTOTPCodes();
        
        return totpPage;
    }
    
    // v1.2: Add TOTP entry manually via dialog
    void addTOTPEntry() {
        QDialog dialog(this);
        dialog.setWindowTitle("Add 2FA Entry");
        dialog.setMinimumWidth(400);
        QFormLayout *form = new QFormLayout(&dialog);
        
        QLineEdit *issuerEdit = new QLineEdit();
        QLineEdit *labelEdit = new QLineEdit();
        QLineEdit *secretEdit = new QLineEdit();
        secretEdit->setPlaceholderText("Base32 secret (e.g., JBSWY3DPEHPK3PXP)");
        QSpinBox *periodSpin = new QSpinBox();
        periodSpin->setRange(10, 120);
        periodSpin->setValue(30);
        QSpinBox *digitsSpin = new QSpinBox();
        digitsSpin->setRange(6, 8);
        digitsSpin->setValue(6);
        
        // v1.2.1: Category dropdown
        QComboBox *categoryCombo = new QComboBox();
        categoryCombo->addItem("(None)", "");
        for (const QString &cat : totpCategories) {
            categoryCombo->addItem(cat, cat);
        }
        categoryCombo->setEditable(true);
        categoryCombo->setPlaceholderText("Select or type new category");
        
        form->addRow("Issuer:", issuerEdit);
        form->addRow("Label:", labelEdit);
        form->addRow("Secret Key:", secretEdit);
        form->addRow("Period (sec):", periodSpin);
        form->addRow("Digits:", digitsSpin);
        form->addRow("Category:", categoryCombo);
        
        QDialogButtonBox *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        form->addRow(buttons);
        connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        
        if (dialog.exec() == QDialog::Accepted) {
            QString issuer = issuerEdit->text().trimmed();
            QString label = labelEdit->text().trimmed();
            QString secret = secretEdit->text().trimmed().replace(" ", "");
            int period = periodSpin->value();
            int digits = digitsSpin->value();
            // v1.2.1: Get category (typed or selected)
            QString category = categoryCombo->currentText().trimmed();
            if (category == "(None)") category = "";
            
            // v1.2.1: If a new category was typed, add it to categories list
            if (!category.isEmpty() && !totpCategories.contains(category)) {
                totpCategories.append(category);
                saveTOTPCategories();
                refreshTOTPCategoryFilter();
            }
            
            if (secret.isEmpty()) {
                QMessageBox::critical(this, "Error", "Secret key cannot be empty.");
                return;
            }
            
            QStringList entry;
            entry << issuer << label << secret << QString::number(period) << QString::number(digits) << category;
            totpEntries.append(entry);
            
            // Save encrypted
            saveTOTPEntries();
            refreshTOTPCodes();
            
            QMessageBox::information(this, "Success", "2FA entry added successfully!");
        }
    }
    
    // v1.2: Add TOTP entry from QR code image file
    void addTOTPFromQR() {
#ifdef Q_OS_WIN
        QMessageBox::information(this, "QR Scanning Not Available",
            "QR code scanning is not available on Windows.\n\n"
            "You can still add 2FA entries manually by:\n"
            "1. Click '+ Add'\n"
            "2. Enter the issuer, label, and paste the secret key\n\n"
            "Most services display the secret key alongside the QR code\n"
            "when setting up 2FA.");
        return;
#else
        QString filePath = QFileDialog::getOpenFileName(this, "Select QR Code Image",
                                                        QDir::homePath(),
                                                        "Images (*.png *.jpg *.jpeg *.bmp *.gif *.tiff)");
        if (filePath.isEmpty()) return;
        
        QString decoded = scanQRCodeFromFile(filePath);
        
        if (decoded.isEmpty()) {
            QMessageBox::critical(this, "Scan Failed", 
                "No QR code found in the selected image.\n"
                "Please ensure the image contains a valid QR code.");
            return;
        }
        
        // Check if it's an otpauth:// URI
        if (!decoded.startsWith("otpauth://totp/", Qt::CaseInsensitive)) {
            // Maybe it's just a raw secret key
            QMessageBox::StandardButton reply = QMessageBox::question(this,
                "Not a TOTP QR Code",
                "The QR code does not contain an otpauth:// URI.\n\n"
                "Decoded text:\n" + decoded.left(200) + "\n\n"
                "Use this as a raw secret key?",
                QMessageBox::Yes | QMessageBox::No);
            if (reply != QMessageBox::Yes) return;
            
            // Use as raw secret
            QDialog dialog(this);
            dialog.setWindowTitle("Add 2FA Entry from Secret");
            dialog.setMinimumWidth(400);
            QFormLayout *form = new QFormLayout(&dialog);
            
            QLineEdit *issuerEdit = new QLineEdit();
            QLineEdit *labelEdit = new QLineEdit();
            QLineEdit *secretEdit = new QLineEdit(decoded.trimmed());
            secretEdit->setReadOnly(true);
            QSpinBox *periodSpin = new QSpinBox();
            periodSpin->setRange(10, 120);
            periodSpin->setValue(30);
            QSpinBox *digitsSpin = new QSpinBox();
            digitsSpin->setRange(6, 8);
            digitsSpin->setValue(6);
            
            // v1.2.1: Category dropdown
            QComboBox *categoryCombo = new QComboBox();
            categoryCombo->addItem("(None)", "");
            for (const QString &cat : totpCategories) {
                categoryCombo->addItem(cat, cat);
            }
            categoryCombo->setEditable(true);
            categoryCombo->setPlaceholderText("Select or type new category");
            
            form->addRow("Issuer:", issuerEdit);
            form->addRow("Label:", labelEdit);
            form->addRow("Secret Key:", secretEdit);
            form->addRow("Period (sec):", periodSpin);
            form->addRow("Digits:", digitsSpin);
            form->addRow("Category:", categoryCombo);
            
            QDialogButtonBox *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
            form->addRow(buttons);
            connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
            connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
            
            if (dialog.exec() == QDialog::Accepted) {
                QString category = categoryCombo->currentText().trimmed();
                if (category == "(None)") category = "";
                if (!category.isEmpty() && !totpCategories.contains(category)) {
                    totpCategories.append(category);
                    saveTOTPCategories();
                    refreshTOTPCategoryFilter();
                }
                QStringList entry;
                entry << issuerEdit->text().trimmed() << labelEdit->text().trimmed()
                      << decoded.trimmed() << QString::number(periodSpin->value())
                      << QString::number(digitsSpin->value()) << category;
                totpEntries.append(entry);
                saveTOTPEntries();
                refreshTOTPCodes();
                QMessageBox::information(this, "Success", "2FA entry added from QR code!");
            }
            return;
        }
        
        // Parse the otpauth:// URI
        TOTPEntry parsed = parseOtpAuthURI(decoded);
        
        if (parsed.secret.isEmpty()) {
            QMessageBox::critical(this, "Parse Error", 
                "Could not extract secret from QR code URI.\n\nDecoded: " + decoded.left(300));
            return;
        }
        
        // Show confirmation dialog with parsed data
        QDialog dialog(this);
        dialog.setWindowTitle("Confirm 2FA Entry from QR Code");
        dialog.setMinimumWidth(400);
        QFormLayout *form = new QFormLayout(&dialog);
        
        QLineEdit *issuerEdit = new QLineEdit(parsed.issuer);
        QLineEdit *labelEdit = new QLineEdit(parsed.label);
        QLineEdit *secretEdit = new QLineEdit(parsed.secret);
        secretEdit->setReadOnly(true);
        QSpinBox *periodSpin = new QSpinBox();
        periodSpin->setRange(10, 120);
        periodSpin->setValue(parsed.period);
        QSpinBox *digitsSpin = new QSpinBox();
        digitsSpin->setRange(6, 8);
        digitsSpin->setValue(parsed.digits);
        
        // v1.2.1: Category dropdown
        QComboBox *categoryCombo = new QComboBox();
        categoryCombo->addItem("(None)", "");
        for (const QString &cat : totpCategories) {
            categoryCombo->addItem(cat, cat);
        }
        categoryCombo->setEditable(true);
        categoryCombo->setPlaceholderText("Select or type new category");
        
        form->addRow("Issuer:", issuerEdit);
        form->addRow("Label:", labelEdit);
        form->addRow("Secret Key:", secretEdit);
        form->addRow("Period (sec):", periodSpin);
        form->addRow("Digits:", digitsSpin);
        form->addRow("Category:", categoryCombo);
        
        QDialogButtonBox *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        form->addRow(buttons);
        connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        
        if (dialog.exec() == QDialog::Accepted) {
            QString category = categoryCombo->currentText().trimmed();
            if (category == "(None)") category = "";
            if (!category.isEmpty() && !totpCategories.contains(category)) {
                totpCategories.append(category);
                saveTOTPCategories();
                refreshTOTPCategoryFilter();
            }
            QStringList entry;
            entry << issuerEdit->text().trimmed() << labelEdit->text().trimmed()
                  << parsed.secret << QString::number(periodSpin->value())
                  << QString::number(digitsSpin->value()) << category;
            totpEntries.append(entry);
            saveTOTPEntries();
            refreshTOTPCodes();
            QMessageBox::information(this, "Success", "2FA entry added from QR code!");
        }
    }
#endif // Q_OS_WIN (addTOTPFromQR function)
    
    // v1.2: Delete selected TOTP entry
    void deleteTOTPEntry() {
        QModelIndexList selection = totpTable->selectionModel()->selectedRows();
        if (selection.isEmpty()) {
            QMessageBox::warning(this, "Action Required", "Please select a row to delete.");
            return;
        }
        
        QMessageBox::StandardButton reply = QMessageBox::question(this, "Confirm Deletion",
            "Are you sure you want to delete the selected 2FA entry? This cannot be undone.",
            QMessageBox::Yes | QMessageBox::No);
        if (reply != QMessageBox::Yes) return;
        
        // v1.2.1: Map visible row to actual totpEntries index via stored row data
        int visibleRow = selection.first().row();
        int actualIndex = totpVisibleToActualIndex(visibleRow);
        if (actualIndex >= 0 && actualIndex < totpEntries.size()) {
            totpEntries.removeAt(actualIndex);
            saveTOTPEntries();
            refreshTOTPCodes();
        }
    }
    
    // v1.2.1: Map a visible table row to actual totpEntries index (considering search/category filter)
    int totpVisibleToActualIndex(int visibleRow) const {
        if (totpCurrentSearchText.isEmpty() && totpCurrentCategoryFilter.isEmpty()) {
            return visibleRow; // No filter, 1:1 mapping
        }
        // The row data stored in the hidden Role stores the actual index
        if (visibleRow >= 0 && visibleRow < totpTable->rowCount()) {
            QTableWidgetItem *item = totpTable->item(visibleRow, 0);
            if (item) {
                bool ok;
                int idx = item->data(Qt::UserRole).toInt(&ok);
                if (ok) return idx;
            }
        }
        return -1;
    }
    
    // v1.2: Refresh TOTP codes in the table (called every second)
    void refreshTOTPCodes() {
        if (totpEntries.isEmpty()) {
            totpTable->setRowCount(0);
            return;
        }
        
        // v1.2.1: Get filtered indices
        QList<int> indices = getFilteredTOTPIndices();
        
        totpTable->blockSignals(true);
        totpTable->setRowCount(indices.size());
        
        qint64 currentTime = QDateTime::currentDateTime().toSecsSinceEpoch();
        
        for (int row = 0; row < indices.size(); ++row) {
            int i = indices[row];
            const QStringList &entry = totpEntries[i];
            QString issuer = entry.value(0);
            QString label = entry.value(1);
            QString secret = entry.value(2);
            int period = entry.value(3).toInt();
            if (period <= 0) period = 30;
            int digits = entry.value(4).toInt();
            if (digits <= 0) digits = 6;
            QString category = entry.value(5); // v1.2.1
            
            QString code = generateTOTP(secret, period, digits);
            
            // Time remaining in current period
            int timeLeft = period - (currentTime % period);
            
            QTableWidgetItem *issuerItem = new QTableWidgetItem(issuer);
            // v1.2.1: Store actual totpEntries index in UserRole for mapping
            issuerItem->setData(Qt::UserRole, i);
            totpTable->setItem(row, 0, issuerItem);
            totpTable->setItem(row, 1, new QTableWidgetItem(label));
            
            QTableWidgetItem *codeItem = new QTableWidgetItem(code);
            codeItem->setTextAlignment(Qt::AlignCenter);
            QFont codeFont = codeItem->font();
            codeFont.setFamily("Monospace");
            codeFont.setBold(true);
            codeFont.setPointSize(14);
            codeItem->setFont(codeFont);
            totpTable->setItem(row, 2, codeItem);
            
            totpTable->setItem(row, 3, new QTableWidgetItem(QString::number(period) + "s"));
            
            QTableWidgetItem *timeItem = new QTableWidgetItem(QString::number(timeLeft) + "s");
            timeItem->setTextAlignment(Qt::AlignCenter);
            // Color the time remaining: green > 10s, yellow 5-10s, red < 5s
            if (timeLeft <= 5) {
                timeItem->setForeground(QBrush(QColor("#CF6679")));
            } else if (timeLeft <= 10) {
                timeItem->setForeground(QBrush(QColor("#FFAA00")));
            } else {
                timeItem->setForeground(QBrush(QColor("#4CAF50")));
            }
            totpTable->setItem(row, 4, timeItem);
            
            // v1.2.1: Category column
            QTableWidgetItem *catItem = new QTableWidgetItem(category.isEmpty() ? QString("-") : category);
            catItem->setTextAlignment(Qt::AlignCenter);
            totpTable->setItem(row, 5, catItem);
        }
        
        totpTable->blockSignals(false);
    }
    
    // v1.2: Copy TOTP code to clipboard
    void copyTOTPCode(int row) {
        // v1.2.1: Map visible row to actual entry
        int actualIdx = totpVisibleToActualIndex(row);
        if (actualIdx < 0 || actualIdx >= totpEntries.size()) return;
        
        QTableWidgetItem *codeItem = totpTable->item(row, 2);
        if (!codeItem) return;
        
        QString code = codeItem->text();
        QApplication::clipboard()->setText(code);
        
        totpStatusLabel->setText("Code copied! Auto-clears in 30s...");
        
        QTimer::singleShot(30000, []() {
            QApplication::clipboard()->clear();
        });
        QTimer::singleShot(31000, [this]() {
            totpStatusLabel->setText("Codes refresh automatically every second. Drag rows to reorder.");
        });
    }
    
    // v1.2: Save TOTP entries to encrypted file
    void saveTOTPEntries() {
        if (totpFilename.isEmpty()) totpFilename = VAULT_DIR + "/totp.dat";
        
        // v1.2.1: Serialize TOTP entries: count\nissuer|label|secret|period|digits|category\n...
        QByteArray totpData;
        QTextStream stream(&totpData, QIODevice::WriteOnly);
        stream << totpEntries.size() << "\n";
        for (const QStringList &entry : totpEntries) {
            // v1.2.1: Ensure category field exists (backward compat with v1.2 entries)
            QStringList paddedEntry = entry;
            while (paddedEntry.size() < 6) paddedEntry.append("");
            stream << paddedEntry.join("|") << "\n";
        }
        stream.flush();
        
        // Encrypt with same master key
        QByteArray salt(AES_SALT_SIZE, '\0');
        QByteArray iv(AES_IV_SIZE, '\0');
        RAND_bytes((unsigned char*)salt.data(), salt.size());
        RAND_bytes((unsigned char*)iv.data(), iv.size());
        
        QByteArray derivedKey = deriveKey(masterKey, salt);
        QByteArray encryptedData = encrypt(totpData, derivedKey, iv);
        
        if (encryptedData.isEmpty()) {
            secureClear(derivedKey);
            secureClear(totpData);
            QMessageBox::critical(this, "Error", "Could not encrypt 2FA data.");
            return;
        }
        
        QByteArray mac = generateHMAC(encryptedData, derivedKey);
        
        QString tmpPath = totpFilename + ".tmp";
        QFile file(tmpPath);
        if (file.open(QIODevice::WriteOnly)) {
            file.setPermissions(QFile::ReadOwner | QFile::WriteOwner);
            file.write(VAULT_MAGIC, 4);
            QDataStream versionStream(&file);
            versionStream.setByteOrder(QDataStream::BigEndian);
            versionStream << (quint16)VAULT_VERSION_11;
            file.write(salt);
            file.write(iv);
            file.write(mac);
            file.write(encryptedData);
            file.close();
            
            QFile::remove(totpFilename);
            QFile::rename(tmpPath, totpFilename);
            
            secureClear(derivedKey);
            secureClear(totpData);
        }
    }
    
    // v1.2: Load TOTP entries from encrypted file
    void loadTOTPEntries() {
        totpEntries.clear();
        
        QFile file(totpFilename);
        if (!file.open(QIODevice::ReadOnly)) return; // No file = no entries yet
        
        QByteArray fullData = file.readAll();
        file.close();
        
        if (fullData.size() < 6 || fullData.left(4) != VAULT_MAGIC) return;
        
        QByteArray salt = fullData.mid(6, AES_SALT_SIZE);
        QByteArray iv = fullData.mid(6 + AES_SALT_SIZE, AES_IV_SIZE);
        QByteArray mac = fullData.mid(6 + AES_SALT_SIZE + AES_IV_SIZE, AES_MAC_SIZE);
        QByteArray encryptedData = fullData.mid(6 + AES_SALT_SIZE + AES_IV_SIZE + AES_MAC_SIZE);
        
        if (salt.size() != AES_SALT_SIZE || iv.size() != AES_IV_SIZE || encryptedData.isEmpty()) return;
        
        QByteArray derivedKey = deriveKey(masterKey, salt);
        if (!verifyHMAC(encryptedData, mac, derivedKey)) {
            secureClear(derivedKey);
            return;
        }
        
        QByteArray plainTextData = decrypt(encryptedData, derivedKey, iv);
        secureClear(derivedKey);
        
        if (plainTextData.isEmpty()) return;
        
        QTextStream stream(&plainTextData, QIODevice::ReadOnly);
        QString line = stream.readLine();
        bool ok;
        int count = line.toInt(&ok);
        if (!ok) {
            secureClear(plainTextData);
            return;
        }
        
        for (int i = 0; i < count; ++i) {
            QString rowLine = stream.readLine();
            QStringList fields = rowLine.split('|');
            // v1.2.1: Accept 5-field (v1.2) or 6-field (v1.2.1) entries
            if (fields.size() >= 5) {
                // Ensure 6 fields by padding with empty category if needed
                while (fields.size() < 6) fields.append("");
                totpEntries.append(fields);
            }
        }
        
        secureClear(plainTextData);
    }
    
    // v1.2.1: Save TOTP categories to encrypted file
    void saveTOTPCategories() {
        if (totpCategoriesFilename.isEmpty()) totpCategoriesFilename = VAULT_DIR + "/totp_categories.dat";
        
        QByteArray catData;
        QTextStream stream(&catData, QIODevice::WriteOnly);
        stream << totpCategories.size() << "\n";
        for (const QString &cat : totpCategories) {
            stream << cat << "\n";
        }
        stream.flush();
        
        QByteArray salt(AES_SALT_SIZE, '\0');
        QByteArray iv(AES_IV_SIZE, '\0');
        RAND_bytes((unsigned char*)salt.data(), salt.size());
        RAND_bytes((unsigned char*)iv.data(), iv.size());
        
        QByteArray derivedKey = deriveKey(masterKey, salt);
        QByteArray encryptedData = encrypt(catData, derivedKey, iv);
        
        if (encryptedData.isEmpty()) {
            secureClear(derivedKey);
            secureClear(catData);
            return;
        }
        
        QByteArray mac = generateHMAC(encryptedData, derivedKey);
        
        QString tmpPath = totpCategoriesFilename + ".tmp";
        QFile file(tmpPath);
        if (file.open(QIODevice::WriteOnly)) {
            file.setPermissions(QFile::ReadOwner | QFile::WriteOwner);
            file.write(VAULT_MAGIC, 4);
            QDataStream versionStream(&file);
            versionStream.setByteOrder(QDataStream::BigEndian);
            versionStream << (quint16)VAULT_VERSION_11;
            file.write(salt);
            file.write(iv);
            file.write(mac);
            file.write(encryptedData);
            file.close();
            
            QFile::remove(totpCategoriesFilename);
            QFile::rename(tmpPath, totpCategoriesFilename);
            
            secureClear(derivedKey);
            secureClear(catData);
        }
    }
    
    // v1.2.1: Load TOTP categories from encrypted file
    void loadTOTPCategories() {
        totpCategories.clear();
        
        QFile file(totpCategoriesFilename);
        if (!file.open(QIODevice::ReadOnly)) return;
        
        QByteArray fullData = file.readAll();
        file.close();
        
        if (fullData.size() < 6 || fullData.left(4) != VAULT_MAGIC) return;
        
        QByteArray salt = fullData.mid(6, AES_SALT_SIZE);
        QByteArray iv = fullData.mid(6 + AES_SALT_SIZE, AES_IV_SIZE);
        QByteArray mac = fullData.mid(6 + AES_SALT_SIZE + AES_IV_SIZE, AES_MAC_SIZE);
        QByteArray encryptedData = fullData.mid(6 + AES_SALT_SIZE + AES_IV_SIZE + AES_MAC_SIZE);
        
        if (salt.size() != AES_SALT_SIZE || iv.size() != AES_IV_SIZE || encryptedData.isEmpty()) return;
        
        QByteArray derivedKey = deriveKey(masterKey, salt);
        if (!verifyHMAC(encryptedData, mac, derivedKey)) {
            secureClear(derivedKey);
            return;
        }
        
        QByteArray plainTextData = decrypt(encryptedData, derivedKey, iv);
        secureClear(derivedKey);
        
        if (plainTextData.isEmpty()) return;
        
        QTextStream stream(&plainTextData, QIODevice::ReadOnly);
        QString line = stream.readLine();
        bool ok;
        int count = line.toInt(&ok);
        if (!ok) {
            secureClear(plainTextData);
            return;
        }
        
        for (int i = 0; i < count; ++i) {
            QString catLine = stream.readLine();
            if (!catLine.isEmpty()) {
                totpCategories.append(catLine);
            }
        }
        
        secureClear(plainTextData);
        
        // Refresh the category filter dropdown
        refreshTOTPCategoryFilter();
    }
    
    // v1.2.1: Refresh the category filter dropdown
    void refreshTOTPCategoryFilter() {
        if (!totpCategoryFilter) return;
        
        totpCategoryFilter->blockSignals(true);
        QString currentSelection = totpCategoryFilter->currentData().toString();
        totpCategoryFilter->clear();
        totpCategoryFilter->addItem("All", "");
        for (const QString &cat : totpCategories) {
            totpCategoryFilter->addItem(cat, cat);
        }
        totpCategoryFilter->addItem("(Uncategorized)", "__uncat__");
        
        // Restore previous selection if possible
        if (!currentSelection.isEmpty()) {
            int idx = totpCategoryFilter->findData(currentSelection);
            if (idx >= 0) totpCategoryFilter->setCurrentIndex(idx);
        }
        totpCategoryFilter->blockSignals(false);
    }
    
    // v1.2.1: Search text changed
    void onTOTPSearchChanged(const QString &text) {
        totpCurrentSearchText = text;
        refreshTOTPCodes();
    }
    
    // v1.2.1: Category filter changed
    void onTOTPCategoryFilterChanged(int index) {
        if (!totpCategoryFilter) return;
        QString data = totpCategoryFilter->itemData(index).toString();
        if (data == "__uncat__") {
            // Special: show entries with empty category
            totpCurrentCategoryFilter = "__uncat__";
        } else {
            totpCurrentCategoryFilter = data;
        }
        refreshTOTPCodes();
    }
    
    // v1.2.1: Get filtered indices considering the __uncat__ special case
    QList<int> getFilteredTOTPIndices() const {
        QList<int> indices;
        QString searchText = totpCurrentSearchText.toLower();
        QString catFilter = totpCurrentCategoryFilter;
        
        for (int i = 0; i < totpEntries.size(); ++i) {
            const QStringList &entry = totpEntries[i];
            QString issuer = entry.value(0);
            QString label = entry.value(1);
            QString category = entry.value(5);
            
            if (!searchText.isEmpty()) {
                if (!issuer.toLower().contains(searchText) && !label.toLower().contains(searchText)) {
                    continue;
                }
            }
            
            if (!catFilter.isEmpty()) {
                if (catFilter == "__uncat__") {
                    if (!category.isEmpty()) continue;
                } else {
                    if (category != catFilter) continue;
                }
            }
            
            indices.append(i);
        }
        return indices;
    }
    
    // v1.2.1: Assign category to selected token
    void assignTOTPCategory() {
        QModelIndexList selection = totpTable->selectionModel()->selectedRows();
        if (selection.isEmpty()) {
            QMessageBox::warning(this, "Action Required", "Please select a token to categorize.");
            return;
        }
        
        int visibleRow = selection.first().row();
        int actualIdx = totpVisibleToActualIndex(visibleRow);
        if (actualIdx < 0 || actualIdx >= totpEntries.size()) return;
        
        // Build category selection dialog
        QStringList items;
        items << "(None)";
        for (const QString &cat : totpCategories) {
            items << cat;
        }
        
        bool ok;
        QString currentCat = totpEntries[actualIdx].value(5);
        QString selectedItem = QInputDialog::getItem(this, "Set Category",
            "Select or type a category for this token:", items,
            currentCat.isEmpty() ? 0 : items.indexOf(currentCat), true, &ok);
        
        if (!ok) return;
        
        QString category = selectedItem.trimmed();
        if (category == "(None)") category = "";
        
        // If new category typed, add it to categories
        if (!category.isEmpty() && !totpCategories.contains(category)) {
            totpCategories.append(category);
            saveTOTPCategories();
            refreshTOTPCategoryFilter();
        }
        
        // Update the entry
        totpEntries[actualIdx].replace(5, category);
        // Ensure entry has 6 fields
        while (totpEntries[actualIdx].size() < 6) totpEntries[actualIdx].append("");
        if (totpEntries[actualIdx].size() > 6) totpEntries[actualIdx] = totpEntries[actualIdx].mid(0, 6);
        
        saveTOTPEntries();
        refreshTOTPCodes();
        totpStatusLabel->setText("Category updated.");
        QTimer::singleShot(3000, [this]() {
            totpStatusLabel->setText("Codes refresh automatically every second. Drag rows to reorder.");
        });
    }
    
    // v1.2.1: Add a new category
    void addTOTPCategory() {
        bool ok;
        QString category = QInputDialog::getText(this, "Add Category",
            "Enter new category name:", QLineEdit::Normal, "", &ok);
        if (!ok || category.trimmed().isEmpty()) return;
        
        category = category.trimmed();
        if (totpCategories.contains(category)) {
            QMessageBox::information(this, "Already Exists", "This category already exists.");
            return;
        }
        
        totpCategories.append(category);
        saveTOTPCategories();
        refreshTOTPCategoryFilter();
        QMessageBox::information(this, "Category Added", "Category '" + category + "' has been added.");
    }
    
    // v1.2.1: Remove a category
    void removeTOTPCategory() {
        if (totpCategories.isEmpty()) {
            QMessageBox::information(this, "No Categories", "There are no categories to remove.");
            return;
        }
        
        bool ok;
        QString category = QInputDialog::getItem(this, "Remove Category",
            "Select category to remove:", totpCategories, 0, false, &ok);
        if (!ok || category.isEmpty()) return;
        
        // Remove from categories list
        totpCategories.removeAll(category);
        saveTOTPCategories();
        refreshTOTPCategoryFilter();
        
        // Clear this category from all entries
        for (int i = 0; i < totpEntries.size(); ++i) {
            if (totpEntries[i].value(5) == category) {
                totpEntries[i].replace(5, "");
            }
        }
        saveTOTPEntries();
        refreshTOTPCodes();
        
        QMessageBox::information(this, "Category Removed",
            "Category '" + category + "' has been removed. Tokens in this category are now uncategorized.");
    }
    
    // v1.2.1: Handle drag-and-drop to reorder TOTP entries
    bool eventFilter(QObject *watched, QEvent *event) override {
        if (watched == totpTable && event->type() == QEvent::Drop) {
            // Capture the drop event, handle reordering ourselves
            QDropEvent *dropEvent = static_cast<QDropEvent*>(event);
            
            // Get the target row
            int targetRow = totpTable->rowAt(dropEvent->position().toPoint().y());
            
            // Get selected source row
            QModelIndexList selection = totpTable->selectionModel()->selectedRows();
            if (selection.isEmpty() || targetRow < 0) {
                event->ignore();
                return true;
            }
            
            int sourceVisibleRow = selection.first().row();
            int sourceIdx = totpVisibleToActualIndex(sourceVisibleRow);
            int targetIdx = totpVisibleToActualIndex(targetRow);
            
            if (sourceIdx < 0 || targetIdx < 0 || sourceIdx == targetIdx) {
                event->ignore();
                return true;
            }
            
            // Only allow reordering when no filter is active (1:1 mapping)
            if (!totpCurrentSearchText.isEmpty() || !totpCurrentCategoryFilter.isEmpty()) {
                QMessageBox::information(this, "Filter Active",
                    "Please clear the search and category filter before reordering tokens.");
                event->ignore();
                return true;
            }
            
            // Move the entry in totpEntries
            QStringList movedEntry = totpEntries.takeAt(sourceIdx);
            if (targetIdx > sourceIdx) targetIdx--; // Adjust for removal
            totpEntries.insert(targetIdx, movedEntry);
            
            saveTOTPEntries();
            refreshTOTPCodes();
            
            event->ignore(); // We handled it ourselves
            return true;
        }
        return QWidget::eventFilter(watched, event);
    }
    
    // v1.2: ===== SECURITY SCORE PAGE =====
    QWidget* createSecurityScorePage() {
        QWidget *scorePage = new QWidget();
        
        // v1.2: Wrap in scroll area for low-resolution displays
        QScrollArea *scrollArea = new QScrollArea();
        scrollArea->setWidgetResizable(true);
        scrollArea->setFrameShape(QFrame::NoFrame);
        
        QWidget *contentWidget = new QWidget();
        QVBoxLayout *mainLayout = new QVBoxLayout(contentWidget);
        mainLayout->setSpacing(10);
        mainLayout->setContentsMargins(12, 12, 12, 12);
        
        QLabel *headerLabel = new QLabel("<h2>Password Security Score</h2>");
        mainLayout->addWidget(headerLabel);
        
        QLabel *descLabel = new QLabel("Analyze your vault to see how secure your passwords are. "
                                       "The score is based on uniqueness, complexity, and estimated "
                                       "brute-force resistance. This helps you understand where to improve.");
        descLabel->setWordWrap(true);
        descLabel->setStyleSheet("QLabel { color: #A0A0A0; font-size: 11pt; background: transparent; }");
        mainLayout->addWidget(descLabel);
        
        // Overall score
        QGroupBox *overallGroup = new QGroupBox("Overall Security Score");
        QVBoxLayout *overallLayout = new QVBoxLayout(overallGroup);
        
        scoreOverallLabel = new QLabel("Score: -- / 100");
        scoreOverallLabel->setStyleSheet("QLabel { font-size: 18pt; font-weight: bold; color: #E0E0E0; background: transparent; }");
        scoreOverallBar = new QProgressBar();
        scoreOverallBar->setRange(0, 100);
        scoreOverallBar->setValue(0);
        scoreOverallBar->setTextVisible(false);
        scoreOverallBar->setMinimumHeight(30);
        
        overallLayout->addWidget(scoreOverallLabel);
        overallLayout->addWidget(scoreOverallBar);
        mainLayout->addWidget(overallGroup);
        
        // Uniqueness score
        QGroupBox *uniqGroup = new QGroupBox("Uniqueness (No Reused Passwords)");
        QVBoxLayout *uniqLayout = new QVBoxLayout(uniqGroup);
        
        scoreUniquenessLabel = new QLabel("Score: -- / 100");
        scoreUniquenessLabel->setStyleSheet("QLabel { font-size: 14pt; font-weight: bold; color: #E0E0E0; background: transparent; }");
        scoreUniquenessBar = new QProgressBar();
        scoreUniquenessBar->setRange(0, 100);
        scoreUniquenessBar->setValue(0);
        scoreUniquenessBar->setTextVisible(false);
        scoreUniquenessBar->setMinimumHeight(24);
        
        uniqLayout->addWidget(scoreUniquenessLabel);
        uniqLayout->addWidget(scoreUniquenessBar);
        mainLayout->addWidget(uniqGroup);
        
        // Complexity score
        QGroupBox *compGroup = new QGroupBox("Complexity (Brute-Force Resistance)");
        QVBoxLayout *compLayout = new QVBoxLayout(compGroup);
        
        scoreComplexityLabel = new QLabel("Score: -- / 100");
        scoreComplexityLabel->setStyleSheet("QLabel { font-size: 14pt; font-weight: bold; color: #E0E0E0; background: transparent; }");
        scoreComplexityBar = new QProgressBar();
        scoreComplexityBar->setRange(0, 100);
        scoreComplexityBar->setValue(0);
        scoreComplexityBar->setTextVisible(false);
        scoreComplexityBar->setMinimumHeight(24);
        
        compLayout->addWidget(scoreComplexityLabel);
        compLayout->addWidget(scoreComplexityBar);
        mainLayout->addWidget(compGroup);
        
        // Detailed breakdown
        QGroupBox *breakdownGroup = new QGroupBox("Detailed Breakdown");
        QVBoxLayout *breakdownLayout = new QVBoxLayout(breakdownGroup);
        
        scoreBreakdownLabel = new QLabel("Click 'Analyze' to see your security breakdown.");
        scoreBreakdownLabel->setWordWrap(true);
        scoreBreakdownLabel->setStyleSheet("QLabel { font-family: 'Monospace'; font-size: 11pt; color: #E0E0E0; background: transparent; }");
        scoreBreakdownLabel->setTextFormat(Qt::RichText);
        breakdownLayout->addWidget(scoreBreakdownLabel);
        mainLayout->addWidget(breakdownGroup);
        
        // Refresh button
        scoreRefreshBtn = new QPushButton("Analyze Vault");
        scoreRefreshBtn->setToolTip("Recalculate security scores based on current vault contents");
        mainLayout->addWidget(scoreRefreshBtn);
        
        connect(scoreRefreshBtn, &QPushButton::clicked, this, &PasswordApp::refreshSecurityScore);
        
        mainLayout->addStretch();
        
        // v1.2: Set content in scroll area, then add scroll area to the page
        scrollArea->setWidget(contentWidget);
        QVBoxLayout *pageLayout = new QVBoxLayout(scorePage);
        pageLayout->setContentsMargins(0, 0, 0, 0);
        pageLayout->addWidget(scrollArea);
        
        return scorePage;
    }
    
    // v1.2: Calculate and display security score
    void refreshSecurityScore() {
        int totalEntries = vaultTable->rowCount();
        if (totalEntries == 0) {
            scoreOverallLabel->setText("Score: N/A (empty vault)");
            scoreOverallBar->setValue(0);
            scoreUniquenessLabel->setText("Score: N/A");
            scoreUniquenessBar->setValue(0);
            scoreComplexityLabel->setText("Score: N/A");
            scoreComplexityBar->setValue(0);
            scoreBreakdownLabel->setText("Add some passwords to your vault to see your security score.");
            return;
        }
        
        // Collect all passwords
        QStringList passwords;
        for (int i = 0; i < totalEntries; ++i) {
            QTableWidgetItem *item = vaultTable->item(i, 3); // Password column
            if (item) {
                passwords << item->text();
            }
        }
        
        if (passwords.isEmpty()) {
            scoreBreakdownLabel->setText("No passwords found in vault.");
            return;
        }
        
        // === UNIQUENESS SCORE ===
        // Count unique passwords vs duplicates
        QSet<QString> uniqueSet;
        QMap<QString, int> passwordCounts;
        int duplicateCount = 0;
        
        for (const QString &pass : passwords) {
            passwordCounts[pass]++;
            if (passwordCounts[pass] > 1) duplicateCount++;
        }
        uniqueSet = QSet<QString>(passwords.begin(), passwords.end());
        
        int uniqueCount = uniqueSet.size();
        int uniquenessScore = (int)((double)uniqueCount / totalEntries * 100);
        
        // === COMPLEXITY SCORE ===
        // Based on average entropy and character variety
        double totalEntropy = 0;
        int weakCount = 0;      // < 40 bits
        int moderateCount = 0;  // 40-60 bits
        int strongCount = 0;    // 60-80 bits
        int veryStrongCount = 0; // > 80 bits
        int shortCount = 0;     // < 12 chars
        int noUpperCount = 0;
        int noDigitCount = 0;
        int noSpecialCount = 0;
        int noLowerCount = 0;
        
        for (const QString &pass : passwords) {
            if (pass.isEmpty()) continue;
            
            bool hasLower = false, hasUpper = false, hasDigit = false, hasSpecial = false;
            for (const QChar &c : pass) {
                if (c.isLower()) hasLower = true;
                else if (c.isUpper()) hasUpper = true;
                else if (c.isDigit()) hasDigit = true;
                else hasSpecial = true;
            }
            
            int poolSize = 0;
            if (hasLower) poolSize += 26;
            if (hasUpper) poolSize += 26;
            if (hasDigit) poolSize += 10;
            if (hasSpecial) poolSize += 32;
            if (poolSize == 0) poolSize = 26;
            
            double entropy = pass.length() * std::log2(poolSize);
            totalEntropy += entropy;
            
            if (entropy < 40) weakCount++;
            else if (entropy < 60) moderateCount++;
            else if (entropy < 80) strongCount++;
            else veryStrongCount++;
            
            if (pass.length() < 12) shortCount++;
            if (!hasUpper) noUpperCount++;
            if (!hasDigit) noDigitCount++;
            if (!hasSpecial) noSpecialCount++;
            if (!hasLower) noLowerCount++;
        }
        
        double avgEntropy = totalEntropy / passwords.size();
        
        // Complexity score: weighted combination
        // 50% from average entropy (0-80+ bits maps to 0-100)
        // 25% from character variety (4 types = 100, 3 = 75, 2 = 50, 1 = 25)
        // 25% from length adequacy (min 12 chars recommended)
        int entropyScore = (int)qMin(100.0, (avgEntropy / 80.0) * 100);
        
        double avgVariety = 4.0 - (noLowerCount + noUpperCount + noDigitCount + noSpecialCount) / (double)passwords.size();
        int varietyScore = (int)((avgVariety / 4.0) * 100);
        
        int lengthScore = (int)((1.0 - (double)shortCount / passwords.size()) * 100);
        
        int complexityScore = (entropyScore * 50 + varietyScore * 25 + lengthScore * 25) / 100;
        
        // === OVERALL SCORE ===
        // 40% uniqueness, 60% complexity
        int overallScore = (uniquenessScore * 40 + complexityScore * 60) / 100;
        
        // Helper lambda for score color
        auto scoreColor = [](int score) -> QString {
            if (score < 40) return "#CF6679"; // red
            else if (score < 60) return "#FFAA00"; // orange
            else if (score < 80) return "#FFD54F"; // yellow
            else return "#4CAF50"; // green
        };
        
        // Helper for grade label
        auto gradeLabel = [](int score) -> QString {
            if (score < 40) return "Poor";
            else if (score < 60) return "Weak";
            else if (score < 75) return "Moderate";
            else if (score < 90) return "Strong";
            else return "Excellent";
        };
        
        // Update overall
        scoreOverallLabel->setText(QString("Score: %1 / 100 (%2)").arg(overallScore).arg(gradeLabel(overallScore)));
        scoreOverallLabel->setStyleSheet(QString("QLabel { font-size: 18pt; font-weight: bold; color: %1; background: transparent; }").arg(scoreColor(overallScore)));
        scoreOverallBar->setValue(overallScore);
        scoreOverallBar->setStyleSheet(QString("QProgressBar { border: 1px solid #2C2C2C; border-radius: 4px; background-color: #1E1E1E; }"
                                                "QProgressBar::chunk { background-color: %1; border-radius: 3px; }").arg(scoreColor(overallScore)));
        
        // Update uniqueness
        scoreUniquenessLabel->setText(QString("Score: %1 / 100 (%2)").arg(uniquenessScore).arg(gradeLabel(uniquenessScore)));
        scoreUniquenessLabel->setStyleSheet(QString("QLabel { font-size: 14pt; font-weight: bold; color: %1; background: transparent; }").arg(scoreColor(uniquenessScore)));
        scoreUniquenessBar->setValue(uniquenessScore);
        scoreUniquenessBar->setStyleSheet(QString("QProgressBar { border: 1px solid #2C2C2C; border-radius: 4px; background-color: #1E1E1E; }"
                                                   "QProgressBar::chunk { background-color: %1; border-radius: 3px; }").arg(scoreColor(uniquenessScore)));
        
        // Update complexity
        scoreComplexityLabel->setText(QString("Score: %1 / 100 (%2)").arg(complexityScore).arg(gradeLabel(complexityScore)));
        scoreComplexityLabel->setStyleSheet(QString("QLabel { font-size: 14pt; font-weight: bold; color: %1; background: transparent; }").arg(scoreColor(complexityScore)));
        scoreComplexityBar->setValue(complexityScore);
        scoreComplexityBar->setStyleSheet(QString("QProgressBar { border: 1px solid #2C2C2C; border-radius: 4px; background-color: #1E1E1E; }"
                                                   "QProgressBar::chunk { background-color: %1; border-radius: 3px; }").arg(scoreColor(complexityScore)));
        
        // Build detailed breakdown
        // Estimate brute-force time for average password
        // At 10 billion guesses per second (offline GPU attack)
        double guessesPerSec = 1e10;
        double secondsToCrack = pow(2, avgEntropy) / guessesPerSec;
        QString crackTimeStr;
        if (secondsToCrack < 1) crackTimeStr = "instantly";
        else if (secondsToCrack < 60) crackTimeStr = QString("%1 seconds").arg((int)secondsToCrack);
        else if (secondsToCrack < 3600) crackTimeStr = QString("%1 minutes").arg((int)(secondsToCrack / 60));
        else if (secondsToCrack < 86400) crackTimeStr = QString("%1 hours").arg((int)(secondsToCrack / 3600));
        else if (secondsToCrack < 2592000) crackTimeStr = QString("%1 days").arg((int)(secondsToCrack / 86400));
        else if (secondsToCrack < 31536000) crackTimeStr = QString("%1 months").arg((int)(secondsToCrack / 2592000));
        else if (secondsToCrack < 315360000) crackTimeStr = QString("%1 years").arg((int)(secondsToCrack / 31536000));
        else if (secondsToCrack < 31536000000.0) crackTimeStr = QString("%1 years").arg((int)(secondsToCrack / 31536000));
        else if (secondsToCrack < 3.15e16) crackTimeStr = QString("%1 thousand years").arg((int)(secondsToCrack / 3.15e10));
        else if (secondsToCrack < 3.15e19) crackTimeStr = QString("%1 million years").arg((int)(secondsToCrack / 3.15e13));
        else crackTimeStr = "billions of years+";
        
        QString breakdown = QString(
            "<table cellpadding='4' style='font-size: 11pt;'>"
            "<tr><td><b>Total entries:</b></td><td>%1</td></tr>"
            "<tr><td><b>Unique passwords:</b></td><td>%2 (%3% unique)</td></tr>"
            "<tr><td><b>Duplicate passwords:</b></td><td>%4</td></tr>"
            "<tr><td></td><td></td></tr>"
            "<tr><td><b>Avg entropy:</b></td><td>%5 bits</td></tr>"
            "<tr><td><b>Est. brute-force time:</b></td><td>%6 (at 10B guesses/sec)</td></tr>"
            "<tr><td></td><td></td></tr>"
            "<tr><td><b>Strength distribution:</b></td><td></td></tr>"
            "<tr><td>&nbsp;&nbsp;Very Strong (80+ bits):</td><td>%7</td></tr>"
            "<tr><td>&nbsp;&nbsp;Strong (60-80 bits):</td><td>%8</td></tr>"
            "<tr><td>&nbsp;&nbsp;Moderate (40-60 bits):</td><td>%9</td></tr>"
            "<tr><td>&nbsp;&nbsp;Weak (&lt;40 bits):</td><td>%10</td></tr>"
            "<tr><td></td><td></td></tr>"
            "<tr><td><b>Character usage gaps:</b></td><td></td></tr>"
            "<tr><td>&nbsp;&nbsp;Missing uppercase:</td><td>%11 password(s)</td></tr>"
            "<tr><td>&nbsp;&nbsp;Missing digits:</td><td>%12 password(s)</td></tr>"
            "<tr><td>&nbsp;&nbsp;Missing special chars:</td><td>%13 password(s)</td></tr>"
            "<tr><td>&nbsp;&nbsp;Short (&lt;12 chars):</td><td>%14 password(s)</td></tr>"
            "<tr><td></td><td></td></tr>"
            "<tr><td><b>Scoring breakdown:</b></td><td></td></tr>"
            "<tr><td>&nbsp;&nbsp;Entropy (avg vs 80-bit max):</td><td>%15 / 100</td></tr>"
            "<tr><td>&nbsp;&nbsp;Character variety (4 types):</td><td>%16 / 100</td></tr>"
            "<tr><td>&nbsp;&nbsp;Length adequacy (min 12):</td><td>%17 / 100</td></tr>"
            "</table>"
            "<br><i style='color: #A0A0A0;'>Tip: Use unique passwords for each account, "
            "mix uppercase, lowercase, digits, and special characters, and aim for 16+ characters "
            "for strong brute-force resistance.</i>"
        ).arg(totalEntries)
         .arg(uniqueCount)
         .arg((int)((double)uniqueCount / totalEntries * 100))
         .arg(duplicateCount)
         .arg(QString::number(avgEntropy, 'f', 1))
         .arg(crackTimeStr)
         .arg(veryStrongCount)
         .arg(strongCount)
         .arg(moderateCount)
         .arg(weakCount)
         .arg(noUpperCount)
         .arg(noDigitCount)
         .arg(noSpecialCount)
         .arg(shortCount)
         .arg(entropyScore)
         .arg(varietyScore)
         .arg(lengthScore);
        
        scoreBreakdownLabel->setText(breakdown);
    }
    
    // v1.2: ===== BACKUP / RESTORE =====
    // Export passwords as unencrypted CSV (for syncing with other apps)
    void exportPasswordsBackup() {
        QMessageBox::StandardButton reply = QMessageBox::warning(this, 
            "SECURITY WARNING",
            "<b>WARNING:</b> Exporting creates a <b>PLAINTEXT</b> file containing all your passwords!\n\n"
            "This file will NOT be encrypted. Store it securely and delete after syncing.\n\n"
            "Continue with export?",
            QMessageBox::Yes | QMessageBox::No);
        if (reply != QMessageBox::Yes) return;
        
        QString fileName = QFileDialog::getSaveFileName(this, "Export Passwords Backup", 
                                                        "Passwords.csv", "CSV Files (*.csv)");
        if (fileName.isEmpty()) return;
        
        QFile file(fileName);
        if (file.open(QIODevice::WriteOnly | QIODevice::Text)) {
            file.setPermissions(QFile::ReadOwner | QFile::WriteOwner);
            QTextStream out(&file);
            out << "Website,URL,Username,Password,Notes\n";
            for (int i = 0; i < vaultTable->rowCount(); ++i) {
                QStringList fields;
                for (int j = 0; j < 5; ++j) {
                    QTableWidgetItem *item = vaultTable->item(i, j);
                    // Quote fields containing commas
                    QString text = item ? item->text() : "";
                    if (text.contains(',') || text.contains('"')) {
                        text.replace('"', "\"\"");
                        text = "\"" + text + "\"";
                    }
                    fields << text;
                }
                out << fields.join(",") << "\n";
            }
            file.close();
            QMessageBox::information(this, "Export Complete",
                QString("Exported %1 passwords to:\n%2\n\nREMEMBER: This file is unencrypted!").arg(vaultTable->rowCount()).arg(fileName));
        }
    }
    
    // v1.2: Import passwords from CSV backup
    void importPasswordsBackup() {
        QString fileName = QFileDialog::getOpenFileName(this, "Import Passwords Backup",
                                                        QDir::homePath(), "CSV Files (*.csv *.CSV);;All Files (*)");
        if (fileName.isEmpty()) return;
        
        QFile file(fileName);
        if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
            QMessageBox::critical(this, "Error", "Could not open file for reading.");
            return;
        }
        
        QTextStream in(&file);
        int rowsAdded = 0;
        if (!in.atEnd()) in.readLine(); // Skip header
        
        vaultTable->setSortingEnabled(false);
        vaultTable->blockSignals(true);
        
        while (!in.atEnd()) {
            QString line = in.readLine();
            QStringList fields = parseCSVLine(line);
            if (fields.size() >= 5) {
                int row = vaultTable->rowCount();
                vaultTable->insertRow(row);
                vaultTable->setItem(row, 0, new QTableWidgetItem(fields[0].trimmed()));
                vaultTable->setItem(row, 1, new QTableWidgetItem(fields[1].trimmed()));
                vaultTable->setItem(row, 2, new QTableWidgetItem(fields[2].trimmed()));
                vaultTable->setItem(row, 3, new QTableWidgetItem(fields[3].trimmed()));
                QString notes = fields[4];
                for (int f = 5; f < fields.size(); ++f) notes += "," + fields[f];
                vaultTable->setItem(row, 4, new QTableWidgetItem(notes.trimmed()));
                rowsAdded++;
            }
        }
        file.close();
        
        vaultTable->setSortingEnabled(true);
        vaultTable->blockSignals(false);
        
        QMessageBox::information(this, "Import Complete", 
            QString("%1 passwords imported. Vault auto-saved.").arg(rowsAdded));
        saveVault();
    }
    
    // v1.2: Export 2FA tokens - supports multiple formats for cross-app compatibility
    void exportTOTPBackup() {
        if (totpEntries.isEmpty()) {
            QMessageBox::information(this, "No Data", "No 2FA entries to export.");
            return;
        }
        
        QMessageBox::StandardButton reply = QMessageBox::warning(this,
            "SECURITY WARNING",
            "<b>WARNING:</b> Exporting 2FA secrets creates a <b>PLAINTEXT</b> file!\n\n"
            "Anyone with this file can generate your 2FA codes. Store securely and delete after syncing.\n\n"
            "Continue with export?",
            QMessageBox::Yes | QMessageBox::No);
        if (reply != QMessageBox::Yes) return;
        
        // Let user choose export format
        QStringList formats;
        formats << "PassManager JSON (*.json)" 
                << "Ente Auth Plain Text (*.txt)" 
                << "Aegis JSON (*.json)";
        
        bool ok;
        QString selectedFormat = QInputDialog::getItem(this, "Choose Export Format",
            "Select the export format:", formats, 0, false, &ok);
        if (!ok || selectedFormat.isEmpty()) return;
        
        // Determine default file extension
        QString defaultName = "2FATOKENS";
        if (selectedFormat.startsWith("Ente Auth")) defaultName = "2FATOKENS.txt";
        else defaultName = "2FATOKENS.json";
        
        QString fileName = QFileDialog::getSaveFileName(this, "Export 2FA Backup",
                                                        defaultName, "All Files (*)");
        if (fileName.isEmpty()) return;
        
        QFile file(fileName);
        if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
            QMessageBox::critical(this, "Error", "Could not open file for writing.");
            return;
        }
        file.setPermissions(QFile::ReadOwner | QFile::WriteOwner);
        QTextStream out(&file);
        
        if (selectedFormat.startsWith("PassManager JSON")) {
            // PassManager native JSON format (v1.2.1: includes category)
            out << "[\n";
            for (int i = 0; i < totpEntries.size(); ++i) {
                const QStringList &entry = totpEntries[i];
                out << "  {\n";
                out << "    \"issuer\": \"" << entry.value(0).replace('"', "\\\"") << "\",\n";
                out << "    \"label\": \"" << entry.value(1).replace('"', "\\\"") << "\",\n";
                out << "    \"secret\": \"" << entry.value(2).replace('"', "\\\"") << "\",\n";
                out << "    \"period\": " << entry.value(3, "30") << ",\n";
                out << "    \"digits\": " << entry.value(4, "6") << ",\n";
                out << "    \"category\": \"" << entry.value(5).replace('"', "\\\"") << "\"\n";
                out << "  }";
                if (i < totpEntries.size() - 1) out << ",";
                out << "\n";
            }
            out << "]\n";
        } else if (selectedFormat.startsWith("Ente Auth")) {
            // Ente Auth plain text format: otpauth:// URIs, one per line
            for (const QStringList &entry : totpEntries) {
                QString issuer = entry.value(0);
                QString label = entry.value(1);
                QString secret = entry.value(2);
                int period = entry.value(3, "30").toInt();
                if (period <= 0) period = 30;
                int digits = entry.value(4, "6").toInt();
                if (digits <= 0) digits = 6;
                
                // Build otpauth:// URI
                QString uri = "otpauth://totp/";
                if (!issuer.isEmpty()) {
                    uri += QUrl::toPercentEncoding(issuer) + ":" + QUrl::toPercentEncoding(label);
                } else {
                    uri += QUrl::toPercentEncoding(label);
                }
                uri += "?secret=" + secret;
                if (!issuer.isEmpty()) uri += "&issuer=" + QUrl::toPercentEncoding(issuer);
                uri += QString("&period=%1&digits=%2").arg(period).arg(digits);
                out << uri << "\n";
            }
        } else if (selectedFormat.startsWith("Aegis")) {
            // Aegis JSON format
            out << "{\n";
            out << "  \"db\": {\n";
            out << "    \"version\": 2,\n";
            out << "    \"entries\": [\n";
            for (int i = 0; i < totpEntries.size(); ++i) {
                const QStringList &entry = totpEntries[i];
                out << "      {\n";
                out << "        \"type\": \"totp\",\n";
                out << "        \"uuid\": \"" << QUuid::createUuid().toString(QUuid::WithoutBraces) << "\",\n";
                out << "        \"name\": \"" << entry.value(1).replace('"', "\\\"") << "\",\n";
                out << "        \"issuer\": \"" << entry.value(0).replace('"', "\\\"") << "\",\n";
                out << "        \"note\": \"\",\n";
                out << "        \"favorite\": false,\n";
                out << "        \"info\": {\n";
                out << "          \"secret\": \"" << entry.value(2) << "\",\n";
                out << "          \"algo\": \"SHA1\",\n";
                out << "          \"digits\": " << entry.value(4, "6") << ",\n";
                out << "          \"period\": " << entry.value(3, "30") << "\n";
                out << "        }\n";
                out << "      }";
                if (i < totpEntries.size() - 1) out << ",";
                out << "\n";
            }
            out << "    ]\n";
            out << "  }\n";
            out << "}\n";
        }
        file.close();
        
        QMessageBox::information(this, "Export Complete",
            QString("Exported %1 2FA entries to:\n%2\n\nFormat: %3\n\nREMEMBER: This file contains unencrypted secrets!")
                .arg(totpEntries.size()).arg(fileName).arg(selectedFormat));
    }
    
    // v1.2: Import 2FA tokens - auto-detects format (PassManager JSON, Aegis JSON, Ente Auth plain text)
    void importTOTPBackup() {
        QString fileName = QFileDialog::getOpenFileName(this, "Import 2FA Backup",
                                                        QDir::homePath(), 
                                                        "2FA Files (*.json *.JSON *.txt *.TXT);;All Files (*)");
        if (fileName.isEmpty()) return;
        
        QFile file(fileName);
        if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
            QMessageBox::critical(this, "Error", "Could not open file for reading.");
            return;
        }
        
        QTextStream in(&file);
        QString content = in.readAll();
        file.close();
        
        int imported = 0;
        
        // Auto-detect format
        if (content.contains("otpauth://totp/", Qt::CaseInsensitive)) {
            // Ente Auth plain text format: otpauth:// URIs, one per line
            QStringList lines = content.split('\n', Qt::SkipEmptyParts);
            for (const QString &line : lines) {
                QString trimmed = line.trimmed();
                if (trimmed.isEmpty() || trimmed.startsWith('#')) continue;
                // Handle comma-separated entries too
                QStringList uris;
                if (trimmed.contains(',')) {
                    uris = trimmed.split(',');
                } else {
                    uris << trimmed;
                }
                for (const QString &uri : uris) {
                    if (uri.startsWith("otpauth://totp/", Qt::CaseInsensitive)) {
                        TOTPEntry parsed = parseOtpAuthURI(uri.trimmed());
                        if (!parsed.secret.isEmpty()) {
                            QStringList entry;
                            entry << parsed.issuer << parsed.label << parsed.secret
                                  << QString::number(parsed.period) << QString::number(parsed.digits)
                                  << ""; // v1.2.1: category (empty for imported)
                            totpEntries.append(entry);
                            imported++;
                        }
                    }
                }
            }
        } else if (content.contains("\"db\"", Qt::CaseInsensitive) && content.contains("\"entries\"", Qt::CaseInsensitive)) {
            // Aegis JSON format: db.entries[].info.secret, .name, .issuer, .info.period, .info.digits
            QRegularExpression entryRegex(
                "\\{[^}]*\"type\"\\s*:\\s*\"totp\"[^}]*"
                "\"name\"\\s*:\\s*\"([^\"]*)\"[^}]*"
                "\"issuer\"\\s*:\\s*\"([^\"]*)\"[^}]*"
                "\"info\"\\s*:\\s*\\{[^}]*"
                "\"secret\"\\s*:\\s*\"([^\"]*)\"[^}]*"
                "\"algo\"\\s*:\\s*\"([^\"]*)\"[^}]*"
                "\"digits\"\\s*:\\s*(\\d+)[^}]*"
                "\"period\"\\s*:\\s*(\\d+)"
            );
            QRegularExpressionMatchIterator it = entryRegex.globalMatch(content);
            while (it.hasNext()) {
                QRegularExpressionMatch match = it.next();
                QStringList entry;
                entry << match.captured(2)  // issuer
                      << match.captured(1)  // name (label)
                      << match.captured(3)  // secret
                      << match.captured(5)  // period
                      << match.captured(4)  // digits
                      << ""; // v1.2.1: category (empty for imported)
                totpEntries.append(entry);
                imported++;
            }
        } else {
            // Try PassManager JSON format (array of objects with issuer/label/secret/period/digits/category)
            // v1.2.1: Also try to capture optional category field
            QRegularExpression entryRegex(
                "\\{[^}]*\"issuer\"\\s*:\\s*\"([^\"]*)\"[^}]*"
                "\"label\"\\s*:\\s*\"([^\"]*)\"[^}]*"
                "\"secret\"\\s*:\\s*\"([^\"]*)\"[^}]*"
                "\"period\"\\s*:\\s*(\\d+)[^}]*"
                "\"digits\"\\s*:\\s*(\\d+)"
                "(?:[^}]*\"category\"\\s*:\\s*\"([^\"]*)\")?"
            );
            QRegularExpressionMatchIterator it = entryRegex.globalMatch(content);
            while (it.hasNext()) {
                QRegularExpressionMatch match = it.next();
                QStringList entry;
                entry << match.captured(1)  // issuer
                      << match.captured(2)  // label
                      << match.captured(3)  // secret
                      << match.captured(4)  // period
                      << match.captured(5)  // digits
                      << match.captured(6); // v1.2.1: category (may be empty)
                totpEntries.append(entry);
                imported++;
                
                // v1.2.1: If imported category is new, add it to categories list
                QString importedCat = match.captured(6);
                if (!importedCat.isEmpty() && !totpCategories.contains(importedCat)) {
                    totpCategories.append(importedCat);
                }
            }
        }
        
        if (imported > 0) {
            saveTOTPEntries();
            saveTOTPCategories(); // v1.2.1: Save any new categories from import
            refreshTOTPCategoryFilter(); // v1.2.1: Update category dropdown
            refreshTOTPCodes();
            QMessageBox::information(this, "Import Complete",
                QString("%1 2FA entries imported.").arg(imported));
        } else {
            QMessageBox::critical(this, "Import Failed", 
                "No valid 2FA entries found in the file.\n"
                "Supported formats: PassManager JSON, Aegis JSON, Ente Auth plain text.\n\n"
                "Ensure the file was exported from a supported 2FA app.");
        }
    }
    
private:
    void applyDarkTheme() {
        // v1.2: Autobahn Defender theme for consistent branding across applications
        // Color palette matches Autobahn Defender: dark background, blue accents
        this->setStyleSheet(
            "QWidget { background-color: #121212; color: #E0E0E0; font-family: 'Segoe UI', 'DejaVu Sans', sans-serif; }"
            "h2 { color: #E0E0E0; }"
            "h3 { color: #A0A0A0; }"
            "QLabel { color: #E0E0E0; background: transparent; }"
            "QTableWidget {"
            "    background-color: #1E1E1E;"
            "    border: 1px solid #2C2C2C;"
            "    border-radius: 10px;"
            "    gridline-color: #333;"
            "    color: #E0E0E0;"
            "    selection-background-color: #2962FF;"
            "    selection-color: white;"
            "}"
            "QTableWidget::item { padding: 8px; }"
            "QHeaderView::section {"
            "    background-color: #262626;"
            "    color: #E0E0E0;"
            "    border: none;"
            "    border-bottom: 1px solid #2C2C2C;"
            "    padding: 8px;"
            "    font-weight: bold;"
            "}"
            "QPushButton {"
            "    background-color: #0D47A1;"
            "    color: white;"
            "    border: 1px solid #093680;"
            "    border-radius: 8px;"
            "    padding: 8px 18px;"
            "    font-size: 13px;"
            "    font-weight: bold;"
            "    min-width: 90px;"
            "    min-height: 36px;"
            "}"
            "QPushButton:hover { background-color: #0A3D8F; border-color: #072d6b; }"
            "QPushButton:pressed { background-color: #0A3D8F; border-color: #062659; }"
            "QPushButton:disabled { background-color: #455A64; color: #888; border-color: #37474F; }"
            "QLineEdit, QSpinBox {"
            "    background-color: #1E1E1E;"
            "    border: 1px solid #2C2C2C;"
            "    border-radius: 6px;"
            "    padding: 6px 12px;"
            "    color: #E0E0E0;"
            "    font-size: 14px;"
            "}"
            "QLineEdit:focus { border-color: #2962FF; }"
            "QSpinBox::up-button, QSpinBox::down-button {"
            "    background-color: #2C2C2C;"
            "    border: none;"
            "    width: 20px;"
            "}"
            "QSpinBox::up-button:hover, QSpinBox::down-button:hover {"
            "    background-color: #2962FF;"
            "}"
            "QGroupBox {"
            "    background-color: #1E1E1E;"
            "    border: 1px solid #2C2C2C;"
            "    border-radius: 10px;"
            "    margin-top: 20px;"
            "    padding: 20px;"
            "    padding-top: 28px;"
            "    font-weight: bold;"
            "}"
            "QGroupBox::title {"
            "    subcontrol-origin: margin;"
            "    subcontrol-position: top left;"
            "    left: 16px;"
            "    padding: 0 8px;"
            "    color: #E0E0E0;"
            "    background-color: transparent;"
            "    font-size: 14px;"
            "}"
            "QTabWidget::pane {"
            "    border: 1px solid #2C2C2C;"
            "    background: #121212;"
            "}"
            "QTabBar::tab {"
            "    background: #1E1E1E;"
            "    color: #A0A0A0;"
            "    padding: 8px 16px;"
            "    border: 1px solid #2C2C2C;"
            "    border-bottom: none;"
            "    border-top-left-radius: 6px;"
            "    border-top-right-radius: 6px;"
            "}"
            "QTabBar::tab:selected {"
            "    background: #2962FF;"
            "    color: white;"
            "}"
            "QTabBar::tab:hover {"
            "    background: #1A1A2E;"
            "    color: white;"
            "}"
            "QCheckBox { color: #E0E0E0; spacing: 8px; background: transparent; }"
            "QCheckBox::indicator {"
            "    width: 20px;"
            "    height: 20px;"
            "    border-radius: 4px;"
            "    border: 2px solid #2C2C2C;"
            "    background-color: #1E1E1E;"
            "}"
            "QCheckBox::indicator:checked {"
            "    background-color: #2962FF;"
            "    border-color: #2962FF;"
            "}"
            "QRadioButton { color: #E0E0E0; spacing: 5px; padding: 4px; background: transparent; }"
            "QRadioButton::indicator {"
            "    width: 18px;"
            "    height: 18px;"
            "    border-radius: 9px;"
            "    border: 2px solid #2C2C2C;"
            "    background-color: #1E1E1E;"
            "}"
            "QRadioButton::indicator:checked {"
            "    background-color: #2962FF;"
            "    border-color: #2962FF;"
            "}"
            "QListWidget {"
            "    background-color: #1E1E1E;"
            "    border: 1px solid #2C2C2C;"
            "    border-radius: 6px;"
            "    color: #E0E0E0;"
            "}"
            "QListWidget::item { padding: 5px; }"
            "QListWidget::item:selected { background-color: #2962FF; color: white; }"
            "QTextEdit {"
            "    background-color: #1E1E1E;"
            "    border: 1px solid #2C2C2C;"
            "    border-radius: 6px;"
            "    color: #E0E0E0;"
            "    padding: 8px;"
            "    font-family: monospace;"
            "}"
            "QProgressBar {"
            "    background-color: #1E1E1E;"
            "    border: 1px solid #2C2C2C;"
            "    border-radius: 4px;"
            "    text-align: center;"
            "    color: white;"
            "    height: 24px;"
            "}"
            "QProgressBar::chunk {"
            "    background-color: #2962FF;"
            "    border-radius: 3px;"
            "}"
            "QScrollArea { border: none; background: transparent; }"
            "QScrollBar:vertical { background: #121212; width: 10px; }"
            "QScrollBar::handle:vertical {"
            "    background: #2C2C2C;"
            "    border-radius: 5px;"
            "    min-height: 20px;"
            "}"
            "QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }"
            "QScrollBar:horizontal { background: #121212; height: 10px; }"
            "QScrollBar::handle:horizontal {"
            "    background: #2C2C2C;"
            "    border-radius: 5px;"
            "    min-width: 20px;"
            "}"
            "QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0; }"
            "QMessageBox { min-width: 520px; }"
            "QMessageBox QLabel { min-width: 480px; min-height: 60px; }"
            "QPushButton#searchNextBtn, QPushButton#searchPrevBtn { min-width: 50px; padding: 5px; }"
        );
        searchNextBtn->setObjectName("searchNextBtn");
        searchPrevBtn->setObjectName("searchPrevBtn");
    }
    
    // v1.2.1: Check for updates from Codeberg releases API
    void checkForUpdates() {
        // Show checking status
        QLabel *statusLbl = findChild<QLabel*>("updateStatusLabel");
        if (statusLbl) {
            statusLbl->setText("Checking for updates...");
            statusLbl->setStyleSheet("QLabel { color: #FFAA00; font-size: 10pt; background: transparent; }");
        }
        
        QNetworkRequest request{QUrl(CODEBERG_API_URL)};
        request.setHeader(QNetworkRequest::UserAgentHeader, "PassManager/1.2.1");
        request.setRawHeader("Accept", "application/json");
        networkManager->get(request);
    }
    
    // v1.2.1: Handle update check reply from Codeberg
    void onUpdateCheckReply() {
        // This is connected to networkManager::finished, but we use the sender pattern below
    }
    
    // v1.2.1: Handle the network reply
    void handleUpdateReply(QNetworkReply *reply) {
        // Only handle release API check replies here, not download replies
        // Download replies are handled by their own lambda connections
        QUrl requestUrl = reply->request().url();
        if (!requestUrl.toString().contains("/releases/latest")) {
            // This is a download reply - handled by lambda, just return
            return;
        }
        
        QLabel *statusLbl = findChild<QLabel*>("updateStatusLabel");
        
        reply->deleteLater();
        
        if (reply->error() != QNetworkReply::NoError) {
            QString errMsg = reply->errorString();
            if (statusLbl) {
                statusLbl->setText("Check failed: " + errMsg);
                statusLbl->setStyleSheet("QLabel { color: #CF6679; font-size: 10pt; background: transparent; }");
            }
            QMessageBox::warning(this, "Update Check Failed",
                "Could not check for updates.\n\nError: " + errMsg +
                "\n\nYou can check manually at:\n" + CODEBERG_RELEASES_URL);
            return;
        }
        
        QByteArray data = reply->readAll();
        QJsonDocument doc = QJsonDocument::fromJson(data);
        QJsonObject release = doc.object();
        
        if (release.isEmpty() || !release.contains("tag_name")) {
            if (statusLbl) {
                statusLbl->setText("No releases found.");
                statusLbl->setStyleSheet("QLabel { color: #A0A0A0; font-size: 10pt; background: transparent; }");
            }
            return;
        }
        
        QString tagName = release.value("tag_name").toString();
        QString tagNameStripped = tagName.startsWith("v") ? tagName.mid(1) : tagName;
        QString releaseName = release.value("name").toString();
        QString releaseUrl = release.value("html_url").toString();
        QString body = release.value("body").toString();
        QJsonArray assets = release.value("assets").toArray();
        
        // Compare versions
        if (!isVersionNewer(tagNameStripped, APP_VERSION)) {
            if (statusLbl) {
                statusLbl->setText("You are running the latest version (" + APP_VERSION + ").");
                statusLbl->setStyleSheet("QLabel { color: #4CAF50; font-size: 10pt; background: transparent; }");
            }
            QMessageBox::information(this, "No Updates Available",
                QString("You are running PassManager v%1.\n\nThis is the latest version.").arg(APP_VERSION));
            return;
        }
        
        // New version available!
        if (statusLbl) {
            statusLbl->setText("Update available: v" + tagNameStripped);
            statusLbl->setStyleSheet("QLabel { color: #2962FF; font-size: 10pt; background: transparent; font-weight: bold; }");
        }
        
        // Find download URLs for assets
        QString debUrl, appimageUrl, exeUrl;
        for (const QJsonValue &assetVal : assets) {
            QJsonObject asset = assetVal.toObject();
            QString fname = asset.value("name").toString().toLower();
            QString url = asset.value("browser_download_url").toString();
            if (fname.endsWith(".deb")) debUrl = url;
            else if (fname.endsWith(".appimage")) appimageUrl = url;
            else if (fname.endsWith(".exe")) exeUrl = url;
        }
        
        // Build the update dialog
        QString infoText = QString(
            "<h3>PassManager v%1 is available!</h3>"
            "<p><b>Your version:</b> v%2<br>"
            "<b>Latest version:</b> v%1</p>"
            "<p><b>Release name:</b> %3</p>"
            "<p><b>What's new:</b></p>"
            "<p style='white-space: pre-wrap; max-height: 200px; overflow: hidden;'>%4</p>"
            "<p><a href='%5'>View release on Codeberg</a></p>"
        ).arg(tagNameStripped, APP_VERSION, releaseName, 
              body.left(800).toHtmlEscaped(), releaseUrl);
        
        QMessageBox msg(this);
        msg.setWindowTitle("Update Available");
        msg.setIcon(QMessageBox::Information);
        msg.setText(infoText);
        
        // Add download buttons based on available assets
        QPushButton *downloadDebBtn = nullptr;
        QPushButton *downloadAppImageBtn = nullptr;
        QPushButton *downloadExeBtn = nullptr;
        QPushButton *openBrowserBtn = nullptr;
        
        if (!debUrl.isEmpty()) {
            downloadDebBtn = msg.addButton("Download .deb", QMessageBox::AcceptRole);
        }
        if (!appimageUrl.isEmpty()) {
            downloadAppImageBtn = msg.addButton("Download .AppImage", QMessageBox::AcceptRole);
        }
        if (!exeUrl.isEmpty()) {
            downloadExeBtn = msg.addButton("Download .exe (Windows)", QMessageBox::AcceptRole);
        }
        openBrowserBtn = msg.addButton("Open in Browser", QMessageBox::ActionRole);
        msg.addButton("Close", QMessageBox::RejectRole);
        
        msg.exec();
        
        QAbstractButton *clicked = msg.clickedButton();
        if (clicked == openBrowserBtn) {
            QDesktopServices::openUrl(QUrl(releaseUrl));
        } else if (clicked == downloadDebBtn) {
            downloadUpdateAsset(debUrl, "passmanager_" + tagNameStripped + ".deb");
        } else if (clicked == downloadAppImageBtn) {
            downloadUpdateAsset(appimageUrl, "PassManager-v" + tagNameStripped + "-x86_64.AppImage");
        } else if (clicked == downloadExeBtn) {
            downloadUpdateAsset(exeUrl, "PassManager-Setup-v" + tagNameStripped + ".exe");
        }
    }
    
    // v1.2.1: Download an update asset to the user's home Downloads directory
    void downloadUpdateAsset(const QString &url, const QString &filename) {
        QString downloadDir = QStandardPaths::writableLocation(QStandardPaths::DownloadLocation);
        if (downloadDir.isEmpty()) downloadDir = QDir::homePath();
        QString destPath = downloadDir + "/" + filename;
        
        // Check if file already exists
        if (QFile::exists(destPath)) {
            QMessageBox::StandardButton reply = QMessageBox::question(this,
                "File Exists", "File already exists:\n" + destPath + "\n\nOverwrite?",
                QMessageBox::Yes | QMessageBox::No);
            if (reply != QMessageBox::Yes) return;
            QFile::remove(destPath);
        }
        
        // Show progress dialog
        QProgressDialog *progress = new QProgressDialog("Downloading " + filename + "...", "Cancel", 0, 100, this);
        progress->setWindowTitle("Downloading Update");
        progress->setWindowModality(Qt::ApplicationModal);
        progress->setMinimumDuration(0);
        progress->setValue(0);
        progress->show();
        
        // Start download
        QNetworkRequest request{QUrl(url)};
        request.setHeader(QNetworkRequest::UserAgentHeader, "PassManager/1.2.1");
        QNetworkReply *dlReply = networkManager->get(request);
        
        // Store for later use
        pendingDownloadUrl = url;
        pendingDownloadDest = destPath;
        
        // Connect progress
        connect(dlReply, &QNetworkReply::downloadProgress, this, [progress](qint64 received, qint64 total) {
            if (total > 0) {
                progress->setMaximum(100);
                progress->setValue(int(received * 100 / total));
            } else {
                progress->setMaximum(0); // Indeterminate
            }
        });
        
        connect(progress, &QProgressDialog::canceled, [dlReply]() {
            dlReply->abort();
        });
        
        connect(dlReply, &QNetworkReply::finished, this, [this, dlReply, destPath, progress, filename]() {
            progress->close();
            progress->deleteLater();
            
            dlReply->deleteLater();
            
            if (dlReply->error() != QNetworkReply::NoError) {
                if (dlReply->error() != QNetworkReply::OperationCanceledError) {
                    QMessageBox::warning(this, "Download Failed",
                        "Could not download file.\n\nError: " + dlReply->errorString());
                }
                return;
            }
            
            // Save the downloaded data
            QByteArray fileData = dlReply->readAll();
            QFile file(destPath);
            if (file.open(QIODevice::WriteOnly)) {
                file.write(fileData);
                file.close();
                
                QMessageBox::information(this, "Download Complete",
                    QString("Downloaded to:\n%1\n\nYou can install it from there.").arg(destPath));
            } else {
                QMessageBox::warning(this, "Save Failed",
                    "Could not save file to:\n" + destPath + "\n\nCheck permissions.");
            }
        });
    }
    
    // v1.2.1: Compare version strings - returns true if 'remote' is newer than 'local'
    static bool isVersionNewer(const QString &remote, const QString &local) {
        QStringList remoteParts = remote.split('.');
        QStringList localParts = local.split('.');
        int maxLen = qMax(remoteParts.size(), localParts.size());
        for (int i = 0; i < maxLen; ++i) {
            int r = (i < remoteParts.size()) ? remoteParts[i].toInt() : 0;
            int l = (i < localParts.size()) ? localParts[i].toInt() : 0;
            if (r > l) return true;
            if (r < l) return false;
        }
        return false; // Equal
    }
}; // End of PasswordApp Class

// --- 4. Function Definitions Outside the Class ---

void PasswordApp::performSearch() {
    QString searchText = searchField->text().trimmed();
    clearHighlighting();
    searchResultsRows.clear();
    currentResultIndex = -1;
    
    vaultTable->setSortingEnabled(false);

    if (searchText.isEmpty()) {
        for (int i = 0; i < vaultTable->rowCount(); ++i) {
            vaultTable->setRowHidden(i, false);
        }
        searchStatusLabel->setText("Ready");
        vaultTable->setSortingEnabled(true);
        return;
    }

    QString searchLower = searchText.toLower();

    for (int i = 0; i < vaultTable->rowCount(); ++i) {
        bool rowMatches = false;
        
        for (int j = 0; j < vaultTable->columnCount(); ++j) {
            QTableWidgetItem *item = vaultTable->item(i, j);
            if (item && item->text().toLower().contains(searchLower)) {
                rowMatches = true;
                break;
            }
        }
        
        if (rowMatches) {
            searchResultsRows.append(i);
            vaultTable->setRowHidden(i, false);
        } else {
            vaultTable->setRowHidden(i, true);
        }
    }
    
    vaultTable->setSortingEnabled(true);

    if (searchResultsRows.isEmpty()) {
        searchStatusLabel->setText("0 results found.");
    } else {
        currentResultIndex = 0;
        highlightCurrentResult(0); 
    }
}

void PasswordApp::highlightCurrentResult(int direction) {
    if (searchResultsRows.isEmpty()) return;

    clearHighlighting();

    if (direction == 1) {
        currentResultIndex = (currentResultIndex + 1) % searchResultsRows.size();
    } else if (direction == -1) {
        currentResultIndex = (currentResultIndex - 1 + searchResultsRows.size()) % searchResultsRows.size();
    } else {
        currentResultIndex = 0;
    }

    int currentRow = searchResultsRows[currentResultIndex];

    QColor highlightColor("#2962FF");

    for (int col = 0; col < vaultTable->columnCount(); ++col) {
        QTableWidgetItem *item = vaultTable->item(currentRow, col);
        if (item) {
            item->setBackground(highlightColor.lighter(150));
        }
    }

    vaultTable->scrollToItem(vaultTable->item(currentRow, 0));

    searchStatusLabel->setText(QString("%1 of %2").arg(currentResultIndex + 1).arg(searchResultsRows.size()));
}


// --- MAIN ENTRY POINT ---
int main(int argc, char *argv[]) {
    // === HIGH-DPI SCALING SUPPORT (v1.1 - Updated for better AppImage compatibility) ===
    // In Qt6, high-DPI scaling is always enabled. We just need to set the rounding policy.
    // Disable auto screen scale factor and use PassThrough policy for better AppImage compatibility.
    qputenv("QT_AUTO_SCREEN_SCALE_FACTOR", "0");
    // PassThrough policy provides better scaling on high-DPI Linux displays (avoids fractional rounding issues)
    QGuiApplication::setHighDpiScaleFactorRoundingPolicy(Qt::HighDpiScaleFactorRoundingPolicy::PassThrough);
    
    QApplication a(argc, argv);
    
    // === App-wide stylesheet for consistent UI spacing (v1.2 - Autobahn Defender theme) ===
    a.setStyleSheet("QGroupBox { font-weight: bold; } QRadioButton { padding: 4px; }"
                    "QMessageBox { background-color: #121212; color: #E0E0E0; }");
    
    // === PASSMANAGER_SCALE Environment Variable Override (v1.1) ===
    // Allows manual scaling override for displays that don't auto-detect correctly
    // Usage: PASSMANAGER_SCALE=1.5 ./PassManager
    QString scaleEnv = qEnvironmentVariable("PASSMANAGER_SCALE");
    if (!scaleEnv.isEmpty()) {
        bool ok;
        double scale = scaleEnv.toDouble(&ok);
        if (ok && scale > 0.5 && scale < 3.0) {
            QFont appFont = a.font();
            int baseSize = 9;  // Qt default
            appFont.setPointSize(static_cast<int>(baseSize * scale));
            a.setFont(appFont);
        }
    }
    
    LoginDialog login;
    if (login.isAuthenticated()) {
        PasswordApp w(login.getMasterPassword(), login.needsMigration);
        w.show();
        return a.exec();
    } else {
        return 0;
    }
}

#include "main.moc"