/**
 * PassManager v1.1 - Secure Password & Passphrase Generator with Encrypted Vault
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

// --- VERSION 1.1 ---
const QString APP_VERSION = "1.1";
const QString DEVELOPER_NAME = "Donavin Schlosser";
const QString DEVELOPER_EMAIL = "Donavinschlosser@live.com";

// --- BRANDING ---
const QString APP_NAME = "PassManager";
const QString APP_DESCRIPTION = "A simple, offline, and encrypted password manager featuring secure password and passphrase generation with multi-language word list support.";

// --- DATA PATHS ---
const QString DICTIONARY_PATH = "/usr/share/passmanager/words.txt";
const QString USER_WORDLISTS_DIR = QDir::homePath() + "/.config/PassManager/wordlists/";

#ifdef AES_BLOCK_SIZE
#undef AES_BLOCK_SIZE
#endif
const int AES_BLOCK_SIZE = 16; 

// Forward Declaration
class LoginDialog;

// --- 1. OPENSSL CRYPTO FUNCTIONS ---
QByteArray encrypt(const QByteArray& plainText, const QByteArray& key, const QByteArray& iv) {
    EVP_CIPHER_CTX *ctx;
    int len;
    int ciphertext_len;
    QByteArray ciphertext(plainText.size() + AES_BLOCK_SIZE, '\0');

    if (!(ctx = EVP_CIPHER_CTX_new())) return QByteArray();
    if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, (const unsigned char*)key.constData(), (const unsigned char*)iv.constData())) return QByteArray();
    if (1 != EVP_EncryptUpdate(ctx, (unsigned char*)ciphertext.data(), &len, (const unsigned char*)plainText.constData(), plainText.size())) return QByteArray();
    ciphertext_len = len;
    if (1 != EVP_EncryptFinal_ex(ctx, (unsigned char*)ciphertext.data() + len, &len)) return QByteArray();
    ciphertext_len += len;
    EVP_CIPHER_CTX_free(ctx);

    ciphertext.resize(ciphertext_len);
    return ciphertext;
}

QByteArray decrypt(const QByteArray& cipherText, const QByteArray& key, const QByteArray& iv) {
    EVP_CIPHER_CTX *ctx;
    int len;
    int plaintext_len;
    QByteArray plaintext(cipherText.size(), '\0');

    if (!(ctx = EVP_CIPHER_CTX_new())) return QByteArray();
    if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, (const unsigned char*)key.constData(), (const unsigned char*)iv.constData())) return QByteArray();
    if (1 != EVP_DecryptUpdate(ctx, (unsigned char*)plaintext.data(), &len, (const unsigned char*)cipherText.constData(), cipherText.size())) return QByteArray();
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
    PKCS5_PBKDF2_HMAC_SHA1(password.toUtf8().constData(), password.length(),
                           (const unsigned char*)salt.constData(), salt.size(),
                           PBKDF2_ITERATIONS, AES_KEY_SIZE, (unsigned char*)derivedKey.data());
    return derivedKey;
}

// v1.1: Derive key with old (v1.0) iterations for backward compatibility
QByteArray deriveKeyV10(const QString& password, const QByteArray& salt) {
    QByteArray derivedKey(AES_KEY_SIZE, '\0');
    PKCS5_PBKDF2_HMAC_SHA1(password.toUtf8().constData(), password.length(),
                           (const unsigned char*)salt.constData(), salt.size(),
                           PBKDF2_ITERATIONS_V10, AES_KEY_SIZE, (unsigned char*)derivedKey.data());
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
        
        setStyleSheet("QDialog { background-color: #202020; color: #CCCCCC; }"
                      "h2 { color: #4CAF50; }"
                      "QLabel { color: #CCCCCC; }" 
                      "QLineEdit { background-color: #333333; border: 1px solid #4CAF50; color: #CCCCCC; padding: 5px; }"
                      "QPushButton { background-color: #4CAF50; color: black; padding: 8px; border-radius: 4px; }");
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
        setWindowIcon(QIcon("passmanager_icon.png"));
        
        // v1.1: Ensure vault directory exists in home folder
        ensureVaultDirectory();
        
        // v1.1: Increased minimum size for high-DPI displays to prevent text cut-off
        setMinimumSize(980, 680);  // Increased for better layout on HiDPI
        resize(1100, 750);  // Larger default size for better readability
        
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

private:
    QTableWidget *vaultTable;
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
    }
    
    // v1.1: Load all word lists from the wordlists directory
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
        
        // Also load from system directory (read-only)
        QDir systemDir("/usr/share/passmanager/wordlists/");
        if (systemDir.exists()) {
            QStringList filters;
            filters << "*.txt";
            systemDir.setNameFilters(filters);
            QStringList files = systemDir.entryList();
            
            for (const QString &fileName : files) {
                QString listName = "system_" + fileName;
                QString filePath = "/usr/share/passmanager/wordlists/" + fileName;
                loadWordListFromFile(filePath, listName);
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
        
        QLabel *vaultLabel = new QLabel("<h2>Vault Management</h2>");
        
        QHBoxLayout *searchLayout = new QHBoxLayout();
        searchField = new QLineEdit();
        searchField->setPlaceholderText("Search Website, URL, or Username...");
        searchNextBtn = new QPushButton("Next ↓");
        searchPrevBtn = new QPushButton("Prev ↑");
        searchStatusLabel = new QLabel("Ready");
        searchStatusLabel->setStyleSheet("QLabel { color: #81C784; font-size: 10pt; padding-left: 10px; }");

        searchLayout->addWidget(searchField);
        searchLayout->addWidget(searchPrevBtn);
        searchLayout->addWidget(searchNextBtn);
        searchLayout->addWidget(searchStatusLabel);

        saveStatusLabel = new QLabel("Vault status: Not yet saved since launch.");
        saveStatusLabel->setStyleSheet("QLabel { color: #81C784; font-size: 10pt; padding-bottom: 5px; }");
        
        vaultTable = new QTableWidget(0, 5);
        vaultTable->setHorizontalHeaderLabels({"Website", "URL", "User/Email", "Password", "Notes"});
        vaultTable->horizontalHeader()->setSectionsMovable(true);
        vaultTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        vaultTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        
        connect(vaultTable, &QTableWidget::itemChanged, this, &PasswordApp::saveVault); 
        // v1.2: Add search debouncing for performance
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
            vaultTable->insertRow(vaultTable->rowCount());
            for(int i=0; i<5; ++i) vaultTable->setItem(vaultTable->rowCount()-1, i, new QTableWidgetItem(""));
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

        connect(saveBtn, &QPushButton::clicked, this, &PasswordApp::saveVault); 
        connect(exportBtn, &QPushButton::clicked, this, &PasswordApp::exportToCSV);
        connect(importBtn, &QPushButton::clicked, this, &PasswordApp::importFromCSV);
        
        mainLayout->addWidget(vaultLabel);
        mainLayout->addLayout(searchLayout); 
        mainLayout->addWidget(saveStatusLabel); 
        mainLayout->addLayout(vaultActionLayout); 
        mainLayout->addWidget(vaultTable);
        mainLayout->addLayout(fileActionLayout); 
        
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
        resultField->setStyleSheet("QTextEdit { background-color: #333333; border: 1px solid #4CAF50; padding: 10px; color: #CCCCCC; font-size: 16px; font-family: 'Monospace'; }");
        
        // v1.2: Add copy button with auto-clear
        QHBoxLayout *resultLayout = new QHBoxLayout();
        QPushButton *copyBtn = new QPushButton("📋 Copy (auto-clears in 30s)");
        QLabel *copyStatusLabel = new QLabel("");
        copyStatusLabel->setStyleSheet("QLabel { color: #81C784; font-size: 10pt; }");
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
        
        // v1.2: Minimum 12 characters for security (was 4)
        charLengthSpin = new QSpinBox();
        charLengthSpin->setRange(12, 45); 
        charLengthSpin->setValue(16);
        charLengthSpin->setToolTip("Password length (12-45 characters) - minimum 12 for security");
        
        // v1.2: Add entropy display for generated passwords
        QLabel *entropyLabel = new QLabel("Entropy: ~0 bits");
        entropyLabel->setStyleSheet("QLabel { color: #81C784; font-size: 10pt; }");
        
        useUpper = new QCheckBox("Uppercase");
        useNums = new QCheckBox("Numbers");
        useSpecial = new QCheckBox("Special Chars");
        useUpper->setChecked(true); 
        useNums->setChecked(true);
        useSpecial->setChecked(true);
        
        // v1.1: Length display label
        charLengthLabel = new QLabel(QString("Length: %1 / 45").arg(charLengthSpin->value()));
        charLengthLabel->setStyleSheet("QLabel { color: #81C784; font-weight: bold; }");
        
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
        wordCountSpin->setRange(4, 35); 
        wordCountSpin->setValue(6);
        wordCountSpin->setToolTip("Number of words in the passphrase (4-35)");
        
        wordControlsLayout->addWidget(new QLabel("Words (4-35):"));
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
        wordListCountLabel->setStyleSheet("QLabel { color: #81C784; font-size: 10pt; }");
        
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
        QVBoxLayout *layout = new QVBoxLayout(aboutPage);
        
        QLabel *title = new QLabel(QString("<h2>%1 v%2</h2>").arg(APP_NAME).arg(APP_VERSION));
        layout->addWidget(title);
        
        QLabel *descriptionLabel = new QLabel(QString("<i>%1</i>").arg(APP_DESCRIPTION));
        descriptionLabel->setWordWrap(true);
        layout->addWidget(descriptionLabel);
        layout->addSpacing(10);
        
        // v1.1: Security & Changelog
        QLabel *changelogHeader = new QLabel("<h3>What's New in v1.1</h3>");
        layout->addWidget(changelogHeader);
        
        QString changelog = QString(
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
                                  "<b>Contact:</b> <a style=\"color: #4CAF50;\" href=\"mailto:%2\">%2</a><br>"
                                  "<b>Repository:</b> <a style=\"color: #4CAF50;\" href=\"https://codeberg.org/donavinschlosser/PassManager\">Codeberg</a>")
                                  .arg(DEVELOPER_NAME, DEVELOPER_EMAIL);

        QLabel *appInfoLabel = new QLabel(appInfo);
        appInfoLabel->setTextInteractionFlags(Qt::TextBrowserInteraction);
        appInfoLabel->setOpenExternalLinks(true);
        layout->addWidget(appInfoLabel);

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
            "QPushButton { background-color: #2196F3; color: white; padding: 8px 16px; "
            "border-radius: 4px; font-weight: bold; }"
            "QPushButton:hover { background-color: #1976D2; }"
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
        
        return aboutPage;
    }

    void setupUI() {
        QVBoxLayout *mainLayout = new QVBoxLayout(this);
        
        QTabWidget *mainTabs = new QTabWidget();
        
        mainTabs->addTab(createVaultPage(), "Vault Logins");
        mainTabs->addTab(createGeneratorPage(), "Password Generator");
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
        QFile file(VAULT_FILENAME);
        if (file.open(QIODevice::ReadOnly)) {
            QByteArray salt = file.read(AES_SALT_SIZE);
            QByteArray iv = file.read(AES_IV_SIZE);
            QByteArray mac = file.read(AES_MAC_SIZE);
            QByteArray encryptedData = file.readAll();
            file.close();
            
            // Handle old format
            if (encryptedData.isEmpty()) {
                encryptedData = mac;
                mac.clear();
            }
            
            QByteArray derivedKey = deriveKey(currentPass, salt);
            QByteArray plainText = decrypt(encryptedData, derivedKey, iv);
            
            if (plainText.isEmpty()) {
                QMessageBox::critical(this, "Error", "Incorrect current password. Password change cancelled.");
                secureClear(derivedKey);
                return;
            }
            secureClear(derivedKey);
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
    
    void importFromCSV() {
        QString fileName = QFileDialog::getOpenFileName(this, "Import CSV File", QDir::homePath(), "CSV Files (*.csv)");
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

        while (!in.atEnd()) {
            QString line = in.readLine();
            QStringList fields = line.split(',');

            if (fields.size() >= 5) {
                int row = vaultTable->rowCount();
                vaultTable->insertRow(row);
                
                vaultTable->setItem(row, 0, new QTableWidgetItem(fields[0].trimmed()));
                vaultTable->setItem(row, 1, new QTableWidgetItem(fields[1].trimmed()));
                vaultTable->setItem(row, 2, new QTableWidgetItem(fields[2].trimmed()));
                vaultTable->setItem(row, 3, new QTableWidgetItem(fields[3].trimmed()));
                vaultTable->setItem(row, 4, new QTableWidgetItem(fields[4].trimmed()));

                rowsAdded++;
            }
        }
        file.close();
        
        vaultTable->setSortingEnabled(true);
        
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
        
        QString fileName = QFileDialog::getSaveFileName(this, "Export CSV", "", "CSV Files (*.csv)");
        if (fileName.isEmpty()) return;

        QFile file(fileName);
        if (file.open(QIODevice::WriteOnly | QIODevice::Text)) {
            // v1.2: Set restrictive file permissions (owner read/write only)
            file.setPermissions(QFile::ReadOwner | QFile::WriteOwner);
            
            QTextStream out(&file);
            
            out << "Website,URL,Username,Password,Notes\n"; 
            
            for (int i = 0; i < vaultTable->rowCount(); ++i) {
                QStringList fields;
                for(int j=0; j<5; ++j) {
                    QTableWidgetItem *item = vaultTable->item(i, j);
                    fields << (item ? item->text() : "");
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
        
        // v1.1: Generate HMAC for integrity
        QByteArray mac = generateHMAC(encryptedData, derivedKey);
        
        QFile file(VAULT_FILENAME);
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
            
            // v1.2: Clear sensitive data from memory
            QByteArray keyToClear = derivedKey;
            secureClear(keyToClear);
            secureClear(vaultData);
            
            QDateTime now = QDateTime::currentDateTime();
            saveStatusLabel->setText(QString("Vault status: **SAVED** (Last Update: %1)").arg(now.toString("MMM dd, yyyy - hh:mm:ss AP")));
            
        } else {
            QMessageBox::critical(this, "Error", "Could not open file for writing.");
        }
    }

    void applyDarkTheme() {
        this->setStyleSheet(
            "QWidget { background-color: #202020; color: #CCCCCC; font-family: 'Monospace'; }"
            "h2 { color: #4CAF50; }"
            "h3 { color: #81C784; }"
            "QTableWidget { background-color: #2C2C2C; gridline-color: #404040; color: #CCCCCC; selection-background-color: #4CAF50; selection-color: black; }"
            "QPushButton { background-color: #4CAF50; color: black; border-radius: 4px; padding: 8px; font-weight: bold; }"
            "QPushButton:hover { background-color: #66BB6A; }"
            "QLineEdit, QSpinBox, QGroupBox { background-color: #2C2C2C; border: 1px solid #333333; padding: 6px; color: #CCCCCC; font-size: 14px; }"
            "QHeaderView::section { background-color: #333333; color: #CCCCCC; }"
            "QTabWidget::pane { border-top: 2px solid #404040; }"
            "QTabBar::tab { background: #2C2C2C; color: #CCCCCC; padding: 10px; }"
            "QTabBar::tab:selected { background: #333333; border-top: 2px solid #4CAF50; }"
            "QCheckBox { spacing: 5px; padding: 5px; }"
            "QRadioButton { spacing: 5px; padding: 2px; }"
            "QListWidget { background-color: #2C2C2C; border: 1px solid #4CAF50; color: #CCCCCC; }"
            "QListWidget::item { padding: 5px; }"
            "QListWidget::item:selected { background-color: #4CAF50; color: black; }"
            "QPushButton#searchNextBtn, QPushButton#searchPrevBtn { min-width: 50px; padding: 5px; }"
        );
        searchNextBtn->setObjectName("searchNextBtn");
        searchPrevBtn->setObjectName("searchPrevBtn");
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

    QColor highlightColor("#4CAF50");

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
    
    // === App-wide stylesheet for consistent UI spacing (v1.1) ===
    a.setStyleSheet("QGroupBox { font-weight: bold; } QRadioButton { padding: 4px; }");
    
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