#ifndef CRYPTO_H
#define CRYPTO_H

#include <QByteArray>
#include <QString>
#include <QDir>
#include <QDateTime>
#include <QUrl>
#include <QImage>

// --- OPENSSL HEADERS ---
#include <openssl/evp.h>
#include <openssl/aes.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <openssl/pkcs12.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>

// --- GLOBAL CONSTANTS ---
// v1.1: Vault format versioning for backward compatibility
extern const char VAULT_MAGIC[5];
const int VAULT_VERSION_10 = 0x0100;
const int VAULT_VERSION_11 = 0x0101;

const int AES_KEY_SIZE = 32;
const int AES_IV_SIZE = 16;
const int AES_SALT_SIZE = 16;
const int AES_SALT_SIZE_V10 = 8;
const int AES_MAC_SIZE = 32;
const int PBKDF2_ITERATIONS = 600000;
const int PBKDF2_ITERATIONS_V10 = 2000;

// v1.1: Vault storage in user's home directory for easy access
// These are functions (not static QStrings) to avoid Qt initialization order issues on Windows
const QString& VAULT_DIR();
const QString& VAULT_FILENAME();
const QString& CONFIG_FILENAME();
const QString& VAULT_BACKUP_DIR();

// --- VERSION 1.2.1 ---
extern const QString APP_VERSION;
extern const QString DEVELOPER_NAME;
extern const QString DEVELOPER_EMAIL;

// --- BRANDING ---
extern const QString APP_NAME;
extern const QString APP_DESCRIPTION;

// v1.2.1: Codeberg API for update checking
extern const QString CODEBERG_API_URL;
extern const QString CODEBERG_RELEASES_URL;

// --- DATA PATHS (v1.2.1: Cross-platform) ---
const QString& DICTIONARY_PATH();
const QString& SYSTEM_WORDLIST_DIR();
const QString& USER_WORDLISTS_DIR();

#ifdef AES_BLOCK_SIZE
#undef AES_BLOCK_SIZE
#endif
const int AES_BLOCK_SIZE = 16;

// --- 1. OPENSSL CRYPTO FUNCTIONS ---
QByteArray encrypt(const QByteArray& plainText, const QByteArray& key, const QByteArray& iv);
QByteArray decrypt(const QByteArray& cipherText, const QByteArray& key, const QByteArray& iv);
void secureClear(QByteArray& data);
void secureClear(QString& str);
QByteArray deriveKey(const QString& password, const QByteArray& salt);
QByteArray deriveKeyV10(const QString& password, const QByteArray& salt);
QByteArray generateHMAC(const QByteArray& data, const QByteArray& key);
bool verifyHMAC(const QByteArray& data, const QByteArray& receivedMac, const QByteArray& key);
QString generateTOTP(const QString& secret, int period, int digits);

// v1.2: Parse otpauth:// URI from QR code
struct TOTPEntry {
    QString issuer;
    QString label;
    QString secret;
    int period;
    int digits;
};

TOTPEntry parseOtpAuthURI(const QString& uri);

// v1.2: Scan a QR code from an image file
#ifdef Q_OS_WIN
QString scanQRCodeFromFile(const QString& filePath);
#else
#include <zbar.h>
#include <qrencode.h>
QString scanQRCodeFromFile(const QString& filePath);
#endif

#endif // CRYPTO_H
