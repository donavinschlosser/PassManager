#include "crypto.h"

#include <QImage>

// --- GLOBAL CONSTANTS ---
const char VAULT_MAGIC[] = "PMVA";
const QString APP_VERSION = "1.2.1";
const QString DEVELOPER_NAME = "Donavin Schlosser";
const QString DEVELOPER_EMAIL = "Donavinschlosser@live.com";
const QString APP_NAME = "PassManager";
const QString APP_DESCRIPTION = "A simple, offline, and encrypted password manager featuring secure password and passphrase generation with multi-language word list support.";
const QString CODEBERG_API_URL = "https://codeberg.org/api/v1/repos/donavinschlosser/PassManager/releases/latest";
const QString CODEBERG_RELEASES_URL = "https://codeberg.org/donavinschlosser/PassManager/releases";

// Lazy-initialized path constants (avoid Qt init order crash on Windows)
const QString& VAULT_DIR() {
    static const QString v = QDir::homePath() + "/PassManager";
    return v;
}
const QString& VAULT_FILENAME() {
    static const QString v = VAULT_DIR() + "/vault.dat";
    return v;
}
const QString& CONFIG_FILENAME() {
    static const QString v = VAULT_DIR() + "/vault_config.dat";
    return v;
}
const QString& VAULT_BACKUP_DIR() {
    static const QString v = VAULT_DIR() + "/backups";
    return v;
}
const QString& DICTIONARY_PATH() {
#ifdef Q_OS_WIN
    static const QString v = QDir::currentPath() + "/words.txt";
#else
    static const QString v = "/usr/share/passmanager/words.txt";
#endif
    return v;
}
const QString& SYSTEM_WORDLIST_DIR() {
#ifdef Q_OS_WIN
    static const QString v = QDir::currentPath() + "/wordlists/";
#else
    static const QString v = "/usr/share/passmanager/wordlists/";
#endif
    return v;
}
const QString& USER_WORDLISTS_DIR() {
    static const QString v = QDir::homePath() + "/.config/PassManager/wordlists/";
    return v;
}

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
    QByteArray utf8 = str.toUtf8();
    secureClear(utf8);
    str.clear();
}

QByteArray deriveKey(const QString& password, const QByteArray& salt) {
    QByteArray derivedKey(AES_KEY_SIZE, '\0');
    QByteArray passwordUtf8 = password.toUtf8();
    PKCS5_PBKDF2_HMAC_SHA1(passwordUtf8.constData(), passwordUtf8.length(),
                           (const unsigned char*)salt.constData(), salt.size(),
                           PBKDF2_ITERATIONS, AES_KEY_SIZE, (unsigned char*)derivedKey.data());
    secureClear(passwordUtf8);
    return derivedKey;
}

QByteArray deriveKeyV10(const QString& password, const QByteArray& salt) {
    QByteArray derivedKey(AES_KEY_SIZE, '\0');
    QByteArray passwordUtf8 = password.toUtf8();
    PKCS5_PBKDF2_HMAC_SHA1(passwordUtf8.constData(), passwordUtf8.length(),
                           (const unsigned char*)salt.constData(), salt.size(),
                           PBKDF2_ITERATIONS_V10, AES_KEY_SIZE, (unsigned char*)derivedKey.data());
    secureClear(passwordUtf8);
    return derivedKey;
}

QByteArray generateHMAC(const QByteArray& data, const QByteArray& key) {
    unsigned char mac[EVP_MAX_MD_SIZE];
    size_t macLen = 0;
    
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

bool verifyHMAC(const QByteArray& data, const QByteArray& receivedMac, const QByteArray& key) {
    QByteArray computedMac = generateHMAC(data, key);
    if (computedMac.size() != receivedMac.size()) return false;
    volatile int result = 0;
    for (int i = 0; i < computedMac.size(); i++) {
        result |= (computedMac[i] ^ receivedMac[i]);
    }
    return result == 0;
}

QString generateTOTP(const QString& secret, int period, int digits) {
    QByteArray key;
    QByteArray base32Chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    int buffer = 0, bitsLeft = 0;
    bool base32Success = false;
    
    for (QChar c : secret.toUpper()) {
        if (c == ' ' || c == '=' || c == '\n' || c == '\r') continue;
        int val = base32Chars.indexOf(c.toLatin1());
        if (val < 0) {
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
        key = secret.toUtf8();
        key = key.trimmed();
        if (key.isEmpty()) return "Error: Invalid secret";
    }
    
    quint64 currentTime = QDateTime::currentDateTime().toSecsSinceEpoch();
    quint64 counter = currentTime / period;
    
    unsigned char counterBytes[8];
    for (int i = 7; i >= 0; i--) {
        counterBytes[i] = counter & 0xFF;
        counter >>= 8;
    }
    
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int macLen;
    HMAC(EVP_sha1(), key.constData(), key.size(), counterBytes, 8, mac, &macLen);
    
    int offset = mac[macLen - 1] & 0x0F;
    int binary = ((mac[offset] & 0x7F) << 24) |
                 ((mac[offset + 1] & 0xFF) << 16) |
                 ((mac[offset + 2] & 0xFF) << 8) |
                 (mac[offset + 3] & 0xFF);
    
    int otp = binary % (digits == 6 ? 1000000 : (digits == 7 ? 10000000 : 100000000));
    
    return QString("%1").arg(otp, digits, 10, QChar('0'));
}

TOTPEntry parseOtpAuthURI(const QString& uri) {
    TOTPEntry entry;
    entry.period = 30;
    entry.digits = 6;
    
    if (!uri.startsWith("otpauth://totp/", Qt::CaseInsensitive)) return entry;
    
    QString rest = uri.mid(16);
    
    int qmarkPos = rest.indexOf('?');
    QString labelPart = (qmarkPos >= 0) ? rest.left(qmarkPos) : rest;
    QString paramsPart = (qmarkPos >= 0) ? rest.mid(qmarkPos + 1) : "";
    
    QString labelDecoded = QUrl::fromPercentEncoding(labelPart.toUtf8());
    int colonPos = labelDecoded.indexOf(':');
    if (colonPos >= 0) {
        entry.issuer = labelDecoded.left(colonPos).trimmed();
        entry.label = labelDecoded.mid(colonPos + 1).trimmed();
    } else {
        entry.label = labelDecoded.trimmed();
    }
    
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

#ifdef Q_OS_WIN
QString scanQRCodeFromFile(const QString& filePath) {
    Q_UNUSED(filePath)
    return "";
}
#else
QString scanQRCodeFromFile(const QString& filePath) {
    QImage image(filePath);
    if (image.isNull()) return "";
    
    QImage grayImage = image.convertToFormat(QImage::Format_Grayscale8);
    if (grayImage.isNull()) return "";
    
    int width = grayImage.width();
    int height = grayImage.height();
    int bytesPerLine = grayImage.bytesPerLine();
    
    unsigned char *rawData = nullptr;
    bool allocated = false;
    
    if (bytesPerLine == width) {
        rawData = (unsigned char*)grayImage.bits();
    } else {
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
