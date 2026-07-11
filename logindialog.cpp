#include "logindialog.h"
#include <QVBoxLayout>
#include <QFile>
#include <QDataStream>
#include <QTimer>

LoginDialog::LoginDialog(QWidget *parent) : QDialog(parent), failedAttempts(0), isLocked(false) {
    setWindowTitle(APP_NAME + " - Master Password");
    bool isFirstRun = !QFile::exists(VAULT_FILENAME());
    setupUI(isFirstRun);
    setModal(true);
    exec();
}

void LoginDialog::updateStrengthMeter(const QString& password) {
    if (!strengthBar || !strengthLabel) return;
    int entropy = calculateEntropy(password);
    int percent = qMin(100, entropy);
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

void LoginDialog::checkPasswordWithRateLimit() {
    if (isLocked) {
        QMessageBox::warning(this, "Locked", "Please wait before trying again.");
        return;
    }
    if (failedAttempts >= 3) {
        qint64 msSinceLast = lastFailedAttempt.msecsTo(QDateTime::currentDateTime());
        int requiredDelay = 0;
        if (failedAttempts >= 10) requiredDelay = 300000;
        else if (failedAttempts >= 5) requiredDelay = 60000;
        else requiredDelay = 5000;
        if (msSinceLast < requiredDelay) {
            isLocked = true;
            int waitSec = (requiredDelay - msSinceLast) / 1000;
            QMessageBox::warning(this, "Rate Limited",
                QString("Too many failed attempts. Please wait %1 seconds.").arg(waitSec));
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
        if (masterPass.length() < 12) {
            QMessageBox::critical(this, "Error", "Master Password must be at least 12 characters long.");
            return;
        }
        if (masterPass != confirmPassEdit->text()) {
            QMessageBox::critical(this, "Error", "Passwords do not match.");
            return;
        }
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
        QFile file(VAULT_FILENAME());
        if (!file.open(QIODevice::ReadOnly)) {
            QMessageBox::critical(this, "Error", "Vault file exists but is unreadable.");
            return;
        }
        QByteArray fullData = file.readAll();
        file.close();
        bool vaultUpgraded = false;
        QByteArray plainTextData;
        if (fullData.size() >= 6 && fullData.left(4) == VAULT_MAGIC) {
            QDataStream stream(fullData);
            stream.setByteOrder(QDataStream::BigEndian);
            char magic[4];
            stream.readRawData(magic, 4);
            quint16 version;
            stream >> version;
            QByteArray salt = fullData.mid(6, AES_SALT_SIZE);
            QByteArray iv = fullData.mid(6 + AES_SALT_SIZE, AES_IV_SIZE);
            QByteArray mac = fullData.mid(6 + AES_SALT_SIZE + AES_IV_SIZE, AES_MAC_SIZE);
            QByteArray encryptedData = fullData.mid(6 + AES_SALT_SIZE + AES_IV_SIZE + AES_MAC_SIZE);
            if (salt.size() != AES_SALT_SIZE || iv.size() != AES_IV_SIZE || encryptedData.isEmpty()) {
                QMessageBox::critical(this, "Error", "Vault file structure corrupted.");
                return;
            }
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
                        vaultUpgraded = true;
                    }
                }
                secureClear(derivedKey11);
            }
            if (!v11Success) {
                QByteArray salt10 = fullData.left(AES_SALT_SIZE_V10);
                QByteArray iv10 = fullData.mid(AES_SALT_SIZE_V10, AES_IV_SIZE);
                QByteArray enc10 = fullData.mid(AES_SALT_SIZE_V10 + AES_IV_SIZE);
                if (salt10.size() == AES_SALT_SIZE_V10 && iv10.size() == AES_IV_SIZE && enc10.size() > 0) {
                    QByteArray derivedKey10 = deriveKeyV10(masterPass, salt10);
                    plainTextData = decrypt(enc10, derivedKey10, iv10);
                    secureClear(derivedKey10);
                    if (!plainTextData.isEmpty()) {
                        vaultUpgraded = true;
                    }
                }
            }
        }
        if (plainTextData.isEmpty()) {
            failedAttempts++;
            lastFailedAttempt = QDateTime::currentDateTime();
            QTimer::singleShot(100, [this]() {
                QMessageBox::critical(this, "Login Failed", "Incorrect Master Password.");
            });
            authenticated = false;
        } else {
            authenticated = true;
            if (vaultUpgraded) {
                this->needsMigration = true;
            }
            accept();
        }
    }
}

