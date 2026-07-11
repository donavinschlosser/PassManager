#ifndef LOGINDIALOG_H
#define LOGINDIALOG_H

#include <QDialog>
#include <QLineEdit>
#include <QPushButton>
#include <QProgressBar>
#include <QLabel>
#include <QTimer>
#include <QDateTime>
#include <QFile>
#include <QMessageBox>
#include <QRegularExpressionValidator>
#include <QRegularExpression>
#include <QDataStream>
#include <QVBoxLayout>
#include <cmath>

#include "crypto.h"

class LoginDialog : public QDialog {
    Q_OBJECT

public:
    LoginDialog(QWidget *parent = nullptr);
    bool isAuthenticated() const { return authenticated; }
    QString getMasterPassword() const { return masterPassEdit->text(); }
    bool needsMigration = false;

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

    int failedAttempts = 0;
    QDateTime lastFailedAttempt;
    QTimer *lockoutTimer = nullptr;
    bool isLocked = false;

    int calculateEntropy(const QString& password) {
        int entropy = 0;
        bool hasLower = false, hasUpper = false, hasDigit = false, hasSpecial = false;
        for (const QChar &c : password) {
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

        QRegularExpressionValidator *passwordValidator = new QRegularExpressionValidator(QRegularExpression(".{12,100}"), this);
        masterPassEdit->setValidator(passwordValidator);
        masterPassEdit->setMaxLength(100);
        layout->addWidget(masterPassEdit);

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
            actionBtn = new QPushButton("Create Vault && Unlock");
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

#endif // LOGINDIALOG_H
