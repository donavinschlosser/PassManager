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
#include <QIcon> // Added for icon support

// --- OPENSSL HEADERS ---
#include <openssl/evp.h>
#include <openssl/aes.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <openssl/pkcs12.h>

// --- GLOBAL CONSTANTS ---
const int AES_KEY_SIZE = 32;
const int AES_IV_SIZE = 16;
const int AES_SALT_SIZE = 8;
const char* VAULT_FILENAME = "vault.dat";
const char* CONFIG_FILENAME = "vault_config.dat";
const QString APP_VERSION = "1.0";
const QString DEVELOPER_NAME = "Donavin Schlosser";
const QString DEVELOPER_EMAIL = "Donavinschlosser@live.com";
// --- NEW BRANDING ---
const QString APP_NAME = "PassManager";
const QString APP_DESCRIPTION = "A simple, offline, and encrypted password manager featuring secure password and passphrase generation.";
// --- NEW DATA PATH ---
const QString DICTIONARY_PATH = "/usr/share/passmanager/words.txt";

#ifdef AES_BLOCK_SIZE
#undef AES_BLOCK_SIZE
#endif
const int AES_BLOCK_SIZE = 16; 

// Forward Declaration for checkPassword implementation
class LoginDialog;

// --- 1. OPENSSL CRYPTO FUNCTIONS (Unchanged) ---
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

QByteArray deriveKey(const QString& password, const QByteArray& salt) {
    QByteArray derivedKey(AES_KEY_SIZE, '\0');
    PKCS5_PBKDF2_HMAC_SHA1(password.toUtf8().constData(), password.length(),
                           (const unsigned char*)salt.constData(), salt.size(),
                           2000, AES_KEY_SIZE, (unsigned char*)derivedKey.data());
    return derivedKey;
}


// --- 2. MASTER LOGIN DIALOG (Unchanged) ---
class LoginDialog : public QDialog {
    Q_OBJECT 

public:
    LoginDialog(QWidget *parent = nullptr); 
    bool isAuthenticated() const { return authenticated; }
    QString getMasterPassword() const { return masterPassEdit->text(); }

private slots: 
    void checkPassword(); 

private:
    QLineEdit *masterPassEdit = nullptr; 
    QLineEdit *confirmPassEdit = nullptr;
    QPushButton *actionBtn = nullptr;
    bool authenticated = false;
    bool isFirstRun;

    void setupUI(bool isFirstRun) {
        this->isFirstRun = isFirstRun;
        QVBoxLayout *layout = new QVBoxLayout(this);
        
        QLabel *titleLabel = new QLabel(isFirstRun ? "<h2>Create Master Password (5-100 Chars)</h2>" : "<h2>Enter Master Password to Unlock</h2>");
        layout->addWidget(titleLabel);
        
        layout->addWidget(new QLabel(isFirstRun ? "New Password:" : "Master Password:"));
        masterPassEdit = new QLineEdit();
        masterPassEdit->setEchoMode(QLineEdit::Password);
        
        QRegExpValidator *passwordValidator = new QRegExpValidator(QRegExp(".{5,100}"), this);
        masterPassEdit->setValidator(passwordValidator);
        masterPassEdit->setMaxLength(100); 
        
        layout->addWidget(masterPassEdit);

        if (isFirstRun) {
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

        connect(actionBtn, &QPushButton::clicked, this, &LoginDialog::checkPassword);
        connect(masterPassEdit, &QLineEdit::returnPressed, this, &LoginDialog::checkPassword);
        if (confirmPassEdit) {
            connect(confirmPassEdit, &QLineEdit::returnPressed, this, &LoginDialog::checkPassword);
        }
        
        setStyleSheet("QDialog { background-color: #202020; color: #CCCCCC; }"
                      "h2 { color: #4CAF50; }"
                      "QLabel { color: #CCCCCC; }" 
                      "QLineEdit { background-color: #333333; border: 1px solid #4CAF50; color: #CCCCCC; padding: 5px; }"
                      "QPushButton { background-color: #4CAF50; color: black; padding: 8px; border-radius: 4px; }");
    }
};

LoginDialog::LoginDialog(QWidget *parent) : QDialog(parent) {
    setWindowTitle(APP_NAME + " - Master Password");
    
    bool isFirstRun = !QFile::exists(VAULT_FILENAME);
    setupUI(isFirstRun);
    
    setModal(true);
    exec(); 
}


void LoginDialog::checkPassword() {
    QString masterPass = masterPassEdit->text();

    if (isFirstRun) {
        if (masterPass.length() < 5) { 
            QMessageBox::critical(this, "Error", "Master Password must be at least 5 characters long.");
            return;
        }
        if (masterPass != confirmPassEdit->text()) {
            QMessageBox::critical(this, "Error", "Passwords do not match.");
            return;
        }
        authenticated = true;
        accept();

    } else {
        QFile file(VAULT_FILENAME);
        if (!file.open(QIODevice::ReadOnly)) {
             QMessageBox::critical(this, "Error", "Vault file exists but is unreadable.");
             return;
        }
        
        QByteArray salt = file.read(AES_SALT_SIZE);
        QByteArray iv = file.read(AES_IV_SIZE);
        QByteArray encryptedData = file.readAll();
        file.close();

        if (salt.size() != AES_SALT_SIZE || iv.size() != AES_IV_SIZE || encryptedData.isEmpty()) {
            QMessageBox::critical(this, "Error", "Vault file structure corrupted. Cannot verify password.");
            return;
        }

        QByteArray derivedKey = deriveKey(masterPass, salt);
        QByteArray plainTextData = decrypt(encryptedData, derivedKey, iv);

        if (plainTextData.isEmpty()) {
            QMessageBox::critical(this, "Login Failed", "Incorrect Master Password.");
            authenticated = false;
        } else {
            authenticated = true;
            accept(); 
        }
    }
}


// --- 3. MAIN APPLICATION CLASS ---
class PasswordApp : public QWidget {
    Q_OBJECT

public:
    PasswordApp(const QString& masterKey, QWidget *parent = nullptr) : QWidget(parent) {
        setWindowTitle(APP_NAME);
        setWindowIcon(QIcon("passmanager_icon.png")); // Added icon loading
        resize(900, 700);
        this->masterKey = masterKey;
        loadDictionary(); 
        setupUI();
        applyDarkTheme();
        loadVaultEncrypted();
        loadColumnWidths(); 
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
    void highlightCurrentResult(int direction); // 1 for next, -1 for previous

private:
    QTableWidget *vaultTable;
    QSpinBox *charLengthSpin, *wordCountSpin;
    QCheckBox *useUpper, *useNums, *useSpecial;
    QTextEdit *resultField; 
    QRadioButton *sepSpace, *sepConsistent, *sepRandom; 
    QLabel *saveStatusLabel; 
    
    QLineEdit *searchField;
    QPushButton *searchNextBtn;
    QPushButton *searchPrevBtn;
    QLabel *searchStatusLabel;
    
    QList<int> searchResultsRows;
    int currentResultIndex = -1;

    std::vector<QString> dictionary;
    QString masterKey;
    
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


    void loadDictionary() { 
        // CORRECTED PATH: Look in the installed application data location
        QFile file(DICTIONARY_PATH);
        if (file.open(QIODevice::ReadOnly | QIODevice::Text)) {
            QTextStream in(&file);
            while (!in.atEnd()) {
                QString word = in.readLine().trimmed();
                if (!word.isEmpty()) dictionary.push_back(word);
            }
            file.close();
        } else {
            // Optional: Show an error if the dictionary file is still missing after installation
            // QMessageBox::critical(this, "Error", "Dictionary file not found at " + DICTIONARY_PATH + ". Passphrase generation disabled.");
        }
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
        if (dictionary.empty()) return "Error: words.txt not found!";
        
        std::random_device rd;
        std::mt19937 gen(rd());
        std::uniform_int_distribution<> dis(0, dictionary.size() - 1);
        
        QStringList phrase;
        QStringList separators = {"-", "_", ".", "!", "$", "7", "4"};
        std::uniform_int_distribution<> sepDis(0, separators.size() - 1);

        for (int i = 0; i < wordCountSpin->value(); ++i) {
            phrase << dictionary[dis(gen)];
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
        
        // Connect signals
        connect(vaultTable, &QTableWidget::itemChanged, this, &PasswordApp::saveVault); 
        // Connect search bar
        connect(searchField, &QLineEdit::textChanged, this, &PasswordApp::performSearch);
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

        // --- Optimization: Explicitly call saveVault() only after structure changes ---
        connect(addRowBtn, &QPushButton::clicked, [=]() {
            vaultTable->insertRow(vaultTable->rowCount());
            for(int i=0; i<5; ++i) vaultTable->setItem(vaultTable->rowCount()-1, i, new QTableWidgetItem(""));
            saveVault(); 
        });
        connect(deleteRowBtn, &QPushButton::clicked, this, &PasswordApp::deleteSelectedRows); 
        connect(changeMasterPassBtn, &QPushButton::clicked, this, &PasswordApp::promptChangeMasterPassword);
        
        // File Actions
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
        QVBoxLayout *mainLayout = new QVBoxLayout(generatorPage);
        
        QLabel *genLabel = new QLabel("<h2>Password & Passphrase Generator</h2>");
        
        resultField = new QTextEdit(); 
        resultField->setPlaceholderText("Generated Result Appears Here...");
        resultField->setReadOnly(true);
        resultField->setMaximumHeight(100); 
        resultField->setStyleSheet("QTextEdit { background-color: #333333; border: 1px solid #4CAF50; padding: 10px; color: #CCCCCC; font-size: 16px; font-family: 'Monospace'; }");

        QTabWidget *generatorTabs = new QTabWidget(); 
        
        // Character Password Tab
        QWidget *charGenWidget = new QWidget();
        QVBoxLayout *charLayout = new QVBoxLayout(charGenWidget);
        QHBoxLayout *charControlsLayout = new QHBoxLayout();
        charLengthSpin = new QSpinBox();
        charLengthSpin->setRange(5, 20); 
        charLengthSpin->setValue(12);
        useUpper = new QCheckBox("Uppercase");
        useNums = new QCheckBox("Numbers");
        useSpecial = new QCheckBox("Special Chars");
        useUpper->setChecked(true); 
        useNums->setChecked(true);
        useSpecial->setChecked(true);
        QPushButton *genCharBtn = new QPushButton("Generate Character Password");
        
        charControlsLayout->addWidget(new QLabel("Length (5-20):"));
        charControlsLayout->addWidget(charLengthSpin);
        charControlsLayout->addWidget(useUpper);
        charControlsLayout->addWidget(useNums);
        charControlsLayout->addWidget(useSpecial);
        charLayout->addLayout(charControlsLayout);
        charLayout->addWidget(genCharBtn);
        connect(genCharBtn, &QPushButton::clicked, [=]() { resultField->setText(generateCharacterPassword()); });
        
        // Word Passphrase Tab
        QWidget *wordGenWidget = new QWidget();
        QVBoxLayout *wordLayout = new QVBoxLayout(wordGenWidget);
        QHBoxLayout *wordControlsLayout = new QHBoxLayout();
        wordCountSpin = new QSpinBox();
        
        wordCountSpin->setRange(4, 35); 
        wordCountSpin->setValue(6);
        
        wordControlsLayout->addWidget(new QLabel("Words (4-35):"));
        wordControlsLayout->addWidget(wordCountSpin);
        wordControlsLayout->addStretch();
        wordLayout->addLayout(wordControlsLayout);
        
        // Separator Options Group Box
        QGroupBox *sepGroup = new QGroupBox("Word Separator Options");
        QVBoxLayout *sepLayout = new QVBoxLayout(sepGroup);
        
        sepSpace = new QRadioButton("1. Simple Space (e.g., word word word)");
        sepConsistent = new QRadioButton("2. Consistent Random Separator (e.g., word-word-word)");
        sepRandom = new QRadioButton("3. Random Separator for Each Space (e.g., word.word-word)");
        
        sepSpace->setChecked(true); 
        
        sepLayout->addWidget(sepSpace);
        sepLayout->addWidget(sepConsistent);
        sepLayout->addWidget(sepRandom);
        
        wordLayout->addWidget(sepGroup);
        
        QPushButton *genPhraseBtn = new QPushButton("Generate Word Passphrase");
        wordLayout->addWidget(genPhraseBtn);
        connect(genPhraseBtn, &QPushButton::clicked, [=]() { resultField->setText(generatePassphrase()); });

        generatorTabs->addTab(charGenWidget, "Character Password");
        generatorTabs->addTab(wordGenWidget, "Word Passphrase (Passkey)");
        
        mainLayout->addWidget(genLabel);
        mainLayout->addWidget(resultField);
        mainLayout->addWidget(generatorTabs); 
        mainLayout->addStretch();
        
        return generatorPage;
    }
    
    QWidget* createAboutPage() {
        QWidget *aboutPage = new QWidget();
        QVBoxLayout *layout = new QVBoxLayout(aboutPage);
        
        QLabel *title = new QLabel(QString("<h2>%1 %2</h2>").arg(APP_NAME).arg(APP_VERSION));
        layout->addWidget(title);
        
        // --- NEW DESCRIPTION INTEGRATION ---
        QLabel *descriptionLabel = new QLabel(QString("<i>%1</i>").arg(APP_DESCRIPTION));
        descriptionLabel->setWordWrap(true);
        layout->addWidget(descriptionLabel);
        layout->addSpacing(20);
        // --- END NEW DESCRIPTION ---

        QString appInfo = QString("<b>Developer:</b> %1<br>"
                                  "<b>Contact:</b> <a style=\"color: #4CAF50;\" href=\"mailto:%2\">%2</a><br>")
                                  .arg(DEVELOPER_NAME, DEVELOPER_EMAIL);

        QLabel *appInfoLabel = new QLabel(appInfo);
        appInfoLabel->setTextInteractionFlags(Qt::TextBrowserInteraction);
        appInfoLabel->setOpenExternalLinks(true);
        layout->addWidget(appInfoLabel);

        QLabel *systemHeader = new QLabel("<h3>System Information (Detected)</h3>");
        layout->addWidget(systemHeader);

        QLabel *systemInfoLabel = new QLabel(getSystemInfo());
        systemInfoLabel->setTextInteractionFlags(Qt::TextSelectableByMouse); 
        layout->addWidget(systemInfoLabel);

        layout->addStretch();
        
        return aboutPage;
    }

    void setupUI() {
        QVBoxLayout *mainLayout = new QVBoxLayout(this);
        
        QTabWidget *mainTabs = new QTabWidget();
        
        mainTabs->addTab(createVaultPage(), "Vault Logins");
        mainTabs->addTab(createGeneratorPage(), "Password Generator");
        mainTabs->addTab(createAboutPage(), "About " + APP_NAME);
        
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

        QByteArray salt = file.read(AES_SALT_SIZE);
        QByteArray iv = file.read(AES_IV_SIZE);
        QByteArray encryptedData = file.readAll();
        file.close();

        if (salt.size() != AES_SALT_SIZE || iv.size() != AES_IV_SIZE) return QByteArray();

        QByteArray derivedKey = deriveKey(masterKey, salt);
        return decrypt(encryptedData, derivedKey, iv);
    }

    void loadVaultEncrypted() {
        QByteArray plainTextData = getRawVaultData();

        if (plainTextData.isEmpty()) {
            if (QFile::exists(VAULT_FILENAME)) {
                vaultTable->setRowCount(0); 
            } else {
                QMessageBox::information(this, "Vault Status", "No existing vault file found. Create new entries and save.");
            }
            return;
        }

        QTextStream stream(&plainTextData, QIODevice::ReadOnly);
        QString line = stream.readLine();
        bool ok;
        int rowCount = line.toInt(&ok);

        if (!ok) return;
        
        // --- PERFORMANCE OPTIMIZATION ---
        // Disable sorting and visual updates during bulk insertion
        vaultTable->setSortingEnabled(false); 
        vaultTable->setRowCount(0); 
        
        for (int i = 0; i < rowCount; ++i) {
            QString rowLine = stream.readLine();
            QStringList fields = rowLine.split('|');

            if (fields.size() == 5) {
                int row = vaultTable->rowCount();
                vaultTable->insertRow(row);
                vaultTable->setItem(row, 0, new QTableWidgetItem(fields[0])); // Website
                vaultTable->setItem(row, 1, new QTableWidgetItem(fields[1])); // URL
                vaultTable->setItem(row, 2, new QTableWidgetItem(fields[2])); // User/Email
                vaultTable->setItem(row, 3, new QTableWidgetItem(fields[3])); // Password
                vaultTable->setItem(row, 4, new QTableWidgetItem(fields[4])); // Notes
            }
        }
        
        // Re-enable sorting after all items are loaded
        vaultTable->setSortingEnabled(true);
        // --- END PERFORMANCE OPTIMIZATION ---
    }

    void promptChangeMasterPassword() {
        QInputDialog dialog;
        dialog.setMinimumWidth(400);

        QString newPass = dialog.getText(this, "Change Master Password",
                                      "Enter NEW Master Password (5-100 Chars):",
                                      QLineEdit::Password);

        if (newPass.isEmpty()) return;
        if (newPass.length() < 5 || newPass.length() > 100) {
            QMessageBox::critical(this, "Error", "New password must be between 5 and 100 characters.");
            return;
        }

        QString confirmPass = dialog.getText(this, "Confirm New Password",
                                            "Confirm NEW Master Password:",
                                            QLineEdit::Password);

        if (newPass != confirmPass) {
            QMessageBox::critical(this, "Error", "Passwords do not match. Change cancelled.");
            return;
        }

        changeMasterPassword(newPass);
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
            
            // --- PERFORMANCE OPTIMIZATION ---
            vaultTable->setSortingEnabled(false); 
            for (int row : rowsToDelete) {
                vaultTable->removeRow(row);
            }
            vaultTable->setSortingEnabled(true);
            // --- END PERFORMANCE OPTIMIZATION ---
            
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
        
        // Skip the header row (assumed format: Website, URL, Username, Password, Notes)
        if (!in.atEnd()) in.readLine(); 
        
        // --- PERFORMANCE OPTIMIZATION ---
        vaultTable->setSortingEnabled(false);
        // --- END PERFORMANCE OPTIMIZATION ---

        while (!in.atEnd()) {
            QString line = in.readLine();
            QStringList fields = line.split(',');

            if (fields.size() >= 5) {
                int row = vaultTable->rowCount();
                vaultTable->insertRow(row);
                
                // Direct 1-to-1 mapping to the 5 columns
                vaultTable->setItem(row, 0, new QTableWidgetItem(fields[0].trimmed())); // Website
                vaultTable->setItem(row, 1, new QTableWidgetItem(fields[1].trimmed())); // URL
                vaultTable->setItem(row, 2, new QTableWidgetItem(fields[2].trimmed())); // User/Email
                vaultTable->setItem(row, 3, new QTableWidgetItem(fields[3].trimmed())); // Password
                vaultTable->setItem(row, 4, new QTableWidgetItem(fields[4].trimmed())); // Notes (using field 4)

                rowsAdded++;
            }
        }
        file.close();
        
        // --- PERFORMANCE OPTIMIZATION ---
        vaultTable->setSortingEnabled(true);
        // --- END PERFORMANCE OPTIMIZATION ---
        
        QMessageBox::information(this, "Import Complete", QString("%1 logins successfully imported from CSV. Vault auto-saved.").arg(rowsAdded));
        saveVault(); 
    }

    void exportToCSV() {
        QString fileName = QFileDialog::getSaveFileName(this, "Export CSV", "", "CSV Files (*.csv)");
        if (fileName.isEmpty()) return;

        QFile file(fileName);
        if (file.open(QIODevice::WriteOnly | QIODevice::Text)) {
            QTextStream out(&file);
            
            out << "Website,URL,Username,Password,Notes\n"; 
            
            for (int i = 0; i < vaultTable->rowCount(); ++i) {
                QString rowText;
                for(int j=0; j<5; ++j) {
                    QTableWidgetItem *item = vaultTable->item(i, j);
                    rowText += (item ? item->text() : "") + (j == 4 ? "" : ",");
                }
                out << rowText << "\n";
            }
            file.close();
        }
    }

    void saveVaultEncrypted(const QByteArray& rawData = QByteArray()) {
        QByteArray vaultData = rawData;
        
        if (vaultData.isEmpty()) {
            QTextStream stream(&vaultData, QIODevice::WriteOnly);
            stream << vaultTable->rowCount() << "\n";
            for (int i = 0; i < vaultTable->rowCount(); ++i) {
                QTableWidgetItem *w = vaultTable->item(i, 0); // Website
                QTableWidgetItem *u = vaultTable->item(i, 1); // URL
                QTableWidgetItem *x = vaultTable->item(i, 2); // User/Email
                QTableWidgetItem *y = vaultTable->item(i, 3); // Password
                QTableWidgetItem *z = vaultTable->item(i, 4); // Notes
                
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
        
        QFile file(VAULT_FILENAME);
        if (file.open(QIODevice::WriteOnly)) {
            file.write(salt);
            file.write(iv);
            file.write(encryptedData);
            file.close();
            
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
            // Search specific styling
            "QPushButton#searchNextBtn, QPushButton#searchPrevBtn { min-width: 50px; padding: 5px; }"
        );
        searchNextBtn->setObjectName("searchNextBtn");
        searchPrevBtn->setObjectName("searchPrevBtn");
    }
}; // --- End of PasswordApp Class Definition ---

// --- 4. Function Definitions Outside the Class ---

void PasswordApp::performSearch() {
    QString searchText = searchField->text().trimmed();
    clearHighlighting();
    searchResultsRows.clear();
    currentResultIndex = -1;
    
    // --- Optimization: Disable sorting during filtering ---
    vaultTable->setSortingEnabled(false);

    // No search text? Show all rows and exit.
    if (searchText.isEmpty()) {
        for (int i = 0; i < vaultTable->rowCount(); ++i) {
            vaultTable->setRowHidden(i, false);
        }
        searchStatusLabel->setText("Ready");
        vaultTable->setSortingEnabled(true);
        return;
    }

    // Case-insensitive search string
    QString searchLower = searchText.toLower();

    for (int i = 0; i < vaultTable->rowCount(); ++i) {
        bool rowMatches = false;
        
        // Check all 5 columns for a match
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
    
    // --- Optimization: Re-enable sorting after filtering ---
    vaultTable->setSortingEnabled(true);

    if (searchResultsRows.isEmpty()) {
        searchStatusLabel->setText("0 results found.");
    } else {
        // Automatically jump to the first result
        currentResultIndex = 0;
        highlightCurrentResult(0); 
    }
}

void PasswordApp::highlightCurrentResult(int direction) {
    if (searchResultsRows.isEmpty()) return;

    // Remove previous highlight
    clearHighlighting();

    // Calculate new index
    if (direction == 1) { // Next
        currentResultIndex = (currentResultIndex + 1) % searchResultsRows.size();
    } else if (direction == -1) { // Previous
        currentResultIndex = (currentResultIndex - 1 + searchResultsRows.size()) % searchResultsRows.size();
    } else { // Direction 0 (First result, usually called by performSearch)
        currentResultIndex = 0;
    }

    int currentRow = searchResultsRows[currentResultIndex];

    // Apply highlight to the entire row
    QColor highlightColor("#4CAF50"); // Green color for highlighting

    for (int col = 0; col < vaultTable->columnCount(); ++col) {
        QTableWidgetItem *item = vaultTable->item(currentRow, col);
        if (item) {
            item->setBackground(highlightColor.lighter(150)); // Lighter green for background
        }
    }

    // Scroll to the highlighted row
    vaultTable->scrollToItem(vaultTable->item(currentRow, 0));

    // Update status label
    searchStatusLabel->setText(QString("%1 of %2").arg(currentResultIndex + 1).arg(searchResultsRows.size()));
}


// --- MAIN ENTRY POINT (Unchanged) ---
int main(int argc, char *argv[]) {
    QApplication a(argc, argv);
    
    LoginDialog login;
    if (login.isAuthenticated()) {
        PasswordApp w(login.getMasterPassword());
        w.show();
        return a.exec();
    } else {
        return 0;
    }
}

#include "main.moc"
