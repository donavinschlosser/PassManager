/**
 * PassManager v1.2.1 - Secure Password & Passphrase Generator with Encrypted Vault
 * 
 * Official Repository: https://codeberg.org/donavinschlosser/PassManager
 */

#include <QApplication>
#include <QGuiApplication>
#include <QFont>
#include <QString>

#include "crypto.h"
#include "logindialog.h"
#include "passwordapp.h"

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
