QT       += core gui widgets

TARGET = PassManager
TEMPLATE = app
CONFIG += release c++17

SOURCES += main.cpp

# Version 1.2 - Windows Build

RC_ICONS = PassManagerIcon.ico

# OpenSSL headers and libraries
INCLUDEPATH += "C:/Program Files/OpenSSL-Win64/include"
LIBS += -L"C:/Program Files/OpenSSL-Win64/lib/VC/x64/MD" -llibcrypto -llibssl

# On Windows, zbar and qrencode are not available
# The code uses #ifdef Q_OS_WIN to stub them out
# No need to link against them