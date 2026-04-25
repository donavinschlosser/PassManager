QT       += core gui widgets

target.path = /usr/bin
INSTALLS += target

TARGET = PassManager
TEMPLATE = app

# This line ensures OpenSSL is linked for AES
LIBS += -lssl -lcrypto

SOURCES += main.cpp

CONFIG += release c++17

# Version 1.1 - Security & High-DPI Release
# PBKDF2 600K iterations, HMAC integrity, secure memory clearing
# Rate limiting, entropy display, clipboard auto-clear
# HIGH-DPI scaling support, fixed UI layouts

ICON = passmanager_icon.png
