QT       += core gui widgets

TARGET = PassManager
TEMPLATE = app

# This line ensures OpenSSL is linked for AES
LIBS += -lssl -lcrypto

SOURCES += main.cpp

CONFIG += debug

ICON = passmanager_icon.png
