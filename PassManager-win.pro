QT       += core gui widgets network

TARGET = PassManager
TEMPLATE = app
CONFIG += release c++17

SOURCES += main.cpp \
           crypto.cpp \
           logindialog.cpp \
           passwordapp.cpp

HEADERS += crypto.h \
           logindialog.h \
           passwordapp.h

# Version 1.2.1 - Windows Build
RC_ICONS = PassManagerIcon.ico

# OpenSSL - link against the DLL import library explicitly
INCLUDEPATH += /mingw64/include
LIBS += -L/mingw64/lib -lcrypto.dll -lssl.dll

# Statically link libgcc, libstdc++, libwinpthread only
# This prevents DLL conflicts with other programs on the user's machine
QMAKE_LFLAGS += -static-libgcc -static-libstdc++
LIBS += -Wl,-Bstatic -lwinpthread -Wl,-Bdynamic

# On Windows, zbar and qrencode are not available
# The code uses #ifdef Q_OS_WIN to stub them out