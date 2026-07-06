QT       += core gui widgets network

target.path = /usr/bin
target.files = PassManager

# Install data files
words.path = /usr/share/passmanager
words.files = words.txt

# v1.2: Install multi-language word lists
wordlists.path = /usr/share/passmanager/wordlists
wordlists.files = wordlists/spanish.txt wordlists/german.txt wordlists/french.txt wordlists/tagalog.txt wordlists/swedish.txt wordlists/italian.txt

desktop.path = /usr/share/applications
desktop.files = passmanager.desktop

icon.path = /usr/share/icons/hicolor/512x512/apps
icon.files = PassManagerIcon.png

pixmap.path = /usr/share/pixmaps
pixmap.files = PassManagerIcon.png

INSTALLS += target words wordlists desktop icon pixmap

TARGET = PassManager
TEMPLATE = app

# This line ensures OpenSSL is linked for AES
LIBS += -lssl -lcrypto
LIBS += -lzbar -lqrencode

SOURCES += main.cpp

CONFIG += release c++17

# Version 1.2.1 - 2FA Search, Categories & Update Checker
# Search bar, category management, drag-and-drop reordering, Codeberg update check

ICON = PassManagerIcon.png
