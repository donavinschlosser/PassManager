# 🔒 PassManager: Simple, Secure Password Vault for Linux

**PassManager** is a native, offline, and encrypted password management solution designed for Linux distributions like ZorinOS, Ubuntu, and Debian. It provides a simple, dedicated application for generating and securely storing your sensitive credentials. Along with various ways to generate random passwords in unique ways!

<img width="256" height="256" alt="passmanager" src="https://github.com/user-attachments/assets/fc5500f8-48cc-41c8-b45a-778d334f8197" />





<img width="795" height="664" alt="Screenshot from 2025-12-12 17-20-21" src="https://github.com/user-attachments/assets/b304a22c-35ca-4093-b930-f7468f49f0e2" />



<img width="795" height="664" alt="Screenshot from 2025-12-12 17-20-28" src="https://github.com/user-attachments/assets/f1773571-db17-4410-baac-f6d39becc2a3" />

## ✨ Features

* **Offline Security:** Stores all data locally, never connects to the internet.
* **Encrypted Vault:** Uses strong encryption to protect your saved passwords.
* **Secure Generation:** Includes tools for creating complex, randomized passwords and long, memorable passphrases.
* **Native Feel:** Developed using Qt for a responsive, clean, native desktop experience.

## ⬇️ Installation (For Linux Mint/Ubuntu/ZorinOS and other Debian Based OSs)

The easiest way to install PassManager is using the provided Debian package.

1.  **Download the Release:** Download the latest `.deb` package from the **[Releases page](https://github.com/donavinschlosser/PassManager/releases/latest)**.
2.  **Install:** Double-click the downloaded file (`passmanager_1.0-1_amd64.deb`) or use the command line:
    ```bash
    sudo dpkg -i passmanager_1.0-1_amd64.deb
    sudo apt --fix-broken install
    ```

## 💻 Usage

After installation, the application can be launched by searching for "PassManager" in your desktop environment's Start Menu.

## 🔧 Building from Source

If you wish to build the application and package yourself, you can follow these steps (requires `dpkg-dev`, `g++`, `libqt5-dev`, etc.):

1. Clone the repository:
   ```bash
   git clone [https://github.com/donavinschlosser/PassManager.git](https://github.com/donavinschlosser/PassManager.git)
   cd PassManager
