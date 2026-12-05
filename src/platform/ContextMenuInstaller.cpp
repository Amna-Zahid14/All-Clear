// §9 Topic Traceability: Windows platform integration / right-click context
//   menu (§7.4); static member functions (25-Sep)
#include "ContextMenuInstaller.h"
#include <iostream>
#include <cstring>

#ifdef _WIN32
#include <windows.h>

namespace {

std::string resolveExecutablePath(const std::string& fallbackPath) {
    char modulePath[MAX_PATH];
    DWORD len = GetModuleFileNameA(NULL, modulePath, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        return std::string(modulePath, len);
    }
    return fallbackPath;
}

} // namespace

void ContextMenuInstaller::install(const std::string& exePath) {
    // Resolve absolute executable path so right-clicking from any Explorer folder works.
    std::string absoluteExePath = resolveExecutablePath(exePath);
    const char* subkey = "Software\\Classes\\*\\shell\\ScanWithAllClear";
    const char* cmdSubkey = "Software\\Classes\\*\\shell\\ScanWithAllClear\\command";

    HKEY hKey = NULL;
    LONG res = RegCreateKeyExA(HKEY_CURRENT_USER, subkey, 0, NULL,
                               REG_OPTION_NON_VOLATILE, KEY_WRITE, NULL, &hKey, NULL);
    if (res == ERROR_SUCCESS) {
        const char* menuName = "Scan with AllClear";
        RegSetValueExA(hKey, NULL, 0, REG_SZ,
                       reinterpret_cast<const BYTE*>(menuName),
                       static_cast<DWORD>(std::strlen(menuName) + 1));

        std::string iconVal = "\"" + absoluteExePath + "\",0";
        RegSetValueExA(hKey, "Icon", 0, REG_SZ,
                       reinterpret_cast<const BYTE*>(iconVal.c_str()),
                       static_cast<DWORD>(iconVal.length() + 1));
        RegCloseKey(hKey);

        HKEY hCmdKey = NULL;
        res = RegCreateKeyExA(HKEY_CURRENT_USER, cmdSubkey, 0, NULL,
                              REG_OPTION_NON_VOLATILE, KEY_WRITE, NULL, &hCmdKey, NULL);
        if (res == ERROR_SUCCESS) {
            std::string cmdVal = "\"" + absoluteExePath + "\" \"%1\" --paused";
            RegSetValueExA(hCmdKey, NULL, 0, REG_SZ,
                           reinterpret_cast<const BYTE*>(cmdVal.c_str()),
                           static_cast<DWORD>(cmdVal.length() + 1));
            RegCloseKey(hCmdKey);
            std::cout << "[+] Successfully registered Windows context menu: 'Scan with AllClear'\n";
            std::cout << "    Command: " << cmdVal << "\n";
            std::cout << "    Right-click any file in Windows Explorer to scan it.\n";
            return;
        }
    }
    std::cerr << "[-] Failed to register Windows context menu (Error code: " << res << ")\n";
}

void ContextMenuInstaller::uninstall() {
    const char* cmdSubkey = "Software\\Classes\\*\\shell\\ScanWithAllClear\\command";
    const char* subkey = "Software\\Classes\\*\\shell\\ScanWithAllClear";

    RegDeleteKeyA(HKEY_CURRENT_USER, cmdSubkey);
    LONG res = RegDeleteKeyA(HKEY_CURRENT_USER, subkey);
    if (res == ERROR_SUCCESS || res == ERROR_FILE_NOT_FOUND) {
        std::cout << "[+] Successfully removed 'Scan with AllClear' context menu entry from HKCU.\n";
    } else {
        std::cerr << "[-] Failed to remove context menu entry (Error code: " << res << ")\n";
    }
}

#else

void ContextMenuInstaller::install(const std::string&) {
    std::cout << "[*] Right-click context menu integration is Windows-only (sec 2.4).\n";
}

void ContextMenuInstaller::uninstall() {
    std::cout << "[*] Right-click context menu integration is Windows-only (sec 2.4).\n";
}

#endif
