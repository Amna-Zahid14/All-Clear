// §9 Topic Traceability: Windows platform integration / right-click context
//   menu (§7.4); static member functions (25-Sep)
#ifndef CONTEXT_MENU_INSTALLER_H
#define CONTEXT_MENU_INSTALLER_H

#include <string>

// Writes / removes the HKCU registry key that adds "Scan with AllClear" to
// the Windows right-click context menu. No admin rights required because the
// key is under HKCU, not HKLM (§7.4).
// Windows-only — see §2.4.
class ContextMenuInstaller {
public:
    // Writes HKCU\Software\Classes\*\shell\ScanWithAllClear and its command
    // subkey so right-clicking any file shows "Scan with AllClear".
    static void install(const std::string& exePath);

    // Removes the registry keys written by install().
    static void uninstall();
};

#endif // CONTEXT_MENU_INSTALLER_H
