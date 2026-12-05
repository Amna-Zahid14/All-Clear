// main.cpp — program entry point (§5.17)
// §9 Topic Traceability: argv parsing; calls ConsoleView menu loop or
//   single-shot scan; invokes ContextMenuInstaller for install/uninstall;
//   catches AppException at the top and prints plain-language errors (§7.3).

#include <cstdlib>
#include <ctime>
#include <fstream>
#include <iostream>
#include <limits>
#include <string>
#include "core/AppException.h"
#include "core/Checksum.h"
#include "core/DynamicArray.h"
#include "core/FileController.h"
#include "core/HybridAsset.h"
#include "core/Verdict.h"
#include "persistence/ScanHistory.h"
#include "persistence/SignatureDatabase.h"
#include "platform/ContextMenuInstaller.h"
#include "presentation/ConsoleView.h"
#include "presentation/ReportPrinter.h"
#include "scanners/ConcreteScanners.h"

#ifdef _WIN32
#include <io.h>
#include <windows.h>
#include <shellapi.h>
#else
#include <unistd.h>
#endif

namespace {

bool isInteractiveConsole() {
#ifdef _WIN32
    return _isatty(_fileno(stdin)) != 0;
#else
    return isatty(STDIN_FILENO) != 0;
#endif
}

void pauseIfInteractive() {
    if (isInteractiveConsole()) {
        std::cout << "\033[90m  Press Enter to continue...\033[0m";
        std::string dummy;
        std::getline(std::cin, dummy);
    }
}

#ifdef _WIN32
std::string wideToUtf8(const wchar_t* wide) {
    if (wide == nullptr) {
        return "";
    }
    int len = WideCharToMultiByte(CP_UTF8, 0, wide, -1, NULL, 0, NULL, NULL);
    if (len <= 0) {
        return "";
    }
    std::string utf8(static_cast<std::size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide, -1, &utf8[0], len, NULL, NULL);
    if (!utf8.empty() && utf8[utf8.size() - 1] == '\0') {
        utf8.pop_back();
    }
    return utf8;
}
#endif

DynamicArray<std::string> collectUtf8Args(int argc, char* argv[]) {
    DynamicArray<std::string> args;
#ifdef _WIN32
    int wargc = 0;
    LPWSTR* wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
    if (wargv != NULL) {
        for (int i = 0; i < wargc; ++i) {
            args.add(wideToUtf8(wargv[i]));
        }
        LocalFree(wargv);
        return args;
    }
#endif
    for (int i = 0; i < argc; ++i) {
        args.add(std::string(argv[i]));
    }
    return args;
}

std::string getExecutableDirectory(const char* argv0) {
    std::string exePath = (argv0 != nullptr) ? std::string(argv0) : "";
#ifdef _WIN32
    char moduleBuf[MAX_PATH];
    DWORD len = GetModuleFileNameA(NULL, moduleBuf, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        exePath = std::string(moduleBuf, len);
    }
#endif
    int lastSlash = -1;
    for (int i = static_cast<int>(exePath.size()) - 1; i >= 0; --i) {
        if (exePath[i] == '/' || exePath[i] == '\\') {
            lastSlash = i;
            break;
        }
    }
    if (lastSlash < 0) {
        return ".";
    }
    return exePath.substr(0, lastSlash);
}

bool fileExistsOnDisk(const std::string& path) {
    std::ifstream probe(path.c_str());
    return probe.is_open();
}

// First-run setup (§7.5): create documented default config files if missing.
void ensureDefaultConfigFiles(const std::string& signaturesPath, const std::string& rulesPath) {
    if (!fileExistsOnDisk(signaturesPath)) {
        std::ofstream sigOut(signaturesPath.c_str());
        if (sigOut.is_open()) {
            sigOut << "# AllClear Known-Bad Signature Database (CSV: checksum,label,dateAdded[,sha256])\n";
            sigOut << "# Lines beginning with # are comments. You can add checksums or 64-char SHA-256 hashes.\n";
            sigOut << "1862580046,EICAR-Standard-Antivirus-Test-File              ,2026-12-01,275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f\n";
            sigOut.close();
        }
    }

    if (!fileExistsOnDisk(rulesPath)) {
        std::ofstream rulesOut(rulesPath.c_str());
        if (rulesOut.is_open()) {
            rulesOut << "# AllClear User-Owned Policy Rules (sec 5.11)\n";
            rulesOut << "# Edit this file directly to customize what AllClear blocks or warns about.\n";
            rulesOut << "# Syntax:\n";
            rulesOut << "#   EXTENSION <ext> <BLOCK|WARN>\n";
            rulesOut << "#   SIZE > <size><B|KB|MB> <BLOCK|WARN>\n";
            rulesOut << "#   ENTROPY > <0.0-8.0> <BLOCK|WARN>\n";
            rulesOut << "EXTENSION .scr BLOCK\n";
            rulesOut << "SIZE > 50MB WARN\n";
            rulesOut << "ENTROPY > 7.8 WARN\n";
            rulesOut.close();
        }
    }
}

std::string cleanUserPath(const std::string& rawInput) {
    int start = 0;
    int end = static_cast<int>(rawInput.size()) - 1;
    while (start <= end && (rawInput[start] == ' ' || rawInput[start] == '\t' || rawInput[start] == '\r')) {
        ++start;
    }
    while (end >= start && (rawInput[end] == ' ' || rawInput[end] == '\t' || rawInput[end] == '\r')) {
        --end;
    }
    if (start > end) {
        return "";
    }
    std::string trimmed = rawInput.substr(start, end - start + 1);
    if (trimmed.size() >= 2 && trimmed[0] == '"' && trimmed[trimmed.size() - 1] == '"') {
        trimmed = trimmed.substr(1, trimmed.size() - 2);
    }
    return trimmed;
}

bool isHexSha256(const std::string& text) {
    if (text.size() != 64) {
        return false;
    }
    for (int i = 0; i < 64; ++i) {
        char c = text[i];
        bool isHex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!isHex) {
            return false;
        }
    }
    return true;
}

void promptAndSaveVirusTotalKey(const std::string& envPath) {
    std::string existingKey = VirusTotalScanner::resolveApiKey(envPath);
    std::cout << "\n  VirusTotal status: "
              << (existingKey.empty()
                  ? "\033[93mNot configured (offline heuristics only)\033[0m"
                  : "\033[92mAPI key configured\033[0m")
              << "\n";
    std::cout << "  Enter VirusTotal API key (leave empty to cancel): ";
    std::string apiKey;
    std::getline(std::cin, apiKey);
    apiKey = cleanUserPath(apiKey);
    if (apiKey.empty()) {
        std::cout << "  Cancelled — VirusTotal configuration unchanged.\n";
        return;
    }

    std::ofstream envOut(envPath.c_str(), std::ios::trunc);
    if (!envOut.is_open()) {
        std::cout << "\033[91m  [-] Could not write " << envPath << "\033[0m\n";
        return;
    }
    envOut << "VT_API_KEY=" << apiKey << "\n";
    envOut.close();
    std::cout << "\033[92m  [+] Saved VirusTotal API key to " << envPath
              << " (excluded from Git via .gitignore).\033[0m\n";
}

std::string currentDateIso() {
    char buf[16];
    std::time_t now = std::time(nullptr);
    std::tm* local = std::localtime(&now);
    if (local != nullptr) {
        std::strftime(buf, sizeof(buf), "%Y-%m-%d", local);
        return std::string(buf);
    }
    return "2026-12-05";
}

void runHybridAssetDemo() {
    // Standalone teaching demo referenced once from main.cpp (§5.5).
    HybridAsset demoAsset(42);
    demoAsset.logEvent("HybridAsset diamond-inheritance check active.");
    std::cout << "  Needs scan: " << (demoAsset.needsScan() ? "Yes" : "No") << "\n";
}

void printStatusStrip(const std::string& signaturesPath,
                      const std::string& envPath,
                      const std::string& quarantineFolder) {
    int sigCount = 0;
    try {
        SignatureDatabase db(signaturesPath);
        db.loadAll();
        sigCount = db.getCount();
    } catch (const AppException&) {
        sigCount = 0;
    }

    bool vtActive = !VirusTotalScanner::resolveApiKey(envPath).empty();
    std::cout << "  \033[90mSignatures:\033[0m \033[96m" << sigCount << "\033[0m"
              << "  \033[90m|\033[0m  \033[90mVirusTotal:\033[0m "
              << (vtActive ? "\033[92m[ONLINE]\033[0m" : "\033[93m[OFFLINE]\033[0m")
              << "  \033[90m|\033[0m  \033[90mVault:\033[0m " << quarantineFolder << "\n";
}

void handleScanHistoryMenu(const std::string& historyPath, const ConsoleView& view) {
    while (true) {
        ScanHistory history(historyPath);
        DynamicArray<ScanLogEntry> entries = history.readAll();

        std::cout << "\n\033[96m  +--- Scan History (" << entries.size() << " record(s)) -----------------------------------+\033[0m\n";
        if (entries.size() == 0) {
            std::cout << "  No scans recorded yet.\n";
            pauseIfInteractive();
            return;
        }

        for (int i = 0; i < entries.size(); ++i) {
            const ScanLogEntry& e = entries[i];
            std::string color = "\033[92m";
            if (e.verdict.getLevel() == VerdictLevel::Malicious) {
                color = "\033[91m";
            } else if (e.verdict.getLevel() == VerdictLevel::Suspicious) {
                color = "\033[93m";
            }
            std::cout << "  [" << i << "] " << e.fileName
                      << " | Checksum: " << e.checksum
                      << " | Verdict: " << color << e.verdict.toString() << "\033[0m"
                      << " (" << e.verdict.getScore() << "/100)"
                      << " | " << e.timestamp << "\n";
        }

        std::cout << "\n  \033[92m[1]\033[0m Manually override a verdict (operator!)\n";
        std::cout << "  \033[92m[2]\033[0m Search history by checksum\n";
        std::cout << "  \033[93m[0]\033[0m Back to main menu\n";
        std::cout << "  Choice: ";

        int subChoice = -1;
        if (!(std::cin >> subChoice)) {
            std::cin.clear();
            std::string discard;
            std::getline(std::cin, discard);
            return;
        }
        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

        if (subChoice == 0) {
            return;
        } else if (subChoice == 1) {
            std::cout << "  Enter record index to override: ";
            int idx = -1;
            if (!(std::cin >> idx) || idx < 0 || idx >= entries.size()) {
                std::cin.clear();
                std::string discard;
                std::getline(std::cin, discard);
                std::cout << "\033[91m  Invalid record index.\033[0m\n";
                continue;
            }
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
            try {
                ScanLogEntry updated = entries[idx];
                Verdict originalVerdict = updated.verdict;
                // Unary operator! flips flagged verdict to cleared or vice versa (§5.9).
                Verdict corrected = !originalVerdict;
                updated.verdict = corrected;
                history.updateAt(idx, updated);
                std::cout << "\033[92m  [+] Overrode entry [" << idx << "] from "
                          << originalVerdict.toString() << " to " << corrected.toString() << ".\033[0m\n";
            } catch (const AppException& ex) {
                view.printError(ex);
            }
        } else if (subChoice == 2) {
            std::cout << "  Enter checksum to search: ";
            long targetSum = 0;
            if (!(std::cin >> targetSum)) {
                std::cin.clear();
                std::string discard;
                std::getline(std::cin, discard);
                continue;
            }
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
            ScanLogEntry found = history.findByChecksum(targetSum);
            if (found.fileName[0] == '\0') {
                std::cout << "  No scan history entry found for checksum " << targetSum << ".\n";
            } else {
                std::cout << "  Latest match: " << found.fileName
                          << " | Verdict: " << found.verdict.toString()
                          << " (" << found.verdict.getScore() << "/100)"
                          << " | Time: " << found.timestamp << "\n";
            }
        } else {
            std::cout << "\033[93m  Please enter 0, 1, or 2.\033[0m\n";
        }
    }
}

void handleSignaturesAndRulesMenu(const std::string& signaturesPath,
                                  const std::string& rulesPath,
                                  const std::string& envPath,
                                  const std::string& exePath,
                                  const ConsoleView& view) {
    while (true) {
        SignatureDatabase db(signaturesPath);
        try {
            db.loadAll();
        } catch (const AppException& ex) {
            view.printError(ex);
            return;
        }

        bool vtConfigured = !VirusTotalScanner::resolveApiKey(envPath).empty();

        std::cout << "\n\033[96m  +--- Threat Intel, Policy & Platform Settings ------------------------+\033[0m\n";
        std::cout << "  Signatures loaded: \033[96m" << db.getCount() << "\033[0m"
                  << " | VirusTotal: " << (vtConfigured ? "\033[92mEnabled\033[0m" : "\033[93mDisabled\033[0m") << "\n\n";
        std::cout << "  \033[92m[1]\033[0m List all signatures\n";
        std::cout << "  \033[92m[2]\033[0m Add signature (from file, SHA-256 hash, or checksum)\n";
        std::cout << "  \033[92m[3]\033[0m Update signature label (in-place seekp)\n";
        std::cout << "  \033[92m[4]\033[0m Remove signature\n";
        std::cout << "  \033[92m[5]\033[0m Search signature by checksum or SHA-256\n";
        std::cout << "  \033[92m[6]\033[0m View rules.txt\n";
        std::cout << "  \033[92m[7]\033[0m Add rule to rules.txt\n";
        std::cout << "  \033[96m[8]\033[0m Enter VirusTotal API key (saved locally to .env)\n";
        std::cout << "  \033[96m[9]\033[0m Install Windows Explorer right-click menu\n";
        std::cout << "  \033[96m[10]\033[0m Uninstall Windows Explorer right-click menu\n";
        std::cout << "  \033[93m[0]\033[0m Back to main menu\n";
        std::cout << "  Choice: ";

        int subChoice = -1;
        if (!(std::cin >> subChoice)) {
            std::cin.clear();
            std::string discard;
            std::getline(std::cin, discard);
            return;
        }
        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

        if (subChoice == 0) {
            return;
        }

        try {
            if (subChoice == 1) {
                std::ifstream csvIn(signaturesPath.c_str());
                std::string line;
                ReportPrinter printer;
                while (std::getline(csvIn, line)) {
                    if (line.empty() || line[0] == '#') {
                        continue;
                    }
                    std::size_t comma1 = line.find(',');
                    if (comma1 == std::string::npos) {
                        continue;
                    }
                    long sumVal = std::atol(line.substr(0, comma1).c_str());
                    const Signature* sig = nullptr;
                    if (sumVal != 0) {
                        sig = db.search(sumVal);
                    } else {
                        std::size_t comma2 = line.find(',', comma1 + 1);
                        std::size_t comma3 = (comma2 != std::string::npos) ? line.find(',', comma2 + 1) : std::string::npos;
                        if (comma3 != std::string::npos) {
                            sig = db.searchByHash(line.substr(comma3 + 1));
                        }
                    }
                    if (sig != nullptr) {
                        printer.printFormatted(*sig);
                    }
                }
            } else if (subChoice == 2) {
                std::cout << "  Enter file path, 64-char SHA-256 hash, or numeric checksum: ";
                std::string input;
                std::getline(std::cin, input);
                input = cleanUserPath(input);
                if (input.empty()) {
                    continue;
                }

                long checksumVal = 0;
                std::string sha256Val = "";
                bool isAllDigits = true;
                for (int i = 0; i < static_cast<int>(input.size()); ++i) {
                    if (input[i] < '0' || input[i] > '9') {
                        isAllDigits = false;
                        break;
                    }
                }

                if (isHexSha256(input)) {
                    sha256Val = input;
                } else if (isAllDigits) {
                    checksumVal = std::atol(input.c_str());
                } else {
                    checksumVal = Checksum::compute(input);
                    sha256Val = Checksum::computeSha256(input);
                    std::cout << "  Computed checksum: " << checksumVal << "\n";
                    std::cout << "  Computed SHA-256 : " << sha256Val << "\n";
                }

                std::cout << "  Enter threat label (no commas): ";
                std::string label;
                std::getline(std::cin, label);
                if (label.empty()) {
                    label = "User-Flagged-Threat";
                }

                db.addSignature(Signature(checksumVal, label, currentDateIso(), sha256Val));
                std::cout << "\033[92m  [+] Signature added to " << signaturesPath << ".\033[0m\n";
            } else if (subChoice == 3) {
                std::cout << "  Enter checksum to update: ";
                long sumVal = 0;
                if (!(std::cin >> sumVal)) {
                    std::cin.clear();
                    std::string discard;
                    std::getline(std::cin, discard);
                    continue;
                }
                std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
                std::cout << "  Enter new label: ";
                std::string newLabel;
                std::getline(std::cin, newLabel);
                db.updateSignature(sumVal, newLabel);
                std::cout << "\033[92m  [+] Updated signature in-place.\033[0m\n";
            } else if (subChoice == 4) {
                std::cout << "  Enter checksum to remove: ";
                long sumVal = 0;
                if (!(std::cin >> sumVal)) {
                    std::cin.clear();
                    std::string discard;
                    std::getline(std::cin, discard);
                    continue;
                }
                std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
                db.removeSignature(sumVal);
                std::cout << "\033[92m  [+] Removed signature " << sumVal << ".\033[0m\n";
            } else if (subChoice == 5) {
                std::cout << "  Enter checksum or 64-char SHA-256 hash to search: ";
                std::string query;
                std::getline(std::cin, query);
                query = cleanUserPath(query);
                const Signature* sig = isHexSha256(query)
                    ? db.searchByHash(query)
                    : db.search(std::atol(query.c_str()));
                if (sig == nullptr) {
                    std::cout << "  No signature found for query: " << query << ".\n";
                } else {
                    std::cout << "  Found: " << *sig << "\n";
                }
            } else if (subChoice == 6) {
                std::ifstream rulesIn(rulesPath.c_str());
                std::string line;
                std::cout << "\n  --- " << rulesPath << " ---\n";
                while (std::getline(rulesIn, line)) {
                    std::cout << "  " << line << "\n";
                }
            } else if (subChoice == 7) {
                std::cout << "  Enter rule (e.g. EXTENSION .js BLOCK or SIZE > 10MB WARN): ";
                std::string ruleLine;
                std::getline(std::cin, ruleLine);
                if (!ruleLine.empty()) {
                    std::ofstream rulesOut(rulesPath.c_str(), std::ios::app);
                    if (rulesOut.is_open()) {
                        rulesOut << ruleLine << "\n";
                        rulesOut.close();
                        std::cout << "\033[92m  [+] Rule appended to " << rulesPath << ".\033[0m\n";
                    }
                }
            } else if (subChoice == 8) {
                promptAndSaveVirusTotalKey(envPath);
            } else if (subChoice == 9) {
                ContextMenuInstaller::install(exePath);
            } else if (subChoice == 10) {
                ContextMenuInstaller::uninstall();
            } else {
                std::cout << "\033[93m  Invalid choice. Enter 0-10.\033[0m\n";
            }
        } catch (const AppException& ex) {
            view.printError(ex);
        }
    }
}

} // namespace

int main(int argc, char* argv[]) {
    ConsoleView::enableAnsiColors();
    ConsoleView view;

    DynamicArray<std::string> args = collectUtf8Args(argc, argv);
    std::string exeArg = (args.size() > 0) ? args[0] : "";
    std::string appDir = getExecutableDirectory(exeArg.c_str());
    std::string signaturesPath = appDir + "/signatures.csv";
    std::string historyPath = appDir + "/history.dat";
    std::string quarantineFolder = appDir + "/quarantine";
    std::string rulesPath = appDir + "/rules.txt";
    std::string envPath = appDir + "/.env";

    ensureDefaultConfigFiles(signaturesPath, rulesPath);

    bool pauseAfterScan = false;
    try {
        if (args.size() > 1) {
            std::string targetPath = "";
            for (int i = 1; i < args.size(); ++i) {
                std::string arg = args[i];
                if (arg == "--install-context-menu") {
                    ContextMenuInstaller::install(exeArg);
                    return 0;
                }
                if (arg == "--uninstall-context-menu") {
                    ContextMenuInstaller::uninstall();
                    return 0;
                }
                if (arg == "--set-vt-key") {
                    promptAndSaveVirusTotalKey(envPath);
                    return 0;
                }
                if (arg == "--demo-hybrid") {
                    runHybridAssetDemo();
                    return 0;
                }
                if (arg == "--paused") {
                    pauseAfterScan = true;
                } else if (targetPath.empty()) {
                    targetPath = arg;
                }
            }

            if (!targetPath.empty()) {
                if (pauseAfterScan) {
                    ConsoleView::printBanner();
                }
                std::cout << "\n\033[96m  [AllClear] Inspecting:\033[0m " << targetPath << "\n";
                try {
                    std::string sha = Checksum::computeSha256(targetPath);
                    std::cout << "\033[90m  [AllClear] SHA-256   :\033[0m " << sha << "\n";
                } catch (const AppException&) {
                    // Let FileController throw the primary file-open exception cleanly.
                }
                FileController controller(signaturesPath, historyPath, quarantineFolder, rulesPath);
                Verdict verdict = controller.processFile(targetPath);
                if (verdict.getLevel() == VerdictLevel::Malicious) {
                    std::cout << "\033[1;91m  [!] File classified MALICIOUS and moved to: "
                              << quarantineFolder << "\033[0m\n\n";
                }
            }

            if (pauseAfterScan) {
                std::cout << "\033[90m  Press Enter to close window...\033[0m";
                std::cin.get();
            }
            return 0;
        }

        // Interactive menu loop when no arguments are passed (§7.2)
        ConsoleView::printBanner();
        printStatusStrip(signaturesPath, envPath, quarantineFolder);

        int choice = 0;
        while (choice != 4) {
            view.printMenu();
            if (!(std::cin >> choice)) {
                std::cin.clear();
                std::string discard;
                std::getline(std::cin, discard);
                continue;
            }
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

            if (choice == 1) {
                std::cout << "\n  Enter target file path to inspect (or drag & drop): ";
                std::string rawPath;
                std::getline(std::cin, rawPath);
                std::string filePath = cleanUserPath(rawPath);
                if (filePath.empty()) {
                    continue;
                }

                try {
                    try {
                        std::cout << "\033[90m  [AllClear] SHA-256: " << Checksum::computeSha256(filePath) << "\033[0m\n";
                    } catch (const AppException&) {
                    }
                    FileController controller(signaturesPath, historyPath, quarantineFolder, rulesPath);
                    Verdict verdict = controller.processFile(filePath);
                    if (verdict.getLevel() == VerdictLevel::Malicious) {
                        std::cout << "\033[1;91m  [!] File classified MALICIOUS and moved to: "
                                  << quarantineFolder << "\033[0m\n\n";
                    }
                } catch (const AppException& ex) {
                    view.printError(ex);
                }
                pauseIfInteractive();
            } else if (choice == 2) {
                handleScanHistoryMenu(historyPath, view);
            } else if (choice == 3) {
                handleSignaturesAndRulesMenu(signaturesPath, rulesPath, envPath, exeArg, view);
            } else if (choice == 4) {
                std::cout << "\n\033[96m  Exiting AllClear. Stay safe!\033[0m\n\n";
            } else {
                std::cout << "\033[93m  Invalid selection. Please choose an option from 1 to 4.\033[0m\n";
            }
        }
    } catch (const AppException& ex) {
        view.printError(ex);
        if (pauseAfterScan) {
            std::cout << "\033[90m  Press Enter to close window...\033[0m";
            std::cin.get();
        }
        return 1;
    } catch (const std::exception& ex) {
        std::cerr << "\n\033[91m  [!] Standard System Error: " << ex.what() << "\033[0m\n";
        if (pauseAfterScan) {
            std::cout << "\033[90m  Press Enter to close window...\033[0m";
            std::cin.get();
        }
        return 1;
    } catch (...) {
        std::cerr << "\n\033[91m  [!] An unhandled internal exception occurred.\033[0m\n";
        if (pauseAfterScan) {
            std::cout << "\033[90m  Press Enter to close window...\033[0m";
            std::cin.get();
        }
        return 1;
    }

    return 0;
}
