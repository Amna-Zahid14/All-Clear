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

#ifdef _WIN32
#include <windows.h>
#include <shellapi.h>
#endif

namespace {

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
            sigOut << "# AllClear Known-Bad Signature Database (CSV: checksum,label,dateAdded)\n";
            sigOut << "# Lines beginning with # are comments. You can add or edit entries directly.\n";
            sigOut << "1862580046,EICAR-Standard-Antivirus-Test-File              ,2026-12-01\n";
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
            rulesOut << "ENTROPY > 7.5 WARN\n";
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

void handleScanHistoryMenu(const std::string& historyPath, const ConsoleView& view) {
    ScanHistory history(historyPath);
    DynamicArray<ScanLogEntry> entries = history.readAll();

    std::cout << "\n--- Scan History (" << entries.size() << " record(s)) ---\n";
    if (entries.size() == 0) {
        std::cout << "  No scans recorded yet.\n";
        return;
    }

    for (int i = 0; i < entries.size(); ++i) {
        const ScanLogEntry& e = entries[i];
        std::cout << "  [" << i << "] " << e.fileName
                  << " | Checksum: " << e.checksum
                  << " | Verdict: " << e.verdict.toString()
                  << " (" << e.verdict.getScore() << "/100)"
                  << " | Time: " << e.timestamp << "\n";
    }

    std::cout << "\n  1) Manually override a verdict (operator!)\n";
    std::cout << "  2) Search history by checksum\n";
    std::cout << "  0) Back to main menu\n";
    std::cout << "Choice: ";

    int subChoice = 0;
    if (!(std::cin >> subChoice)) {
        std::cin.clear();
        std::string discard;
        std::getline(std::cin, discard);
        return;
    }

    if (subChoice == 1) {
        std::cout << "Enter record index to override: ";
        int idx = -1;
        if (!(std::cin >> idx) || idx < 0 || idx >= entries.size()) {
            std::cin.clear();
            std::string discard;
            std::getline(std::cin, discard);
            std::cout << "Invalid record index.\n";
            return;
        }
        try {
            ScanLogEntry updated = entries[idx];
            Verdict originalVerdict = updated.verdict;
            // Unary operator! flips flagged verdict to cleared or vice versa (§5.9).
            Verdict corrected = !originalVerdict;
            updated.verdict = corrected;
            history.updateAt(idx, updated);
            std::cout << "[+] Overrode entry [" << idx << "] from "
                      << originalVerdict.toString() << " to " << corrected.toString() << ".\n";
        } catch (const AppException& ex) {
            view.printError(ex);
        }
    } else if (subChoice == 2) {
        std::cout << "Enter checksum to search: ";
        long targetSum = 0;
        if (!(std::cin >> targetSum)) {
            std::cin.clear();
            std::string discard;
            std::getline(std::cin, discard);
            return;
        }
        ScanLogEntry found = history.findByChecksum(targetSum);
        if (found.fileName[0] == '\0') {
            std::cout << "No scan history entry found for checksum " << targetSum << ".\n";
        } else {
            std::cout << "Latest match: " << found.fileName
                      << " | Verdict: " << found.verdict.toString()
                      << " (" << found.verdict.getScore() << "/100)"
                      << " | Time: " << found.timestamp << "\n";
        }
    }
}

void handleSignaturesAndRulesMenu(const std::string& signaturesPath,
                                  const std::string& rulesPath,
                                  const ConsoleView& view) {
    SignatureDatabase db(signaturesPath);
    try {
        db.loadAll();
    } catch (const AppException& ex) {
        view.printError(ex);
        return;
    }

    std::cout << "\n--- Signatures & Policy Rules ---\n";
    std::cout << "  Loaded signatures: " << db.getCount() << "\n";
    std::cout << "  1) List all signatures\n";
    std::cout << "  2) Add signature (from file checksum or manual)\n";
    std::cout << "  3) Update signature label (in-place seekp)\n";
    std::cout << "  4) Remove signature\n";
    std::cout << "  5) Search signature by checksum\n";
    std::cout << "  6) View rules.txt\n";
    std::cout << "  7) Add rule to rules.txt\n";
    std::cout << "  0) Back to main menu\n";
    std::cout << "Choice: ";

    int subChoice = 0;
    if (!(std::cin >> subChoice)) {
        std::cin.clear();
        std::string discard;
        std::getline(std::cin, discard);
        return;
    }
    std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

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
                const Signature* sig = db.search(sumVal);
                if (sig != nullptr) {
                    printer.printFormatted(*sig);
                }
            }
        } else if (subChoice == 2) {
            std::cout << "Enter file path to fingerprint (or numeric checksum): ";
            std::string input;
            std::getline(std::cin, input);
            input = cleanUserPath(input);
            if (input.empty()) {
                return;
            }

            long checksumVal = 0;
            bool isAllDigits = true;
            for (int i = 0; i < static_cast<int>(input.size()); ++i) {
                if (input[i] < '0' || input[i] > '9') {
                    isAllDigits = false;
                    break;
                }
            }

            if (isAllDigits) {
                checksumVal = std::atol(input.c_str());
            } else {
                checksumVal = Checksum::compute(input);
                std::cout << "Computed checksum: " << checksumVal << "\n";
            }

            std::cout << "Enter threat label (no commas): ";
            std::string label;
            std::getline(std::cin, label);
            if (label.empty()) {
                label = "User-Flagged-Threat";
            }

            db.addSignature(Signature(checksumVal, label, currentDateIso()));
            std::cout << "[+] Signature added to " << signaturesPath << ".\n";
        } else if (subChoice == 3) {
            std::cout << "Enter checksum to update: ";
            long sumVal = 0;
            if (!(std::cin >> sumVal)) {
                std::cin.clear();
                std::string discard;
                std::getline(std::cin, discard);
                return;
            }
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
            std::cout << "Enter new label: ";
            std::string newLabel;
            std::getline(std::cin, newLabel);
            db.updateSignature(sumVal, newLabel);
            std::cout << "[+] Updated signature in-place.\n";
        } else if (subChoice == 4) {
            std::cout << "Enter checksum to remove: ";
            long sumVal = 0;
            if (!(std::cin >> sumVal)) {
                std::cin.clear();
                std::string discard;
                std::getline(std::cin, discard);
                return;
            }
            db.removeSignature(sumVal);
            std::cout << "[+] Removed signature " << sumVal << ".\n";
        } else if (subChoice == 5) {
            std::cout << "Enter checksum to search: ";
            long sumVal = 0;
            if (!(std::cin >> sumVal)) {
                std::cin.clear();
                std::string discard;
                std::getline(std::cin, discard);
                return;
            }
            const Signature* sig = db.search(sumVal);
            if (sig == nullptr) {
                std::cout << "No signature found for checksum " << sumVal << ".\n";
            } else {
                std::cout << "Found: " << *sig << "\n";
            }
        } else if (subChoice == 6) {
            std::ifstream rulesIn(rulesPath.c_str());
            std::string line;
            std::cout << "\n--- " << rulesPath << " ---\n";
            while (std::getline(rulesIn, line)) {
                std::cout << "  " << line << "\n";
            }
        } else if (subChoice == 7) {
            std::cout << "Enter rule (e.g. EXTENSION .js BLOCK or SIZE > 10MB WARN): ";
            std::string ruleLine;
            std::getline(std::cin, ruleLine);
            if (!ruleLine.empty()) {
                std::ofstream rulesOut(rulesPath.c_str(), std::ios::app);
                if (rulesOut.is_open()) {
                    rulesOut << ruleLine << "\n";
                    rulesOut.close();
                    std::cout << "[+] Rule appended to " << rulesPath << ".\n";
                }
            }
        }
    } catch (const AppException& ex) {
        view.printError(ex);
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
                std::cout << "\n[AllClear] Inspecting: " << targetPath << "\n";
                FileController controller(signaturesPath, historyPath, quarantineFolder, rulesPath);
                Verdict verdict = controller.processFile(targetPath);
                if (verdict.getLevel() == VerdictLevel::Malicious) {
                    std::cout << "[!] File classified MALICIOUS and moved to: "
                              << quarantineFolder << "\n\n";
                }
            }

            if (pauseAfterScan) {
                std::cout << "Press Enter to close window...";
                std::cin.get();
            }
            return 0;
        }

        // Interactive menu loop when no arguments are passed (§7.2)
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
                std::cout << "Enter target file path to inspect: ";
                std::string rawPath;
                std::getline(std::cin, rawPath);
                std::string filePath = cleanUserPath(rawPath);
                if (filePath.empty()) {
                    continue;
                }

                try {
                    FileController controller(signaturesPath, historyPath, quarantineFolder, rulesPath);
                    Verdict verdict = controller.processFile(filePath);
                    if (verdict.getLevel() == VerdictLevel::Malicious) {
                        std::cout << "[!] File classified MALICIOUS and moved to: "
                                  << quarantineFolder << "\n\n";
                    }
                } catch (const AppException& ex) {
                    view.printError(ex);
                }
            } else if (choice == 2) {
                handleScanHistoryMenu(historyPath, view);
            } else if (choice == 3) {
                handleSignaturesAndRulesMenu(signaturesPath, rulesPath, view);
            } else if (choice == 4) {
                std::cout << "\nExiting AllClear. Stay safe!\n";
            } else {
                std::cout << "Invalid selection. Please choose an option from 1 to 4.\n";
            }
        }
    } catch (const AppException& ex) {
        view.printError(ex);
        if (pauseAfterScan) {
            std::cout << "Press Enter to close window...";
            std::cin.get();
        }
        return 1;
    } catch (const std::exception& ex) {
        std::cerr << "\n[!] Standard System Error: " << ex.what() << "\n";
        if (pauseAfterScan) {
            std::cout << "Press Enter to close window...";
            std::cin.get();
        }
        return 1;
    } catch (...) {
        std::cerr << "\n[!] An unhandled internal exception occurred.\n";
        if (pauseAfterScan) {
            std::cout << "Press Enter to close window...";
            std::cin.get();
        }
        return 1;
    }

    return 0;
}
