// §9 Topic Traceability: encapsulation / presentation separation; colored
//   boxed output via ANSI codes; static member function (25-Sep, 11-Sep)
#include "ConsoleView.h"
#include <iostream>
#include <iomanip>
#include <sstream>

#ifdef _WIN32
#include <windows.h>
#endif

// Enables ANSI color escape codes on Windows via SetConsoleMode
void ConsoleView::enableAnsiColors() {
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut != INVALID_HANDLE_VALUE) {
        DWORD dwMode = 0;
        if (GetConsoleMode(hOut, &dwMode)) {
            // 0x0004 = ENABLE_VIRTUAL_TERMINAL_PROCESSING
            dwMode |= 0x0004;
            SetConsoleMode(hOut, dwMode);
        }
    }
#endif
}

// Converts raw byte count to a human-readable string (e.g. "2.3 MB")
std::string ConsoleView::formatSize(long bytes) const {
    std::ostringstream oss;
    if (bytes < 1024) {
        oss << bytes << " B";
    } else if (bytes < 1024 * 1024) {
        oss << std::fixed << std::setprecision(1) << (bytes / 1024.0) << " KB";
    } else {
        oss << std::fixed << std::setprecision(1) << (bytes / (1024.0 * 1024.0)) << " MB";
    }
    return oss.str();
}

// Displays the interactive CLI menu loop (§7.2)
void ConsoleView::printMenu() const {
    std::cout << "\n==================================================\n";
    std::cout << "AllClear — what would you like to do?\n";
    std::cout << "  1) Scan a file\n";
    std::cout << "  2) View scan history\n";
    std::cout << "  3) Manage signatures / rules\n";
    std::cout << "  4) Exit\n";
    std::cout << "==================================================\n";
    std::cout << "Enter choice: ";
}

// Prints the bordered verdict card shown in §7.1
void ConsoleView::printVerdictCard(const FileEntity& file,
                                  const RiskScore& score,
                                  const Verdict& verdict) const {
    const std::string RESET = "\033[0m";
    std::string colorCode = "\033[32m"; // default Green for Clean
    std::string verdictStr = "CLEAN";

    if (verdict.getLevel() == VerdictLevel::Malicious) {
        colorCode = "\033[31m"; // Red
        verdictStr = "MALICIOUS";
    } else if (verdict.getLevel() == VerdictLevel::Suspicious) {
        colorCode = "\033[33m"; // Yellow
        verdictStr = "SUSPICIOUS";
    }

    std::cout << "\n+-------------------------------------------------------------+\n";
    std::cout << "| File: " << file.getName() << " (" << formatSize(file.getSizeInBytes()) << ")\n";
    std::cout << "| Verdict: " << colorCode << verdictStr << RESET
              << " (Score: " << verdict.getScore() << "/100)\n";
    std::cout << "|\n";
    std::cout << "| Heuristics / Reasoning:\n";

    const DynamicArray<std::string>& reasons = score.getReasons();
    if (reasons.size() == 0) {
        std::cout << "|  - No suspicious patterns detected. File appears safe.\n";
    } else {
        for (int i = 0; i < reasons.size(); ++i) {
            std::cout << "|  - " << reasons[i] << "\n";
        }
    }

    std::cout << "+-------------------------------------------------------------+\n\n";
}

// Translates a caught AppException into a plain-language message (§7.3)
void ConsoleView::printError(const AppException& error) const {
    std::cerr << "\n[!] AllClear Notice: " << error.what() << "\n";
    std::cerr << "    Please verify the file path or arguments and try again.\n\n";
}
