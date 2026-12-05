// §9 Topic Traceability: encapsulation / presentation separation; colored
//   boxed output via ANSI codes; static member function (25-Sep, 11-Sep)
#include "ConsoleView.h"
#include <iostream>
#include <iomanip>
#include <sstream>

#ifdef _WIN32
#include <windows.h>
#endif

namespace {

bool gAnsiSupported = true;

std::string ansiCode(const char* code) {
    if (!gAnsiSupported) {
        return "";
    }
    return std::string(code);
}

std::string buildRiskMeter(int score) {
    int clamped = score;
    if (clamped < 0) {
        clamped = 0;
    } else if (clamped > 100) {
        clamped = 100;
    }
    int filled = clamped / 5; // 20-segment bar
    std::string bar = "[";
    for (int i = 0; i < 20; ++i) {
        bar += (i < filled) ? '#' : '-';
    }
    bar += "]";
    return bar;
}

} // namespace

// Enables ANSI color escape codes on Windows via SetConsoleMode
void ConsoleView::enableAnsiColors() {
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut != INVALID_HANDLE_VALUE && hOut != NULL) {
        DWORD dwMode = 0;
        if (GetConsoleMode(hOut, &dwMode)) {
            // 0x0004 = ENABLE_VIRTUAL_TERMINAL_PROCESSING
            dwMode |= 0x0004;
            if (SetConsoleMode(hOut, dwMode)) {
                gAnsiSupported = true;
                return;
            }
        }
        // Only disable ANSI if stdout is a real console that rejected VT mode;
        // if stdout is redirected/piped (GetConsoleMode fails), keep ANSI codes
        // or let Windows Terminal render them cleanly.
        DWORD consoleType = GetFileType(hOut);
        if (consoleType == FILE_TYPE_CHAR) {
            gAnsiSupported = false;
        }
    }
#endif
}

// Prints the ASCII art banner logo for AllClear
void ConsoleView::printBanner() {
    std::string cyan = ansiCode("\033[96m");
    std::string boldCyan = ansiCode("\033[1;96m");
    std::string yellow = ansiCode("\033[93m");
    std::string dim = ansiCode("\033[90m");
    std::string reset = ansiCode("\033[0m");

    std::cout << "\n"
              << cyan << "  +======================================================================+\n" << reset
              << cyan << "  |" << boldCyan << "      _    _     _       ____ _     _____    _    ____                " << cyan << "|\n" << reset
              << cyan << "  |" << boldCyan << "     / \\  | |   | |     / ___| |   | ____|  / \\  |  _ \\               " << cyan << "|\n" << reset
              << cyan << "  |" << boldCyan << "    / _ \\ | |   | |    | |   | |   |  _|   / _ \\ | |_) |              " << cyan << "|\n" << reset
              << cyan << "  |" << boldCyan << "   / ___ \\| |___| |___ | |___| |___| |___ / ___ \\|  _ <               " << cyan << "|\n" << reset
              << cyan << "  |" << boldCyan << "  /_/   \\_\\_____|_____| \\____|_____|_____/_/   \\_\\_| \\_\\              " << cyan << "|\n" << reset
              << cyan << "  |" << dim  << "                                                                      " << cyan << "|\n" << reset
              << cyan << "  |" << yellow << "   File Safety Checkpoint  " << dim << "|" << yellow << "  Heuristics + SHA-256 + VirusTotal v3    " << cyan << "|\n" << reset
              << cyan << "  +======================================================================+\n" << reset;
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

// Displays the interactive CLI menu loop
void ConsoleView::printMenu() const {
    std::string cyan = ansiCode("\033[96m");
    std::string bold = ansiCode("\033[1m");
    std::string green = ansiCode("\033[92m");
    std::string yellow = ansiCode("\033[93m");
    std::string dim = ansiCode("\033[90m");
    std::string reset = ansiCode("\033[0m");

    std::cout << "\n"
              << cyan << "  +----------------------------------------------------------------------+\n" << reset
              << cyan << "  | " << bold << "MAIN MENU                                                            " << cyan << "|\n" << reset
              << cyan << "  +----------------------------------------------------------------------+\n" << reset
              << cyan << "  |  " << green << "[1]" << reset << " Scan a File               " << dim << "Deep heuristic + SHA-256 + VT check   " << cyan << "|\n" << reset
              << cyan << "  |  " << green << "[2]" << reset << " Scan History & Override   " << dim << "Review past scans or flip verdict     " << cyan << "|\n" << reset
              << cyan << "  |  " << green << "[3]" << reset << " Threat Intel & Settings   " << dim << "Signatures, rules, VT key, Explorer   " << cyan << "|\n" << reset
              << cyan << "  |  " << yellow << "[4]" << reset << " Exit AllClear             " << dim << "Close the safety checkpoint           " << cyan << "|\n" << reset
              << cyan << "  +----------------------------------------------------------------------+\n" << reset
              << bold << "  Select an option [1-4]: " << reset;
}

// Prints the bordered verdict card shown in §7.1
void ConsoleView::printVerdictCard(const FileEntity& file,
                                  const RiskScore& score,
                                  const Verdict& verdict) const {
    std::string reset = ansiCode("\033[0m");
    std::string bold = ansiCode("\033[1m");
    std::string dim = ansiCode("\033[90m");
    std::string colorCode = ansiCode("\033[92m"); // Green for Clean
    std::string badge = "[ CLEAN ]";

    if (verdict.getLevel() == VerdictLevel::Malicious) {
        colorCode = ansiCode("\033[1;91m"); // Bold Bright Red
        badge = "[ MALICIOUS ]";
    } else if (verdict.getLevel() == VerdictLevel::Suspicious) {
        colorCode = ansiCode("\033[1;93m"); // Bold Bright Yellow
        badge = "[ SUSPICIOUS ]";
    } else {
        colorCode = ansiCode("\033[1;92m");
    }

    int displayScore = verdict.getScore();
    std::string meter = buildRiskMeter(displayScore);

    std::cout << "\n" << colorCode << "  +--------------------------------------------------------------------+\n" << reset;
    std::cout << colorCode << "  | " << reset << bold << "File    : " << reset << file.getName()
              << dim << " (" << formatSize(file.getSizeInBytes()) << ")" << reset << "\n";
    std::cout << colorCode << "  | " << reset << bold << "Verdict : " << reset << colorCode << badge << reset << "\n";
    std::cout << colorCode << "  | " << reset << bold << "Risk    : " << reset << colorCode << meter
              << " " << displayScore << "/100" << reset << "\n";
    std::cout << colorCode << "  |" << reset << "\n";
    std::cout << colorCode << "  | " << reset << bold << "Heuristics / Reasoning:" << reset << "\n";

    const DynamicArray<std::string>& reasons = score.getReasons();
    if (reasons.size() == 0) {
        std::cout << colorCode << "  |  " << ansiCode("\033[92m")
                  << "* No suspicious patterns detected. File appears safe." << reset << "\n";
    } else {
        for (int i = 0; i < reasons.size(); ++i) {
            std::cout << colorCode << "  |  " << reset << "* " << reasons[i] << "\n";
        }
    }

    std::cout << colorCode << "  +--------------------------------------------------------------------+\n\n" << reset;
}

// Translates a caught AppException into a plain-language message (§7.3)
void ConsoleView::printError(const AppException& error) const {
    std::string red = ansiCode("\033[1;91m");
    std::string yellow = ansiCode("\033[93m");
    std::string reset = ansiCode("\033[0m");

    std::cerr << "\n" << red << "  [!] AllClear Notice: " << reset << error.what() << "\n";
    std::cerr << yellow << "      Please verify the file path or arguments and try again.\n\n" << reset;
}
