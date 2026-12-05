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

int countUtf8Columns(const std::string& text) {
    int cols = 0;
    for (std::size_t i = 0; i < text.size(); ++i) {
        unsigned char uch = static_cast<unsigned char>(text[i]);
        if ((uch & 0xC0) != 0x80) {
            ++cols;
        }
    }
    return cols;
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

void printCardLine(const std::string& borderCol,
                   const std::string& bgDark,
                   const std::string& content,
                   int visibleLen,
                   int innerWidth) {
    std::string reset = ansiCode("\033[0m");
    int pad = innerWidth - visibleLen;
    if (pad < 0) {
        pad = 0;
    }
    std::cout << "  " << bgDark << borderCol << "│ " << reset << bgDark << content
              << std::string(static_cast<std::size_t>(pad), ' ')
              << borderCol << " │" << reset << "\n";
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
        DWORD consoleType = GetFileType(hOut);
        if (consoleType == FILE_TYPE_CHAR) {
            gAnsiSupported = false;
        }
    }
#endif
}

// Prints the ASCII art banner logo for AllClear
void ConsoleView::printBanner() {
    std::string bg = ansiCode("\033[48;2;5;3;10m");
    std::string purple = ansiCode("\033[38;2;138;43;226m");
    std::string title = ansiCode("\033[1;38;2;243;236;255m");
    std::string lavender = ansiCode("\033[38;2;217;204;255m");
    std::string reset = ansiCode("\033[0m");

    std::cout << "\n"
              << "  " << bg << purple << "╭──────────────────────────────────────────────────────────────────╮" << reset << "\n"
              << "  " << bg << purple << "│   " << title << "ALLCLEAR" << lavender << "  —  Malware & Virus Scanner                       " << purple << "│" << reset << "\n"
              << "  " << bg << purple << "╰──────────────────────────────────────────────────────────────────╯" << reset << "\n";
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
    std::string bg = ansiCode("\033[48;2;5;3;10m");
    std::string purple = ansiCode("\033[38;2;138;43;226m");
    std::string hdr = ansiCode("\033[1;38;2;168;85;247m");
    std::string green = ansiCode("\033[1;38;2;34;255;58m");
    std::string text = ansiCode("\033[38;2;243;236;255m");
    std::string reset = ansiCode("\033[0m");

    std::cout << "\n"
              << "  " << bg << purple << "╭─ " << hdr << "MAIN MENU" << purple << " ────────────────────────────────────────────────────╮" << reset << "\n"
              << "  " << bg << purple << "│  " << green << "[1]" << text << " Scan a File                                                " << purple << "│" << reset << "\n"
              << "  " << bg << purple << "│  " << green << "[2]" << text << " Scan History & Override                                    " << purple << "│" << reset << "\n"
              << "  " << bg << purple << "│  " << green << "[3]" << text << " Threat Intel & Settings                                    " << purple << "│" << reset << "\n"
              << "  " << bg << purple << "│  " << green << "[4]" << text << " Exit AllClear                                              " << purple << "│" << reset << "\n"
              << "  " << bg << purple << "╰──────────────────────────────────────────────────────────────────╯" << reset << "\n"
              << "  Select an option [1-4]: ";
}

// Prints the bordered verdict card matching the dark-purple #05030A theme
void ConsoleView::printVerdictCard(const FileEntity& file,
                                  const RiskScore& score,
                                  const Verdict& verdict) const {
    std::string reset = ansiCode("\033[0m");
    std::string bg = ansiCode("\033[48;2;5;3;10m");
    std::string border = ansiCode("\033[38;2;138;43;226m");
    std::string accent = ansiCode("\033[38;2;123;47;247m");
    std::string hdrCol = ansiCode("\033[1;38;2;168;85;247m");
    std::string white = ansiCode("\033[1;38;2;243;236;255m");
    std::string lavender = ansiCode("\033[38;2;217;204;255m");

    std::string statusColor = ansiCode("\033[1;38;2;34;255;58m"); // Neon green for Clean
    std::string badge = "[ CLEAN ]";
    if (verdict.getLevel() == VerdictLevel::Malicious) {
        statusColor = ansiCode("\033[1;38;2;255;95;86m"); // #FF5F56
        badge = "[ MALICIOUS ]";
    } else if (verdict.getLevel() == VerdictLevel::Suspicious) {
        statusColor = ansiCode("\033[1;38;2;255;189;46m"); // #FFBD2E
        badge = "[ SUSPICIOUS ]";
    }

    int displayScore = verdict.getScore();
    std::string meter = buildRiskMeter(displayScore);
    std::string sizeStr = formatSize(file.getSizeInBytes());

    const int INNER_W = 74;
    std::string hRule;
    for (int i = 0; i < INNER_W + 2; ++i) {
        hRule += "─";
    }

    std::cout << "\n  " << bg << border << "╭" << hRule << "╮" << reset << "\n";

    std::string filePlain = "File    : " + file.getName() + " (" + sizeStr + ")";
    if (countUtf8Columns(filePlain) > INNER_W) {
        filePlain = filePlain.substr(0, static_cast<std::size_t>(INNER_W - 3)) + "...";
    }
    printCardLine(border, bg,
                  white + "File    : " + lavender + filePlain.substr(10),
                  countUtf8Columns(filePlain), INNER_W);

    std::string verdictPlain = "Verdict : " + badge;
    printCardLine(border, bg,
                  white + "Verdict : " + statusColor + badge,
                  countUtf8Columns(verdictPlain), INNER_W);

    std::ostringstream scoreOss;
    scoreOss << meter << " " << displayScore << "/100";
    std::string scoreText = scoreOss.str();
    printCardLine(border, bg,
                  white + "Risk    : " + statusColor + scoreText,
                  10 + countUtf8Columns(scoreText), INNER_W);

    printCardLine(border, bg, "", 0, INNER_W);
    printCardLine(border, bg, hdrCol + "Heuristics / Reasoning:", 23, INNER_W);

    const DynamicArray<std::string>& reasons = score.getReasons();
    if (reasons.size() == 0) {
        std::string safeMsg = "No suspicious patterns detected. File appears safe.";
        printCardLine(border, bg,
                      statusColor + "● " + lavender + safeMsg,
                      2 + countUtf8Columns(safeMsg), INNER_W);
    } else {
        for (int i = 0; i < reasons.size(); ++i) {
            std::string r = reasons[i];
            if (countUtf8Columns(r) > INNER_W - 3) {
                r = r.substr(0, static_cast<std::size_t>(INNER_W - 6)) + "...";
            }
            printCardLine(border, bg,
                          accent + "● " + lavender + r,
                          2 + countUtf8Columns(r), INNER_W);
        }
    }

    std::cout << "  " << bg << border << "╰" << hRule << "╯" << reset << "\n\n";
}

// Translates a caught AppException into a plain-language message (§7.3)
void ConsoleView::printError(const AppException& error) const {
    std::string bg = ansiCode("\033[48;2;5;3;10m");
    std::string red = ansiCode("\033[1;38;2;255;95;86m");
    std::string lavender = ansiCode("\033[38;2;217;204;255m");
    std::string reset = ansiCode("\033[0m");

    std::cerr << "\n  " << bg << red << "[!] AllClear Notice: " << lavender << error.what() << reset << "\n";
    std::cerr << "  " << bg << lavender << "    Please verify the file path or arguments and try again." << reset << "\n\n";
}
