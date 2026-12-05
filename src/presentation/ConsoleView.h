// §9 Topic Traceability: encapsulation / presentation separation; colored
//   boxed output via ANSI codes; static member function (25-Sep, 11-Sep)
#ifndef CONSOLE_VIEW_H
#define CONSOLE_VIEW_H

#include <string>
#include "../core/FileEntity.h"
#include "../core/RiskScore.h"
#include "../core/Verdict.h"
#include "../core/AppException.h"
#include "../persistence/SignatureDatabase.h"

// All formatting and cout usage lives here — no other class calls cout directly.
// Keeping presentation separate from logic is the encapsulation lesson applied
// at the architecture level (§5.14).
class ConsoleView {
public:
    // Enables ANSI color escape codes on Windows via SetConsoleMode —
    // falls back silently if the call fails so the output is never broken.
    static void enableAnsiColors();

    // Prints the ASCII art banner logo for the interactive CLI and right-click window.
    static void printBanner();

    void printMenu() const;

    // Prints the bordered verdict card shown in §7.1.
    void printVerdictCard(const FileEntity& file,
                          const RiskScore& score,
                          const Verdict& verdict) const;

    // Translates a caught AppException into a plain-language message —
    // never dumps the raw what() string directly (§7.3).
    void printError(const AppException& error) const;

    // Converts raw byte count to a human-readable string (e.g. "2.3 MB").
    std::string formatSize(long bytes) const;
};

#endif // CONSOLE_VIEW_H
