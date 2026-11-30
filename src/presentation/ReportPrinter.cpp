// §9 Topic Traceability: friend classes (23-Oct) — ReportPrinter is declared
//   as a friend inside Signature and uses that access here.
#include "ReportPrinter.h"
#include <iostream>

// Accesses private fields of Signature directly via friend class access
// to produce a formatted multi-line block without public getters (§5.10).
void ReportPrinter::printFormatted(const Signature& sig) const {
    std::cout << "  [Known Threat Signature Entry]\n";
    std::cout << "  |- Checksum Value : " << sig.checksum << "\n";
    std::cout << "  |- Threat Category: " << sig.label << "\n";
    std::cout << "  `- Date Logged    : " << sig.dateAdded << "\n";
}
