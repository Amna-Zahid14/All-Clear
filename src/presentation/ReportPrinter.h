// §9 Topic Traceability: friend classes (23-Oct) — ReportPrinter is declared
//   as a friend inside Signature and uses that access here.
#ifndef REPORT_PRINTER_H
#define REPORT_PRINTER_H

#include "../persistence/SignatureDatabase.h"

// Accesses private fields of Signature directly (friend class relationship
// declared inside Signature) to produce a nicer multi-line report entry.
// Kept as a distinct example from the friend *function* ostream& operator<<
// because the syllabus lists them as two separate topics (§5.10).
class ReportPrinter {
public:
    // Prints a formatted multi-line block for one Signature using its private
    // fields — legal only because Signature declares: friend class ReportPrinter;
    void printFormatted(const Signature& sig) const;
};

#endif // REPORT_PRINTER_H
