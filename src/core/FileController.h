// §9 Topic Traceability: composition, aggregation, association (02-Oct);
//   runtime polymorphism via Scanner* array (12-Nov); virtual destructor /
//   explicit new-delete for aggregated scanners (13-Nov)
#ifndef FILE_CONTROLLER_H
#define FILE_CONTROLLER_H

#include <string>
#include "../persistence/SignatureDatabase.h"
#include "../persistence/ScanHistory.h"
#include "../persistence/QuarantineManager.h"
#include "../core/DynamicArray.h"
#include "../core/Verdict.h"
#include "../scanners/Scanner.h"

// Composition root — owns or holds every major subsystem.
// Composition (owns and manages lifetime):
//   SignatureDatabase, ScanHistory, QuarantineManager
// Aggregation (holds Scanner* pointers; allocated in ctor, deleted in dtor —
//   the simplest correct ownership choice given no smart pointers, §5.16):
//   DynamicArray<Scanner*> scanners
class FileController {
private:
    SignatureDatabase database;      // composition
    ScanHistory history;             // composition
    QuarantineManager quarantine;    // composition
    DynamicArray<Scanner*> scanners; // aggregation — raw pointers, explicit new/delete

public:
    FileController(const std::string& signaturesPath,
                   const std::string& historyPath,
                   const std::string& quarantineFolder,
                   const std::string& rulesPath);

    // Destructor deletes every Scanner* in the array — required because raw
    // pointers own the objects and the compiler default would leak them.
    ~FileController();

    // Reads the file once into RawFileData, runs every scanner, folds results
    // via RiskScore::operator+, classifies, logs, quarantines if Malicious,
    // then returns the Verdict to ConsoleView.
    Verdict processFile(const std::string& path);
};

#endif // FILE_CONTROLLER_H
