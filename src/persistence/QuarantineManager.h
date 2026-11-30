// §9 Topic Traceability: file handling (plain ifstream/ofstream byte copy),
//   functional requirements §3.8 (malicious verdict → real file action)
#ifndef QUARANTINE_MANAGER_H
#define QUARANTINE_MANAGER_H

#include <string>
#include "../core/Verdict.h"

// Moves a file flagged Malicious into the quarantine/ folder.
// Implements §3.8: the original location must no longer contain the file.
// Uses plain ifstream/ofstream for the byte copy — no external library.
class QuarantineManager {
private:
    std::string quarantineFolder;

public:
    explicit QuarantineManager(const std::string& quarantineFolder);

    // Copies bytes to quarantine/, deletes the original with remove(),
    // logs the new location.
    void quarantine(const std::string& sourcePath, const Verdict& verdict);
};

#endif // QUARANTINE_MANAGER_H
