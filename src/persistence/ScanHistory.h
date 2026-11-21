// §9 Topic Traceability: binary I/O CRUD, seekg/seekp/tellg/tellp,
//   object serialization and deserialization (11-Dec, 17-Dec, 18-Dec)
#ifndef SCAN_HISTORY_H
#define SCAN_HISTORY_H

#include <string>
#include <fstream>
#include "../core/Verdict.h"
#include "../core/DynamicArray.h"

// Fixed-size binary record — every field written/read as raw bytes so the
// file can be seeked to any record by byte offset (§9: 11-Dec, 17-Dec).
class ScanLogEntry {
public:
    char fileName[256];   // fixed width for binary seek arithmetic
    long checksum;
    Verdict verdict;
    char timestamp[32];   // fixed width

    ScanLogEntry();

    // Object serialization — writes this entry as raw bytes (§9: 18-Dec).
    void writeTo(std::ofstream& out) const;

    // Object deserialization — reads raw bytes back into this entry (§9: 18-Dec).
    void readFrom(std::ifstream& in);
};

// Binary history file with full CRUD using seekg/seekp/tellg/tellp so each
// method jumps directly to a record's byte offset rather than re-reading the
// whole file — this is the core point of the random-access lecture (§9: 11-Dec).
class ScanHistory {
private:
    std::string filePath;

public:
    explicit ScanHistory(const std::string& filePath);

    void append(const ScanLogEntry& entry);
    DynamicArray<ScanLogEntry> readAll() const;

    // Overwrites the record at position index in-place (seekp to byte offset).
    void updateAt(int index, const ScanLogEntry& entry);

    // Marks the record at position index as deleted (tombstone byte).
    void deleteAt(int index);

    // Seeks through the file looking for a matching checksum.
    ScanLogEntry findByChecksum(long checksum) const;
};

#endif // SCAN_HISTORY_H
