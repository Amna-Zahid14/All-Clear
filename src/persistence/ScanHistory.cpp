// §9 Topic Traceability: binary I/O CRUD, seekg/seekp/tellg/tellp,
//   object serialization and deserialization (11-Dec, 17-Dec, 18-Dec)
#include "ScanHistory.h"
#include "../core/AppException.h"
#include <cstring>

namespace {

const std::streamoff RECORD_SIZE = static_cast<std::streamoff>(
    256 + sizeof(long) + sizeof(int) + sizeof(int) + 32
);

} // namespace

ScanLogEntry::ScanLogEntry() : checksum(0), verdict() {
    for (int i = 0; i < 256; ++i) {
        fileName[i] = '\0';
    }
    for (int i = 0; i < 32; ++i) {
        timestamp[i] = '\0';
    }
}

void ScanLogEntry::writeTo(std::ofstream& out) const {
    // Write each field explicitly rather than sizeof(ScanLogEntry) so struct
    // padding never varies across compilers and std::string inside Verdict stays safe.
    out.write(fileName, 256);
    out.write(reinterpret_cast<const char*>(&checksum), sizeof(long));

    int levelVal = static_cast<int>(verdict.getLevel());
    int scoreVal = verdict.getScore();
    out.write(reinterpret_cast<const char*>(&levelVal), sizeof(int));
    out.write(reinterpret_cast<const char*>(&scoreVal), sizeof(int));

    out.write(timestamp, 32);
}

void ScanLogEntry::readFrom(std::ifstream& in) {
    in.read(fileName, 256);
    in.read(reinterpret_cast<char*>(&checksum), sizeof(long));

    int levelVal = 0;
    int scoreVal = 0;
    in.read(reinterpret_cast<char*>(&levelVal), sizeof(int));
    in.read(reinterpret_cast<char*>(&scoreVal), sizeof(int));

    VerdictLevel level = VerdictLevel::Clean;
    if (levelVal == static_cast<int>(VerdictLevel::Suspicious)) {
        level = VerdictLevel::Suspicious;
    } else if (levelVal == static_cast<int>(VerdictLevel::Malicious)) {
        level = VerdictLevel::Malicious;
    }
    verdict = Verdict(level, scoreVal);

    in.read(timestamp, 32);
}

ScanHistory::ScanHistory(const std::string& filePath) : filePath(filePath) {
}

void ScanHistory::append(const ScanLogEntry& entry) {
    std::ofstream out(filePath.c_str(), std::ios::binary | std::ios::app);
    if (!out.is_open()) {
        throw FileNotFoundException(filePath);
    }
    entry.writeTo(out);
    out.close();
}

DynamicArray<ScanLogEntry> ScanHistory::readAll() const {
    DynamicArray<ScanLogEntry> entries;
    std::ifstream in(filePath.c_str(), std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        return entries;
    }

    std::streamoff totalBytes = in.tellg();
    in.seekg(0, std::ios::beg);

    int totalRecords = static_cast<int>(totalBytes / RECORD_SIZE);
    for (int i = 0; i < totalRecords; ++i) {
        in.seekg(static_cast<std::streamoff>(i) * RECORD_SIZE, std::ios::beg);
        ScanLogEntry entry;
        entry.readFrom(in);
        // Skip tombstoned records whose first byte was zeroed by deleteAt().
        if (entry.fileName[0] != '\0') {
            entries.add(entry);
        }
    }

    return entries;
}

void ScanHistory::updateAt(int index, const ScanLogEntry& entry) {
    if (index < 0) {
        throw InvalidRecordException("ScanHistory index cannot be negative");
    }

    std::ifstream sizeCheck(filePath.c_str(), std::ios::binary | std::ios::ate);
    if (!sizeCheck.is_open()) {
        throw FileNotFoundException(filePath);
    }
    std::streamoff totalBytes = sizeCheck.tellg();
    sizeCheck.close();

    std::streamoff targetOffset = static_cast<std::streamoff>(index) * RECORD_SIZE;
    if (targetOffset + RECORD_SIZE > totalBytes) {
        throw InvalidRecordException("ScanHistory index out of range for updateAt");
    }

    // Open with ios::in | ios::out so existing records are preserved and seekp jumps in-place.
    std::ofstream out(filePath.c_str(), std::ios::binary | std::ios::in | std::ios::out);
    if (!out.is_open()) {
        throw FileNotFoundException(filePath);
    }
    out.seekp(targetOffset, std::ios::beg);
    entry.writeTo(out);
    out.close();
}

void ScanHistory::deleteAt(int index) {
    if (index < 0) {
        throw InvalidRecordException("ScanHistory index cannot be negative");
    }

    std::ifstream sizeCheck(filePath.c_str(), std::ios::binary | std::ios::ate);
    if (!sizeCheck.is_open()) {
        throw FileNotFoundException(filePath);
    }
    std::streamoff totalBytes = sizeCheck.tellg();
    sizeCheck.close();

    std::streamoff targetOffset = static_cast<std::streamoff>(index) * RECORD_SIZE;
    if (targetOffset + RECORD_SIZE > totalBytes) {
        throw InvalidRecordException("ScanHistory index out of range for deleteAt");
    }

    // Write tombstone null byte at the start of the record rather than rewriting the file.
    std::ofstream out(filePath.c_str(), std::ios::binary | std::ios::in | std::ios::out);
    if (!out.is_open()) {
        throw FileNotFoundException(filePath);
    }
    out.seekp(targetOffset, std::ios::beg);
    char tombstone = '\0';
    out.write(&tombstone, 1);
    out.close();
}

ScanLogEntry ScanHistory::findByChecksum(long checksum) const {
    std::ifstream in(filePath.c_str(), std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        return ScanLogEntry();
    }

    std::streamoff totalBytes = in.tellg();
    int totalRecords = static_cast<int>(totalBytes / RECORD_SIZE);

    // Seek backwards from newest record so HistoryTrustScanner sees the latest verdict first.
    for (int i = totalRecords - 1; i >= 0; --i) {
        in.seekg(static_cast<std::streamoff>(i) * RECORD_SIZE, std::ios::beg);
        ScanLogEntry entry;
        entry.readFrom(in);
        if (entry.fileName[0] != '\0' && entry.checksum == checksum) {
            return entry;
        }
    }

    return ScanLogEntry();
}
