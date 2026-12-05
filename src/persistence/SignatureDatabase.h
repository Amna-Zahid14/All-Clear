// §9 Topic Traceability: friend functions, friend classes, file handling /
//   CRUD on CSV, seekp in-place edit, methods defined outside class (03-Dec,
//   04-Dec, 10-Dec, 23-Oct)
#ifndef SIGNATURE_DATABASE_H
#define SIGNATURE_DATABASE_H

#include <string>
#include <iostream>
#include "../core/DynamicArray.h"
#include "../core/AppException.h"

// Forward declaration — ReportPrinter is a friend class (§5.10).
class ReportPrinter;

// One entry in the known-bad signatures CSV.
class Signature {
private:
    long checksum;
    std::string label;
    std::string dateAdded;
    std::string sha256;

public:
    Signature();
    Signature(long checksum, const std::string& label, const std::string& dateAdded);
    Signature(long checksum, const std::string& label, const std::string& dateAdded, const std::string& sha256);

    long getChecksum() const;
    std::string getLabel() const;
    std::string getDateAdded() const;
    std::string getSha256() const;

    // Friend function — compact single-line print without exposing every field
    // via a public getter (§9: 23-Oct, demonstrates friend functions).
    friend std::ostream& operator<<(std::ostream& out, const Signature& sig);

    // Friend class declaration — ReportPrinter::printFormatted reaches private
    // fields directly for a nicer multi-line report entry (§9: 23-Oct,
    // demonstrates friend classes as a separate topic from friend functions).
    friend class ReportPrinter;
};

// Manages the CSV file of known-bad signatures with full CRUD.
// updateSignature edits the row in-place with seekp rather than rewriting
// the whole file — demonstrates the random-access lecture topic (§9: 10-Dec).
class SignatureDatabase {
private:
    std::string filePath;
    DynamicArray<Signature> signatures;

public:
    explicit SignatureDatabase(const std::string& filePath);

    void loadAll();
    void saveAll();

    // Throws DuplicateSignatureException if the checksum already exists.
    void addSignature(const Signature& sig);

    // Throws InvalidRecordException if the checksum is not found.
    void removeSignature(long checksum);

    // Edits the matching row in-place with seekp; throws InvalidRecordException
    // if not found (§9: 10-Dec — seekp instead of rewriting the whole file).
    void updateSignature(long checksum, const std::string& newLabel);

    // Returns a pointer to the matching Signature, or nullptr if not found.
    const Signature* search(long checksum) const;

    // Searches by lowercase 64-char SHA-256 hash, or returns nullptr if not found.
    const Signature* searchByHash(const std::string& sha256) const;

    int getCount() const;
};

#endif // SIGNATURE_DATABASE_H
