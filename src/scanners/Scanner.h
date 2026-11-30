// §9 Topic Traceability: runtime polymorphism, base pointer to derived,
//   virtual functions, abstract class, pure virtual, final keyword,
//   virtual destructor (12-Nov, 13-Nov, 19-Nov)
#ifndef SCANNER_H
#define SCANNER_H

#include <string>
#include "../core/FileEntity.h"
#include "../core/RiskScore.h"

// Small struct holding the raw byte buffer and filename read once by
// FileController and passed to every scanner — avoids re-reading the file
// from disk on each scanner call.
struct RawFileData {
    char* buffer;
    int   length;
    std::string fileName;

    RawFileData();
    RawFileData(const RawFileData& other);
    RawFileData& operator=(const RawFileData& other);
    ~RawFileData();
};

// Abstract base — every concrete scanner must supply evaluate() and reason().
// Stored as Scanner* in FileController so dynamic dispatch selects the right
// overriding evaluate() at runtime (§9: 12-Nov).
class Scanner {
public:
    // Virtual destructor — ensures the derived destructor runs when delete
    // is called through a Scanner* (§9: 13-Nov).
    virtual ~Scanner() {}

    // Returns a point contribution (not a bare bool) so FileController can
    // fold results via RiskScore::operator+.
    virtual RiskScore evaluate(const FileEntity& file, const RawFileData& raw) const = 0;

    // Explains the last evaluate() result in plain language for ConsoleView.
    virtual std::string reason() const = 0;
};

#endif // SCANNER_H
