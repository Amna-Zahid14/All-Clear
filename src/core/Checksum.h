// §9 Topic Traceability: function overloading, default parameters, binary
//   operator overloading (03-Sep, 06-Nov)
#ifndef CHECKSUM_H
#define CHECKSUM_H

#include <string>

// Hand-written additive/rotating checksum — deliberately NOT cryptographic
// (see §2.4). Adequate for telling two files apart in a coursework demo.
class Checksum {
private:
    long value;

public:
    Checksum();
    explicit Checksum(long value);

    long getValue() const;

    // Overloaded: with an explicit blockSize parameter (demonstrates default
    // parameters and function overloading — §9: 03-Sep).
    static long compute(const std::string& path, int blockSize = 1024);

    // Second overload: single-pass version with no blockSize — the second
    // form required to demonstrate actual overloading (not just a default).
    static long compute(const std::string& path, bool singlePass);

    // Pure-C++ FIPS 180-4 SHA-256 hash over a file or raw byte buffer —
    // used for exact virus hash matching and VirusTotal lookups.
    static std::string computeSha256(const std::string& path);
    static std::string computeSha256(const char* buffer, int length);

    // Binary operator== — demonstrates binary operator overloading (§9: 06-Nov).
    bool operator==(const Checksum& other) const;
};

#endif // CHECKSUM_H
