// §9 Topic Traceability: runtime polymorphism / concrete derived scanners
//   (12-Nov, 13-Nov, 19-Nov); final keyword on SignatureScanner (13-Nov)
#ifndef CONCRETE_SCANNERS_H
#define CONCRETE_SCANNERS_H

#include <string>
#include "Scanner.h"
#include "../core/RiskScore.h"
#include "../core/FileEntity.h"
#include "../persistence/SignatureDatabase.h"
#include "../persistence/ScanHistory.h"
#include "../core/DynamicArray.h"

// ---- Rule type used by RuleBasedScanner (§5.11) ----
// Defined here because RuleBasedScanner owns a DynamicArray<Rule>.
struct Rule {
    std::string field;
    std::string comparisonOperator;
    std::string value;
    std::string action;
};

// ---- ExtensionScanner ----
// Checks extension against a small built-in risky list (.exe, .bat, .vbs, .scr).
class ExtensionScanner : public Scanner {
public:
    virtual RiskScore evaluate(const FileEntity& file, const RawFileData& raw) const;
    virtual std::string reason() const;
    virtual ~ExtensionScanner();
};

// ---- SignatureScanner (final — no further overriding) ----
// Matches file checksum against SignatureDatabase; marked final to demonstrate
// the final keyword (§9: 13-Nov). Owns a reference to the shared database.
class SignatureScanner final : public Scanner {
private:
    const SignatureDatabase& database;

public:
    explicit SignatureScanner(const SignatureDatabase& database);
    virtual RiskScore evaluate(const FileEntity& file, const RawFileData& raw) const;
    virtual std::string reason() const;
    virtual ~SignatureScanner();
};

// ---- MagicNumberScanner ----
// Detects files whose actual header bytes disagree with their extension
// (e.g. invoice.pdf whose first bytes are MZ, not %PDF).
class MagicNumberScanner : public Scanner {
public:
    virtual RiskScore evaluate(const FileEntity& file, const RawFileData& raw) const;
    virtual std::string reason() const;
    virtual ~MagicNumberScanner();
};

// ---- ExtensionSpoofScanner ----
// Catches double extensions such as invoice.pdf.exe.
class ExtensionSpoofScanner : public Scanner {
public:
    virtual RiskScore evaluate(const FileEntity& file, const RawFileData& raw) const;
    virtual std::string reason() const;
    virtual ~ExtensionSpoofScanner();
};

// ---- UnicodeRTLOScanner ----
// Detects the 3-byte UTF-8 Right-to-Left Override sequence in filenames —
// a real in-the-wild technique used to make gnp.exe display as exe.png.
class UnicodeRTLOScanner : public Scanner {
public:
    virtual RiskScore evaluate(const FileEntity& file, const RawFileData& raw) const;
    virtual std::string reason() const;
    virtual ~UnicodeRTLOScanner();
};

// ---- EncodedPayloadScanner ----
// Flags unusually long contiguous Base64/hex-looking runs inside the file —
// catches the presence of obfuscation itself, without needing to decode it.
class EncodedPayloadScanner : public Scanner {
public:
    virtual RiskScore evaluate(const FileEntity& file, const RawFileData& raw) const;
    virtual std::string reason() const;
    virtual ~EncodedPayloadScanner();
};

// ---- AutoRunTriggerScanner ----
// Checks for literal Office auto-run entry-point names (AutoOpen,
// Document_Open, Workbook_Open) anywhere in the raw bytes. The trigger name
// cannot be renamed without breaking the attack, even if the macro logic is
// heavily obfuscated — this is the direct answer to "what about obfuscated macros?"
class AutoRunTriggerScanner : public Scanner {
public:
    virtual RiskScore evaluate(const FileEntity& file, const RawFileData& raw) const;
    virtual std::string reason() const;
    virtual ~AutoRunTriggerScanner();
};

// ---- EntropyScanner ----
// Computes Shannon entropy over a 256-slot byte-frequency table; unusually
// high, flat entropy suggests packed/encrypted/obfuscated content and catches
// unknown threats by statistical shape rather than known signatures.
class EntropyScanner : public Scanner {
public:
    virtual RiskScore evaluate(const FileEntity& file, const RawFileData& raw) const;
    virtual std::string reason() const;
    virtual ~EntropyScanner();
};

// ---- RuleBasedScanner ----
// Parses rules.txt at startup into DynamicArray<Rule> and evaluates each rule
// against the file — lets the user set their own policy (§5.11).
class RuleBasedScanner : public Scanner {
private:
    DynamicArray<Rule> rules;

public:
    // Loads rules.txt from the given path at construction time.
    explicit RuleBasedScanner(const std::string& rulesFilePath);
    virtual RiskScore evaluate(const FileEntity& file, const RawFileData& raw) const;
    virtual std::string reason() const;
    virtual ~RuleBasedScanner();
};

// ---- HistoryTrustScanner ----
// Looks this file's checksum up in ScanHistory; files seen clean before score
// lower, files flagged before score higher. Holds a *reference* to the shared
// ScanHistory — association (not ownership) per §5.7.
class HistoryTrustScanner : public Scanner {
private:
    const ScanHistory& history; // association — holds a reference, doesn't own it

public:
    explicit HistoryTrustScanner(const ScanHistory& history);
    virtual RiskScore evaluate(const FileEntity& file, const RawFileData& raw) const;
    virtual std::string reason() const;
    virtual ~HistoryTrustScanner();
};

// ---- VirusTotalScanner ----
// Queries VirusTotal v3 API (/api/v3/files/<sha256>) via Windows WinHTTP using
// an API key loaded from VT_API_KEY env var or a gitignored .env file.
// Only sends the SHA-256 hash — never uploads file contents.
class VirusTotalScanner : public Scanner {
private:
    std::string apiKey;

public:
    explicit VirusTotalScanner(const std::string& apiKey);
    static std::string resolveApiKey(const std::string& envFilePath = ".env");
    virtual RiskScore evaluate(const FileEntity& file, const RawFileData& raw) const;
    virtual std::string reason() const;
    virtual ~VirusTotalScanner();
};

#endif // CONCRETE_SCANNERS_H
