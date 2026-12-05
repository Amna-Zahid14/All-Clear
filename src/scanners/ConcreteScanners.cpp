// §9 Topic Traceability: runtime polymorphism, final keyword, association
//   with ScanHistory, user-owned policy rules.txt (12-Nov, 13-Nov, 02-Oct)
#include "ConcreteScanners.h"
#include "../core/Checksum.h"
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <fstream>
#include <sstream>

namespace {

std::string toLowerString(const std::string& input) {
    std::string result = input;
    for (int i = 0; i < static_cast<int>(result.size()); ++i) {
        unsigned char ch = static_cast<unsigned char>(result[i]);
        result[i] = static_cast<char>(std::tolower(ch));
    }
    return result;
}

std::string toUpperString(const std::string& input) {
    std::string result = input;
    for (int i = 0; i < static_cast<int>(result.size()); ++i) {
        unsigned char ch = static_cast<unsigned char>(result[i]);
        result[i] = static_cast<char>(std::toupper(ch));
    }
    return result;
}

std::string extractExtension(const std::string& fileName) {
    int dotPos = -1;
    for (int i = static_cast<int>(fileName.size()) - 1; i >= 0; --i) {
        if (fileName[i] == '.') {
            dotPos = i;
            break;
        }
        if (fileName[i] == '/' || fileName[i] == '\\') {
            break;
        }
    }
    if (dotPos < 0) {
        return "";
    }
    return toLowerString(fileName.substr(dotPos));
}

bool containsSubstring(const char* buffer, int length, const std::string& needle) {
    if (buffer == nullptr || length <= 0 || needle.empty()) {
        return false;
    }
    int needleLen = static_cast<int>(needle.size());
    if (needleLen > length) {
        return false;
    }

    for (int i = 0; i <= length - needleLen; ++i) {
        bool matched = true;
        for (int j = 0; j < needleLen; ++j) {
            if (buffer[i + j] != needle[j]) {
                matched = false;
                break;
            }
        }
        if (matched) {
            return true;
        }
    }
    return false;
}

bool isBase64BodyChar(char ch) {
    unsigned char uch = static_cast<unsigned char>(ch);
    // Exclude '=' here so horizontal divider lines like "========" do not false-positive.
    return std::isalnum(uch) != 0 || ch == '+' || ch == '/';
}

double computeShannonEntropy(const char* buffer, int length) {
    if (buffer == nullptr || length <= 0) {
        return 0.0;
    }

    int counts[256];
    for (int i = 0; i < 256; ++i) {
        counts[i] = 0;
    }
    for (int i = 0; i < length; ++i) {
        unsigned char byteVal = static_cast<unsigned char>(buffer[i]);
        counts[byteVal]++;
    }

    double entropy = 0.0;
    double total = static_cast<double>(length);
    for (int i = 0; i < 256; ++i) {
        if (counts[i] > 0) {
            double probability = static_cast<double>(counts[i]) / total;
            entropy -= probability * std::log2(probability);
        }
    }
    return entropy;
}

long parseSizeThreshold(const std::string& rawValue) {
    std::string lower = toLowerString(rawValue);
    long multiplier = 1;
    std::string numberPart = lower;

    if (lower.size() > 2 && lower.substr(lower.size() - 2) == "mb") {
        multiplier = 1024L * 1024L;
        numberPart = lower.substr(0, lower.size() - 2);
    } else if (lower.size() > 2 && lower.substr(lower.size() - 2) == "kb") {
        multiplier = 1024L;
        numberPart = lower.substr(0, lower.size() - 2);
    } else if (lower.size() > 1 && lower.substr(lower.size() - 1) == "b") {
        multiplier = 1;
        numberPart = lower.substr(0, lower.size() - 1);
    }

    return std::atol(numberPart.c_str()) * multiplier;
}

} // namespace

// ---- ExtensionScanner ----

RiskScore ExtensionScanner::evaluate(const FileEntity& file, const RawFileData& raw) const {
    std::string targetName = raw.fileName.empty() ? file.getName() : raw.fileName;
    std::string ext = extractExtension(targetName);

    const char* riskyExtensions[7] = { ".exe", ".bat", ".vbs", ".scr", ".ps1", ".cmd", ".hta" };
    for (int i = 0; i < 7; ++i) {
        if (ext == riskyExtensions[i]) {
            return RiskScore(35, "Risky file extension detected: " + ext);
        }
    }
    return RiskScore();
}

std::string ExtensionScanner::reason() const {
    return "Checks whether the file extension is on the built-in risky list (.exe, .bat, .vbs, .scr).";
}

ExtensionScanner::~ExtensionScanner() {
}

// ---- SignatureScanner ----

SignatureScanner::SignatureScanner(const SignatureDatabase& database)
    : database(database) {
}

RiskScore SignatureScanner::evaluate(const FileEntity& file, const RawFileData& raw) const {
    (void)raw;
    long checksum = Checksum::compute(file.getPath());
    const Signature* match = database.search(checksum);
    if (match != nullptr) {
        return RiskScore(85, "Matches known malicious signature: " + match->getLabel());
    }
    return RiskScore();
}

std::string SignatureScanner::reason() const {
    return "Matches the file checksum against the known-bad SignatureDatabase.";
}

SignatureScanner::~SignatureScanner() {
}

// ---- MagicNumberScanner ----

RiskScore MagicNumberScanner::evaluate(const FileEntity& file, const RawFileData& raw) const {
    if (raw.buffer == nullptr || raw.length < 2) {
        return RiskScore();
    }

    std::string targetName = raw.fileName.empty() ? file.getName() : raw.fileName;
    std::string ext = extractExtension(targetName);

    bool hasMzHeader = (raw.buffer[0] == 'M' && raw.buffer[1] == 'Z');
    if (hasMzHeader && ext != ".exe" && ext != ".dll" && ext != ".scr" && ext != ".sys") {
        return RiskScore(75, "File header is a Windows executable (MZ) disguised as " + ext);
    }

    if (raw.length >= 4) {
        bool hasElfHeader = (static_cast<unsigned char>(raw.buffer[0]) == 0x7F &&
                             raw.buffer[1] == 'E' && raw.buffer[2] == 'L' && raw.buffer[3] == 'F');
        if (hasElfHeader && !ext.empty() && ext != ".elf" && ext != ".so" && ext != ".bin") {
            return RiskScore(75, "File header is an ELF binary disguised as " + ext);
        }

        if (ext == ".pdf") {
            bool hasPdfHeader = (raw.buffer[0] == '%' && raw.buffer[1] == 'P' &&
                                 raw.buffer[2] == 'D' && raw.buffer[3] == 'F');
            if (!hasPdfHeader) {
                return RiskScore(45, "File claims .pdf extension but lacks %PDF header bytes");
            }
        }

        if (ext == ".png") {
            bool hasPngHeader = (static_cast<unsigned char>(raw.buffer[0]) == 0x89 &&
                                 raw.buffer[1] == 'P' && raw.buffer[2] == 'N' && raw.buffer[3] == 'G');
            if (!hasPngHeader) {
                return RiskScore(45, "File claims .png extension but lacks PNG header bytes");
            }
        }

        if (ext == ".jpg" || ext == ".jpeg") {
            bool hasJpgHeader = (static_cast<unsigned char>(raw.buffer[0]) == 0xFF &&
                                 static_cast<unsigned char>(raw.buffer[1]) == 0xD8 &&
                                 static_cast<unsigned char>(raw.buffer[2]) == 0xFF);
            if (!hasJpgHeader) {
                return RiskScore(45, "File claims JPEG extension but lacks JPEG header bytes");
            }
        }
    }

    return RiskScore();
}

std::string MagicNumberScanner::reason() const {
    return "Verifies that the file's actual magic header bytes match its declared extension.";
}

MagicNumberScanner::~MagicNumberScanner() {
}

// ---- ExtensionSpoofScanner ----

RiskScore ExtensionSpoofScanner::evaluate(const FileEntity& file, const RawFileData& raw) const {
    std::string targetName = toLowerString(raw.fileName.empty() ? file.getName() : raw.fileName);
    std::string finalExt = extractExtension(targetName);

    const char* riskyFinal[8] = { ".exe", ".bat", ".vbs", ".scr", ".cmd", ".ps1", ".js", ".hta" };
    bool endsRisky = false;
    for (int i = 0; i < 8; ++i) {
        if (finalExt == riskyFinal[i]) {
            endsRisky = true;
            break;
        }
    }

    if (!endsRisky) {
        return RiskScore();
    }

    const char* decoyExtensions[9] = { ".pdf.", ".doc.", ".docx.", ".txt.", ".jpg.", ".jpeg.", ".png.", ".xls.", ".xlsx." };
    for (int i = 0; i < 9; ++i) {
        if (targetName.find(decoyExtensions[i]) != std::string::npos) {
            return RiskScore(60, "Double extension spoof detected in filename: " + targetName);
        }
    }

    return RiskScore();
}

std::string ExtensionSpoofScanner::reason() const {
    return "Detects double extensions (e.g. invoice.pdf.exe) used to disguise executables.";
}

ExtensionSpoofScanner::~ExtensionSpoofScanner() {
}

// ---- UnicodeRTLOScanner ----

RiskScore UnicodeRTLOScanner::evaluate(const FileEntity& file, const RawFileData& raw) const {
    std::string targetName = raw.fileName.empty() ? file.getName() : raw.fileName;
    // UTF-8 encoding of U+202E Right-to-Left Override: 0xE2 0x80 0xAE
    std::string rtloSequence;
    rtloSequence += static_cast<char>(0xE2);
    rtloSequence += static_cast<char>(0x80);
    rtloSequence += static_cast<char>(0xAE);

    if (targetName.find(rtloSequence) != std::string::npos) {
        return RiskScore(75, "Filename contains hidden Unicode Right-to-Left Override (RTLO) character");
    }
    return RiskScore();
}

std::string UnicodeRTLOScanner::reason() const {
    return "Detects the UTF-8 Right-to-Left Override (U+202E) trick in filenames.";
}

UnicodeRTLOScanner::~UnicodeRTLOScanner() {
}

// ---- EncodedPayloadScanner ----

RiskScore EncodedPayloadScanner::evaluate(const FileEntity& file, const RawFileData& raw) const {
    (void)file;
    if (raw.buffer == nullptr || raw.length <= 0) {
        return RiskScore();
    }

    if (containsSubstring(raw.buffer, raw.length, "FromBase64String") ||
        containsSubstring(raw.buffer, raw.length, "-EncodedCommand")) {
        return RiskScore(50, "Encoded command / Base64 decoder marker found inside file");
    }

    // Flag long contiguous Base64-looking character runs (64+ characters).
    int runLength = 0;
    for (int i = 0; i < raw.length; ++i) {
        if (isBase64BodyChar(raw.buffer[i])) {
            ++runLength;
            if (runLength >= 64) {
                return RiskScore(45, "Long contiguous Base64-like payload detected (possible obfuscation)");
            }
        } else {
            runLength = 0;
        }
    }

    return RiskScore();
}

std::string EncodedPayloadScanner::reason() const {
    return "Flags unusually long Base64/encoded character runs indicating possible obfuscation.";
}

EncodedPayloadScanner::~EncodedPayloadScanner() {
}

// ---- AutoRunTriggerScanner ----

RiskScore AutoRunTriggerScanner::evaluate(const FileEntity& file, const RawFileData& raw) const {
    (void)file;
    if (raw.buffer == nullptr || raw.length <= 0) {
        return RiskScore();
    }

    const char* triggers[4] = { "AutoOpen", "Document_Open", "Workbook_Open", "Auto_Open" };
    for (int i = 0; i < 4; ++i) {
        if (containsSubstring(raw.buffer, raw.length, triggers[i])) {
            return RiskScore(65, std::string("Office auto-run macro trigger detected: ") + triggers[i]);
        }
    }

    return RiskScore();
}

std::string AutoRunTriggerScanner::reason() const {
    return "Detects plain-text Office auto-run macro triggers (AutoOpen, Document_Open, Workbook_Open).";
}

AutoRunTriggerScanner::~AutoRunTriggerScanner() {
}

// ---- EntropyScanner ----

RiskScore EntropyScanner::evaluate(const FileEntity& file, const RawFileData& raw) const {
    (void)file;
    if (raw.buffer == nullptr || raw.length < 32) {
        return RiskScore();
    }

    double entropy = computeShannonEntropy(raw.buffer, raw.length);
    if (entropy > 7.2) {
        std::ostringstream oss;
        oss << "High Shannon entropy (" << entropy << ") — possible packed or encrypted content";
        return RiskScore(40, oss.str());
    }

    return RiskScore();
}

std::string EntropyScanner::reason() const {
    return "Measures Shannon byte entropy to flag packed, encrypted, or obfuscated payloads.";
}

EntropyScanner::~EntropyScanner() {
}

// ---- RuleBasedScanner ----

RuleBasedScanner::RuleBasedScanner(const std::string& rulesFilePath) : rules() {
    std::ifstream in(rulesFilePath.c_str());
    if (!in.is_open()) {
        return;
    }

    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line[line.size() - 1] == '\r') {
            line.erase(line.size() - 1);
        }
        if (line.empty() || line[0] == '#') {
            continue;
        }

        std::istringstream iss(line);
        std::string field;
        std::string op;
        std::string val;
        std::string act;

        if (!(iss >> field >> op)) {
            continue;
        }

        Rule rule;
        std::string fieldUpper = toUpperString(field);
        if (fieldUpper == "EXTENSION") {
            // Format: EXTENSION .scr BLOCK
            rule.field = "EXTENSION";
            rule.comparisonOperator = "==";
            rule.value = op;
            if (!(iss >> act)) {
                continue;
            }
            rule.action = toUpperString(act);
            rules.add(rule);
        } else {
            // Format: SIZE > 50MB WARN  or  ENTROPY > 7.5 WARN
            if (!(iss >> val >> act)) {
                continue;
            }
            rule.field = fieldUpper;
            rule.comparisonOperator = op;
            rule.value = val;
            rule.action = toUpperString(act);
            rules.add(rule);
        }
    }
}

RiskScore RuleBasedScanner::evaluate(const FileEntity& file, const RawFileData& raw) const {
    RiskScore total;
    std::string targetName = raw.fileName.empty() ? file.getName() : raw.fileName;
    std::string ext = extractExtension(targetName);
    double entropy = computeShannonEntropy(raw.buffer, raw.length);

    for (int i = 0; i < rules.size(); ++i) {
        Rule rule = rules.get(i);
        std::string fieldUpper = toUpperString(rule.field);
        std::string actionUpper = toUpperString(rule.action);
        int points = (actionUpper == "BLOCK") ? 80 : 35;

        if (fieldUpper == "EXTENSION" && ext == toLowerString(rule.value)) {
            total = total + RiskScore(points, "User policy rule matched extension " + rule.value + " (" + actionUpper + ")");
        } else if (fieldUpper == "SIZE") {
            long threshold = parseSizeThreshold(rule.value);
            bool matched = (rule.comparisonOperator == ">" && file.getSizeInBytes() > threshold) ||
                           (rule.comparisonOperator == "<" && file.getSizeInBytes() < threshold);
            if (matched) {
                total = total + RiskScore(points, "User policy rule matched SIZE " + rule.comparisonOperator + " " + rule.value + " (" + actionUpper + ")");
            }
        } else if (fieldUpper == "ENTROPY") {
            double threshold = std::atof(rule.value.c_str());
            bool matched = (rule.comparisonOperator == ">" && entropy > threshold) ||
                           (rule.comparisonOperator == "<" && entropy < threshold);
            if (matched) {
                total = total + RiskScore(points, "User policy rule matched ENTROPY " + rule.comparisonOperator + " " + rule.value + " (" + actionUpper + ")");
            }
        }
    }

    return total;
}

std::string RuleBasedScanner::reason() const {
    return "Evaluates user-defined rules from rules.txt against extension, size, and entropy.";
}

RuleBasedScanner::~RuleBasedScanner() {
}

// ---- HistoryTrustScanner ----

HistoryTrustScanner::HistoryTrustScanner(const ScanHistory& history)
    : history(history) {
}

RiskScore HistoryTrustScanner::evaluate(const FileEntity& file, const RawFileData& raw) const {
    (void)raw;
    long checksum = Checksum::compute(file.getPath());

    try {
        ScanLogEntry entry = history.findByChecksum(checksum);
        if (entry.fileName[0] != '\0') {
            if (entry.verdict.getLevel() == VerdictLevel::Malicious) {
                return RiskScore(30, "Previously flagged Malicious in scan history");
            }
            if (entry.verdict.getLevel() == VerdictLevel::Suspicious) {
                return RiskScore(15, "Previously flagged Suspicious in scan history");
            }
            return RiskScore(-10, "Previously scanned Clean in scan history (trust bonus)");
        }
    } catch (const AppException&) {
        // No prior history file or record yet — treat as neutral.
    }

    return RiskScore();
}

std::string HistoryTrustScanner::reason() const {
    return "Adjusts score based on the file's previous track record in ScanHistory.";
}

HistoryTrustScanner::~HistoryTrustScanner() {
}
