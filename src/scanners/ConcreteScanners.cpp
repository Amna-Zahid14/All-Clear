// §9 Topic Traceability: runtime polymorphism, final keyword, association
//   with ScanHistory, user-owned policy rules.txt, SHA-256 hash matching,
//   and VirusTotal v3 WinHTTP lookup (12-Nov, 13-Nov, 02-Oct)
#include "ConcreteScanners.h"
#include "../core/Checksum.h"
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <fstream>
#include <sstream>

#ifdef _WIN32
#include <windows.h>
#include <winhttp.h>
#endif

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

std::string trimLine(const std::string& input) {
    int start = 0;
    int end = static_cast<int>(input.size()) - 1;
    while (start <= end && (input[start] == ' ' || input[start] == '\t' || input[start] == '\r' || input[start] == '\n')) {
        ++start;
    }
    while (end >= start && (input[end] == ' ' || input[end] == '\t' || input[end] == '\r' || input[end] == '\n')) {
        --end;
    }
    if (start > end) {
        return "";
    }
    return input.substr(start, end - start + 1);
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

bool isCompressedContainerExtension(const std::string& ext) {
    // Legitimate compressed containers (PDF, Office XML, images, archives, media)
    // naturally exhibit Shannon entropy between 7.3 and 7.99; penalizing them
    // produces constant false positives on benign user files.
    const char* compressedExts[20] = {
        ".pdf", ".docx", ".xlsx", ".pptx", ".zip",
        ".gz", ".7z", ".rar", ".png", ".jpg",
        ".jpeg", ".gif", ".webp", ".mp3", ".mp4",
        ".mkv", ".avi", ".wav", ".woff", ".woff2"
    };
    for (int i = 0; i < 20; ++i) {
        if (ext == compressedExts[i]) {
            return true;
        }
    }
    return false;
}

bool isTextOrScriptExtension(const std::string& ext) {
    const char* textExts[18] = {
        ".txt", ".ps1", ".bat", ".vbs", ".js", ".hta",
        ".cmd", ".py", ".sh", ".html", ".htm", ".xml",
        ".json", ".csv", ".doc", ".rtf", ".ini", ".log"
    };
    for (int i = 0; i < 18; ++i) {
        if (ext == textExts[i]) {
            return true;
        }
    }
    return false;
}

bool isMostlyPrintableText(const char* buffer, int length) {
    if (buffer == nullptr || length <= 0) {
        return false;
    }
    int sampleLimit = (length < 2048) ? length : 2048;
    int printableCount = 0;
    for (int i = 0; i < sampleLimit; ++i) {
        unsigned char uch = static_cast<unsigned char>(buffer[i]);
        if ((uch >= 0x20 && uch <= 0x7E) || uch == '\r' || uch == '\n' || uch == '\t') {
            ++printableCount;
        }
    }
    return (printableCount * 100 / sampleLimit) >= 90;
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

int extractJsonIntField(const std::string& jsonBody, std::size_t startPos, const std::string& key) {
    std::string pattern = "\"" + key + "\"";
    std::size_t keyPos = jsonBody.find(pattern, startPos);
    if (keyPos == std::string::npos) {
        return 0;
    }
    std::size_t colonPos = jsonBody.find(':', keyPos + pattern.size());
    if (colonPos == std::string::npos) {
        return 0;
    }
    std::size_t numStart = colonPos + 1;
    while (numStart < jsonBody.size() && (jsonBody[numStart] == ' ' || jsonBody[numStart] == '\t')) {
        ++numStart;
    }
    if (numStart >= jsonBody.size() || !std::isdigit(static_cast<unsigned char>(jsonBody[numStart]))) {
        return 0;
    }
    return std::atoi(jsonBody.c_str() + numStart);
}

bool parseEnvFileForKey(const std::string& envPath, const std::string& targetKey, std::string& outValue) {
    std::ifstream in(envPath.c_str());
    if (!in.is_open()) {
        return false;
    }

    std::string line;
    while (std::getline(in, line)) {
        std::string trimmed = trimLine(line);
        if (trimmed.empty() || trimmed[0] == '#') {
            continue;
        }
        std::size_t eqPos = trimmed.find('=');
        if (eqPos == std::string::npos) {
            continue;
        }
        std::string k = trimLine(trimmed.substr(0, eqPos));
        if (k == targetKey) {
            std::string val = trimLine(trimmed.substr(eqPos + 1));
            if (val.size() >= 2 && ((val[0] == '"' && val[val.size() - 1] == '"') ||
                                    (val[0] == '\'' && val[val.size() - 1] == '\''))) {
                val = val.substr(1, val.size() - 2);
            }
            if (!val.empty()) {
                outValue = val;
                return true;
            }
        }
    }
    return false;
}

} // namespace

// ---- ExtensionScanner ----

RiskScore ExtensionScanner::evaluate(const FileEntity& file, const RawFileData& raw) const {
    std::string targetName = raw.fileName.empty() ? file.getName() : raw.fileName;
    std::string ext = extractExtension(targetName);

    // Script/screensaver extensions carry higher baseline risk; .exe alone is
    // informational (+15) so legitimate Windows binaries aren't marked Suspicious
    // without an additional indicator (spoof, bad hash, VirusTotal, or obfuscation).
    if (ext == ".exe") {
        return RiskScore(15, "Executable file extension (.exe) — verify trust or hash");
    }

    const char* riskyScriptExtensions[6] = { ".bat", ".vbs", ".scr", ".ps1", ".cmd", ".hta" };
    for (int i = 0; i < 6; ++i) {
        if (ext == riskyScriptExtensions[i]) {
            return RiskScore(30, "Risky script/executable extension detected: " + ext);
        }
    }
    return RiskScore();
}

std::string ExtensionScanner::reason() const {
    return "Checks whether the file extension is executable or on the risky script list.";
}

ExtensionScanner::~ExtensionScanner() {
}

// ---- SignatureScanner ----

SignatureScanner::SignatureScanner(const SignatureDatabase& database)
    : database(database) {
}

RiskScore SignatureScanner::evaluate(const FileEntity& file, const RawFileData& raw) const {
    std::string sha256;
    if (raw.buffer != nullptr && raw.length > 0) {
        sha256 = Checksum::computeSha256(raw.buffer, raw.length);
    } else if (!file.getPath().empty()) {
        try {
            sha256 = Checksum::computeSha256(file.getPath());
        } catch (const AppException&) {
            sha256 = "";
        }
    }

    if (!sha256.empty()) {
        const Signature* hashMatch = database.searchByHash(sha256);
        if (hashMatch != nullptr) {
            return RiskScore(95, "Matches known malicious SHA-256 hash: " + hashMatch->getLabel());
        }
    }

    if (!file.getPath().empty()) {
        try {
            long checksum = Checksum::compute(file.getPath());
            const Signature* match = database.search(checksum);
            if (match != nullptr) {
                return RiskScore(85, "Matches known malicious signature: " + match->getLabel());
            }
        } catch (const AppException&) {
            // Synthetic in-memory test without disk path
        }
    }

    return RiskScore();
}

std::string SignatureScanner::reason() const {
    return "Matches the file's SHA-256 hash and checksum against SignatureDatabase.";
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
    if (raw.buffer == nullptr || raw.length <= 0) {
        return RiskScore();
    }

    if (containsSubstring(raw.buffer, raw.length, "FromBase64String") ||
        containsSubstring(raw.buffer, raw.length, "-EncodedCommand") ||
        containsSubstring(raw.buffer, raw.length, "eval(atob(")) {
        return RiskScore(50, "Encoded command / Base64 decoder marker found inside file");
    }

    std::string targetName = raw.fileName.empty() ? file.getName() : raw.fileName;
    std::string ext = extractExtension(targetName);

    // Only scan for raw contiguous Base64 character blocks inside text/script files
    // or predominantly printable ASCII payloads — never inside compressed binary streams
    // (PDF FlateDecode, PNG, DOCX, EXE) where random bytes trigger false positives.
    if (!isTextOrScriptExtension(ext) && !isMostlyPrintableText(raw.buffer, raw.length)) {
        return RiskScore();
    }

    int runLength = 0;
    for (int i = 0; i < raw.length; ++i) {
        if (isBase64BodyChar(raw.buffer[i])) {
            ++runLength;
            if (runLength >= 64) {
                return RiskScore(40, "Long contiguous Base64-like payload detected (possible obfuscation)");
            }
        } else {
            runLength = 0;
        }
    }

    return RiskScore();
}

std::string EncodedPayloadScanner::reason() const {
    return "Flags encoded decoder markers and unusually long Base64 payloads in text/scripts.";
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
    if (raw.buffer == nullptr || raw.length < 256) {
        return RiskScore();
    }

    std::string targetName = raw.fileName.empty() ? file.getName() : raw.fileName;
    std::string ext = extractExtension(targetName);
    if (isCompressedContainerExtension(ext)) {
        return RiskScore();
    }

    double entropy = computeShannonEntropy(raw.buffer, raw.length);
    if (entropy > 7.65) {
        std::ostringstream oss;
        oss << "High Shannon entropy (" << entropy << ") — possible packed or encrypted content";
        return RiskScore(25, oss.str());
    }

    return RiskScore();
}

std::string EntropyScanner::reason() const {
    return "Measures Shannon byte entropy on non-compressed files to flag packed/encrypted payloads.";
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
            rule.field = "EXTENSION";
            rule.comparisonOperator = "==";
            rule.value = op;
            if (!(iss >> act)) {
                continue;
            }
            rule.action = toUpperString(act);
            rules.add(rule);
        } else {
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
        // BLOCK immediately triggers Malicious (>= 85); WARN signals Suspicious (+20)
        // without pushing compressed/borderline files into auto-quarantine.
        int points = (actionUpper == "BLOCK") ? 85 : 20;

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
            if (isCompressedContainerExtension(ext) || raw.length < 256) {
                continue;
            }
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
    if (file.getPath().empty()) {
        return RiskScore();
    }

    try {
        long checksum = Checksum::compute(file.getPath());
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

// ---- VirusTotalScanner ----

VirusTotalScanner::VirusTotalScanner(const std::string& apiKey)
    : apiKey(apiKey) {
}

std::string VirusTotalScanner::resolveApiKey(const std::string& envFilePath) {
    const char* envVal = std::getenv("VT_API_KEY");
    if (envVal != nullptr && envVal[0] != '\0') {
        return std::string(envVal);
    }

    std::string fileKey;
    if (!envFilePath.empty() && parseEnvFileForKey(envFilePath, "VT_API_KEY", fileKey)) {
        return fileKey;
    }
    if (envFilePath != ".env" && parseEnvFileForKey(".env", "VT_API_KEY", fileKey)) {
        return fileKey;
    }

    return "";
}

RiskScore VirusTotalScanner::evaluate(const FileEntity& file, const RawFileData& raw) const {
    if (apiKey.empty()) {
        return RiskScore();
    }

    std::string sha256;
    if (raw.buffer != nullptr && raw.length > 0) {
        sha256 = Checksum::computeSha256(raw.buffer, raw.length);
    } else if (!file.getPath().empty()) {
        try {
            sha256 = Checksum::computeSha256(file.getPath());
        } catch (const AppException&) {
            return RiskScore();
        }
    }

    if (sha256.empty()) {
        return RiskScore();
    }

#ifdef _WIN32
    HINTERNET hSession = WinHttpOpen(L"AllClear/2.0",
                                     WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                     WINHTTP_NO_PROXY_NAME,
                                     WINHTTP_NO_PROXY_BYPASS, 0);
    if (hSession == NULL) {
        return RiskScore();
    }

    WinHttpSetTimeouts(hSession, 3000, 3000, 5000, 5000);

    HINTERNET hConnect = WinHttpConnect(hSession, L"www.virustotal.com", INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (hConnect == NULL) {
        WinHttpCloseHandle(hSession);
        return RiskScore();
    }

    std::string apiPath = "/api/v3/files/" + sha256;
    std::wstring widePath(apiPath.begin(), apiPath.end());
    HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"GET", widePath.c_str(),
                                            NULL, WINHTTP_NO_REFERER,
                                            WINHTTP_DEFAULT_ACCEPT_TYPES,
                                            WINHTTP_FLAG_SECURE);
    if (hRequest == NULL) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return RiskScore();
    }

    std::string headerStr = "x-apikey: " + apiKey + "\r\nAccept: application/json\r\n";
    std::wstring wideHeaders(headerStr.begin(), headerStr.end());
    WinHttpAddRequestHeaders(hRequest, wideHeaders.c_str(), static_cast<DWORD>(-1), WINHTTP_ADDREQ_FLAG_ADD);

    BOOL sent = WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0);
    if (!sent || !WinHttpReceiveResponse(hRequest, NULL)) {
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return RiskScore();
    }

    DWORD statusCode = 0;
    DWORD statusSize = sizeof(statusCode);
    WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &statusSize, WINHTTP_NO_HEADER_INDEX);

    if (statusCode != 200) {
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return RiskScore();
    }

    std::string responseBody;
    DWORD bytesAvailable = 0;
    while (WinHttpQueryDataAvailable(hRequest, &bytesAvailable) && bytesAvailable > 0) {
        char* chunk = new char[bytesAvailable + 1];
        DWORD bytesRead = 0;
        if (WinHttpReadData(hRequest, chunk, bytesAvailable, &bytesRead) && bytesRead > 0) {
            responseBody.append(chunk, bytesRead);
        }
        delete[] chunk;
        if (responseBody.size() > 262144) {
            break;
        }
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);

    std::size_t statsPos = responseBody.find("\"last_analysis_stats\"");
    if (statsPos == std::string::npos) {
        return RiskScore();
    }

    int malicious = extractJsonIntField(responseBody, statsPos, "malicious");
    int suspicious = extractJsonIntField(responseBody, statsPos, "suspicious");
    int undetected = extractJsonIntField(responseBody, statsPos, "undetected");
    int harmless = extractJsonIntField(responseBody, statsPos, "harmless");
    int totalEngines = malicious + suspicious + undetected + harmless;

    std::ostringstream oss;
    if (malicious >= 5) {
        oss << "VirusTotal: " << malicious << "/" << totalEngines
            << " security engines flagged SHA-256 as malicious";
        return RiskScore(90, oss.str());
    }
    if (malicious >= 1) {
        oss << "VirusTotal: " << malicious << "/" << totalEngines
            << " engines flagged SHA-256 (low-consensus warning)";
        return RiskScore(45, oss.str());
    }
    if (suspicious >= 2) {
        oss << "VirusTotal: " << suspicious << "/" << totalEngines
            << " engines marked SHA-256 suspicious";
        return RiskScore(30, oss.str());
    }
    if (malicious == 0 && suspicious == 0 && (undetected + harmless) >= 10) {
        oss << "VirusTotal: 0/" << totalEngines
            << " detections (clean reputation consensus)";
        return RiskScore(-15, oss.str());
    }
#else
    (void)file;
#endif

    return RiskScore();
}

std::string VirusTotalScanner::reason() const {
    return "Queries VirusTotal v3 API by SHA-256 hash using VT_API_KEY from env/.env.";
}

VirusTotalScanner::~VirusTotalScanner() {
}
