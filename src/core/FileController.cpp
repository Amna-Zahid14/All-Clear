// §9 Topic Traceability: composition, aggregation, association (02-Oct);
//   runtime polymorphism via Scanner* array (12-Nov); explicit new/delete
//   with virtual destructors (13-Nov); exception handling (20-Nov)
#include "FileController.h"
#include "AppException.h"
#include "Checksum.h"
#include "FileEntity.h"
#include "RiskScore.h"
#include "../presentation/ConsoleView.h"
#include "../scanners/ConcreteScanners.h"
#include <cctype>
#include <cstring>
#include <ctime>
#include <fstream>

#ifdef _WIN32
#include <windows.h>
#endif

namespace {

#ifdef _WIN32
std::wstring utf8ToWide(const std::string& utf8) {
    if (utf8.empty()) {
        return L"";
    }
    int len = MultiByteToWideChar(CP_UTF8, 0, utf8.c_str(), -1, NULL, 0);
    if (len <= 0) {
        return L"";
    }
    std::wstring wide(static_cast<std::size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.c_str(), -1, &wide[0], len);
    if (!wide.empty() && wide[wide.size() - 1] == L'\0') {
        wide.pop_back();
    }
    return wide;
}
#endif

std::string extractFileName(const std::string& path) {
    int slashPos = -1;
    for (int i = static_cast<int>(path.size()) - 1; i >= 0; --i) {
        if (path[i] == '/' || path[i] == '\\') {
            slashPos = i;
            break;
        }
    }
    if (slashPos < 0) {
        return path;
    }
    return path.substr(slashPos + 1);
}

std::string toLowerExtension(const std::string& fileName) {
    int dotPos = -1;
    for (int i = static_cast<int>(fileName.size()) - 1; i >= 0; --i) {
        if (fileName[i] == '.') {
            dotPos = i;
            break;
        }
    }
    if (dotPos < 0) {
        return "";
    }
    std::string ext = fileName.substr(dotPos);
    for (int i = 0; i < static_cast<int>(ext.size()); ++i) {
        unsigned char ch = static_cast<unsigned char>(ext[i]);
        ext[i] = static_cast<char>(std::tolower(ch));
    }
    return ext;
}

FileEntity* createFileEntity(const std::string& name,
                             const std::string& path,
                             long sizeInBytes) {
    std::string ext = toLowerExtension(name);
    if (ext == ".pdf") {
        return new PdfDocumentFile(name, path, sizeInBytes);
    }
    if (ext == ".jpg" || ext == ".jpeg" || ext == ".png" || ext == ".mp3" || ext == ".mp4") {
        return new MediaFile(name, path, sizeInBytes);
    }
    if (ext == ".exe" || ext == ".bat" || ext == ".vbs" || ext == ".scr" || ext == ".cmd") {
        return new ExecutableFile(name, path, sizeInBytes);
    }
    return new DocumentFile(name, path, sizeInBytes);
}

std::string parentDirectory(const std::string& filePath) {
    int slashPos = -1;
    for (int i = static_cast<int>(filePath.size()) - 1; i >= 0; --i) {
        if (filePath[i] == '/' || filePath[i] == '\\') {
            slashPos = i;
            break;
        }
    }
    if (slashPos < 0) {
        return ".";
    }
    return filePath.substr(0, slashPos);
}

void fillTimestamp(char* dest, int maxLen) {
    std::time_t now = std::time(nullptr);
    std::tm* local = std::localtime(&now);
    if (local != nullptr) {
        std::strftime(dest, maxLen, "%Y-%m-%d %H:%M:%S", local);
    } else {
        std::strncpy(dest, "unknown", maxLen - 1);
        dest[maxLen - 1] = '\0';
    }
}

} // namespace

FileController::FileController(const std::string& signaturesPath,
                               const std::string& historyPath,
                               const std::string& quarantineFolder,
                               const std::string& rulesPath)
    : database(signaturesPath),
      history(historyPath),
      quarantine(quarantineFolder),
      scanners() {
    try {
        database.loadAll();
    } catch (const AppException&) {
        // First run before signatures.csv exists — proceed with empty database.
    }

    // Aggregation: allocate each Scanner* with new and free them in ~FileController.
    scanners.add(new ExtensionScanner());
    scanners.add(new SignatureScanner(database));
    scanners.add(new MagicNumberScanner());
    scanners.add(new ExtensionSpoofScanner());
    scanners.add(new UnicodeRTLOScanner());
    scanners.add(new EncodedPayloadScanner());
    scanners.add(new AutoRunTriggerScanner());
    scanners.add(new EntropyScanner());
    scanners.add(new RuleBasedScanner(rulesPath));
    scanners.add(new HistoryTrustScanner(history));

    std::string envFilePath = parentDirectory(signaturesPath) + "/.env";
    scanners.add(new VirusTotalScanner(VirusTotalScanner::resolveApiKey(envFilePath)));
}

FileController::~FileController() {
    // Explicit delete on each Scanner* invokes the virtual destructor chain.
    for (int i = 0; i < scanners.size(); ++i) {
        delete scanners.get(i);
    }
}

Verdict FileController::processFile(const std::string& path) {
#ifdef _WIN32
    std::ifstream in(utf8ToWide(path).c_str(), std::ios::binary | std::ios::ate);
#else
    std::ifstream in(path.c_str(), std::ios::binary | std::ios::ate);
#endif
    if (!in.is_open()) {
        throw FileNotFoundException(path);
    }

    std::streampos endPos = in.tellg();
    long sizeInBytes = static_cast<long>(endPos);
    if (sizeInBytes <= 0) {
        in.close();
        throw InvalidRecordException("File is empty (0 bytes) or unreadable: " + path);
    }
    in.seekg(0, std::ios::beg);

    RawFileData raw;
    raw.fileName = extractFileName(path);
    raw.length = static_cast<int>(sizeInBytes);
    raw.buffer = new char[raw.length];
    in.read(raw.buffer, raw.length);
    if (in.fail() && !in.eof()) {
        in.close();
        throw FileNotFoundException("Unable to read bytes from file: " + path);
    }
    in.close();

    FileEntity* fileEntity = createFileEntity(raw.fileName, path, sizeInBytes);

    RiskScore totalScore;
    for (int i = 0; i < scanners.size(); ++i) {
        RiskScore contribution = scanners.get(i)->evaluate(*fileEntity, raw);
        totalScore = totalScore + contribution;
    }

    Verdict verdict = totalScore.classify();

    ConsoleView view;
    view.printVerdictCard(*fileEntity, totalScore, verdict);

    try {
        ScanLogEntry entry;
        std::strncpy(entry.fileName, raw.fileName.c_str(), sizeof(entry.fileName) - 1);
        entry.fileName[sizeof(entry.fileName) - 1] = '\0';
        entry.checksum = Checksum::compute(path);
        entry.verdict = verdict;
        fillTimestamp(entry.timestamp, sizeof(entry.timestamp));
        history.append(entry);
    } catch (const AppException&) {
        // Do not abort verdict delivery if history logging fails.
    }

    if (verdict.getLevel() == VerdictLevel::Malicious) {
        quarantine.quarantine(path, verdict);
    }

    delete fileEntity;
    return verdict;
}
