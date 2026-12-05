// §9 Topic Traceability: file handling (plain ifstream/ofstream byte copy),
//   functional requirements §3.8 (malicious verdict -> real file action)
#include "QuarantineManager.h"
#include "../core/AppException.h"
#include <cstdio>
#include <fstream>
#include <sstream>

#ifdef _WIN32
#include <direct.h>
#else
#include <sys/stat.h>
#endif

namespace {

void ensureDirectoryExists(const std::string& folder) {
#ifdef _WIN32
    _mkdir(folder.c_str());
#else
    mkdir(folder.c_str(), 0755);
#endif
}

std::string extractBaseName(const std::string& path) {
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

bool fileExists(const std::string& path) {
    std::ifstream probe(path.c_str(), std::ios::binary);
    return probe.is_open();
}

} // namespace

QuarantineManager::QuarantineManager(const std::string& quarantineFolder)
    : quarantineFolder(quarantineFolder) {
}

void QuarantineManager::quarantine(const std::string& sourcePath, const Verdict& verdict) {
    ensureDirectoryExists(quarantineFolder);

    std::ifstream in(sourcePath.c_str(), std::ios::binary);
    if (!in.is_open()) {
        throw FileNotFoundException(sourcePath);
    }

    std::string baseName = extractBaseName(sourcePath);
    std::string destPath = quarantineFolder + "/" + baseName + ".quarantined";
    int suffix = 1;
    while (fileExists(destPath)) {
        std::ostringstream oss;
        oss << quarantineFolder << "/" << baseName << "_" << suffix << ".quarantined";
        destPath = oss.str();
        ++suffix;
    }

    std::ofstream out(destPath.c_str(), std::ios::binary);
    if (!out.is_open()) {
        in.close();
        throw FileNotFoundException(destPath);
    }

    const int BUFFER_SIZE = 4096;
    char* buffer = new char[BUFFER_SIZE];
    while (in.read(buffer, BUFFER_SIZE) || in.gcount() > 0) {
        out.write(buffer, in.gcount());
    }
    delete[] buffer;

    in.close();
    bool writeOk = out.good();
    out.close();

    if (!writeOk) {
        throw InvalidRecordException("Failed writing quarantined copy: " + destPath);
    }

    if (std::remove(sourcePath.c_str()) != 0) {
        throw InvalidRecordException("Could not remove original malicious file: " + sourcePath);
    }

    std::string logPath = quarantineFolder + "/quarantine.log";
    std::ofstream logOut(logPath.c_str(), std::ios::app);
    if (logOut.is_open()) {
        logOut << "SOURCE=" << sourcePath
               << " | QUARANTINED=" << destPath
               << " | VERDICT=" << verdict.toString()
               << " | SCORE=" << verdict.getScore() << "\n";
        logOut.close();
    }
}
