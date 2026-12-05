// §9 Topic Traceability: friend functions, friend classes, file handling /
//   CRUD on CSV, seekp in-place edit, methods defined outside class (03-Dec,
//   04-Dec, 10-Dec, 23-Oct)
#include "SignatureDatabase.h"
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <sstream>

namespace {

const int LABEL_SLOT_WIDTH = 48;

std::string trimWhitespace(const std::string& input) {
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

std::string toLowerHex(const std::string& input) {
    std::string out = trimWhitespace(input);
    for (int i = 0; i < static_cast<int>(out.size()); ++i) {
        unsigned char uch = static_cast<unsigned char>(out[i]);
        out[i] = static_cast<char>(std::tolower(uch));
    }
    return out;
}

std::string padRight(const std::string& text, int width) {
    if (static_cast<int>(text.size()) >= width) {
        return text.substr(0, width);
    }
    std::string padded = text;
    for (int i = static_cast<int>(text.size()); i < width; ++i) {
        padded += ' ';
    }
    return padded;
}

} // namespace

Signature::Signature() : checksum(0), label(""), dateAdded(""), sha256("") {
}

Signature::Signature(long checksum, const std::string& label, const std::string& dateAdded)
    : checksum(checksum), label(label), dateAdded(dateAdded), sha256("") {
}

Signature::Signature(long checksum, const std::string& label, const std::string& dateAdded, const std::string& sha256)
    : checksum(checksum), label(label), dateAdded(dateAdded), sha256(toLowerHex(sha256)) {
}

long Signature::getChecksum() const {
    return checksum;
}

std::string Signature::getLabel() const {
    return label;
}

std::string Signature::getDateAdded() const {
    return dateAdded;
}

std::string Signature::getSha256() const {
    return sha256;
}

std::ostream& operator<<(std::ostream& out, const Signature& sig) {
    out << "[" << sig.checksum << "] " << sig.label << " (added " << sig.dateAdded << ")";
    if (!sig.sha256.empty()) {
        out << " [sha256:" << sig.sha256.substr(0, 12) << "...]";
    }
    return out;
}

SignatureDatabase::SignatureDatabase(const std::string& filePath)
    : filePath(filePath), signatures() {
}

void SignatureDatabase::loadAll() {
    std::ifstream in(filePath.c_str());
    if (!in.is_open()) {
        throw FileNotFoundException(filePath);
    }

    signatures = DynamicArray<Signature>();
    std::string line;
    while (std::getline(in, line)) {
        std::string trimmed = trimWhitespace(line);
        if (trimmed.empty() || trimmed[0] == '#') {
            continue;
        }
        if (trimmed.find("checksum,") == 0) {
            continue;
        }

        std::size_t comma1 = trimmed.find(',');
        if (comma1 == std::string::npos) {
            continue;
        }
        std::size_t comma2 = trimmed.find(',', comma1 + 1);
        if (comma2 == std::string::npos) {
            continue;
        }

        std::size_t comma3 = trimmed.find(',', comma2 + 1);

        std::string checksumStr = trimWhitespace(trimmed.substr(0, comma1));
        std::string labelStr = trimWhitespace(trimmed.substr(comma1 + 1, comma2 - comma1 - 1));
        std::string dateStr;
        std::string hashStr;
        if (comma3 == std::string::npos) {
            dateStr = trimWhitespace(trimmed.substr(comma2 + 1));
        } else {
            dateStr = trimWhitespace(trimmed.substr(comma2 + 1, comma3 - comma2 - 1));
            hashStr = toLowerHex(trimmed.substr(comma3 + 1));
        }

        if (checksumStr.empty() && hashStr.empty()) {
            continue;
        }

        long checksumVal = std::atol(checksumStr.c_str());
        signatures.add(Signature(checksumVal, labelStr, dateStr, hashStr));
    }

    in.close();
}

void SignatureDatabase::saveAll() {
    std::ofstream out(filePath.c_str(), std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        throw FileNotFoundException(filePath);
    }

    out << "# AllClear Known-Bad Signature Database (CSV: checksum,label,dateAdded[,sha256])\n";
    for (int i = 0; i < signatures.size(); ++i) {
        const Signature& sig = signatures[i];
        out << sig.getChecksum() << ","
            << padRight(sig.getLabel(), LABEL_SLOT_WIDTH) << ","
            << sig.getDateAdded();
        if (!sig.getSha256().empty()) {
            out << "," << sig.getSha256();
        }
        out << "\n";
    }
    out.close();
}

void SignatureDatabase::addSignature(const Signature& sig) {
    if (sig.getChecksum() != 0 && search(sig.getChecksum()) != nullptr) {
        throw DuplicateSignatureException(sig.getChecksum());
    }
    if (!sig.getSha256().empty() && searchByHash(sig.getSha256()) != nullptr) {
        throw DuplicateSignatureException(sig.getChecksum());
    }
    signatures.add(sig);
    saveAll();
}

void SignatureDatabase::removeSignature(long checksum) {
    int targetIndex = -1;
    for (int i = 0; i < signatures.size(); ++i) {
        if (signatures[i].getChecksum() == checksum) {
            targetIndex = i;
            break;
        }
    }

    if (targetIndex < 0) {
        std::ostringstream oss;
        oss << "Checksum " << checksum << " not found in signature database";
        throw InvalidRecordException(oss.str());
    }

    signatures.removeAt(targetIndex);
    saveAll();
}

void SignatureDatabase::updateSignature(long checksum, const std::string& newLabel) {
    int targetIndex = -1;
    for (int i = 0; i < signatures.size(); ++i) {
        if (signatures[i].getChecksum() == checksum) {
            targetIndex = i;
            break;
        }
    }

    if (targetIndex < 0) {
        std::ostringstream oss;
        oss << "Checksum " << checksum << " not found for update";
        throw InvalidRecordException(oss.str());
    }

    signatures[targetIndex] = Signature(
        checksum,
        newLabel,
        signatures[targetIndex].getDateAdded(),
        signatures[targetIndex].getSha256()
    );

    // Open in binary random-access mode so tellg/seekp byte offsets are exact on Windows.
    std::fstream io(filePath.c_str(), std::ios::binary | std::ios::in | std::ios::out);
    if (!io.is_open()) {
        saveAll();
        return;
    }

    bool updatedInPlace = false;
    std::string line;
    while (true) {
        std::streampos lineStart = io.tellg();
        if (!std::getline(io, line)) {
            break;
        }

        std::string trimmed = trimWhitespace(line);
        if (trimmed.empty() || trimmed[0] == '#' || trimmed.find("checksum,") == 0) {
            continue;
        }

        std::size_t comma1 = line.find(',');
        std::size_t comma2 = (comma1 != std::string::npos) ? line.find(',', comma1 + 1) : std::string::npos;
        if (comma1 == std::string::npos || comma2 == std::string::npos) {
            continue;
        }

        long rowChecksum = std::atol(trimWhitespace(line.substr(0, comma1)).c_str());
        if (rowChecksum == checksum) {
            int slotWidth = static_cast<int>(comma2 - comma1 - 1);
            if (static_cast<int>(newLabel.size()) <= slotWidth) {
                std::streampos labelOffset = lineStart + static_cast<std::streamoff>(comma1 + 1);
                std::string padded = padRight(newLabel, slotWidth);
                io.clear();
                io.seekp(labelOffset, std::ios::beg);
                io.write(padded.c_str(), slotWidth);
                io.flush();
                updatedInPlace = true;
            }
            break;
        }
    }
    io.close();

    if (!updatedInPlace) {
        saveAll();
    }
}

const Signature* SignatureDatabase::search(long checksum) const {
    for (int i = 0; i < signatures.size(); ++i) {
        if (signatures[i].getChecksum() == checksum) {
            return &signatures[i];
        }
    }
    return nullptr;
}

const Signature* SignatureDatabase::searchByHash(const std::string& sha256) const {
    std::string target = toLowerHex(sha256);
    if (target.empty()) {
        return nullptr;
    }
    for (int i = 0; i < signatures.size(); ++i) {
        if (!signatures[i].getSha256().empty() && signatures[i].getSha256() == target) {
            return &signatures[i];
        }
    }
    return nullptr;
}

int SignatureDatabase::getCount() const {
    return signatures.size();
}
