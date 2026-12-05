// §9 Topic Traceability: function overloading, default parameters, binary
//   operator overloading (03-Sep, 06-Nov); non-cryptographic checksum (§2.4)
#include "Checksum.h"
#include "AppException.h"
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

unsigned long mixByte(unsigned long currentHash, unsigned char byteVal) {
    // Rotating additive/XOR mix — fast and deterministic, not cryptographic (§2.4).
    unsigned long rotated = (currentHash << 5) | (currentHash >> (sizeof(unsigned long) * 8 - 5));
    return rotated + currentHash + static_cast<unsigned long>(byteVal);
}

long finalizePositiveLong(unsigned long hash) {
    // Mask sign bit so serialized checksums are always non-negative across platforms.
    const unsigned long SIGN_MASK = (~0UL) >> 1;
    return static_cast<long>(hash & SIGN_MASK);
}

} // namespace

Checksum::Checksum() : value(0) {
}

Checksum::Checksum(long value) : value(value) {
}

long Checksum::getValue() const {
    return value;
}

long Checksum::compute(const std::string& path, int blockSize) {
#ifdef _WIN32
    std::wstring widePath = utf8ToWide(path);
    std::ifstream in(widePath.c_str(), std::ios::binary);
#else
    std::ifstream in(path.c_str(), std::ios::binary);
#endif
    if (!in.is_open()) {
        throw FileNotFoundException(path);
    }

    int effectiveBlockSize = (blockSize > 0) ? blockSize : 1024;
    char* buffer = new char[effectiveBlockSize];
    unsigned long hash = 5381UL;

    while (in.read(buffer, effectiveBlockSize) || in.gcount() > 0) {
        std::streamsize bytesRead = in.gcount();
        for (std::streamsize i = 0; i < bytesRead; ++i) {
            hash = mixByte(hash, static_cast<unsigned char>(buffer[i]));
        }
    }

    delete[] buffer;
    return finalizePositiveLong(hash);
}

long Checksum::compute(const std::string& path, bool singlePass) {
    if (!singlePass) {
        return compute(path, 1024);
    }

#ifdef _WIN32
    std::wstring widePath = utf8ToWide(path);
    std::ifstream in(widePath.c_str(), std::ios::binary);
#else
    std::ifstream in(path.c_str(), std::ios::binary);
#endif
    if (!in.is_open()) {
        throw FileNotFoundException(path);
    }

    unsigned long hash = 5381UL;
    char byteVal = 0;
    while (in.get(byteVal)) {
        hash = mixByte(hash, static_cast<unsigned char>(byteVal));
    }

    return finalizePositiveLong(hash);
}

bool Checksum::operator==(const Checksum& other) const {
    return value == other.value;
}
