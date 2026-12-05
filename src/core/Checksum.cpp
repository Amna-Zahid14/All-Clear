// §9 Topic Traceability: function overloading, default parameters, binary
//   operator overloading (03-Sep, 06-Nov); non-cryptographic checksum (§2.4)
#include "Checksum.h"
#include "AppException.h"
#include <cstdint>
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

std::uint32_t rotr32(std::uint32_t x, std::uint32_t n) {
    return (x >> n) | (x << (32 - n));
}

class Sha256Context {
private:
    std::uint32_t state[8];
    std::uint64_t bitCount;
    std::uint8_t block[64];
    int blockLen;

    void transformBlock(const std::uint8_t* chunk) {
        static const std::uint32_t K[64] = {
            0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
            0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
            0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
            0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
            0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
            0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
            0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
            0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
        };

        std::uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<std::uint32_t>(chunk[i * 4]) << 24) |
                   (static_cast<std::uint32_t>(chunk[i * 4 + 1]) << 16) |
                   (static_cast<std::uint32_t>(chunk[i * 4 + 2]) << 8) |
                   static_cast<std::uint32_t>(chunk[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            std::uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            std::uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        std::uint32_t a = state[0];
        std::uint32_t b = state[1];
        std::uint32_t c = state[2];
        std::uint32_t d = state[3];
        std::uint32_t e = state[4];
        std::uint32_t f = state[5];
        std::uint32_t g = state[6];
        std::uint32_t h = state[7];

        for (int i = 0; i < 64; ++i) {
            std::uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            std::uint32_t ch = (e & f) ^ ((~e) & g);
            std::uint32_t temp1 = h + S1 + ch + K[i] + w[i];
            std::uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            std::uint32_t temp2 = S0 + maj;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        state[0] += a;
        state[1] += b;
        state[2] += c;
        state[3] += d;
        state[4] += e;
        state[5] += f;
        state[6] += g;
        state[7] += h;
    }

public:
    Sha256Context() : bitCount(0), blockLen(0) {
        state[0] = 0x6a09e667U;
        state[1] = 0xbb67ae85U;
        state[2] = 0x3c6ef372U;
        state[3] = 0xa54ff53aU;
        state[4] = 0x510e527fU;
        state[5] = 0x9b05688cU;
        state[6] = 0x1f83d9abU;
        state[7] = 0x5be0cd19U;
        for (int i = 0; i < 64; ++i) {
            block[i] = 0;
        }
    }

    void update(const char* data, int length) {
        for (int i = 0; i < length; ++i) {
            block[blockLen++] = static_cast<std::uint8_t>(data[i]);
            bitCount += 8;
            if (blockLen == 64) {
                transformBlock(block);
                blockLen = 0;
            }
        }
    }

    std::string finalHex() {
        block[blockLen++] = 0x80;
        if (blockLen > 56) {
            while (blockLen < 64) {
                block[blockLen++] = 0;
            }
            transformBlock(block);
            blockLen = 0;
        }
        while (blockLen < 56) {
            block[blockLen++] = 0;
        }
        for (int i = 7; i >= 0; --i) {
            block[blockLen++] = static_cast<std::uint8_t>((bitCount >> (i * 8)) & 0xFFU);
        }
        transformBlock(block);

        static const char HEX_DIGITS[17] = "0123456789abcdef";
        std::string hex;
        for (int i = 0; i < 8; ++i) {
            for (int shift = 28; shift >= 0; shift -= 4) {
                hex += HEX_DIGITS[(state[i] >> shift) & 0xFU];
            }
        }
        return hex;
    }
};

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

std::string Checksum::computeSha256(const char* buffer, int length) {
    Sha256Context ctx;
    if (buffer != nullptr && length > 0) {
        ctx.update(buffer, length);
    }
    return ctx.finalHex();
}

std::string Checksum::computeSha256(const std::string& path) {
#ifdef _WIN32
    std::wstring widePath = utf8ToWide(path);
    std::ifstream in(widePath.c_str(), std::ios::binary);
#else
    std::ifstream in(path.c_str(), std::ios::binary);
#endif
    if (!in.is_open()) {
        throw FileNotFoundException(path);
    }

    Sha256Context ctx;
    const int BUF_SIZE = 4096;
    char* buffer = new char[BUF_SIZE];
    while (in.read(buffer, BUF_SIZE) || in.gcount() > 0) {
        ctx.update(buffer, static_cast<int>(in.gcount()));
    }
    delete[] buffer;
    return ctx.finalHex();
}
