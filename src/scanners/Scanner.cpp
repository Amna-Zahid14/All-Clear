// §9 Topic Traceability: Rule of Three for raw pointer ownership (13-Nov, §12)
#include "Scanner.h"

RawFileData::RawFileData() : buffer(nullptr), length(0), fileName("") {
}

RawFileData::RawFileData(const RawFileData& other)
    : buffer(nullptr), length(other.length), fileName(other.fileName) {
    if (other.buffer != nullptr && other.length > 0) {
        buffer = new char[other.length];
        for (int i = 0; i < other.length; ++i) {
            buffer[i] = other.buffer[i];
        }
    }
}

RawFileData& RawFileData::operator=(const RawFileData& other) {
    if (this == &other) {
        return *this;
    }

    char* newBuffer = nullptr;
    if (other.buffer != nullptr && other.length > 0) {
        newBuffer = new char[other.length];
        for (int i = 0; i < other.length; ++i) {
            newBuffer[i] = other.buffer[i];
        }
    }

    delete[] buffer;
    buffer = newBuffer;
    length = other.length;
    fileName = other.fileName;
    return *this;
}

RawFileData::~RawFileData() {
    delete[] buffer;
    buffer = nullptr;
    length = 0;
}
