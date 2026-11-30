// §9 Topic Traceability: predefined / user-defined exceptions (20-Nov, 26-Nov)
#include "AppException.h"
#include <sstream>

namespace {
    std::string formatDuplicateMessage(long checksum) {
        std::ostringstream oss;
        oss << "Duplicate signature already exists for checksum: " << checksum;
        return oss.str();
    }
}

// User-defined base exception overriding what()
AppException::AppException(const std::string& message) : message(message) {}

const char* AppException::what() const throw() {
    return message.c_str();
}

AppException::~AppException() throw() {}

// Thrown when a file path cannot be opened
FileNotFoundException::FileNotFoundException(const std::string& path)
    : AppException("File not found: " + path) {}

// Thrown when an invalid record update or removal is requested
InvalidRecordException::InvalidRecordException(const std::string& detail)
    : AppException("Invalid record: " + detail) {}

// Thrown when a duplicate checksum is added to SignatureDatabase
DuplicateSignatureException::DuplicateSignatureException(long checksum)
    : AppException(formatDuplicateMessage(checksum)) {}
