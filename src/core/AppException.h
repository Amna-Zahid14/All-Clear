// §9 Topic Traceability: predefined / user-defined exceptions (20-Nov, 26-Nov)
#ifndef APP_EXCEPTION_H
#define APP_EXCEPTION_H

#include <exception>
#include <string>

// Base for every project exception — overrides what() so callers always get a
// plain-language message rather than a raw implementation-defined string.
class AppException : public std::exception {
private:
    std::string message;

public:
    AppException(const std::string& message);
    virtual const char* what() const throw();
    virtual ~AppException() throw();
};

// Thrown by any file-open code when the requested path does not exist.
class FileNotFoundException : public AppException {
public:
    FileNotFoundException(const std::string& path);
};

// Thrown by SignatureDatabase when a record to update/remove cannot be found.
class InvalidRecordException : public AppException {
public:
    InvalidRecordException(const std::string& detail);
};

// Thrown by SignatureDatabase::addSignature when the checksum is already present.
class DuplicateSignatureException : public AppException {
public:
    DuplicateSignatureException(long checksum);
};

#endif // APP_EXCEPTION_H
