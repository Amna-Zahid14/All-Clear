// §9 Topic Traceability: constructors/destructor outside class (24-Sep),
//   static members (25-Sep), single + multilevel + hierarchical inheritance
//   (08-Oct, 09-Oct, 16-Oct), virtual destructor (13-Nov)
#include "FileEntity.h"
#include <iostream>

int FileEntity::totalFilesCreated = 0;

FileEntity::FileEntity(const std::string& name,
                       const std::string& path,
                       long sizeInBytes)
    : name(name), path(path), sizeInBytes(sizeInBytes) {
    ++totalFilesCreated;
}

FileEntity::FileEntity(const FileEntity& other)
    : name(other.name), path(other.path), sizeInBytes(other.sizeInBytes) {
    ++totalFilesCreated;
}

FileEntity::~FileEntity() {
}

std::string FileEntity::getName() const {
    return name;
}

std::string FileEntity::getPath() const {
    return path;
}

long FileEntity::getSizeInBytes() const {
    return sizeInBytes;
}

DocumentFile::DocumentFile(const std::string& name,
                           const std::string& path,
                           long sizeInBytes)
    : FileEntity(name, path, sizeInBytes) {
}

void DocumentFile::describe() const {
    std::cout << "DocumentFile: " << name << " (" << sizeInBytes << " bytes)" << std::endl;
}

DocumentFile::~DocumentFile() {
}

PdfDocumentFile::PdfDocumentFile(const std::string& name,
                                 const std::string& path,
                                 long sizeInBytes)
    : DocumentFile(name, path, sizeInBytes) {
}

void PdfDocumentFile::describe() const {
    std::cout << "PdfDocumentFile: " << name << " (" << sizeInBytes << " bytes)" << std::endl;
}

PdfDocumentFile::~PdfDocumentFile() {
}

MediaFile::MediaFile(const std::string& name,
                     const std::string& path,
                     long sizeInBytes)
    : FileEntity(name, path, sizeInBytes) {
}

void MediaFile::describe() const {
    std::cout << "MediaFile: " << name << " (" << sizeInBytes << " bytes)" << std::endl;
}

MediaFile::~MediaFile() {
}

ExecutableFile::ExecutableFile(const std::string& name,
                               const std::string& path,
                               long sizeInBytes)
    : FileEntity(name, path, sizeInBytes) {
}

void ExecutableFile::describe() const {
    std::cout << "ExecutableFile: " << name << " (" << sizeInBytes << " bytes)" << std::endl;
}

ExecutableFile::~ExecutableFile() {
}
