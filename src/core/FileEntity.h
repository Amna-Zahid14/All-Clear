// §9 Topic Traceability: abstraction, hierarchical + multilevel inheritance,
//   static members, pure virtual functions, virtual destructor, const member
//   functions, copy constructor / deep copy (10-Sep, 08-Oct, 09-Oct, 24-Sep,
//   01-Oct, 25-Sep, 19-Nov)
#ifndef FILE_ENTITY_H
#define FILE_ENTITY_H

#include <string>

// Abstract base for every file type the system can reason about.
// Pure virtual describe() forces every subclass to supply its own summary.
class FileEntity {
protected:
    std::string name;
    std::string path;
    long sizeInBytes;

public:
    // Counts every FileEntity (and subclass) instance ever constructed —
    // demonstrates static data members (§9: 25-Sep).
    static int totalFilesCreated;

    FileEntity(const std::string& name,
               const std::string& path,
               long sizeInBytes);

    // Copy constructor — explicit deep copy even though no raw pointer is
    // involved yet, to satisfy the Rule of Three once a pointer is added.
    FileEntity(const FileEntity& other);

    // Virtual destructor — ensures the correct derived destructor runs when
    // delete is called through a FileEntity* (§9: 13-Nov).
    virtual ~FileEntity();

    virtual void describe() const = 0;   // pure virtual — makes class abstract

    std::string getName() const;
    std::string getPath() const;
    long getSizeInBytes() const;
};

// ----- Single inheritance (§9: 08-Oct) -----
class DocumentFile : public FileEntity {
public:
    DocumentFile(const std::string& name,
                 const std::string& path,
                 long sizeInBytes);
    virtual void describe() const;
    virtual ~DocumentFile();
};

// ----- Multilevel inheritance: DocumentFile → PdfDocumentFile (§9: 09-Oct) -----
class PdfDocumentFile : public DocumentFile {
public:
    PdfDocumentFile(const std::string& name,
                    const std::string& path,
                    long sizeInBytes);
    virtual void describe() const;
    virtual ~PdfDocumentFile();
};

// ----- Hierarchical sibling of DocumentFile (§9: 16-Oct) -----
class MediaFile : public FileEntity {
public:
    MediaFile(const std::string& name,
              const std::string& path,
              long sizeInBytes);
    virtual void describe() const;
    virtual ~MediaFile();
};

// ----- Hierarchical sibling of DocumentFile (§9: 16-Oct) -----
class ExecutableFile : public FileEntity {
public:
    ExecutableFile(const std::string& name,
                   const std::string& path,
                   long sizeInBytes);
    virtual void describe() const;
    virtual ~ExecutableFile();
};

#endif // FILE_ENTITY_H
