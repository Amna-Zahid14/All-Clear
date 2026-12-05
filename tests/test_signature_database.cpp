#include <cassert>
#include <cstdio>
#include <iostream>
#include <sstream>
#include "../src/core/AppException.h"
#include "../src/persistence/SignatureDatabase.h"
#include "../src/presentation/ReportPrinter.h"

int main() {
    const std::string csvPath = "build/test_signatures.csv";
    std::remove(csvPath.c_str());

    SignatureDatabase db(csvPath);

    // 1. Add signatures (with optional SHA-256 hash) and persist via saveAll()
    db.addSignature(Signature(1862580046L, "EICAR-Test-File", "2026-12-01",
                              "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"));
    db.addSignature(Signature(987654321L, "Trojan.Dropper.Sample", "2026-12-02"));
    assert(db.getCount() == 2);

    // 2. Duplicate checksum throws DuplicateSignatureException
    bool caughtDuplicate = false;
    try {
        db.addSignature(Signature(1862580046L, "Duplicate", "2026-12-05"));
    } catch (const DuplicateSignatureException&) {
        caughtDuplicate = true;
    }
    assert(caughtDuplicate);

    // 3. In-place seekp updateSignature persists across reload
    db.updateSignature(987654321L, "Trojan.Dropper.Updated");

    SignatureDatabase reloaded(csvPath);
    reloaded.loadAll();
    assert(reloaded.getCount() == 2);
    const Signature* found = reloaded.search(987654321L);
    assert(found != nullptr);
    assert(found->getLabel() == "Trojan.Dropper.Updated");
    assert(reloaded.search(111111L) == nullptr);

    // SHA-256 hash search (case-insensitive)
    const Signature* hashFound = reloaded.searchByHash("275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F");
    assert(hashFound != nullptr);
    assert(hashFound->getLabel() == "EICAR-Test-File");

    // 4. Friend function operator<< and friend class ReportPrinter
    std::ostringstream oss;
    oss << *found;
    assert(oss.str().find("Trojan.Dropper.Updated") != std::string::npos);
    ReportPrinter printer;
    printer.printFormatted(*found);

    // 5. Remove signature and verify InvalidRecordException on missing checksum
    reloaded.removeSignature(987654321L);
    assert(reloaded.getCount() == 1);

    bool caughtMissing = false;
    try {
        reloaded.removeSignature(999999L);
    } catch (const InvalidRecordException&) {
        caughtMissing = true;
    }
    assert(caughtMissing);

    std::remove(csvPath.c_str());
    std::cout << "test_signature_database: all assertions passed." << std::endl;
    return 0;
}
