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

    // 1. Add signatures and persist via saveAll()
    db.addSignature(Signature(1862580046L, "EICAR-Test-File", "2026-12-01"));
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
