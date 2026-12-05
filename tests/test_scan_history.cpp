#include <cassert>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include "../src/core/AppException.h"
#include "../src/persistence/QuarantineManager.h"
#include "../src/persistence/ScanHistory.h"

static ScanLogEntry makeEntry(const char* name, long checksum, VerdictLevel level, int score, const char* ts) {
    ScanLogEntry entry;
    std::strncpy(entry.fileName, name, sizeof(entry.fileName) - 1);
    entry.checksum = checksum;
    entry.verdict = Verdict(level, score);
    std::strncpy(entry.timestamp, ts, sizeof(entry.timestamp) - 1);
    return entry;
}

int main() {
    const std::string histPath = "build/test_history.dat";
    std::remove(histPath.c_str());

    ScanHistory history(histPath);

    // 1. Append 3 fixed-size binary records
    history.append(makeEntry("notes.txt", 1111L, VerdictLevel::Clean, 0, "2026-12-05 10:00:00"));
    history.append(makeEntry("invoice.pdf", 2222L, VerdictLevel::Suspicious, 45, "2026-12-05 10:01:00"));
    history.append(makeEntry("payload.exe", 3333L, VerdictLevel::Malicious, 90, "2026-12-05 10:02:00"));

    DynamicArray<ScanLogEntry> all = history.readAll();
    assert(all.size() == 3);
    assert(std::string(all[0].fileName) == "notes.txt");
    assert(all[1].verdict.getLevel() == VerdictLevel::Suspicious);
    assert(all[2].checksum == 3333L);

    // 2. Random-access updateAt using seekp + unary ! override
    ScanLogEntry updated = all[1];
    updated.verdict = !updated.verdict; // flip Suspicious -> Clean
    history.updateAt(1, updated);

    ScanLogEntry found = history.findByChecksum(2222L);
    assert(std::string(found.fileName) == "invoice.pdf");
    assert(found.verdict.getLevel() == VerdictLevel::Clean);

    // 3. Random-access deleteAt (tombstone byte)
    history.deleteAt(0);
    DynamicArray<ScanLogEntry> afterDelete = history.readAll();
    assert(afterDelete.size() == 2);
    assert(history.findByChecksum(1111L).fileName[0] == '\0');

    // 4. Out-of-range updateAt throws InvalidRecordException
    bool caughtInvalid = false;
    try {
        history.updateAt(99, updated);
    } catch (const InvalidRecordException&) {
        caughtInvalid = true;
    }
    assert(caughtInvalid);

    std::remove(histPath.c_str());

    // 5. QuarantineManager: moves malicious file into quarantine/ and removes original
    const std::string qSource = "build/test_malicious_sample.tmp";
    const std::string qFolder = "build/test_quarantine";
    {
        std::ofstream qOut(qSource.c_str(), std::ios::binary);
        qOut << "MZ_FAKE_MALWARE_BYTES";
    }
    QuarantineManager qm(qFolder);
    qm.quarantine(qSource, Verdict(VerdictLevel::Malicious, 95));

    std::ifstream origProbe(qSource.c_str(), std::ios::binary);
    assert(!origProbe.is_open());
    std::ifstream qProbe((qFolder + "/test_malicious_sample.tmp.quarantined").c_str(), std::ios::binary);
    assert(qProbe.is_open());
    qProbe.close();

    std::remove((qFolder + "/test_malicious_sample.tmp.quarantined").c_str());
    std::remove((qFolder + "/quarantine.log").c_str());

    std::cout << "test_scan_history: all assertions passed." << std::endl;
    return 0;
}
