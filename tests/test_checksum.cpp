#include <cassert>
#include <cstdio>
#include <fstream>
#include <iostream>
#include "../src/core/AppException.h"
#include "../src/core/Checksum.h"

int main() {
    const std::string fileA = "build/test_checksum_a.tmp";
    const std::string fileB = "build/test_checksum_b.tmp";

    {
        std::ofstream outA(fileA.c_str(), std::ios::binary);
        outA << "AllClear deterministic checksum sample data 12345";
    }
    {
        std::ofstream outB(fileB.c_str(), std::ios::binary);
        outB << "AllClear deterministic checksum sample data 12346";
    }

    // Default blockSize overload vs explicit blockSize vs singlePass overload
    long sumDefault = Checksum::compute(fileA);
    long sumSmallBlock = Checksum::compute(fileA, 8);
    long sumSinglePass = Checksum::compute(fileA, true);
    long sumOtherFile = Checksum::compute(fileB);

    assert(sumDefault > 0);
    assert(sumDefault == sumSmallBlock);
    assert(sumDefault == sumSinglePass);
    assert(sumDefault != sumOtherFile);

    // Binary operator==
    Checksum c1(sumDefault);
    Checksum c2(sumSinglePass);
    Checksum c3(sumOtherFile);
    assert(c1 == c2);
    assert(!(c1 == c3));

    // Missing file throws FileNotFoundException
    bool caughtMissing = false;
    try {
        Checksum::compute("build/nonexistent_checksum_test.tmp");
    } catch (const FileNotFoundException&) {
        caughtMissing = true;
    }
    assert(caughtMissing);

    std::remove(fileA.c_str());
    std::remove(fileB.c_str());

    std::cout << "test_checksum: all assertions passed." << std::endl;
    return 0;
}
