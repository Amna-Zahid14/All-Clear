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

    // FIPS 180-4 SHA-256 test vectors (empty, "abc", and EICAR)
    assert(Checksum::computeSha256("", 0) ==
           "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert(Checksum::computeSha256("abc", 3) ==
           "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    const std::string eicarFile = "build/test_eicar_sha.tmp";
    {
        std::ofstream eOut(eicarFile.c_str(), std::ios::binary);
        eOut << "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    }
    assert(Checksum::computeSha256(eicarFile) ==
           "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f");
    std::remove(eicarFile.c_str());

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
