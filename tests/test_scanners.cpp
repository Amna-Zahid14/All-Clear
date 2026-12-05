#include <cassert>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <string>
#include "../src/core/DynamicArray.h"
#include "../src/core/FileEntity.h"
#include "../src/core/RiskScore.h"
#include "../src/core/Verdict.h"
#include "../src/persistence/SignatureDatabase.h"
#include "../src/scanners/Scanner.h"
#include "../src/scanners/ConcreteScanners.h"

static void setRawContent(RawFileData& raw, const std::string& name, const std::string& bytes) {
    delete[] raw.buffer;
    raw.fileName = name;
    raw.length = static_cast<int>(bytes.size());
    if (raw.length > 0) {
        raw.buffer = new char[raw.length];
        for (int i = 0; i < raw.length; ++i) {
            raw.buffer[i] = bytes[i];
        }
    } else {
        raw.buffer = nullptr;
    }
}

int main() {
    // 1. Plain clean .txt baseline (even with horizontal '====' divider lines)
    DocumentFile cleanDoc("notes.txt", "notes.txt", 90);
    RawFileData cleanRaw;
    setRawContent(cleanRaw, "notes.txt", "Hello world.\n" + std::string(70, '='));

    ExtensionScanner extScanner;
    MagicNumberScanner magicScanner;
    ExtensionSpoofScanner spoofScanner;
    UnicodeRTLOScanner rtloScanner;
    EncodedPayloadScanner encodedScanner;
    AutoRunTriggerScanner autoRunScanner;
    EntropyScanner entropyScanner;

    assert(extScanner.evaluate(cleanDoc, cleanRaw).getTotalPoints() == 0);
    assert(magicScanner.evaluate(cleanDoc, cleanRaw).getTotalPoints() == 0);
    assert(spoofScanner.evaluate(cleanDoc, cleanRaw).getTotalPoints() == 0);
    assert(rtloScanner.evaluate(cleanDoc, cleanRaw).getTotalPoints() == 0);
    assert(encodedScanner.evaluate(cleanDoc, cleanRaw).getTotalPoints() == 0);
    assert(autoRunScanner.evaluate(cleanDoc, cleanRaw).getTotalPoints() == 0);
    assert(entropyScanner.evaluate(cleanDoc, cleanRaw).getTotalPoints() == 0);

    // 2. MagicNumberScanner: invoice.pdf with MZ executable header
    PdfDocumentFile spoofedPdf("invoice.pdf", "invoice.pdf", 4);
    RawFileData mzRaw;
    setRawContent(mzRaw, "invoice.pdf", "MZ\x90\x00");
    assert(magicScanner.evaluate(spoofedPdf, mzRaw).getTotalPoints() > 0);

    // 3. ExtensionSpoofScanner: invoice.pdf.exe (ExtensionScanner +15 + Spoof +60 >= 75 Malicious)
    ExecutableFile doubleExt("invoice.pdf.exe", "invoice.pdf.exe", 4);
    RawFileData exeRaw;
    setRawContent(exeRaw, "invoice.pdf.exe", "MZ\x90\x00");
    assert(spoofScanner.evaluate(doubleExt, exeRaw).getTotalPoints() > 0);
    assert(extScanner.evaluate(doubleExt, exeRaw).getTotalPoints() > 0);
    assert((extScanner.evaluate(doubleExt, exeRaw) + spoofScanner.evaluate(doubleExt, exeRaw)).classify().getLevel() == VerdictLevel::Malicious);

    // 4. UnicodeRTLOScanner: filename with UTF-8 RTLO (0xE2 0x80 0xAE)
    std::string rtloName = std::string("report_") + "\xE2\x80\xAE" + "gnp.exe";
    ExecutableFile rtloFile(rtloName, rtloName, 4);
    RawFileData rtloRaw;
    setRawContent(rtloRaw, rtloName, "test");
    assert(rtloScanner.evaluate(rtloFile, rtloRaw).getTotalPoints() > 0);

    // 5. AutoRunTriggerScanner: Document_Open inside obfuscated filler
    DocumentFile macroDoc("macro.doc", "macro.doc", 32);
    RawFileData macroRaw;
    setRawContent(macroRaw, "macro.doc", "###garbled###Document_Open###obfuscated###");
    assert(autoRunScanner.evaluate(macroDoc, macroRaw).getTotalPoints() > 0);

    // 6. EncodedPayloadScanner: long Base64-like block in text file
    std::string b64(70, 'A');
    RawFileData b64Raw;
    setRawContent(b64Raw, "payload.txt", b64);
    assert(encodedScanner.evaluate(cleanDoc, b64Raw).getTotalPoints() > 0);

    // 7. EntropyScanner: uniform 256-byte non-compressed binary -> entropy 8.0 > 7.65
    std::string highEntropyBytes;
    for (int i = 0; i < 256; ++i) {
        highEntropyBytes += static_cast<char>(i);
    }
    DocumentFile packedFile("packed.bin", "packed.bin", 256);
    RawFileData highEntRaw;
    setRawContent(highEntRaw, "packed.bin", highEntropyBytes);
    assert(entropyScanner.evaluate(packedFile, highEntRaw).getTotalPoints() > 0);

    // 8. RuleBasedScanner: EXTENSION .scr BLOCK
    const std::string tmpRules = "build/test_rules.txt";
    {
        std::ofstream rOut(tmpRules.c_str());
        rOut << "# Comment line\nEXTENSION .scr BLOCK\nENTROPY > 7.8 WARN\n";
    }
    RuleBasedScanner ruleScanner(tmpRules);
    ExecutableFile scrFile("screensaver.scr", "screensaver.scr", 10);
    RawFileData scrRaw;
    setRawContent(scrRaw, "screensaver.scr", "dummy");
    assert(ruleScanner.evaluate(scrFile, scrRaw).getTotalPoints() >= 80);

    // 9. PRECISION REGRESSION: real compressed PDF, PNG, and benign EXE must stay CLEAN!
    std::string compressedPdfBytes = "%PDF-1.7\n" + highEntropyBytes + highEntropyBytes;
    PdfDocumentFile realPdf("lecture_notes.pdf", "", static_cast<long>(compressedPdfBytes.size()));
    RawFileData realPdfRaw;
    setRawContent(realPdfRaw, "lecture_notes.pdf", compressedPdfBytes);
    RiskScore pdfScore = extScanner.evaluate(realPdf, realPdfRaw) +
                         magicScanner.evaluate(realPdf, realPdfRaw) +
                         encodedScanner.evaluate(realPdf, realPdfRaw) +
                         entropyScanner.evaluate(realPdf, realPdfRaw) +
                         ruleScanner.evaluate(realPdf, realPdfRaw);
    assert(pdfScore.classify().getLevel() == VerdictLevel::Clean);

    std::string compressedPngBytes = std::string("\x89PNG\r\n\x1a\n") + highEntropyBytes + highEntropyBytes;
    MediaFile realPng("photo.png", "", static_cast<long>(compressedPngBytes.size()));
    RawFileData realPngRaw;
    setRawContent(realPngRaw, "photo.png", compressedPngBytes);
    RiskScore pngScore = extScanner.evaluate(realPng, realPngRaw) +
                         magicScanner.evaluate(realPng, realPngRaw) +
                         encodedScanner.evaluate(realPng, realPngRaw) +
                         entropyScanner.evaluate(realPng, realPngRaw) +
                         ruleScanner.evaluate(realPng, realPngRaw);
    assert(pngScore.classify().getLevel() == VerdictLevel::Clean);

    ExecutableFile benignExe("notepad.exe", "", 100);
    RawFileData benignExeRaw;
    setRawContent(benignExeRaw, "notepad.exe", "MZ\x90\x00\x03\x00\x00\x00 benign pe code");
    RiskScore exeScore = extScanner.evaluate(benignExe, benignExeRaw) +
                         magicScanner.evaluate(benignExe, benignExeRaw) +
                         spoofScanner.evaluate(benignExe, benignExeRaw) +
                         encodedScanner.evaluate(benignExe, benignExeRaw);
    assert(exeScore.classify().getLevel() == VerdictLevel::Clean);
    std::remove(tmpRules.c_str());

    // 10. SignatureScanner SHA-256 hash match (without needing long checksum match)
    const std::string tmpSigCsv = "build/test_sha_sig.csv";
    std::remove(tmpSigCsv.c_str());
    SignatureDatabase sigDb(tmpSigCsv);
    sigDb.addSignature(Signature(0L, "EICAR-Hash-Only", "2026-12-05",
                                 "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"));
    SignatureScanner sigScanner(sigDb);
    DocumentFile eicarDoc("sample.dat", "", 68);
    RawFileData eicarRaw;
    setRawContent(eicarRaw, "sample.dat", "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
    assert(sigScanner.evaluate(eicarDoc, eicarRaw).classify().getLevel() == VerdictLevel::Malicious);
    std::remove(tmpSigCsv.c_str());

    // 11. VirusTotalScanner graceful no-op when API key is empty
    VirusTotalScanner vtEmpty("");
    assert(vtEmpty.evaluate(cleanDoc, cleanRaw).getTotalPoints() == 0);

    // 12. Runtime polymorphism through Scanner* array
    DynamicArray<Scanner*> polyScanners;
    polyScanners.add(new ExtensionScanner());
    polyScanners.add(new AutoRunTriggerScanner());

    RiskScore folded;
    for (int i = 0; i < polyScanners.size(); ++i) {
        folded = folded + polyScanners.get(i)->evaluate(macroDoc, macroRaw);
    }
    assert(folded.getTotalPoints() >= 65);

    for (int i = 0; i < polyScanners.size(); ++i) {
        delete polyScanners.get(i);
    }

    std::cout << "test_scanners: all assertions passed." << std::endl;
    return 0;
}
