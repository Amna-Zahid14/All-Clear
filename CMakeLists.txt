cmake_minimum_required(VERSION 3.16)
project(AllClear CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# No external dependencies — standard C++ only (§13).

# Collect all source files under src/ (excluding the STL demo which is never
# linked into the main binary per §2.3).
set(SOURCES
    src/main.cpp
    src/core/DynamicArray.h
    src/core/Pair.h
    src/core/AppException.h
    src/core/AppException.cpp
    src/core/FileEntity.h
    src/core/FileEntity.cpp
    src/core/HybridAsset.h
    src/core/HybridAsset.cpp
    src/core/Checksum.h
    src/core/Checksum.cpp
    src/core/Verdict.h
    src/core/Verdict.cpp
    src/core/RiskScore.h
    src/core/RiskScore.cpp
    src/core/FileController.h
    src/core/FileController.cpp
    src/scanners/Scanner.h
    src/scanners/Scanner.cpp
    src/scanners/ConcreteScanners.h
    src/scanners/ConcreteScanners.cpp
    src/persistence/SignatureDatabase.h
    src/persistence/SignatureDatabase.cpp
    src/persistence/ScanHistory.h
    src/persistence/ScanHistory.cpp
    src/persistence/QuarantineManager.h
    src/persistence/QuarantineManager.cpp
    src/presentation/ConsoleView.h
    src/presentation/ConsoleView.cpp
    src/presentation/ReportPrinter.h
    src/presentation/ReportPrinter.cpp
    src/presentation/ui.hpp
    src/presentation/ui.cpp
    src/platform/ContextMenuInstaller.h
    src/platform/ContextMenuInstaller.cpp
)

add_executable(AllClear ${SOURCES})

target_include_directories(AllClear PRIVATE src src/presentation)

if(WIN32)
    target_link_libraries(AllClear PRIVATE winhttp)
endif()

if(MINGW)
    target_link_options(AllClear PRIVATE -static -static-libgcc -static-libstdc++)
endif()

# AddressSanitizer build — enable with:
#   cmake -DENABLE_ASAN=ON ..
# Required by §8.2: catching real leaks/use-after-free is stronger than
# saying "we were careful."
option(ENABLE_ASAN "Enable AddressSanitizer" OFF)
if(ENABLE_ASAN)
    target_compile_options(AllClear PRIVATE -fsanitize=address -g)
    target_link_options(AllClear PRIVATE -fsanitize=address)
endif()

# STL demo is built as a standalone executable — never linked into AllClear.
add_executable(StlOverviewDemo
    src/demo/stl_overview_demo.cpp
)
target_include_directories(StlOverviewDemo PRIVATE src)

# Unit test executables (§8.1)
enable_testing()

add_executable(test_dynamic_array tests/test_dynamic_array.cpp)
target_include_directories(test_dynamic_array PRIVATE src)
add_test(NAME DynamicArrayTest COMMAND test_dynamic_array)

add_executable(test_pair tests/test_pair.cpp)
target_include_directories(test_pair PRIVATE src)
add_test(NAME PairTest COMMAND test_pair)

add_executable(test_checksum
    tests/test_checksum.cpp
    src/core/Checksum.cpp
    src/core/AppException.cpp
)
target_include_directories(test_checksum PRIVATE src)
add_test(NAME ChecksumTest COMMAND test_checksum)

add_executable(test_signature_database
    tests/test_signature_database.cpp
    src/persistence/SignatureDatabase.cpp
    src/presentation/ReportPrinter.cpp
    src/core/AppException.cpp
)
target_include_directories(test_signature_database PRIVATE src)
add_test(NAME SignatureDatabaseTest COMMAND test_signature_database)

add_executable(test_scan_history
    tests/test_scan_history.cpp
    src/persistence/ScanHistory.cpp
    src/persistence/QuarantineManager.cpp
    src/core/Verdict.cpp
    src/core/AppException.cpp
)
target_include_directories(test_scan_history PRIVATE src)
add_test(NAME ScanHistoryTest COMMAND test_scan_history)

add_executable(test_scanners
    tests/test_scanners.cpp
    src/core/FileEntity.cpp
    src/core/RiskScore.cpp
    src/core/Verdict.cpp
    src/core/Checksum.cpp
    src/core/AppException.cpp
    src/persistence/SignatureDatabase.cpp
    src/persistence/ScanHistory.cpp
    src/scanners/Scanner.cpp
    src/scanners/ConcreteScanners.cpp
)
target_include_directories(test_scanners PRIVATE src)
if(WIN32)
    target_link_libraries(test_scanners PRIVATE winhttp)
endif()
add_test(NAME ScannersTest COMMAND test_scanners)
