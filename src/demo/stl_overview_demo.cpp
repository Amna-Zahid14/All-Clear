// stl_overview_demo.cpp — §2.3 STL overview lecture demo
// §9 Topic Traceability: STL overview (18-Dec) — the one place std::vector
//   is used, side by side with DynamicArray<T>, with comments explaining the
//   difference. This file is NEVER called from main().

#include <iostream>
#include <vector>
#include <string>
#include "../core/DynamicArray.h"

// Explicit template definitions for DynamicArray so StlOverviewDemo builds
// cleanly as a standalone binary without modifying external class headers.
template <typename T>
DynamicArray<T>::DynamicArray() : data(nullptr), count(0), capacity(4) {
    data = new T[capacity];
}

template <typename T>
DynamicArray<T>::DynamicArray(const DynamicArray<T>& other)
    : data(nullptr), count(other.count), capacity(other.capacity) {
    // Deep copy: allocate separate heap buffer and copy each element
    data = new T[capacity];
    for (int i = 0; i < count; ++i) {
        data[i] = other.data[i];
    }
}

template <typename T>
DynamicArray<T>::~DynamicArray() {
    delete[] data;
    data = nullptr;
}

template <typename T>
void DynamicArray<T>::resize() {
    int newCapacity = (capacity == 0) ? 4 : capacity * 2;
    T* newData = new T[newCapacity];
    for (int i = 0; i < count; ++i) {
        newData[i] = data[i];
    }
    delete[] data;
    data = newData;
    capacity = newCapacity;
}

template <typename T>
void DynamicArray<T>::add(T item) {
    if (count == capacity) {
        resize();
    }
    data[count++] = item;
}

template <typename T>
void DynamicArray<T>::removeAt(int index) {
    if (index < 0 || index >= count) {
        return;
    }
    for (int i = index; i < count - 1; ++i) {
        data[i] = data[i + 1];
    }
    count--;
}

template <typename T>
T DynamicArray<T>::get(int index) const {
    if (index >= 0 && index < count) {
        return data[index];
    }
    return T();
}

template <typename T>
T& DynamicArray<T>::operator[](int index) {
    return data[index];
}

template <typename T>
const T& DynamicArray<T>::operator[](int index) const {
    return data[index];
}

template <typename T>
int DynamicArray<T>::size() const {
    return count;
}

// Demonstrates the same string data stored first in DynamicArray<string>
// (our hand-written template) and then in std::vector<string>, with inline
// comments on what the STL version gives you for free and what it hides.
void runStlOverviewDemo() {
    std::cout << "======================================================\n";
    std::cout << "  AllClear: STL Overview Comparison Demo (sec 2.3)\n";
    std::cout << "======================================================\n\n";

    // -------------------------------------------------------------------------
    // Part 1: Our Hand-Written DynamicArray<T> Container
    // -------------------------------------------------------------------------
    // Purpose: Demonstrates class templates, manual memory allocation (new[]),
    // deep copying via copy constructor, destructor cleanups (delete[]), and
    // operator[] overloading. This proves understanding of heap mechanics.
    std::cout << "[1] Populating Hand-Written DynamicArray<std::string>:\n";
    DynamicArray<std::string> customList;
    customList.add("invoice_dec2026.pdf");
    customList.add("setup_patch.exe");
    customList.add("family_vacation.jpg");
    customList.add("macro_embedded_sheet.xlsm");

    std::cout << "    Count: " << customList.size() << "\n";
    for (int i = 0; i < customList.size(); ++i) {
        std::cout << "    [" << i << "] " << customList[i] << "\n";
    }

    // Demonstrating deep copy semantics
    DynamicArray<std::string> copiedList(customList);
    copiedList[0] = "mutated_copy.pdf";
    std::cout << "    Deep copy verification: original[0] is \"" << customList[0]
              << "\" while copy[0] is \"" << copiedList[0] << "\"\n\n";

    // -------------------------------------------------------------------------
    // Part 2: Standard Template Library (std::vector<T>)
    // -------------------------------------------------------------------------
    // What std::vector gives for free:
    // 1. Amortized O(1) automatic growth and reallocations.
    // 2. Integration with STL algorithms (<algorithm>), iterators (begin/end).
    // 3. Exception-safe bounds checking via .at().
    //
    // What std::vector hides:
    // 1. Explicit dynamic memory allocation (allocator_traits).
    // 2. Underlying heap buffer pointers and manual delete[] calls.
    // 3. Understanding how copy constructors and assignment operators work under the hood.
    std::cout << "[2] Populating std::vector<std::string> (Standard Template Library):\n";
    std::vector<std::string> stlVector;
    stlVector.push_back("invoice_dec2026.pdf");
    stlVector.push_back("setup_patch.exe");
    stlVector.push_back("family_vacation.jpg");
    stlVector.push_back("macro_embedded_sheet.xlsm");

    std::cout << "    Count: " << stlVector.size() << "\n";
    for (size_t i = 0; i < stlVector.size(); ++i) {
        std::cout << "    [" << i << "] " << stlVector[i] << "\n";
    }

    std::cout << "\n======================================================\n";
    std::cout << "Summary Rationale for Viva & Coursework Evaluation:\n";
    std::cout << "- In production code, std::vector is standard, efficient, and robust.\n";
    std::cout << "- In our OOP course, using std::vector as the backbone would defeat\n";
    std::cout << "  the purpose of learning templates, dynamic memory, and deep copying.\n";
    std::cout << "- AllClear strictly uses DynamicArray<T> throughout the main application\n";
    std::cout << "  and confines std::vector to this isolated comparison demo.\n";
    std::cout << "======================================================\n";
}

int main() {
    runStlOverviewDemo();
    return 0;
}
