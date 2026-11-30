#include <cassert>
#include <iostream>
#include <stdexcept>
#include <string>
#include "../src/core/DynamicArray.h"

int main() {
    // 1. DynamicArray<int>: add, resize past initial capacity (4), removeAt, get, operator[]
    DynamicArray<int> numbers;
    for (int i = 1; i <= 6; ++i) {
        numbers.add(i * 10);
    }
    assert(numbers.size() == 6);
    assert(numbers.get(0) == 10);
    assert(numbers[5] == 60);

    numbers.removeAt(2); // removes 30
    assert(numbers.size() == 5);
    assert(numbers[2] == 40);

    // 2. Deep copy test with DynamicArray<int>: mutate copy, original must stay untouched
    DynamicArray<int> numbersCopy(numbers);
    numbersCopy[0] = 999;
    numbersCopy.add(777);
    numbersCopy.removeAt(1);

    assert(numbers.get(0) == 10);
    assert(numbers.size() == 5);
    assert(numbersCopy.get(0) == 999);
    assert(numbersCopy.size() == 5);

    // 3. Copy assignment operator test with DynamicArray<std::string>
    DynamicArray<std::string> names;
    names.add("invoice.pdf");
    names.add("report.docx");
    names.add("script.bat");

    DynamicArray<std::string> namesCopy;
    namesCopy.add("placeholder.txt");
    namesCopy = names;

    namesCopy[1] = "modified.exe";
    namesCopy.removeAt(0);

    assert(names.size() == 3);
    assert(names.get(0) == "invoice.pdf");
    assert(names.get(1) == "report.docx");
    assert(namesCopy.size() == 2);
    assert(namesCopy.get(0) == "modified.exe");

    // 4. Out-of-bounds access must throw std::out_of_range
    bool caughtOutOfRange = false;
    try {
        names.get(10);
    } catch (const std::out_of_range&) {
        caughtOutOfRange = true;
    }
    assert(caughtOutOfRange);

    std::cout << "test_dynamic_array: all assertions passed." << std::endl;
    return 0;
}
