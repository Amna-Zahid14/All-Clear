#include <cassert>
#include <iostream>
#include <string>
#include "../src/core/Pair.h"

int main() {
    Pair<std::string, int> defaultPair;
    assert(defaultPair.key == "");
    assert(defaultPair.value == 0);

    Pair<std::string, int> ruleEntry("EXTENSION", 40);
    assert(ruleEntry.key == "EXTENSION");
    assert(ruleEntry.value == 40);

    Pair<long, std::string> sigEntry(123456L, "EICAR-Test-File");
    assert(sigEntry.key == 123456L);
    assert(sigEntry.value == "EICAR-Test-File");

    std::cout << "test_pair: all assertions passed." << std::endl;
    return 0;
}
