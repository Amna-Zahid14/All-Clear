// §9 Topic Traceability: multiple inheritance, diamond problem resolved via
//   virtual inheritance, hybrid inheritance (15-Oct, 16-Oct)
#include "HybridAsset.h"
#include <iostream>

Identifiable::Identifiable(int id) : id(id) {
}

Identifiable::~Identifiable() {
}

Loggable::Loggable(int id) : Identifiable(id) {
}

void Loggable::logEvent(const std::string& event) const {
    std::cout << "[Asset #" << id << "] " << event << std::endl;
}

Loggable::~Loggable() {
}

Scannable::Scannable(int id) : Identifiable(id) {
}

bool Scannable::needsScan() const {
    return true;
}

Scannable::~Scannable() {
}

// HybridAsset explicitly initializes the virtual base Identifiable so only one
// shared Identifiable subobject exists across both inheritance paths.
HybridAsset::HybridAsset(int id)
    : Identifiable(id), Loggable(id), Scannable(id) {
}

bool HybridAsset::needsScan() const {
    return true;
}

HybridAsset::~HybridAsset() {
}
