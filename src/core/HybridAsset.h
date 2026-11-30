// §9 Topic Traceability: multiple inheritance, diamond problem, virtual
//   inheritance, hierarchical + hybrid inheritance (15-Oct, 16-Oct)
#ifndef HYBRID_ASSET_H
#define HYBRID_ASSET_H

#include <string>

// Identifiable is inherited VIRTUALLY by both Loggable and Scannable so that
// HybridAsset ends up with exactly one copy of the 'id' subobject — the
// textbook solution to the diamond problem (§9: 15-Oct).
class Identifiable {
protected:
    int id;
public:
    Identifiable(int id);
    virtual ~Identifiable();
};

class Loggable : public virtual Identifiable {
public:
    Loggable(int id);
    void logEvent(const std::string& event) const;
    virtual ~Loggable();
};

class Scannable : public virtual Identifiable {
public:
    Scannable(int id);
    virtual bool needsScan() const;
    virtual ~Scannable();
};

// Hybrid (multiple + hierarchical) example — not part of the scan pipeline;
// referenced once in main.cpp as a standalone teaching demo (§5.5).
class HybridAsset : public Loggable, public Scannable {
public:
    HybridAsset(int id);
    virtual bool needsScan() const;
    virtual ~HybridAsset();
};

#endif // HYBRID_ASSET_H
