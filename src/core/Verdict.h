// §9 Topic Traceability: unary and binary operator overloading (06-Nov)
#ifndef VERDICT_H
#define VERDICT_H

#include <string>

// Three possible outcomes after classification.
enum class VerdictLevel {
    Clean,
    Suspicious,
    Malicious
};

class Verdict {
private:
    VerdictLevel level;
    int score;

public:
    Verdict();
    Verdict(VerdictLevel level, int score);

    VerdictLevel getLevel() const;
    int getScore() const;
    std::string toString() const;

    // Binary == — compares two verdicts by level and score (§9: 06-Nov).
    bool operator==(const Verdict& other) const;

    // Unary ! — flips a flagged verdict to cleared (or vice versa); used for
    // manual override after a human reviews a Suspicious history entry (§9: 06-Nov).
    Verdict operator!() const;
};

#endif // VERDICT_H
