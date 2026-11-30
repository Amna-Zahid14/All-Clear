// §9 Topic Traceability: unary operator! and binary operator== (06-Nov)
#include "Verdict.h"

Verdict::Verdict() : level(VerdictLevel::Clean), score(0) {
}

Verdict::Verdict(VerdictLevel level, int score) : level(level), score(score) {
}

VerdictLevel Verdict::getLevel() const {
    return level;
}

int Verdict::getScore() const {
    return score;
}

std::string Verdict::toString() const {
    if (level == VerdictLevel::Malicious) {
        return "Malicious";
    }
    if (level == VerdictLevel::Suspicious) {
        return "Suspicious";
    }
    return "Clean";
}

bool Verdict::operator==(const Verdict& other) const {
    return level == other.level && score == other.score;
}

Verdict Verdict::operator!() const {
    // Flip a flagged verdict (Suspicious/Malicious) to Clean, or Clean to Suspicious,
    // enabling manual human override without mutating the original Verdict.
    if (level == VerdictLevel::Clean) {
        return Verdict(VerdictLevel::Suspicious, score);
    }
    return Verdict(VerdictLevel::Clean, 0);
}
