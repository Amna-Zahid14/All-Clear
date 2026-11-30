// §9 Topic Traceability: binary operator+ overloading (06-Nov)
#include "RiskScore.h"

RiskScore::RiskScore() : totalPoints(0), reasons() {
}

RiskScore::RiskScore(int points, const std::string& reason)
    : totalPoints(points), reasons() {
    if (!reason.empty()) {
        reasons.add(reason);
    }
}

int RiskScore::getTotalPoints() const {
    return totalPoints;
}

const DynamicArray<std::string>& RiskScore::getReasons() const {
    return reasons;
}

RiskScore RiskScore::operator+(const RiskScore& other) const {
    RiskScore combined;
    combined.totalPoints = totalPoints + other.totalPoints;

    for (int i = 0; i < reasons.size(); ++i) {
        combined.reasons.add(reasons.get(i));
    }
    for (int i = 0; i < other.reasons.size(); ++i) {
        combined.reasons.add(other.reasons.get(i));
    }

    return combined;
}

Verdict RiskScore::classify() const {
    if (totalPoints > 70) {
        return Verdict(VerdictLevel::Malicious, totalPoints);
    }
    if (totalPoints >= 30) {
        return Verdict(VerdictLevel::Suspicious, totalPoints);
    }
    return Verdict(VerdictLevel::Clean, totalPoints);
}
