// §9 Topic Traceability: binary operator overloading (06-Nov)
#ifndef RISK_SCORE_H
#define RISK_SCORE_H

#include <string>
#include "DynamicArray.h"
#include "Verdict.h"

// Accumulates points and plain-language reasons from every scanner.
// FileController folds each scanner's RiskScore into one running total
// using operator+ (§9: 06-Nov).
class RiskScore {
private:
    int totalPoints;
    DynamicArray<std::string> reasons;

public:
    RiskScore();
    RiskScore(int points, const std::string& reason);

    int getTotalPoints() const;
    const DynamicArray<std::string>& getReasons() const;

    // Binary operator+ — merges two RiskScores (adds points, appends reasons).
    // Allows: runningScore = runningScore + scannerScore;
    RiskScore operator+(const RiskScore& other) const;

    // Applies thresholds: <30 Clean, 30–70 Suspicious, >70 Malicious.
    Verdict classify() const;
};

#endif // RISK_SCORE_H
