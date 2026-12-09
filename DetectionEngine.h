
#pragma once

#include <string>
#include <vector>

struct ScanResult
{
    bool valid;
    std::string verdict;
    int riskScore;
    std::vector<std::string> reasons;
    std::string error;
};

class DetectionEngine
{
public:
    ScanResult analyzeURL(const std::string& url);
};
