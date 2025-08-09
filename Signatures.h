#pragma once
#include <string>
#include <vector>

struct SignatureInfo {
    std::string name;
    std::string pattern;
};

class Signatures {
public:
    static std::vector<SignatureInfo> GetAllSignatures();
}; 