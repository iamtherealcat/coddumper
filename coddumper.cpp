#include "coddumper.h"
#include <iomanip>
#include <sstream>
#include <map>

coddumper::coddumper() {}

coddumper::~coddumper() {}

bool coddumper::ScanProcess(const std::string& processName) {
    std::cout << "coddumper" << std::endl;
    std::cout << "proc: " << processName << std::endl;
    if (!m_scanner.Initialize(processName)) {
        return false;
    }
    auto results = m_scanner.ScanAllSignatures();
    PrintResults(results);
    PrintStatistics(results);
    return true;
}

bool coddumper::ScanAndDump(const std::string& processName, const std::string& outputFile) {
    if (!m_scanner.Initialize(processName)) {
        return false;
    }
    auto results = m_scanner.ScanAllSignatures();
    return m_scanner.DumpResultsToFile(outputFile, results);
}

void coddumper::PrintResults(const std::vector<ScanResult>& results) {
    std::cout << "results:" << std::endl;
    std::map<std::string, std::vector<ScanResult>> categorizedResults;
    for (const auto& result : results) {
        auto pos = result.signatureName.find("_");
        std::string category = (pos != std::string::npos) ? result.signatureName.substr(0, pos) : "general";
        categorizedResults[category].push_back(result);
    }
    for (const auto& category : categorizedResults) {
        PrintCategoryResults(category.first, category.second);
    }
}

void coddumper::PrintCategoryResults(const std::string& category, const std::vector<ScanResult>& results) {
    std::cout << "-> " << category << std::endl;
    int found = 0;
    int total = static_cast<int>(results.size());
    for (const auto& result : results) {
        std::string status = result.found ? "ok" : "miss";
        if (result.found) {
            std::cout << status << " " << result.signatureName << " @ " << FormatAddress(result.address) << std::endl;
        } else {
            std::cout << status << " " << result.signatureName << std::endl;
        }
        if (result.found) found++;
    }
    std::cout << "sum: " << found << "/" << total << " (" << (total ? (found * 100 / total) : 0) << "%)" << std::endl;
}

void coddumper::PrintStatistics(const std::vector<ScanResult>& results) {
    int total = static_cast<int>(results.size());
    int found = 0;
    for (const auto& result : results) {
        if (result.found) found++;
    }
    std::cout << "stats: total=" << total << ", found=" << found << ", rate=" << (total ? (found * 100 / total) : 0) << "%" << std::endl;
}

std::string coddumper::FormatAddress(uintptr_t address) {
    std::stringstream ss;
    ss << "0x" << std::hex << std::uppercase << address;
    return ss.str();
} 