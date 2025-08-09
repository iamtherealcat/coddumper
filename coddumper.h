#pragma once
#include "MemoryScanner.h"
#include <iostream>
#include <string>

class coddumper {
public:
    coddumper();
    ~coddumper();
    bool ScanProcess(const std::string& processName);
    bool ScanAndDump(const std::string& processName, const std::string& outputFile);
    void PrintResults(const std::vector<ScanResult>& results);
    void PrintStatistics(const std::vector<ScanResult>& results);

private:
    MemoryScanner m_scanner;
    void PrintCategoryResults(const std::string& category, const std::vector<ScanResult>& results);
    std::string FormatAddress(uintptr_t address);
}; 