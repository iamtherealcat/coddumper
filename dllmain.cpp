#include <Windows.h>
#include <iostream>
#include <string>
#include "coddumper.h"

extern "C" {
    __declspec(dllexport) bool ScanProcessSignatures(const char* processName);
    __declspec(dllexport) bool ScanAndDumpSignatures(const char* processName, const char* outputFile);
}

static coddumper* g_scanner = nullptr;

bool ScanProcessSignatures(const char* processName) {
    if (!g_scanner) {
        g_scanner = new coddumper();
    }
    std::string proc = (processName && *processName) ? processName : std::string("cod.exe");
    return g_scanner->ScanProcess(proc);
}

bool ScanAndDumpSignatures(const char* processName, const char* outputFile) {
    if (!g_scanner) {
        g_scanner = new coddumper();
    }
    std::string proc = (processName && *processName) ? processName : std::string("cod.exe");
    return g_scanner->ScanAndDump(proc, outputFile);
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    switch (ul_reason_for_call) {
    case DLL_PROCESS_ATTACH:
        AllocConsole();
        freopen_s((FILE**)stdout, "CONOUT$", "w", stdout);
        freopen_s((FILE**)stderr, "CONERR$", "w", stderr);
        std::cout << "coddumper loaded" << std::endl;
        break;
    case DLL_PROCESS_DETACH:
        if (g_scanner) {
            delete g_scanner;
            g_scanner = nullptr;
        }
        FreeConsole();
        break;
    }
    return TRUE;
} 