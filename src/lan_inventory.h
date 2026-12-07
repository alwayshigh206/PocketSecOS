#pragma once

#include <Arduino.h>
#include <array>

struct LanHost {
    IPAddress address;
    bool arp = false;
    bool mdns = false;
};

struct LanService {
    IPAddress address;
    const char* type = nullptr;
    uint16_t port = 0;
    char hostname[64]{};
};

struct LanInventory {
    std::array<LanHost, 32> hosts;
    std::array<LanService, 32> services;
    size_t hostCount = 0;
    size_t serviceCount = 0;
    bool limited = false;
    bool arpUnavailable = false;
    bool mdnsUnavailable = false;
};

void runLanInventory(const String& type, bool save);
void saveLanInventory(const LanInventory& result);
