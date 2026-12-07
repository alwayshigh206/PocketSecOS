#pragma once

#include <Arduino.h>
#include <array>

constexpr size_t lanHostLimit = 256;

struct LanHost {
    IPAddress address;
    bool arp = false;
    bool mdns = false;
    bool ping = false;
};

struct LanService {
    IPAddress address;
    const char* type = nullptr;
    uint16_t port = 0;
    char hostname[64]{};
};

struct LanInventory {
    std::array<LanHost, lanHostLimit> hosts;
    std::array<LanService, 32> services;
    String subnet;
    size_t hostCount = 0;
    size_t serviceCount = 0;
    uint32_t pingTargets = 0;
    uint32_t pingSent = 0;
    uint32_t pingReplies = 0;
    uint32_t pingSendErrors = 0;
    bool limited = false;
    bool arpUnavailable = false;
    bool mdnsUnavailable = false;
    bool pingUnavailable = false;
    bool pingInterrupted = false;
};

void runLanInventory(const String& type, bool save);
void tickLanInventory();
void stopLanInventory();
bool isLanPeer(IPAddress address);
void showLanTcpTargets(IPAddress address, uint8_t prefix);
void saveLanInventory(const LanInventory& result);
