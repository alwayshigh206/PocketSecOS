#include "lan_inventory.h"
#include "tools.h"

#include <WiFi.h>
#include <esp_netif.h>
#include <lwip/etharp.h>
#include <mdns.h>

#include <algorithm>
#include <cctype>
#include <memory>
#include <new>

namespace {

constexpr const char* serviceTypes[] = {"_http", "_https", "_ipp", "_ssh"};

struct LanSubnet {
    uint32_t local;
    uint32_t mask;

    bool contains(IPAddress address) const {
        const uint32_t ip = address;
        const uint32_t base = local & mask;
        const uint32_t hostMask = ~mask;
        const bool hasBroadcast = (hostMask & (hostMask - 1)) != 0;
        return mask && (ip & mask) == base && ip != local &&
               (!hasBroadcast || (ip != base && ip != (base | hostMask))) &&
               address[0] > 0 && address[0] < 224 && address[0] != 127;
    }
};

LanHost* addHost(LanInventory& result, IPAddress address) {
    for (size_t i = 0; i < result.hostCount; ++i) {
        if (result.hosts[i].address == address) return &result.hosts[i];
    }
    if (result.hostCount == result.hosts.size()) {
        result.limited = true;
        return nullptr;
    }
    auto& host = result.hosts[result.hostCount++];
    host.address = address;
    return &host;
}

void addService(LanInventory& result, IPAddress address, const char* type, const mdns_result_t& announcement) {
    auto* host = addHost(result, address);
    if (!host) return;
    host->mdns = true;
    if (!announcement.port) return;
    for (size_t i = 0; i < result.serviceCount; ++i) {
        const auto& item = result.services[i];
        if (item.address == address && item.type == type && item.port == announcement.port) return;
    }
    if (result.serviceCount == result.services.size()) {
        result.limited = true;
        return;
    }
    auto& item = result.services[result.serviceCount++];
    item.address = address;
    item.type = type;
    item.port = announcement.port;
    if (!announcement.hostname) return;
    for (size_t i = 0; announcement.hostname[i] && i < sizeof(item.hostname) - 1; ++i) {
        const auto c = static_cast<unsigned char>(announcement.hostname[i]);
        item.hostname[i] = isalnum(c) || c == '.' || c == '-' || c == '_' ? c : '?';
    }
}

struct ArpSnapshot {
    int index;
    uint32_t addresses[ARP_TABLE_SIZE]{};
    size_t count = 0;
};

esp_err_t snapshotArp(void* context) {
    auto& snapshot = *static_cast<ArpSnapshot*>(context);
    for (size_t i = 0; i < ARP_TABLE_SIZE; ++i) {
        ip4_addr_t* address;
        struct netif* interface;
        struct eth_addr* mac;
        if (etharp_get_entry(i, &address, &interface, &mac) && netif_get_index(interface) == snapshot.index) {
            snapshot.addresses[snapshot.count++] = ip4_addr_get_u32(address);
        }
    }
    return ESP_OK;
}

void collectArp(LanInventory& result, const LanSubnet& subnet) {
    const auto* key = "WIFI_STA_DEF";
    auto* station = esp_netif_get_handle_from_ifkey(key);
    const int index = station ? esp_netif_get_netif_impl_index(station) : -1;
    ArpSnapshot snapshot{};
    snapshot.index = index;
    if (index <= 0 || esp_netif_tcpip_exec(snapshotArp, &snapshot) != ESP_OK) {
        result.arpUnavailable = true;
        return;
    }
    for (size_t i = 0; i < snapshot.count; ++i) {
        const IPAddress address(snapshot.addresses[i]);
        if (subnet.contains(address)) {
            if (auto* host = addHost(result, address)) host->arp = true;
        }
    }
}

void collectMdns(LanInventory& result, const LanSubnet& subnet, const String& requested) {
    if (mdns_init() != ESP_OK) { result.mdnsUnavailable = true; return; }
    for (const char* type : serviceTypes) {
        if (requested.length() && requested != type + 1) continue;
        constexpr size_t maxAnswers = 12;
        mdns_result_t* results = nullptr;
        const auto status = mdns_query_ptr(type, "_tcp", 1000, maxAnswers, &results);
        if (status != ESP_OK && status != ESP_ERR_NOT_FOUND) {
            result.mdnsUnavailable = true;
            output(String("mDNS query failed: ") + (type + 1));
        }
        size_t answers = 0;
        for (auto* entry = results; entry; entry = entry->next) {
            if (entry->tcpip_if != MDNS_IF_STA) continue;
            ++answers;
            for (auto* item = entry->addr; item; item = item->next) {
                if (item->addr.type != ESP_IPADDR_TYPE_V4) continue;
                const IPAddress address(item->addr.u_addr.ip4.addr);
                if (subnet.contains(address)) addService(result, address, type + 1, *entry);
            }
        }
        if (answers >= maxAnswers) result.limited = true;
        if (results) mdns_query_results_free(results);
    }
    mdns_free();
}

void showInventory(const LanInventory& result, bool includeArp) {
    for (size_t i = 0; i < result.hostCount; ++i) {
        const auto& host = result.hosts[i];
        output(host.address.toString() + (host.arp ? " [ARP]" : "") + (host.mdns ? " [mDNS]" : ""));
        for (size_t j = 0; j < result.serviceCount; ++j) {
            const auto& service = result.services[j];
            if (service.address != host.address) continue;
            String row = String("  ") + service.port + "/tcp " + service.type;
            if (!includeArp && service.hostname[0]) row += String(" ") + service.hostname;
            output(row);
        }
    }
    if (includeArp) output(String("LAN devices: ") + result.hostCount);
    output(String("Advertised services: ") + result.serviceCount);
    if (result.limited) output("Inventory size limit reached.");
    if (result.arpUnavailable) output("ARP cache unavailable.");
    if (result.mdnsUnavailable) output("Some mDNS results unavailable.");
}

}  // namespace

void runLanInventory(const String& type, bool save) {
    if (type.length() && type != "http" && type != "https" && type != "ipp" && type != "ssh") {
        output(String(save ? "Usage: lan-save" : "Usage: lan") + " [http|https|ipp|ssh]");
        return;
    }
    if (!requireWifi()) return;
    const LanSubnet subnet{WiFi.localIP(), WiFi.subnetMask()};
    std::unique_ptr<LanInventory> result(new (std::nothrow) LanInventory);
    if (!result) { output("Not enough memory for LAN report."); return; }

    collectMdns(*result, subnet, type);
    if (save) collectArp(*result, subnet);
    showInventory(*result, save);
    if (save) saveLanInventory(*result);
}
