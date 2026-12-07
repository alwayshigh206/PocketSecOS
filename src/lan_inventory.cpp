#include "lan_inventory.h"
#include "tools.h"

#include <WiFi.h>
#include <esp_netif.h>
#include <esp_system.h>
#include <lwip/etharp.h>
#include <lwip/inet_chksum.h>
#include <lwip/prot/icmp.h>
#include <lwip/sockets.h>
#include <mdns.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <memory>
#include <new>

namespace {

constexpr const char* serviceTypes[] = {"_http", "_https", "_ipp", "_ssh"};

struct LanSubnet {
    uint32_t local;
    uint32_t mask;

    uint32_t first() const { return (local & mask) + (~mask > 1); }
    uint32_t last() const { return (local | ~mask) - (~mask > 1); }

    bool valid() const {
        const uint32_t hostMask = ~mask;
        const auto firstOctet = first() >> 24;
        const auto lastOctet = last() >> 24;
        return mask && (hostMask & (hostMask + 1)) == 0 && local >= first() && local <= last() &&
               firstOctet > 0 && lastOctet < 224 && (lastOctet < 127 || firstOctet > 127);
    }

    bool contains(IPAddress address) const {
        const uint32_t ip = lwip_ntohl(address);
        return ip >= first() && ip <= last() && ip != local;
    }
};

LanSubnet wifiSubnet() {
    return {lwip_ntohl(WiFi.localIP()), lwip_ntohl(WiFi.subnetMask())};
}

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

class PingSweep {
public:
    ~PingSweep() { if (socketFd >= 0) lwip_close(socketFd); }

    bool start(const LanSubnet& subnet, esp_netif_t* station) {
        struct ifreq interface{};
        if (!station || esp_netif_get_netif_impl_name(station, interface.ifr_name) != ESP_OK) return false;
        socketFd = lwip_socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
        if (socketFd < 0) return false;
        if (lwip_setsockopt(socketFd, SOL_SOCKET, SO_BINDTODEVICE, &interface, sizeof(interface)) != 0) return false;
        sockaddr_in local{};
        local.sin_family = AF_INET;
        local.sin_addr.s_addr = lwip_htonl(subnet.local);
        if (lwip_bind(socketFd, reinterpret_cast<sockaddr*>(&local), sizeof(local)) != 0) return false;
        nextAddress = subnet.first();
        nonce = esp_random();
        identifier = lwip_htons(static_cast<uint16_t>(esp_random()));
        return true;
    }

    bool step(const LanSubnet& subnet, LanInventory& result) {
        receiveReplies(result);
        const uint32_t now = millis();
        for (auto& probe : pending) {
            if (probe.address && now - probe.sentAt >= 400) probe.address = 0;
        }
        if (nextAddress == subnet.local) ++nextAddress;
        if (nextAddress > subnet.last()) {
            return std::none_of(pending.begin(), pending.end(), [](const Probe& probe) { return probe.address; });
        }
        if (now - lastSend < 25) return false;
        for (auto& probe : pending) {
            if (probe.address) continue;
            const uint32_t address = lwip_htonl(nextAddress++);
            const uint16_t sequence = lwip_htons(static_cast<uint16_t>(result.pingSent));
            lastSend = now;
            if (sendEcho(address, sequence)) {
                probe = {address, now, sequence};
                ++result.pingSent;
            } else ++result.pingSendErrors;
            break;
        }
        return false;
    }

private:
    struct Probe {
        uint32_t address;
        uint32_t sentAt;
        uint16_t sequence;
    };

    struct EchoPacket {
        icmp_echo_hdr header;
        uint32_t nonce;
    };

    int socketFd = -1;
    uint32_t nextAddress = 0;
    uint32_t lastSend = 0;
    uint32_t nonce = 0;
    uint16_t identifier = 0;
    std::array<Probe, 8> pending{};

    bool sendEcho(uint32_t address, uint16_t sequence) const {
        EchoPacket packet{{ICMP_ECHO, 0, 0, identifier, sequence}, nonce};
        packet.header.chksum = inet_chksum(&packet, sizeof(packet));
        sockaddr_in target{};
        target.sin_family = AF_INET;
        target.sin_addr.s_addr = address;
        return lwip_sendto(socketFd, &packet, sizeof(packet), 0,
                           reinterpret_cast<sockaddr*>(&target), sizeof(target)) == sizeof(packet);
    }

    void receiveReplies(LanInventory& result) {
        for (size_t i = 0; i < pending.size(); ++i) {
            uint8_t bytes[60 + sizeof(EchoPacket)];
            sockaddr_in source{};
            socklen_t addressSize = sizeof(source);
            const auto length = lwip_recvfrom(socketFd, bytes, sizeof(bytes), MSG_DONTWAIT,
                                              reinterpret_cast<sockaddr*>(&source), &addressSize);
            if (length <= 0) break;
            const size_t ipHeaderSize = (bytes[0] & 0x0F) * 4;
            if ((bytes[0] >> 4) != 4 || ipHeaderSize < 20 ||
                static_cast<size_t>(length) < ipHeaderSize + sizeof(EchoPacket)) continue;
            EchoPacket packet;
            std::memcpy(&packet, bytes + ipHeaderSize, sizeof(packet));
            if (packet.header.type != ICMP_ER || packet.header.code != 0 ||
                packet.header.id != identifier || packet.nonce != nonce ||
                inet_chksum(&packet, sizeof(packet)) != 0) continue;
            for (auto& probe : pending) {
                if (!probe.address || probe.address != source.sin_addr.s_addr || probe.sequence != packet.header.seqno) continue;
                if (auto* host = addHost(result, IPAddress(probe.address))) host->ping = true;
                ++result.pingReplies;
                probe.address = 0;
                break;
            }
        }
    }
};

struct Scan {
    LanSubnet subnet;
    bool save;
    String bssid;
    LanInventory result;
    PingSweep ping;
    uint32_t lastProgress = 0;

    Scan(LanSubnet subnet, bool save) : subnet(subnet), save(save), bssid(WiFi.BSSIDstr()) {}
};

std::unique_ptr<Scan> activeScan;
LanSubnet recentSubnet{};
String recentBssid;
std::array<uint32_t, lanHostLimit> recentHosts;
size_t recentHostCount = 0;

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

void collectArp(LanInventory& result, const LanSubnet& subnet, esp_netif_t* station) {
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

void showPingProgress(const LanInventory& result) {
    output(String("Ping: ") + result.pingSent + "/" + result.pingTargets + ", replies: " + result.pingReplies);
}

void showInventory(const LanInventory& result, bool save) {
    for (size_t i = 0; i < result.hostCount; ++i) {
        const auto& host = result.hosts[i];
        output(host.address.toString() + (host.ping ? " [Ping]" : "") + (host.arp ? " [ARP]" : "") +
               (host.mdns ? " [mDNS]" : ""));
        for (size_t j = 0; j < result.serviceCount; ++j) {
            const auto& service = result.services[j];
            if (service.address != host.address) continue;
            String row = String("  ") + service.port + "/tcp " + service.type;
            if (!save && service.hostname[0]) row += String(" ") + service.hostname;
            output(row);
        }
    }
    output(String("Advertised services: ") + result.serviceCount);
    if (result.pingUnavailable) output("Ping unavailable.");
    if (result.pingInterrupted) output("Ping stopped. Partial inventory.");
    if (result.pingSendErrors) output(String("Ping send errors: ") + result.pingSendErrors);
    showPingProgress(result);
    if (result.limited) output("Inventory size limit reached.");
    if (result.arpUnavailable) output("ARP cache unavailable.");
    if (result.mdnsUnavailable) output("Some mDNS results unavailable.");
    output(String("LAN devices: ") + result.hostCount);
}

void finishInventory() {
    auto scan = std::move(activeScan);
    recentSubnet = scan->subnet;
    recentBssid = scan->bssid;
    recentHostCount = scan->result.hostCount;
    for (size_t i = 0; i < recentHostCount; ++i) recentHosts[i] = scan->result.hosts[i].address;
    showInventory(scan->result, scan->save);
    if (scan->save) saveLanInventory(scan->result);
}

}  // namespace

bool isLanPeer(IPAddress address) {
    const auto subnet = wifiSubnet();
    return subnet.valid() && subnet.contains(address);
}

void showLanTcpTargets(IPAddress address, uint8_t prefix) {
    const auto current = wifiSubnet();
    if (recentBssid.isEmpty() || recentBssid != WiFi.BSSIDstr() ||
        recentSubnet.local != current.local || recentSubnet.mask != current.mask) {
        output("Run lan on this Wi-Fi network first.");
        return;
    }
    const uint32_t mask = prefix == 0 ? 0u : (0xFFFFFFFFu << (32 - prefix));
    const uint32_t base = lwip_ntohl(address) & mask;
    output("LAN matches in " + IPAddress(lwip_htonl(base)).toString() + "/" + prefix);
    size_t matches = 0;
    for (size_t i = 0; i < recentHostCount; ++i) {
        if ((lwip_ntohl(recentHosts[i]) & mask) != base) continue;
        output("tcp " + IPAddress(recentHosts[i]).toString() + " common");
        ++matches;
    }
    if (matches) output("Run one of the commands above.");
    else output("No inventory addresses match.");
}

void runLanInventory(const String& type, bool save) {
    if (type.length() && type != "http" && type != "https" && type != "ipp" && type != "ssh") {
        output(String(save ? "Usage: lan-save" : "Usage: lan") + " [http|https|ipp|ssh]");
        return;
    }
    if (activeScan) { output("LAN inventory in progress. Use lan-stop to stop."); return; }
    if (!requireWifi()) return;
    const LanSubnet subnet = wifiSubnet();
    if (!subnet.valid()) { output("No usable Wi-Fi IPv4 subnet."); return; }
    activeScan.reset(new (std::nothrow) Scan(subnet, save));
    if (!activeScan) { output("Not enough memory for LAN report."); return; }

    auto& scan = *activeScan;
    scan.result.subnet = IPAddress(lwip_htonl(subnet.local & subnet.mask)).toString() + "/" +
                         __builtin_popcount(subnet.mask);
    output("Wi-Fi subnet: " + scan.result.subnet);
    auto* station = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    collectArp(scan.result, subnet, station);
    collectMdns(scan.result, subnet, type);
    scan.result.pingTargets = subnet.last() - subnet.first();
    if (!scan.result.pingTargets || !scan.ping.start(subnet, station)) {
        scan.result.pingUnavailable = scan.result.pingTargets != 0;
        finishInventory();
        return;
    }
    output(String("Pinging ") + scan.result.pingTargets + " local IPv4 addresses.");
    output("Use lan-stop to end the sweep.");
    scan.lastProgress = millis();
}

void tickLanInventory() {
    if (!activeScan) return;
    auto& scan = *activeScan;
    if (WiFi.status() != WL_CONNECTED || lwip_ntohl(WiFi.localIP()) != scan.subnet.local ||
        lwip_ntohl(WiFi.subnetMask()) != scan.subnet.mask) {
        output("Wi-Fi subnet changed during ping.");
        stopLanInventory();
        return;
    }
    if (scan.ping.step(scan.subnet, scan.result)) { finishInventory(); return; }
    if (millis() - scan.lastProgress >= 5000) {
        showPingProgress(scan.result);
        scan.lastProgress = millis();
    }
}

void stopLanInventory() {
    if (!activeScan) { output("No LAN inventory in progress."); return; }
    activeScan->result.pingInterrupted = true;
    finishInventory();
}
