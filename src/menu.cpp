#include "menu.h"
#include "osint.h"
#include "tools.h"

#include <algorithm>
#include <cstdio>

namespace menu {
namespace {

constexpr uint32_t panel = 0x182431;
constexpr uint32_t border = 0x2A3A48;
constexpr uint32_t focusedPanel = 0x15382F;
constexpr uint32_t ink = 0xDDE7EE;
constexpr uint32_t muted = 0xA8BAC9;
constexpr uint32_t accent = 0x71E5BE;
constexpr int columns = 2;
constexpr int listRows = 6;

constexpr Command network[] = {
    {"lan", "[service]", "Find LAN devices", "Ping the Wi-Fi subnet and show ARP cache and mDNS. Use lan-stop to stop."},
    {"lan-stop", "", "Stop LAN inventory"},
    {"tcp", "<host> <port|common>", "Check TCP ports", "common checks 22, 80, and 3389 on one LAN IPv4 or /32.\ntcp <CIDR> common lists matches from the last lan run."},
    {"dns", "<name>", "Resolve hostname"},
    {"http", "<URL>", "Read HTTP response", "For HTTPS, put a trusted PEM CA in /http-ca.pem on microSD."},
    {"head", "<URL>", "Read HTTP headers", "For HTTPS, put a trusted PEM CA in /http-ca.pem on microSD."},
    {"server", "[LAN IP]", "Companion address", "Optional default: /pocketsec.json on microSD. See help config."},
    {"health", "", "Check internet access", "Direct HTTPS and public DNS check. For the optional server, use health companion."},
    {"status", "", "Show Wi-Fi status", "Local Wi-Fi status. For the optional server, use status companion."},
};
constexpr Command wireless[] = {
    {"wifi", "", "Connection status"},
    {"scan", "", "Nearby Wi-Fi networks"},
    {"join", "<SSID>", "Connect to Wi-Fi"},
    {"wifi-reconnect", "", "Use saved Wi-Fi"},
    {"leave", "", "Disconnect Wi-Fi"},
    {"watch", "on|off|status", "Monitor Wi-Fi"},
    {"ble", "", "Nearby BLE devices"},
    {"wifi-forget", "", "Forget saved Wi-Fi"},
};
constexpr Command ssh[] = {
    {"ssh", "<user@host> [port]", "Password login"},
    {"ssh-key", "<user@host> [port]", "Key login from microSD", "Put a private key under 8 KiB in /ssh.key on microSD."},
    {"ssh-forget", "<host> [port]", "Forget host fingerprint"},
};
constexpr Command osint[] = {
    {"ct", "<domain>", "Certificate logs", "Show up to five results. Use ct-all to export every page."},
    {"ct-all", "<domain>", "Export all CT pages", "Saves /ct-all-*.json on microSD.\nOptional API key: /certspotter.key\nOne plain-text key on one line."},
    {"ct-file", "<JSON path>", "Read saved CT JSON"},
    {"lookup", "<type> <domain>", "Public DNS records", "Direct Cloudflare DNS over HTTPS. Types: A, AAAA, MX, TXT, NS. No key required."},
    {"rdap", "<public IPv4>", "Network registration", "Direct HTTPS to the public IP registry. No key required."},
    {"asn", "<public IPv4>", "Routing prefix and ASN", "Direct RIPEstat HTTPS lookup. No key required."},
    {"vt", "<MD5|SHA1|SHA256>", "VirusTotal hash report", osint::virusTotalKeyHelp},
};
constexpr Command storage[] = {
    {"ls", "[path]", "List directory"},
    {"cat", "<path>", "Preview text file"},
    {"sd", "", "Card capacity"},
    {"sha256", "<path>", "Hash an SD file"},
    {"run", "<path>", "Run local script"},
    {"mkdir", "<path>", "Create directory"},
    {"write", "<path> <text>", "Create text file"},
    {"append", "<path> <text>", "Append text line"},
    {"cp", "<src> <dst>", "Copy SD file"},
    {"mv", "<src> <dst>", "Rename SD item"},
    {"rm", "<path>", "Remove SD file"},
    {"rmdir", "<path>", "Remove empty folder"},
};
constexpr char reportUploadHelp[] =
    "Target: user@host[:port]\n"
    "SFTP port 22, default folder .\n"
    "Use an existing writable folder.\n"
    "Fn+; up. Fn+. down. Del back.\n"
    "Enter opens folder/selects file.\n"
    "Enter again confirms sending.\n"
    "Fn+backtick cancels.\n"
    "Fn+; scrolls back in help.";

constexpr Command reports[] = {
    {"lan-save", "[service]", "Save LAN inventory", "Ping the Wi-Fi subnet and save ARP, mDNS, and ping results to microSD."},
    {"report", "", "Save terminal history"},
    {"send-report", "<target> [dir]", "Upload report", "Ex: send-report me@host /reports\nEnter your SSH password."},
    {"send-report-key", "<target> [dir]", "Upload with SSH key", "Ex: send-report-key me@host\nMicroSD key file: /ssh.key\nPassphrase, or Enter if empty."},
    {"osint-report", "", "Save OSINT results"},
    {"osint-clear", "", "Clear OSINT results"},
};
constexpr Command device[] = {
    {"sysinfo", "", "CPU and memory"},
    {"battery", "", "Charge level"},
    {"imu", "", "Accelerometer"},
    {"sht", "", "Grove SHT3x"},
    {"lux", "", "Grove BH1750"},
    {"ina", "", "Grove INA219"},
    {"i2c", "", "Find devices on Grove"},
    {"config", "", "Load SD configuration", "Read /pocketsec.json from microSD, e.g. {\"server\":\"192.168.1.10\"}."},
    {"help", "[command]", "Command help"},
    {"clear", "", "Clear terminal history"},
};

struct Section {
    const char* label;
    const Command* commands;
    int count;
};
template<size_t N>
constexpr Section section(const char* label, const Command (&entries)[N]) {
    return {label, entries, static_cast<int>(N)};
}
constexpr Section sections[] = {
    section("Network", network), section("Wireless", wireless),
    section("SSH", ssh),         section("OSINT", osint),
    section("microSD", storage), section("Reports", reports),
    section("Device", device),   {"Terminal", nullptr, 0},
};
constexpr int sectionCount = sizeof(sections) / sizeof(sections[0]);

enum class Page { Terminal, Sections, Commands };
Page page = Page::Sections;
int selectedSection = 0;
int selectedCommand = 0;
int firstCommand = 0;

int wrap(int index, int count) {
    return (index + count) % count;
}

void drawSections(M5Canvas& screen) {
    constexpr int tileWidth = 111;
    constexpr int tileHeight = 19;
    for (int i = 0; i < sectionCount; ++i) {
        const int x = 7 + (i % columns) * 115;
        const int y = 28 + (i / columns) * 22;
        const bool active = selectedSection == i;
        screen.fillRoundRect(x, y, tileWidth, tileHeight, 3, active ? focusedPanel : panel);
        if (active) screen.drawRoundRect(x, y, tileWidth, tileHeight, 3, accent);
        screen.setTextColor(active ? accent : ink);
        if (active) screen.drawString(">", x + 7, y + 6);
        screen.drawString(sections[i].label, x + 18, y + 6);
    }
    screen.setTextColor(muted);
    screen.drawString("Tab next  Enter open  Del terminal", 8, 120);
}

void drawCommands(M5Canvas& screen) {
    const auto& group = sections[selectedSection];
    const int end = std::min(firstCommand + listRows, group.count);
    for (int i = firstCommand; i < end; ++i) {
        const auto& item = group.commands[i];
        const int y = 27 + (i - firstCommand) * 13;
        const bool active = i == selectedCommand;
        if (active) {
            screen.fillRoundRect(6, y, 223, 12, 2, focusedPanel);
            screen.fillRect(6, y + 2, 2, 8, accent);
        }
        screen.setTextColor(active ? accent : ink);
        screen.drawString(item.label, 12, y + 3);
        screen.setTextColor(active ? ink : muted);
        screen.drawString(item.name, 223 - screen.textWidth(item.name), y + 3);
    }
    if (group.count > listRows) {
        constexpr int trackHeight = listRows * 13;
        const int thumbHeight = trackHeight * listRows / group.count;
        screen.fillRect(233, 27, 2, trackHeight, border);
        screen.fillRect(233, 27 + trackHeight * firstCommand / group.count, 2, thumbHeight, accent);
    }

    const auto& command = group.commands[selectedCommand];
    screen.drawFastHLine(7, 107, 226, border);
    screen.setTextColor(ink);
    String syntax = String(command.name) + " " + command.args;
    screen.drawString(syntax.c_str(), 8, 111);
    screen.setTextColor(muted);
    screen.drawString("Tab next  Enter select  Del back", 8, 123);
}

}  // namespace

bool visible() {
    return page != Page::Terminal;
}

void open() {
    page = Page::Sections;
}

void close() {
    page = Page::Terminal;
}

void back() {
    page = page == Page::Commands ? Page::Sections : Page::Terminal;
}

void move(Direction direction) {
    if (page == Page::Sections) {
        if (direction == Direction::Up || direction == Direction::Down) {
            selectedSection = wrap(selectedSection + (direction == Direction::Up ? -columns : columns), sectionCount);
        } else if (direction == Direction::Next) {
            selectedSection = wrap(selectedSection + 1, sectionCount);
        } else {
            const int column = direction == Direction::Left ? 0 : 1;
            selectedSection = (selectedSection / columns) * columns + column;
        }
    } else if (page == Page::Commands) {
        if (direction == Direction::Left) { back(); return; }
        if (direction == Direction::Right) return;
        const int count = sections[selectedSection].count;
        selectedCommand = wrap(selectedCommand + (direction == Direction::Up ? -1 : 1), count);
        if (selectedCommand < firstCommand) firstCommand = selectedCommand;
        if (selectedCommand >= firstCommand + listRows) firstCommand = selectedCommand - listRows + 1;
    }
}

const Command* activate() {
    const auto& section = sections[selectedSection];
    if (page == Page::Sections) {
        if (section.count) {
            selectedCommand = firstCommand = 0;
            page = Page::Commands;
        } else close();
    } else if (page == Page::Commands) {
        close();
        return &section.commands[selectedCommand];
    }
    return nullptr;
}

void printHelp(const String& command) {
    if (command == "menu") { output("menu  Open main menu"); return; }
    for (const auto& group : sections) {
        if (group.count && command.isEmpty()) output(group.label);
        for (int i = 0; i < group.count; ++i) {
            const auto& entry = group.commands[i];
            if (command.length() && command != entry.name) continue;
            const String syntax = String(entry.name) + (entry.args[0] ? " " : "") + entry.args;
            if (command.length()) {
                output(syntax);
                output(entry.label);
                if (entry.detail) output(entry.detail);
                if (command == "send-report" || command == "send-report-key") output(reportUploadHelp);
                return;
            }
            output("  " + syntax);
        }
    }
    if (command.length()) output("Unknown command. Type help.");
    else {
        output("menu  Open main menu");
        output("Tab menu. Fn+; / Fn+. scroll.");
    }
}

void draw(M5Canvas& screen) {
    if (page == Page::Sections) drawSections(screen);
    else if (page == Page::Commands) drawCommands(screen);
}

void drawHeader(M5Canvas& screen, const char* title, bool wifiConnected, int battery) {
    screen.fillRect(0, 0, 240, 24, panel);
    screen.drawFastHLine(0, 23, 240, border);
    screen.setTextColor(accent);
    screen.drawString(page == Page::Commands && !title ? sections[selectedSection].label :
                      title ? title : "PocketSec OS", 8, 8);
    screen.fillCircle(151, 11, 2, wifiConnected ? accent : muted);
    screen.setTextColor(muted);
    screen.drawString(wifiConnected ? "Wi-Fi" : "Offline", 158, 8);
    char charge[7];
    if (battery >= 0 && battery <= 100) std::snprintf(charge, sizeof(charge), "%d%%", battery);
    else std::snprintf(charge, sizeof(charge), "--%%");
    screen.drawString(charge, 231 - screen.textWidth(charge), 8);
}

}  // namespace menu
