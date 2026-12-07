#include "tools.h"
#include "sd_card.h"
#include "ct_export.h"
#include "lan_inventory.h"
#include <SD.h>
#include <algorithm>
#include <SPI.h>
#include <cJSON.h>
#include <mbedtls/sha256.h>
#include <mbedtls/platform_util.h>

namespace {
constexpr int cardSelect = 12;
constexpr const char* configPath = "/pocketsec.json";
constexpr const char* ctKeyPath = "/certspotter.key";

struct CtKey {
    char text[257]{};
    ~CtKey() { mbedtls_platform_zeroize(text, sizeof(text)); }
};

unsigned cardUsers = 0;

void listDirectory(const String& path) {
    File dir = SD.open(path);
    if (!dir || !dir.isDirectory()) { output("Directory not found."); return; }
    int entries = 0;
    while (File entry = dir.openNextFile()) {
        if (++entries > 40) { output("Listing limited to 40 entries."); break; }
        output(String(entry.isDirectory() ? "[dir] " : "") + entry.name());
    }
    if (!entries) output("(empty directory)");
}

void showFile(const String& path) {
    File file = SD.open(path);
    if (!file || file.isDirectory()) { output("File not found."); return; }
    String chunk;
    for (size_t i = 0; i < 1200 && file.available(); ++i) {
        int c = file.read();
        if (c == '\n') { output(chunk); chunk = ""; }
        else if (c >= 32 && c < 127) chunk += static_cast<char>(c);
        else if (c != '\r') chunk += ' ';
    }
    if (chunk.length()) output(chunk);
    if (file.available()) output("Preview limited to 1200 bytes.");
}

constexpr size_t findingLimit = 8;
struct Finding { String query; String result; };
Finding findings[findingLimit];
size_t nextFinding = 0;
size_t findingCount = 0;

String normalizedPath(const String& name) {
    return name.startsWith("/") ? name : "/" + name;
}

bool takeArgument(String& args, String& value) {
    args.trim();
    if (args.isEmpty()) return false;
    bool quoted = args[0] == '"';
    const int end = args.indexOf(quoted ? '"' : ' ', quoted ? 1 : 0);
    if (quoted && (end < 0 || (end + 1 < args.length() && args[end + 1] != ' '))) return false;
    value = args.substring(quoted ? 1 : 0, end < 0 ? args.length() : end);
    args.remove(0, end < 0 ? args.length() : end + 1);
    args.trim();
    return value.length() > 0;
}

bool readMountedText(const char* path, char* buffer, size_t capacity) {
    File file = SD.open(path);
    if (!file || file.isDirectory() || !file.size() || file.size() >= capacity) return false;
    const size_t size = file.size();
    if (file.readBytes(buffer, size) != size) return false;
    buffer[size] = '\0';
    return strlen(buffer) == size;
}

bool writeText(const String& path, const String& data, bool append) {
    if (append && !SD.exists(path)) return false;
    File file = SD.open(path, append ? FILE_APPEND : FILE_WRITE);
    if (!file || file.isDirectory()) return false;
    return file.print(data) == data.length();
}

bool copyFile(const String& source, const String& path) {
    File input = SD.open(source);
    if (!input || input.isDirectory() || SD.exists(path)) return false;
    const String temp = path + ".tmp-" + String(esp_random(), HEX);
    if (SD.exists(temp)) return false;
    File target = SD.open(temp, FILE_WRITE);
    if (!target) return false;
    uint8_t bytes[512];
    size_t remaining = input.size();
    while (remaining) {
        const size_t count = std::min(remaining, sizeof(bytes));
        if (input.read(bytes, count) != count || target.write(bytes, count) != count) break;
        remaining -= count;
        delay(1);
    }
    input.close();
    target.close();
    if (remaining == 0 && SD.rename(temp, path)) return true;
    SD.remove(temp);
    return false;
}

String osintMarkdown() {
    String data = "# PocketSec OSINT\n";
    const auto first = (nextFinding + findingLimit - findingCount) % findingLimit;
    for (size_t i = 0; i < findingCount; ++i) {
        const auto& finding = findings[(first + i) % findingLimit];
        data += "\n## " + finding.query + "\n\n    ";
        for (size_t j = 0; j < finding.result.length(); ++j) {
            char c = finding.result[j];
            if (c == '\n') data += "\n    ";
            else if (c >= 32 && c != 127) data += c;
        }
        data += "\n";
    }
    return data;
}

void hashFile(const String& path) {
    File file = SD.open(path);
    if (!file || file.isDirectory()) { output("File not found."); return; }
    mbedtls_sha256_context context;
    mbedtls_sha256_init(&context);
    bool ok = mbedtls_sha256_starts_ret(&context, 0) == 0;
    uint8_t bytes[512];
    size_t remaining = file.size();
    while (ok && remaining) {
        const size_t count = std::min(remaining, sizeof(bytes));
        ok = file.read(bytes, count) == count && mbedtls_sha256_update_ret(&context, bytes, count) == 0;
        remaining -= count;
        delay(1);
    }
    uint8_t digest[32]{};
    ok = ok && mbedtls_sha256_finish_ret(&context, digest) == 0;
    mbedtls_sha256_free(&context);
    if (!ok) { output("Could not hash file."); return; }
    char hex[65]{};
    for (size_t i = 0; i < sizeof(digest); ++i) snprintf(hex + i * 2, 3, "%02x", digest[i]);
    output(hex);
}

void saveMarkdown(const char* prefix, const String& data) {
    String base = String(prefix) + String(esp_random(), HEX);
    String tmp = base + ".tmp";
    String path = base + ".md";
    if (SD.exists(tmp) || SD.exists(path)) { output("Name collision. Retry report."); return; }
    if (writeText(tmp, data, false) && SD.rename(tmp, path)) output("Saved " + path);
    else { SD.remove(tmp); output("Report write failed."); }
}

void saveReport(bool osint) {
    if (osint && !findingCount) { output("No OSINT results to save."); return; }
    saveMarkdown(osint ? "/osint-" : "/report-",
                 osint ? osintMarkdown() : "# PocketSec OS 0.5.6\n\n" + transcript());
}

String readCtFromCard(const String& path) {
    MountedCard card;
    if (!card.ready) { output("microSD could not be mounted."); return {}; }
    File file = SD.open(path);
    if (!file || file.isDirectory()) { output("CT JSON file not found."); return {}; }
    return parseCtFile(file);
}

void editFile(const String& name, String args) {
    String source;
    if (!takeArgument(args, source)) { output("File or directory path required."); return; }
    source = normalizedPath(source);
    bool ok = false;
    if ((name == "mkdir" || name == "rm" || name == "rmdir") && args.length()) {
        output("Quote paths that contain spaces.");
        return;
    }
    if (name == "mkdir") ok = !SD.exists(source) && SD.mkdir(source);
    else if (name == "rm") ok = SD.remove(source);
    else if (name == "rmdir") ok = source != "/" && SD.rmdir(source);
    else if (name == "write" || name == "append") {
        const bool append = name == "append";
        if (!append && SD.exists(source)) { output("File exists. Use append."); return; }
        ok = writeText(source, args + "\n", append);
        if (!ok && !append) SD.remove(source);
    } else {
        String destination;
        if (!takeArgument(args, destination) || args.length()) {
            output("Supply source and destination.");
            return;
        }
        destination = normalizedPath(destination);
        if (SD.exists(destination)) { output("Destination already exists."); return; }
        ok = name == "mv" ? SD.rename(source, destination) : copyFile(source, destination);
    }
    output(ok ? "microSD operation complete." : "microSD operation failed.");
}
}

MountedCard::MountedCard() : ready(cardUsers || SD.begin(cardSelect, SPI)) {
    if (ready) ++cardUsers;
}

MountedCard::~MountedCard() {
    if (ready && --cardUsers == 0) SD.end();
}

void noteOsint(const String& query, const String& result) {
    auto& finding = findings[nextFinding];
    finding.query = query;
    finding.result = result;
    nextFinding = (nextFinding + 1) % findingLimit;
    if (findingCount < findingLimit) ++findingCount;
}

void clearOsint() {
    for (auto& finding : findings) finding = {};
    findingCount = nextFinding = 0;
    output("OSINT results cleared.");
}

void loadConfig(bool quiet) {
    MountedCard card;
    if (!card.ready || !SD.exists(configPath)) {
        if (!quiet) output("Missing SD or /pocketsec.json");
        return;
    }
    File file = SD.open(configPath);
    char data[513]{};
    size_t size = file.size();
    if (!file || size == 0 || size >= sizeof(data) || file.readBytes(data, size) != size) {
        output("Could not read pocketsec.json");
        return;
    }
    cJSON* root = cJSON_ParseWithOpts(data, nullptr, true);
    auto address = cJSON_GetObjectItemCaseSensitive(root, "server");
    if (cJSON_IsString(address) && setServer(address->valuestring)) output("Config loaded: " + serverAddress());
    else output("Invalid config: expected server IP");
    cJSON_Delete(root);
}

bool readCardText(const char* path, char* buffer, size_t capacity) {
    MountedCard card;
    return card.ready && readMountedText(path, buffer, capacity);
}

bool readSshPrivateKey(char* buffer, size_t capacity) {
    return readCardText("/ssh.key", buffer, capacity);
}

void saveCtResult(const String& label, const String& result) {
    MountedCard card;
    if (!card.ready) { output("CT report could not mount microSD."); return; }
    String markdown = "# " + label + "\n\n";
    for (size_t start = 0; start < result.length();) {
        int end = result.indexOf('\n', start);
        markdown += "    ";
        markdown += end < 0 ? result.substring(start) : result.substring(start, end);
        markdown += '\n';
        if (end < 0) break;
        start = end + 1;
    }
    saveMarkdown("/ct-", markdown);
}

void saveCtArchive(const String& domain) {
    MountedCard card;
    if (!card.ready) { output("CT export needs a microSD card."); return; }

    CtKey key;
    if (SD.exists(ctKeyPath)) {
        if (!readMountedText(ctKeyPath, key.text, sizeof(key.text))) {
            output("Invalid CT API key. See help ct-all.");
            return;
        }
        size_t length = strlen(key.text);
        while (length && (key.text[length - 1] == '\r' || key.text[length - 1] == '\n')) key.text[--length] = '\0';
        if (!length || std::any_of(key.text, key.text + length, [](unsigned char ch) {
                return ch < '!' || ch > '~';
            })) {
            output("Invalid CT API key. See help ct-all.");
            return;
        }
    }

    const String base = "/ct-all-" + String(esp_random(), HEX);
    const String full = base + ".json";
    const String partial = base + ".partial.json";
    const String temporary = base + ".tmp";
    const String staging = base + ".page";
    if (SD.exists(full) || SD.exists(partial) || SD.exists(temporary) || SD.exists(staging)) {
        output("CT filename collision. Retry.");
        return;
    }
    File archive = SD.open(temporary, FILE_WRITE);
    File page = SD.open(staging, "w+");
    CtExportResult result;
    result.writeFailed = !archive || !page || archive.print("[\n") != 2;
    if (!result.writeFailed) {
        output("Exporting CT records to microSD.");
        refreshConsole();
        result = downloadCtArchive(domain, key.text, archive, page);
    }
    if (!result.writeFailed) result.writeFailed = archive.print("\n]\n") != 3;
    page.close();
    archive.close();
    SD.remove(staging);

    if (result.writeFailed) {
        output("CT export write failed.");
        if (result.records) output("Incomplete file: " + temporary);
        else SD.remove(temporary);
        return;
    }
    if (!result.complete && !result.records) {
        SD.remove(temporary);
        return;
    }
    const String destination = result.complete ? full : partial;
    if (!SD.rename(temporary, destination)) {
        output("Could not rename CT file: " + temporary);
        return;
    }
    output(String(result.complete ? "CT export complete: " : "CT export partial: ") + result.records);
    output("Saved " + destination);
    noteOsint("CT export " + domain, String(result.complete ? "Complete: " : "Partial: ") +
                                      result.records + " records\n" + destination);
}

void saveLanInventory(const LanInventory& result) {
    MountedCard card;
    if (!card.ready) { output("LAN report could not mount microSD."); return; }
    const String folder = "/lan-" + String(esp_random(), HEX);
    const String temporary = folder + ".tmp";
    if (SD.exists(folder) || SD.exists(temporary) || !SD.mkdir(temporary)) {
        output("Could not create LAN report folder.");
        return;
    }

    String index = "ip,arp_cache,mdns,advertised_service_count,ping_reply\n";
    bool ok = true;
    for (size_t i = 0; i < result.hostCount && ok; ++i) {
        const auto& host = result.hosts[i];
        const auto address = host.address.toString();
        const auto* arp = host.arp ? "yes" : "no";
        const auto* mdns = host.mdns ? "yes" : "no";
        const auto* ping = host.ping ? "yes" : "no";
        String details = "IPv4: " + address + "\nARP cache: " + arp + "\nmDNS: " + mdns +
                         "\nPing reply: " + (host.ping ? "yes" : "not observed") +
                         "\n\nAdvertised services from mDNS\n";
        size_t count = 0;
        for (size_t j = 0; j < result.serviceCount; ++j) {
            const auto& service = result.services[j];
            if (service.address != host.address) continue;
            ++count;
            details += String(service.port) + "/tcp " + service.type;
            if (service.hostname[0]) details += String(" ") + service.hostname;
            details += '\n';
        }
        if (!count) details += "None observed in this inventory.\n";
        index += address + "," + arp + "," + mdns + "," + count + "," + ping + "\n";
        ok = writeText(temporary + "/" + address + ".txt", details, false);
    }

    if (ok) {
        String notes = "Wi-Fi subnet: " + result.subnet + "\n" +
                       "ARP cache entries are recent local observations.\n"
                       "mDNS ports are announced by the devices.\n"
                       "ping_reply=yes means an ICMP Echo Reply was received.\n"
                       "Some devices do not reply to ping.\n";
        notes += String("Ping sent: ") + result.pingSent + "/" + result.pingTargets +
                 "\nPing replies: " + result.pingReplies + "\n";
        if (result.pingUnavailable) notes += "Ping unavailable.\n";
        if (result.pingInterrupted) notes += "Ping stopped. Partial inventory.\n";
        if (result.pingSendErrors) notes += String("Ping send errors: ") + result.pingSendErrors + "\n";
        if (result.limited) notes += "Inventory limit reached.\n";
        if (result.arpUnavailable) notes += "ARP cache unavailable.\n";
        if (result.mdnsUnavailable) notes += "Some mDNS results unavailable.\n";
        ok = writeText(temporary + "/devices.csv", index, false) &&
             writeText(temporary + "/source.txt", notes, false) && SD.rename(temporary, folder);
    }
    if (ok) {
        output("Saved " + folder + "/devices.csv");
        return;
    }

    for (size_t i = 0; i < result.hostCount; ++i) {
        SD.remove(temporary + "/" + result.hosts[i].address.toString() + ".txt");
    }
    SD.remove(temporary + "/devices.csv");
    SD.remove(temporary + "/source.txt");
    SD.rmdir(temporary);
    output("LAN report write failed.");
}

bool storageCommand(const String& name, const String& arg) {
    if (name == "ct-file") {
        if (arg.isEmpty()) output("Usage: ct-file <JSON path>");
        else {
            const String path = normalizedPath(arg);
            const auto result = readCtFromCard(path);
            publishCtResult("CT file " + path, result);
        }
        return true;
    }
    if (name != "sd" && name != "report" && name != "osint-report" && name != "ls" &&
        name != "cat" && name != "sha256" && name != "mkdir" && name != "write" && name != "append" &&
        name != "cp" && name != "mv" && name != "rm" && name != "rmdir") return false;
    MountedCard card;
    if (!card.ready) { output("microSD could not be mounted"); return true; }
    if (name == "sd") output("microSD  " + String(static_cast<uint32_t>(SD.cardSize() >> 20)) + " MiB");
    else if (name == "report" || name == "osint-report") saveReport(name == "osint-report");
    else if (name == "ls") listDirectory(normalizedPath(arg));
    else if (name == "cat") showFile(normalizedPath(arg));
    else if (name == "sha256") hashFile(normalizedPath(arg));
    else editFile(name, arg);
    return true;
}
