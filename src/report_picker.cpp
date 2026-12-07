#include "report_picker.h"
#include "sd_card.h"
#include "ssh_client.h"
#include "tools.h"

#include <SD.h>
#include <array>

namespace reportPicker {
namespace {

constexpr size_t pageSize = 6;
struct Entry {
    String name;
    size_t size = 0;
    bool directory = false;
};

std::array<Entry, pageSize> entries;
String folder;
String endpoint;
String sshArgs;
String remoteFolder;
size_t first = 0;
size_t count = 0;
size_t selected = 0;
bool more = false;
bool active = false;
bool confirming = false;
bool usePrivateKey = false;

bool isReport(String name) {
    name.toLowerCase();
    return name != "pocketsec.json" && (name.endsWith(".md") || name.endsWith(".json") ||
                                        name.endsWith(".csv") || name.endsWith(".txt"));
}

String childPath(const String& parent, const String& name) {
    return parent.endsWith("/") ? parent + name : parent + "/" + name;
}

bool loadPage(const String& directory, size_t start) {
    MountedCard card;
    if (!card.ready) { output("Report picker needs microSD."); return false; }
    File parent = SD.open(directory);
    if (!parent || !parent.isDirectory()) { output("Cannot open report folder."); return false; }
    count = 0;
    more = false;
    size_t seen = 0;
    while (File item = parent.openNextFile()) {
        const String name = item.name();
        const bool subdir = item.isDirectory();
        if (name.isEmpty() || name.startsWith(".") || (!subdir && !isReport(name))) continue;
        if (seen++ < start) continue;
        if (count == entries.size()) { more = true; break; }
        auto& entry = entries[count++];
        entry.name = name;
        entry.size = subdir ? 0 : item.size();
        entry.directory = subdir;
    }
    folder = directory;
    first = start;
    selected = 0;
    return true;
}

bool parseDestination(String args) {
    args.trim();
    const int split = args.indexOf(' ');
    endpoint = split < 0 ? args : args.substring(0, split);
    remoteFolder = split < 0 ? String(".") : args.substring(split + 1);
    remoteFolder.trim();
    if (remoteFolder.startsWith("\"") && remoteFolder.endsWith("\"") && remoteFolder.length() > 1) {
        remoteFolder = remoteFolder.substring(1, remoteFolder.length() - 1);
    }
    if (remoteFolder.isEmpty()) return false;
    for (size_t i = 0; i < remoteFolder.length(); ++i) {
        const uint8_t c = remoteFolder[i];
        if (c < 32 || c == 127) return false;
    }
    sshArgs = endpoint;
    const int colon = sshArgs.indexOf(':');
    if (colon >= 0) {
        if (colon == int(sshArgs.length()) - 1) return false;
        sshArgs.setCharAt(colon, ' ');
    }
    return remote::validTarget(sshArgs);
}

String fitLabel(const String& label, size_t width = 36) {
    String ascii;
    for (size_t i = 0; i < label.length(); ++i) {
        const uint8_t c = label[i];
        if (c >= ' ' && c <= '~') ascii += static_cast<char>(c);
        else if (c < 0x80 || c >= 0xc0) ascii += '?';
    }
    if (ascii.length() <= width) return ascii;
    return "..." + ascii.substring(ascii.length() - width + 3);
}

}  // namespace

void open(const String& args, bool useKey) {
    if (!parseDestination(args)) {
        output(useKey ? "Usage: send-report-key user@host[:port] [remote-dir]" :
                        "Usage: send-report user@host[:port] [remote-dir]");
        return;
    }
    if (!requireWifi() || !loadPage("/", 0)) return;
    usePrivateKey = useKey;
    confirming = false;
    active = true;
}

bool visible() { return active; }

void move(int direction) {
    if (!active || confirming || !count) return;
    if (direction > 0) {
        if (selected + 1 < count) ++selected;
        else if (more && !loadPage(folder, first + pageSize)) cancel();
    } else if (selected) {
        --selected;
    } else if (first) {
        if (!loadPage(folder, first - pageSize)) cancel();
        else if (count) selected = count - 1;
    }
}

void activate() {
    if (!active || selected >= count) return;
    const auto& entry = entries[selected];
    const String source = childPath(folder, entry.name);
    if (entry.directory) {
        if (!loadPage(source, 0)) cancel();
    } else if (confirming) {
        const String destination = childPath(remoteFolder, entry.name);
        active = confirming = false;
        remote::startUpload(sshArgs, usePrivateKey, source, destination, entry.size);
    } else confirming = true;
}

void back() {
    if (!active) return;
    if (confirming) { confirming = false; return; }
    if (folder == "/") { cancel(); return; }
    const int lastSlash = folder.lastIndexOf('/');
    if (!loadPage(lastSlash > 0 ? folder.substring(0, lastSlash) : String("/"), 0)) cancel();
}

void cancel() {
    active = confirming = false;
}

void draw(M5Canvas& screen) {
    constexpr uint32_t ink = 0xDDE7EE;
    constexpr uint32_t muted = 0xA8BAC9;
    constexpr uint32_t highlight = 0x15382F;
    constexpr uint32_t accent = 0x71E5BE;
    screen.setTextColor(muted);
    if (confirming) {
        const auto& entry = entries[selected];
        screen.drawString("Confirm report upload", 8, 30);
        screen.setTextColor(ink);
        screen.drawString(fitLabel(entry.name).c_str(), 8, 47);
        screen.drawString(fitLabel("To: " + endpoint).c_str(), 8, 65);
        screen.drawString(fitLabel("Folder: " + remoteFolder).c_str(), 8, 82);
        screen.drawString((String(entry.size) + " bytes").c_str(), 8, 99);
        screen.setTextColor(muted);
        screen.drawString("Enter send  Del back", 8, 121);
        return;
    }
    screen.drawString(fitLabel(folder).c_str(), 8, 28);
    if (!count) screen.drawString("No reports in this folder", 8, 49);
    for (size_t i = 0; i < count; ++i) {
        const auto& entry = entries[i];
        const int y = 41 + i * 12;
        if (i == selected) screen.fillRoundRect(6, y, 228, 11, 2, highlight);
        screen.setTextColor(i == selected ? accent : ink);
        if (i == selected) screen.drawString(">", 8, y + 1);
        String label = entry.directory ? "[" + fitLabel(entry.name, 32) + "]" : fitLabel(entry.name, 34);
        screen.drawString(label.c_str(), 18, y + 1);
    }
    screen.setTextColor(muted);
    screen.drawString("Fn+; / Fn+.  Enter open  Del up", 8, 121);
}

}  // namespace reportPicker
