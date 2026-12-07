#include "tools.h"
#include "osint.h"
#include <WiFi.h>
#include <HTTPClient.h>
#include <esp_wifi.h>
#include <Preferences.h>
#include <mbedtls/platform_util.h>
#include <nvs.h>

namespace {
String pendingSsid;
IPAddress server;
bool joining = false;
bool scanning = false;
bool watching = false;
bool monitorScan = false;
uint32_t joinStarted = 0;
uint32_t lastScan = 0;

int lastOpenAlerts = 0;

struct WifiProfile {
    char ssid[33];
    char password[64];
};
constexpr const char* profileNamespace = "psec-wifi";
constexpr const char* profileKey = "last-v1";
WifiProfile stagedProfile{};
bool rememberJoin = false;

void clearStagedProfile() {
    mbedtls_platform_zeroize(&stagedProfile, sizeof(stagedProfile));
    rememberJoin = false;
}

bool loadProfile(WifiProfile& profile) {
    nvs_handle_t handle;
    if (nvs_open(profileNamespace, NVS_READONLY, &handle) != ESP_OK) return false;
    size_t size = sizeof(profile);
    const auto status = nvs_get_blob(handle, profileKey, &profile, &size);
    nvs_close(handle);
    return status == ESP_OK && size == sizeof(profile) &&
           profile.ssid[0] && profile.ssid[sizeof(profile.ssid) - 1] == '\0' &&
           profile.password[sizeof(profile.password) - 1] == '\0';
}

bool saveProfile() {
    WifiProfile saved{};
    bool same = loadProfile(saved) && memcmp(&stagedProfile, &saved, sizeof(saved)) == 0;
    mbedtls_platform_zeroize(&saved, sizeof(saved));
    if (same) return true;
    Preferences prefs;
    return prefs.begin(profileNamespace) &&
           prefs.putBytes(profileKey, &stagedProfile, sizeof(stagedProfile)) == sizeof(stagedProfile);
}

void powerOffWifi(bool eraseDriverProfile = false) {
    stopWifiWatch();
    watching = joining = scanning = false;
    clearStagedProfile();
    cancelJoin();
    esp_wifi_scan_stop();
    WiFi.scanDelete();
    WiFi.disconnect(true, eraseDriverProfile);
}

void startJoin() {
    stopWifiWatch();
    watching = false;
    WiFi.mode(WIFI_STA);
    String message = String(rememberJoin ? "Connecting: " : "Reconnecting: ") + stagedProfile.ssid;
    const auto status = WiFi.begin(stagedProfile.ssid,
                                   stagedProfile.password[0] ? stagedProfile.password : nullptr);
    if (status == WL_CONNECT_FAILED) {
        clearStagedProfile();
        output("Wi-Fi could not start connection.");
        return;
    }
    joining = true;
    joinStarted = millis();
    output(message);
}

void reconnect(bool quiet) {
    if (scanning || joining || passwordPending()) { output("Wi-Fi busy. Try again shortly."); return; }
    clearStagedProfile();
    if (loadProfile(stagedProfile)) {
        startJoin();
        // The driver copied the password. Reconnects do not update NVS.
        mbedtls_platform_zeroize(stagedProfile.password, sizeof(stagedProfile.password));
    } else {
        clearStagedProfile();
        if (!quiet) output("No saved Wi-Fi network. Use join.");
    }
}

void forgetWifi() {
    Preferences prefs;
    if (!prefs.begin(profileNamespace)) { output("Wi-Fi profile store unavailable."); return; }
    if (prefs.isKey(profileKey) && !prefs.remove(profileKey)) {
        output("Could not remove saved Wi-Fi network.");
        return;
    }
    powerOffWifi(true);
    output("Saved Wi-Fi network removed.");
}

void scan(bool monitor) {
    if (scanning || joining || passwordPending()) {
        output("Wi-Fi busy. Try again shortly.");
        return;
    }
    WiFi.mode(WIFI_STA);
    int result = WiFi.scanNetworks(true, false, true, 250);
    lastScan = millis();
    if (result == WIFI_SCAN_FAILED) {
        output("Wi-Fi scan failed.");
        return;
    }
    monitorScan = monitor;
    scanning = true;
    if (!monitor) output("Listening on 2.4 GHz...");
}

void showScan(int count) {
    wifi_ap_record_t ap{};
    bool associated = esp_wifi_sta_get_ap_info(&ap) == ESP_OK;
    int alerts = 0;
    for (int i = 0; i < count; ++i) {
        String ssid = WiFi.SSID(i);
        if (!monitorScan && i < 20) {
            output(String(WiFi.RSSI(i)) + " dBm ch" + WiFi.channel(i) + " " + ssid);
        }
        if (associated && ssid == WiFi.SSID() && ap.authmode != WIFI_AUTH_OPEN &&
            WiFi.encryptionType(i) == WIFI_AUTH_OPEN) ++alerts;
        if (monitorScan) observeWatchedAp(WiFi.BSSID(i), WiFi.channel(i), WiFi.encryptionType(i));
    }
    if (alerts && (!monitorScan || alerts != lastOpenAlerts)) {
        watchAlert(String("Alert: open APs using your SSID: ") + alerts);
    }
    if (monitorScan) lastOpenAlerts = alerts;
    if (!monitorScan) output(String("Access points: ") + count + " (first 20 shown)");
}

void queryServer(const String& path) {
    if (!requireWifi()) return;
    if (server == IPAddress()) {
        output("Use server <LAN IPv4> first.");
        return;
    }
    WiFiClient client;
    HTTPClient http;
    http.setConnectTimeout(2500);
    http.setTimeout(5000);
    if (!http.begin(client, "http://" + server.toString() + ":8080" + path)) {
        output("Invalid server endpoint.");
        return;
    }
    int status = http.GET();
    int size = http.getSize();
    if (status != 200) output(String("Server HTTP result: ") + status);
    if (size > 0 && size <= 768) {
        char body[769]{};
        if (http.getStream().readBytes(body, size) == static_cast<size_t>(size)) output(body);
        else output("Incomplete server response.");
    } else if (status == 200) output("Unexpected response size.");
    http.end();
}

void showStatus() {
    if (WiFi.status() != WL_CONNECTED) {
        output("Wi-Fi: disconnected");
        return;
    }
    output("Wi-Fi: " + WiFi.SSID() + " (" + WiFi.RSSI() + " dBm)");
    output("IP: " + WiFi.localIP().toString());
    output("Gateway: " + WiFi.gatewayIP().toString());
    output("DNS: " + WiFi.dnsIP().toString());
}

bool publicIPv4(const String& address) {
    IPAddress ip;
    if (!ip.fromString(address) || ip.toString() != address) return false;
    const uint8_t a = ip[0], b = ip[1], c = ip[2], d = ip[3];
    return !(a == 0 || a == 10 || a == 127 || a >= 224 ||
             (a == 100 && (b & 0xC0) == 64) || (a == 169 && b == 254) ||
             (a == 172 && (b & 0xF0) == 16) || (a == 192 && b == 168) ||
             (a == 192 && b == 0 && ((c == 0 && d != 9 && d != 10) || c == 2)) ||
             (a == 192 && b == 88 && c == 99) || (a == 198 && (b == 18 || b == 19)) ||
             (a == 198 && b == 51 && c == 100) || (a == 203 && b == 0 && c == 113));
}
}

bool requireWifi() {
    if (WiFi.status() == WL_CONNECTED) return true;
    output("Join a Wi-Fi network first.");
    return false;
}

void networkBegin() {
    WiFi.persistent(false);
    WiFi.setAutoReconnect(false);
    reconnect(true);
}

bool setServer(const String& address) {
    IPAddress ip;
    if (!ip.fromString(address) || ip.toString() != address) return false;
    bool local = ip[0] == 10 || (ip[0] == 192 && ip[1] == 168) ||
                 (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31);
    if (local) server = ip;
    return local;
}
String serverAddress() { return server.toString(); }
bool passwordPending() { return pendingSsid.length() > 0; }
void cancelJoin() { pendingSsid = ""; }

void finishJoin(const char* password) {
    size_t size = strlen(password);
    if (size && (size < 8 || size > 63)) {
        output("Use 8-63 chars, or empty for open.");
        return;
    }
    clearStagedProfile();
    snprintf(stagedProfile.ssid, sizeof(stagedProfile.ssid), "%s", pendingSsid.c_str());
    snprintf(stagedProfile.password, sizeof(stagedProfile.password), "%s", password);
    rememberJoin = true;
    cancelJoin();
    startJoin();
}

bool networkCommand(const String& name, const String& arg) {
    if (name == "wifi") {
        if (requireWifi()) {
            output(WiFi.SSID() + "  " + WiFi.localIP().toString());
            output(String(WiFi.RSSI()) + " dBm  gateway " + WiFi.gatewayIP().toString());
        }
    } else if (name == "scan") scan(false);
    else if (name == "join") {
        if (arg.isEmpty() || arg.length() > 32) output("Usage: join <SSID, 1-32 bytes>");
        else if (scanning || joining) output("Wi-Fi busy. Try again shortly.");
        else { pendingSsid = arg; output("Password + Enter. Fn+` cancels."); }
    } else if (name == "leave") {
        powerOffWifi();
        output("Wi-Fi off.");
    } else if (name == "wifi-reconnect") reconnect(false);
    else if (name == "wifi-forget") forgetWifi();
    else if (name == "watch") {
        if (arg == "off") { stopWifiWatch(); watching = false; output("Monitor off."); }
        else if (arg.isEmpty() || arg == "status") showWifiWatch();
        else if (arg != "on") output("Usage: watch on|off|status");
        else if (requireWifi()) {
            if (!startWifiWatch()) { output("Could not start Wi-Fi monitor."); return true; }
            watching = true;
            lastOpenAlerts = 0;
            lastScan = millis() - 30000;
            output("Monitoring associated Wi-Fi.");
        }
    } else if (name == "dns") {
        if (arg.isEmpty()) output("Usage: dns <hostname>");
        else if (requireWifi()) {
            IPAddress ip;
            output(WiFi.hostByName(arg.c_str(), ip) ? ip.toString() : String("DNS lookup failed."));
        }
    } else if (name == "server") {
        if (arg.isEmpty()) output("Server: " + serverAddress());
        else output(setServer(arg) ? "Server set for this session." : "Use a private LAN IPv4 address.");
    } else if (name == "health" || name == "status") {
        if (arg == "companion") queryServer("/" + name);
        else if (!arg.isEmpty()) output("Usage: " + name + " [companion]");
        else if (name == "health") osint::checkInternet();
        else showStatus();
    } else if (name == "lookup") {
        int split = arg.indexOf(' ');
        String kind = arg.substring(0, split);
        kind.toUpperCase();
        String domain = arg.substring(split + 1);
        domain.trim();
        if (split <= 0 || !validHost(domain) ||
            !(kind == "A" || kind == "AAAA" || kind == "MX" || kind == "TXT" || kind == "NS"))
            output("Usage: lookup A|AAAA|MX|TXT|NS name");
        else osint::lookupDns(kind, domain);
    } else if (name == "rdap" || name == "asn") {
        if (!publicIPv4(arg)) output("Usage: " + name + " <public IPv4>");
        else if (name == "rdap") osint::lookupRdap(arg);
        else osint::lookupAsn(arg);
    } else if (name == "ct" || name == "ct-all") {
        lookupCt(arg, name == "ct-all");
    } else if (name == "vt") {
        bool valid = arg.length() == 32 || arg.length() == 40 || arg.length() == 64;
        for (size_t i = 0; i < arg.length(); ++i) valid &= isxdigit(static_cast<unsigned char>(arg[i])) != 0;
        if (valid) osint::lookupVirusTotal(arg);
        else output("Usage: vt <MD5|SHA1|SHA256>");
    } else return false;
    return true;
}

void networkTick() {
    tickWifiWatch();
    if (joining) {
        wifi_ap_record_t ap{};
        if (WiFi.status() == WL_CONNECTED && esp_wifi_sta_get_ap_info(&ap) == ESP_OK &&
            strcmp(reinterpret_cast<const char*>(ap.ssid), stagedProfile.ssid) == 0) {
            joining = false;
            output("Connected: " + WiFi.localIP().toString());
            if (rememberJoin) {
                output(saveProfile() ? "Wi-Fi network saved." : "Connected; could not save Wi-Fi.");
            }
            clearStagedProfile();
        } else if (millis() - joinStarted > 20000) {
            joining = false;
            clearStagedProfile();
            WiFi.disconnect();
            output("Join timed out. Check credentials.");
        }
    }
    if (scanning) {
        int count = WiFi.scanComplete();
        if (count == WIFI_SCAN_RUNNING) return;
        scanning = false;
        if (count >= 0) showScan(count);
        else output("Scan failed.");
        WiFi.scanDelete();
    }
    if (watching && !joining && !passwordPending() && WiFi.status() == WL_CONNECTED &&
        millis() - lastScan >= 30000) scan(true);
}
