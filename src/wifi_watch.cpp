#include "tools.h"

#include <M5Cardputer.h>
#include <WiFi.h>
#include <esp_wifi.h>

namespace {

constexpr uint32_t samplePeriod = 10000;
constexpr uint32_t burstThreshold = 5;
constexpr int dropThreshold = 15;

portMUX_TYPE lock = portMUX_INITIALIZER_UNLOCKED;
uint8_t monitoredBssid[6]{};
uint32_t intervalFrames = 0;
uint32_t totalFrames = 0;
wifi_ap_record_t baseline{};
bool enabled = false;
uint32_t sampledAt = 0;
int previousRssi = 0;
int latestRssi = 0;
int weakestRssi = 0;
int strongestRssi = 0;
int observedChannel = 0;
int observedSecurity = 0;

void countManagementFrame(void* buffer, wifi_promiscuous_pkt_type_t type) {
    if (type != WIFI_PKT_MGMT) return;
    const auto* packet = static_cast<const wifi_promiscuous_pkt_t*>(buffer);
    if (packet->rx_ctrl.sig_len < 26) return;
    const auto* header = packet->payload;
    // Deauthentication management frames. Discard link-layer retries.
    if ((header[0] & 0xfc) != 0xc0 || (header[1] & 0x08)) return;
    portENTER_CRITICAL(&lock);
    if (memcmp(header + 16, monitoredBssid, sizeof(monitoredBssid)) == 0) ++intervalFrames;
    portEXIT_CRITICAL(&lock);
}

void setBaseline(const wifi_ap_record_t& ap) {
    baseline = ap;
    portENTER_CRITICAL(&lock);
    memcpy(monitoredBssid, ap.bssid, sizeof(monitoredBssid));
    portEXIT_CRITICAL(&lock);
    latestRssi = previousRssi = weakestRssi = strongestRssi = ap.rssi;
    observedChannel = ap.primary;
    observedSecurity = ap.authmode;
}

}  // namespace

void watchAlert(const String& text) {
    output(text);
    if (enabled) M5Cardputer.Speaker.tone(1400, 100);
}

bool startWifiWatch() {
    if (enabled) return true;
    wifi_ap_record_t ap{};
    if (esp_wifi_sta_get_ap_info(&ap) != ESP_OK) return false;
    setBaseline(ap);
    totalFrames = 0;
    intervalFrames = 0;
    const wifi_promiscuous_filter_t filter{WIFI_PROMIS_FILTER_MASK_MGMT};
    if (esp_wifi_set_promiscuous_filter(&filter) != ESP_OK ||
        esp_wifi_set_promiscuous_rx_cb(countManagementFrame) != ESP_OK ||
        esp_wifi_set_promiscuous(true) != ESP_OK) {
        esp_wifi_set_promiscuous_rx_cb(nullptr);
        return false;
    }
    sampledAt = millis();
    enabled = true;
    return true;
}

void stopWifiWatch() {
    if (!enabled) return;
    esp_wifi_set_promiscuous(false);
    esp_wifi_set_promiscuous_rx_cb(nullptr);
    enabled = false;
}

void showWifiWatch() {
    if (!enabled) { output("Monitor off."); return; }
    portENTER_CRITICAL(&lock);
    const auto observed = totalFrames + intervalFrames;
    portEXIT_CRITICAL(&lock);
    output(String("Deauth observed: ") + observed);
    output(String("RSSI now ") + latestRssi + " dBm");
    output(String("RSSI range ") + weakestRssi + " to " + strongestRssi + " dBm");
}

void observeWatchedAp(const uint8_t* bssid, int channel, int security) {
    if (!enabled || !bssid || memcmp(bssid, baseline.bssid, sizeof(baseline.bssid))) return;
    if (channel != observedChannel || security != observedSecurity) {
        watchAlert("Alert: AP channel/security changed.");
        observedChannel = channel;
        observedSecurity = security;
    }
}

void tickWifiWatch() {
    if (!enabled || millis() - sampledAt < samplePeriod) return;
    sampledAt = millis();
    portENTER_CRITICAL(&lock);
    const auto frames = intervalFrames;
    intervalFrames = 0;
    portEXIT_CRITICAL(&lock);
    totalFrames += frames;
    if (frames >= burstThreshold) watchAlert(String("Alert: deauth burst (") + frames + " frames)");

    wifi_ap_record_t ap{};
    if (esp_wifi_sta_get_ap_info(&ap) != ESP_OK) return;
    if (memcmp(ap.bssid, baseline.bssid, sizeof(ap.bssid)) != 0) {
        watchAlert("Notice: associated AP changed.");
        setBaseline(ap);
        return;
    }
    latestRssi = ap.rssi;
    weakestRssi = std::min(weakestRssi, latestRssi);
    strongestRssi = std::max(strongestRssi, latestRssi);
    if (previousRssi - latestRssi >= dropThreshold) watchAlert("Alert: Wi-Fi signal dropped.");
    previousRssi = latestRssi;
}
