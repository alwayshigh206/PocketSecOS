#include "tools.h"
#include <BLEDevice.h>
#include <esp_bt_main.h>
#include <atomic>

namespace {
struct Advertisement {
    char address[18];
    int rssi;
};
class Inventory : public BLEAdvertisedDeviceCallbacks {
public:
    Advertisement devices[16]{};
    size_t count = 0;
    void onResult(BLEAdvertisedDevice device) override {
        auto address = device.getAddress().toString();
        for (size_t i = 0; i < count; ++i) {
            if (address == devices[i].address) { devices[i].rssi = device.getRSSI(); return; }
        }
        if (count < 16) {
            snprintf(devices[count].address, sizeof(devices[count].address), "%s", address.c_str());
            devices[count++].rssi = device.getRSSI();
        }
    }
} inventory;
std::atomic<bool> complete{false};
bool active = false;
uint32_t started;
}

void startBluetooth() {
    if (active) { output("BLE scan in progress."); return; }
    BLEDevice::init("");
    if (esp_bluedroid_get_status() != ESP_BLUEDROID_STATUS_ENABLED) {
        BLEDevice::deinit(false);
        output("Bluetooth unavailable.");
        return;
    }
    BLEScan* scan = BLEDevice::getScan();
    scan->setActiveScan(false);
    scan->setAdvertisedDeviceCallbacks(&inventory, true, false);
    inventory.count = 0;
    complete = false;
    started = millis();
    active = scan->start(3, [](BLEScanResults) { complete = true; });
    if (!active) BLEDevice::deinit(false);
    output(active ? "Listening for BLE (3 s)..." : "Could not start BLE.");
}

void bluetoothTick() {
    if (!active) return;
    if (!complete && millis() - started <= 7000) return;
    bool finished = complete.load();
    if (!finished) BLEDevice::getScan()->stop();
    BLEDevice::deinit(false);
    active = false;
    if (!finished) { output("BLE timed out."); return; }
    for (size_t i = 0; i < inventory.count; ++i) {
        const auto& d = inventory.devices[i];
        output(String(d.address) + "  " + d.rssi + " dBm");
    }
    output(String("BLE devices shown: ") + inventory.count + "/16");
}
