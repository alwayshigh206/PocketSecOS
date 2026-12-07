#include "tools.h"
#include <M5Cardputer.h>

namespace {
uint8_t checksum(const uint8_t* word) {
    uint8_t crc = 0xff;
    for (int i = 0; i < 2; ++i) {
        crc ^= word[i];
        for (int bit = 0; bit < 8; ++bit) crc = (crc & 0x80) ? (crc << 1) ^ 0x31 : crc << 1;
    }
    return crc;
}
constexpr uint32_t i2cClock = 100000;

bool readBytes(m5::I2C_Class& bus, uint8_t address, uint8_t* data, size_t count) {
    if (!bus.start(address, true, i2cClock)) return false;
    bool received = bus.read(data, count, true);
    return bus.stop() && received;
}

uint16_t unpack(const uint8_t* bytes) {
    return (static_cast<uint16_t>(bytes[0]) << 8) | bytes[1];
}

void light(m5::I2C_Class& bus) {
    uint8_t data[2]{};
    for (uint8_t address : {0x23, 0x5c}) {
        if (!bus.start(address, false, i2cClock)) continue;
        const bool sent = bus.write(0x20);
        if (!bus.stop() || !sent) continue;
        delay(185);
        if (!readBytes(bus, address, data, sizeof(data))) continue;
        output(String(unpack(data) / 1.2f, 1) + " lx");
        return;
    }
    output("No valid BH1750 reading.");
}

void voltage(m5::I2C_Class& bus) {
    uint8_t shunt[2]{};
    uint8_t supply[2]{};
    if (!bus.readRegister(0x40, 0x01, shunt, sizeof(shunt), i2cClock) ||
        !bus.readRegister(0x40, 0x02, supply, sizeof(supply), i2cClock)) {
        output("No valid INA219 reading at 0x40.");
        return;
    }
    const auto busVoltage = unpack(supply);
    if (busVoltage & 1) { output("INA219 measurement overflow."); return; }
    const auto shuntMv = static_cast<int16_t>(unpack(shunt)) * 0.01f;
    output("Bus " + String((busVoltage >> 3) * 0.004f, 3) + " V");
    output("Shunt " + String(shuntMv, 2) + " mV");
}

void scanGrove(m5::I2C_Class& bus) {
    bool found[128]{};
    bus.scanID(found, i2cClock);
    String row;
    unsigned count = 0;
    for (uint8_t address = 8; address < 120; ++address) {
        if (!found[address]) continue;
        char hex[6]{};
        snprintf(hex, sizeof(hex), "%02X ", address);
        row += hex;
        if (++count % 10 == 0) { output(row); row = ""; }
    }
    if (row.length()) output(row);
    output(String("Grove I2C addresses: ") + count);
}
}

void readSensor(const String& name) {
    if (name == "imu") {
        float x, y, z;
        if (M5.Imu.getAccel(&x, &y, &z)) output("Accel g: " + String(x, 2) + " " + String(y, 2) + " " + String(z, 2));
        else output("IMU unavailable.");
        return;
    }
    auto& bus = M5Cardputer.Ex_I2C;
    auto port = M5Cardputer.In_I2C.getPort() == I2C_NUM_0 ? I2C_NUM_1 : I2C_NUM_0;
    if (!bus.begin(port, 2, 1)) { output("Grove I2C unavailable."); return; }
    if (name == "i2c") { scanGrove(bus); return; }
    if (name == "lux") { light(bus); return; }
    if (name == "ina") { voltage(bus); return; }
    uint8_t data[6]{};
    for (uint8_t address : {0x44, 0x45}) {
        if (!bus.writeRegister8(address, 0x24, 0x00, 100000)) continue;
        delay(20);
        if (!readBytes(bus, address, data, sizeof(data)) || checksum(data) != data[2] ||
            checksum(data + 3) != data[5]) continue;
        float temp = -45 + 175.0f * (unpack(data)) / 65535;
        float rh = 100.0f * (unpack(data + 3)) / 65535;
        output(String(temp, 1) + " C   " + String(rh, 1) + " %RH");
        return;
    }
    output("No valid SHT3x reading.");
}
