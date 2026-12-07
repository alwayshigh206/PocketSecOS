#include <Arduino.h>
#include <M5Cardputer.h>
#include "tools.h"
#include "menu.h"
#include "report_picker.h"
#include "lan_inventory.h"
#include <WiFi.h>
#include "ssh_client.h"
#include <mbedtls/platform_util.h>
#include <SPI.h>

#include <array>
#include <cstdio>

SET_LOOP_TASK_STACK_SIZE(20 * 1024)

namespace {

constexpr int screenWidth = 240;
constexpr int screenHeight = 135;
constexpr size_t serialColumns = 36;
constexpr float terminalScale = 1.25f;
constexpr int terminalCellWidth = static_cast<int>(6 * terminalScale); // Font0 is 6×8 pixels.
constexpr int terminalCellHeight = static_cast<int>(8 * terminalScale);
constexpr int terminalRowPitch = terminalCellHeight + 2;
constexpr int terminalLeft = 8;
constexpr int terminalTop = 27;
constexpr int promptTop = 112;
constexpr int promptHeight = 20;
constexpr int promptInputX = terminalLeft + 2 * terminalCellWidth;
constexpr int promptTextY = promptTop + (promptHeight - terminalCellHeight) / 2 - 1;
constexpr int sshFooterTop = 122;
constexpr size_t terminalColumns = (screenWidth - 2 * terminalLeft) / terminalCellWidth;
constexpr size_t visibleLines = (promptTop - terminalTop) / terminalRowPitch;
static_assert(remote::columns == terminalColumns, "SSH columns must match the terminal width");
static_assert(terminalTop + (remote::rows - 1) * terminalRowPitch + terminalCellHeight <= sshFooterTop,
              "SSH rows must fit above the footer");
constexpr int sdClock = 40;
constexpr int sdMiso = 39;
constexpr int sdMosi = 14;
constexpr int sdSelect = 12;

constexpr uint32_t background = 0x0F161F;
constexpr uint32_t panel = 0x1B2933;
constexpr uint32_t accent = 0x71E5BE;
constexpr uint32_t textColor = 0xE2EAF0;
constexpr uint32_t muted = 0xA9BCCB;

M5Canvas screen;
char input[128] = {};
size_t inputLength = 0;
uint64_t heldKeys = 0;

struct ConsoleLine {
    char text[terminalColumns + 1];
    uint32_t color;
};

std::array<ConsoleLine, 320> console;
size_t nextLine = 0;
size_t lineCount = 0;

size_t scrollBack = 0;
bool dirty = true;
const menu::Command* entryHint = nullptr;
int batteryLevel = -1;
bool wifiConnected = false;
uint32_t statusReadAt = 0;

void refreshStatus() {
    statusReadAt = millis();
    const int level = M5Cardputer.Power.getBatteryLevel();
    const bool connected = WiFi.status() == WL_CONNECTED;
    if (level != batteryLevel || connected != wifiConnected) dirty = true;
    batteryLevel = level;
    wifiConnected = connected;
}

size_t consoleRows() {
    return visibleLines - (entryHint ? 1 : 0);
}

template<size_t width, typename Write>
void wrapLines(const char* text, size_t length, Write write) {
    char row[width + 1]{};
    size_t used = 0;
    for (size_t i = 0; i < length; ++i) {
        const char c = text[i];
        if (c == '\n' || used == width) {
            row[used] = '\0';
            write(row);
            used = 0;
            if (c == '\n') continue;
        }
        row[used++] = static_cast<uint8_t>(c) >= 32 ? c : ' ';
    }
    row[used] = '\0';
    if (used || !length) write(row);
}

void appendConsoleLine(const char* line, uint32_t color = textColor) {
    dirty = true;
    scrollBack = 0;
    auto& entry = console[nextLine];
    std::snprintf(entry.text, sizeof(entry.text), "%s", line);
    entry.color = color;
    nextLine = (nextLine + 1) % console.size();
    if (lineCount < console.size()) {
        ++lineCount;
    }
}

void printLine(const char* line, uint32_t color = textColor) {
    if (Serial) Serial.println(line);
    wrapLines<terminalColumns>(line, strlen(line), [color](const char* row) { appendConsoleLine(row, color); });
}

void render() {
    dirty = false;
    screen.fillScreen(background);
    screen.setTextSize(1.0f);
    const auto ssh = remote::mode();
    const bool showPicker = reportPicker::visible();
    const bool showMenu = menu::visible() && ssh == remote::Mode::Local && !passwordPending();
    const char* title = showMenu ? nullptr : ssh == remote::Mode::Local ? "PocketSec OS" : "SSH";
    menu::drawHeader(screen, showPicker ? "Send report" : title, wifiConnected, batteryLevel);

    if (showPicker) {
        reportPicker::draw(screen);
    } else if (ssh == remote::Mode::Shell) {
        screen.setTextSize(terminalScale);
        screen.setTextColor(textColor);
        for (size_t i = 0; i < remote::rows; ++i) {
            screen.drawString(remote::row(i), terminalLeft, terminalTop + terminalRowPitch * i);
        }
        screen.setTextSize(1.0f);
        screen.setTextColor(muted);
        screen.drawString("Fn+; / Fn+. scroll  Fn+` close", terminalLeft, sshFooterTop);
    } else if (showMenu) {
        menu::draw(screen);
    } else {
        screen.setTextSize(terminalScale);
        const size_t count = std::min(lineCount, consoleRows());
        scrollBack = std::min(scrollBack, lineCount - count);
        const size_t start = (nextLine + console.size() - count - scrollBack) % console.size();
        for (size_t i = 0; i < count; ++i) {
            const auto& entry = console[(start + i) % console.size()];
            screen.setTextColor(entry.color);
            screen.drawString(entry.text, terminalLeft, terminalTop + terminalRowPitch * i);
        }
        if (entryHint) {
            screen.setTextColor(muted);
            const String syntax = String(entryHint->name) + " " + entryHint->args;
            screen.drawString(syntax.c_str(), terminalLeft, terminalTop + terminalRowPitch * (visibleLines - 1));
        }
        screen.fillRoundRect(4, promptTop, screenWidth - 8, promptHeight, 3, panel);
        screen.setTextColor(accent);
        const bool secret = passwordPending() || ssh == remote::Mode::Password;
        screen.drawString(secret ? "*" : ">", terminalLeft, promptTextY);
        const size_t shown = std::min(inputLength, terminalColumns - 3);
        char tail[terminalColumns]{};
        if (secret) memset(tail, '*', shown);
        else memcpy(tail, input + inputLength - shown, shown);
        screen.setTextColor(textColor);
        screen.drawString(tail, promptInputX, promptTextY);
        screen.fillRect(promptInputX + terminalCellWidth * shown, promptTextY + terminalCellHeight + 1,
                        terminalCellWidth - 1, 1, accent);
    }
    screen.pushSprite(&M5Cardputer.Display, 0, 0);
}

void showSystemInfo() {
    printLine("PocketSec OS 0.5.6", accent);
    char line[serialColumns + 1];
    std::snprintf(line, sizeof(line), "%s  %lu MHz", ESP.getChipModel(),
                  static_cast<unsigned long>(ESP.getCpuFreqMHz()));
    printLine(line);
    std::snprintf(line, sizeof(line), "Flash  %lu MiB",
                  static_cast<unsigned long>(ESP.getFlashChipSize() / (1024UL * 1024UL)));
    printLine(line);
    std::snprintf(line, sizeof(line), "Free heap  %lu KiB",
                  static_cast<unsigned long>(ESP.getFreeHeap() / 1024UL));
    printLine(line);
}

void showBattery() {
    const auto level = M5Cardputer.Power.getBatteryLevel();
    if (level < 0) {
        printLine("Battery level unavailable");
        return;
    }

    char line[serialColumns + 1];
    std::snprintf(line, sizeof(line), "Battery  %d%%", static_cast<int>(level));
    printLine(line);
}

void resetInput();

void execute(String command) {
    command.trim();
    if (command.isEmpty()) return;
    menu::close();
    output("> " + command);
    int split = command.indexOf(' ');
    String name = split < 0 ? command : command.substring(0, split);
    String arg = split < 0 ? String() : command.substring(split + 1);
    arg.trim();
    name.toLowerCase();
    if (name == "menu") menu::open();
    else if (name == "help") menu::printHelp(arg);
    else if (name == "sysinfo") showSystemInfo();
    else if (name == "battery") showBattery();
    else if (name == "clear") { nextLine = lineCount = scrollBack = 0; }
    else if (name == "ssh" || name == "ssh-key") {
        resetInput();
        remote::start(arg, name == "ssh-key");
    }
    else if (name == "send-report" || name == "send-report-key") {
        resetInput();
        reportPicker::open(arg, name == "send-report-key");
    }
    else if (name == "ssh-forget") remote::forget(arg);
    else if (name == "ble") startBluetooth();
    else if (name == "config") loadConfig(false);
    else if (name == "imu" || name == "sht" || name == "lux" || name == "ina" || name == "i2c") readSensor(name);
    else if (name == "run") runScript(arg);
    else if (name == "osint-clear") clearOsint();
    else if (!storageCommand(name, arg) && !diagnosticCommand(name, arg) && !networkCommand(name, arg))
        output("Unknown command. Type help.");
}

void resetInput() {
    mbedtls_platform_zeroize(input, sizeof(input));
    inputLength = 0;
    entryHint = nullptr;
}

void submit() {
    if (remote::mode() != remote::Mode::Local) remote::submit(input);
    else if (passwordPending()) finishJoin(input);
    else execute(input);
    resetInput();
}

bool handleKey(const KeyValue_t& key, bool shifted) {
    const auto base = static_cast<uint8_t>(key.value_first);
    const auto ssh = remote::mode();
    if (reportPicker::visible()) {
        if (base == KEY_ENTER) reportPicker::activate();
        else if (base == KEY_BACKSPACE) reportPicker::back();
        else if (base == KEY_TAB) reportPicker::move(1);
        else return false;
        return true;
    }
    if (ssh == remote::Mode::Busy) return false;
    if (ssh == remote::Mode::Shell) {
        if (base == KEY_ENTER) remote::send('\r');
        else if (base == KEY_BACKSPACE) remote::send(127);
        else if (base == KEY_TAB) remote::send('\t');
        else if (base >= ' ' && base <= '~') remote::send(shifted ? key.value_second : key.value_first);
        return true;
    }
    const bool allowMenu = ssh == remote::Mode::Local && !passwordPending();
    if (allowMenu && base == KEY_TAB) {
        if (menu::visible()) menu::move(menu::Direction::Next);
        else menu::open();
        return true;
    }
    if (allowMenu && menu::visible()) {
        if (base == KEY_ENTER) {
            if (const auto* command = menu::activate()) {
                resetInput();
                if (command->args[0]) {
                    snprintf(input, sizeof(input), "%s ", command->name);
                    inputLength = strlen(input);
                    scrollBack = 0;
                    entryHint = command;
                } else execute(command->name);
            }
            return true;
        }
        if (base == KEY_BACKSPACE) { menu::back(); return true; }
        if (base < ' ' || base > '~') return false;
        menu::close();
    }
    if (base == KEY_ENTER) {
        submit();
        return true;
    }
    if (base == KEY_BACKSPACE) {
        if (inputLength == 0) {
            return false;
        }
        input[--inputLength] = '\0';
        if (inputLength == 0) entryHint = nullptr;
        return true;
    }
    if (base < ' ' || base > '~' || base == KEY_TAB || inputLength == sizeof(input) - 1) {
        return false;
    }

    input[inputLength++] = shifted ? key.value_second : key.value_first;
    input[inputLength] = '\0';
    return true;
}

bool readKeyboard() {
    auto& keyboard = M5Cardputer.Keyboard;
    const auto& modifiers = keyboard.keysState();
    uint64_t currentKeys = 0;
    bool changed = false;

    for (const auto& position : keyboard.keyList()) {
        // The SDK exposes a physical 4-by-14 matrix. Track press edges by position.
        const auto mask = uint64_t{1} << (position.y * 14 + position.x);
        currentKeys |= mask;
        if ((heldKeys & mask) || modifiers.alt || modifiers.opt) {
            continue;
        }

        const auto key = keyboard.getKeyValue(position);
        if (modifiers.ctrl) {
            const char base = key.value_first;
            if (remote::mode() == remote::Mode::Shell && base >= 'a' && base <= 'z') {
                remote::send(base - 'a' + 1);
            }
            continue;
        }
        if (modifiers.fn) {
            const char base = key.value_first;
            if (base == '`') {
                menu::close();
                cancelJoin();
                reportPicker::cancel();
                remote::cancel();
                resetInput();
            } else if (reportPicker::visible()) {
                if (base == ';') reportPicker::move(-1);
                else if (base == '.') reportPicker::move(1);
                else if (base == ',') reportPicker::back();
                else if (base == '/') reportPicker::activate();
            } else if (menu::visible() && remote::mode() == remote::Mode::Local && !passwordPending()) {
                if (base == ';') menu::move(menu::Direction::Up);
                else if (base == '.') menu::move(menu::Direction::Down);
                else if (base == ',') menu::move(menu::Direction::Left);
                else if (base == '/') menu::move(menu::Direction::Right);
            } else if (base == ';' || base == '.') {
                if (remote::mode() == remote::Mode::Shell) remote::scroll(base == ';' ? 1 : -1);
                else if (base == ';' && scrollBack + consoleRows() < lineCount) ++scrollBack;
                else if (base == '.' && scrollBack) --scrollBack;
            }
            changed = true;
            continue;
        }
        changed |= handleKey(key, modifiers.shift || keyboard.capslocked());
    }

    heldKeys = currentKeys;
    return changed;
}

}  // namespace

void refreshConsole() {
    if (dirty) render();
}

void executeLocalCommand(const String& command) {
    execute(command);
}

void output(const String& text) {
    if (Serial) wrapLines<serialColumns>(text.c_str(), text.length(), [](const char* row) { Serial.println(row); });
    wrapLines<terminalColumns>(text.c_str(), text.length(), [](const char* row) { appendConsoleLine(row); });
}

String transcript() {
    String result;
    result.reserve(lineCount * (terminalColumns + 6));
    size_t first = (nextLine + console.size() - lineCount) % console.size();
    for (size_t i = 0; i < lineCount; ++i) {
        result += "    ";
        result += console[(first + i) % console.size()].text;
        result += '\n';
    }
    return result;
}

void setup() {
    Serial.begin(115200);
    auto config = M5.config();
    M5Cardputer.begin(config, true);
    if (M5Cardputer.Display.width() < M5Cardputer.Display.height()) {
        M5Cardputer.Display.setRotation(1);
    }

    SPI.begin(sdClock, sdMiso, sdMosi, sdSelect);
    screen.setColorDepth(8);
    screen.createSprite(screenWidth, screenHeight);
    screen.setFont(&fonts::Font0);
    screen.setTextWrap(false);

    networkBegin();
    loadConfig(true);
    printLine("PocketSec OS 0.5.6", accent);
    printLine("Tab opens menu. Fn+; / Fn+. scroll.");
    printLine("Type help and press Enter.", muted);
    refreshStatus();
    render();
}

void loop() {
    M5Cardputer.update();
    bool keyChanged = readKeyboard();
    networkTick();
    tickLanInventory();
    bluetoothTick();
    const auto previousSsh = remote::mode();
    remote::tick();
    if (previousSsh != remote::Mode::Local && remote::mode() == remote::Mode::Local) resetInput();
    const bool remoteChanged = remote::takeRedraw();
    if (millis() - statusReadAt >= 1500) refreshStatus();
    if (keyChanged || dirty || remoteChanged) render();
    static String usb;
    static bool overflow = false;
    while (Serial.available()) {
        int c = Serial.read();
        if (passwordPending() || reportPicker::visible() || remote::mode() != remote::Mode::Local) {
            usb = "";
            overflow = false;
            continue;
        }
        if (c == '\n' || c == '\r') {
            if (overflow) output("USB command too long.");
            else if (usb == "?") Serial.println("PocketSec OS 0.5.6 ready");
            else if (!passwordPending()) execute(usb);
            usb = "";
            overflow = false;
        } else if (c >= 32 && c < 127) {
            if (usb.length() < sizeof(input) - 1) usb += static_cast<char>(c);
            else overflow = true;
        }
    }
    delay(5);
}
