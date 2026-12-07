#pragma once

#include <Arduino.h>

namespace remote {

enum class Mode { Local, Busy, VerifyHost, Password, Shell };
constexpr size_t columns = 36;
constexpr size_t rows = 9;

void start(const String& args, bool useKey);
void forget(const String& args);
Mode mode();
void submit(const char* input);
void cancel();
void tick();
void send(uint8_t byte);
void scroll(int direction);
const char* row(size_t index);
bool takeRedraw();

}  // namespace remote
