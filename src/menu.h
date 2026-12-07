#pragma once

#include <M5GFX.h>

namespace menu {

struct Command {
    constexpr Command(const char* name, const char* args, const char* label, const char* detail = nullptr)
        : name(name), args(args), label(label), detail(detail) {}

    const char* name;
    const char* args;
    const char* label;
    const char* detail;
};

enum class Direction { Next, Up, Down, Left, Right };

bool visible();
void open();
void close();
void back();
void move(Direction direction);
const Command* activate();
void printHelp(const String& command);

void draw(M5Canvas& screen);
void drawHeader(M5Canvas& screen, const char* title, bool wifiConnected, int battery);

}  // namespace menu
