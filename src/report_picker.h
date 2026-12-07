#pragma once

#include <M5GFX.h>

namespace reportPicker {

void open(const String& args, bool useKey);
bool visible();
void move(int direction);
void activate();
void back();
void cancel();
void draw(M5Canvas& screen);

}  // namespace reportPicker
