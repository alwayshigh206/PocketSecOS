#include "ct_page.h"

#include <cJSON.h>
#include <cctype>
#include <cstdio>
#include <cstring>

namespace {

bool nameByte(unsigned char c) {
    return isalnum(c) || c == '.' || c == '-' || c == '*';
}

bool datePrefix(const char* date) {
    if (!date || strlen(date) < 10) return false;
    for (int i = 0; i < 10; ++i) {
        if (i == 4 || i == 7) {
            if (date[i] != '-') return false;
        } else if (date[i] < '0' || date[i] > '9') return false;
    }
    return true;
}
}

bool CtPage::addEntry() {
    if (discard) { skipped = true; return true; }
    entry[length] = '\0';
    cJSON* object = cJSON_ParseWithOpts(entry, nullptr, true);
    if (!cJSON_IsObject(object)) { cJSON_Delete(object); return false; }
    const auto* names = cJSON_GetObjectItemCaseSensitive(object, "dns_names");
    const auto* expires = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(object, "not_after"));
    char display[88]{};
    size_t used = 0;
    size_t listed = 0;
    const cJSON* name = nullptr;
    cJSON_ArrayForEach(name, names) {
        const char* value = cJSON_GetStringValue(name);
        if (!value || !*value) continue;
        if (listed++) {
            if (used + 2 >= sizeof(display) - 1) break;
            display[used++] = ',';
            display[used++] = ' ';
        }
        for (; *value && used < sizeof(display) - 1; ++value) {
            display[used++] = nameByte(static_cast<unsigned char>(*value)) ? *value : '?';
        }
        if (listed == 3 || used == sizeof(display) - 1) break;
    }
    if (datePrefix(expires) && used) {
        snprintf(results[next], sizeof(results[next]), "%s exp %.10s", display, expires);
        next = (next + 1) % visible;
        if (retained < visible) ++retained;
    } else skipped = true;
    cJSON_Delete(object);
    return true;
}

bool CtPage::consume(int byte) {
    if (state != State::Object) {
        if (byte == ' ' || byte == '\r' || byte == '\n' || byte == '\t') return !malformed();
        if (state == State::ArrayStart && byte == '[') state = State::ValueOrEnd;
        else if ((state == State::ValueOrEnd || state == State::AfterObject) && byte == ']') state = State::Done;
        else if (state == State::AfterObject && byte == ',') state = State::NeedValue;
        else if ((state == State::ValueOrEnd || state == State::NeedValue) && byte == '{') {
            state = State::Object;
            length = 0;
            depth = 1;
            discard = quoted = escaped = false;
            entry[length++] = '{';
        } else state = State::Invalid;
        return !malformed();
    }

    if (length < sizeof(entry) - 1) entry[length++] = static_cast<char>(byte);
    else discard = true;

    if (quoted) {
        if (escaped) escaped = false;
        else if (byte == '\\') escaped = true;
        else if (byte == '"') quoted = false;
    } else if (byte == '"') quoted = true;
    else if (byte == '{' || byte == '[') {
        if (++depth > 8) discard = true;
    } else if (byte == '}' || byte == ']') {
        if (--depth == 0) state = byte == '}' && addEntry() ? State::AfterObject : State::Invalid;
    }
    return !malformed();
}

const char* CtPage::newest(size_t index) const {
    return index < retained ? results[(next + visible - index - 1) % visible] : "";
}
