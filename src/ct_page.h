#pragma once

#include <stddef.h>

class CtPage {
public:
    bool consume(int byte);
    bool complete() const { return state == State::Done; }
    bool malformed() const { return state == State::Invalid; }
    bool omitted() const { return skipped; }
    size_t count() const { return retained; }
    const char* newest(size_t index) const;

private:
    enum class State { ArrayStart, ValueOrEnd, NeedValue, Object, AfterObject, Done, Invalid };
    static constexpr size_t visible = 5;
    State state = State::ArrayStart;
    char entry[8193]{};
    char results[visible][110]{};
    size_t length = 0;
    size_t depth = 0;
    size_t retained = 0;
    size_t next = 0;
    bool quoted = false;
    bool escaped = false;
    bool discard = false;
    bool skipped = false;

    bool addEntry();
};
