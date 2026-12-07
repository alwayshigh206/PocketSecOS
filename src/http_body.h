#pragma once

#include <HTTPClient.h>

class HttpBody {
public:
    explicit HttpBody(HTTPClient& response, uint32_t timeoutMs = 4000);
    int read();
    bool complete() const { return state == State::Done; }

private:
    enum class State { Reading, Done, Failed };
    WiFiClient& stream;
    const uint32_t started;
    const uint32_t timeout;
    const bool chunked;
    const bool closeDelimited;
    size_t remaining;
    bool needDelimiter = false;
    State state = State::Reading;

    int nextByte();
    bool readChunkSize();
};

bool httpsClockReady();
