#include "http_body.h"
#include <cctype>
#include <ctime>

HttpBody::HttpBody(HTTPClient& response, uint32_t timeoutMs)
    : stream(response.getStream()),
      started(millis()), timeout(timeoutMs),
      chunked(response.header("Transfer-Encoding").equalsIgnoreCase("chunked")),
      closeDelimited(!chunked && response.getSize() < 0),
      remaining(!chunked && response.getSize() >= 0 ? response.getSize() : 0) {}

int HttpBody::nextByte() {
    while (millis() - started < timeout) {
        if (stream.available()) {
            int c = stream.read();
            if (c >= 0) return c;
        }
        if (!stream.connected()) return -1;
        delay(1);
    }
    return -1;
}

bool HttpBody::readChunkSize() {
    if (needDelimiter && (nextByte() != '\r' || nextByte() != '\n')) return false;
    char header[64]{};
    for (size_t i = 0; i < sizeof(header) - 1; ++i) {
        const int c = nextByte();
        if (c < 0) return false;
        if (c == '\n') {
            if (!i || header[i - 1] != '\r' || !isxdigit(static_cast<unsigned char>(header[0]))) return false;
            char* end = nullptr;
            remaining = strtoul(header, &end, 16);
            return *end == ';' || *end == '\r';
        }
        header[i] = static_cast<char>(c);
    }
    return false;
}

int HttpBody::read() {
    if (state != State::Reading) return -1;
    if (!closeDelimited && remaining == 0) {
        if (chunked && !readChunkSize()) {
            state = State::Failed;
            return -1;
        }
        if (remaining == 0) {
            state = State::Done;
            return -1;
        }
        needDelimiter = chunked;
    }

    const int c = nextByte();
    if (c < 0) {
        state = closeDelimited && !stream.connected() ? State::Done : State::Failed;
        return -1;
    }
    if (!closeDelimited) {
        --remaining;
        if (!chunked && remaining == 0) state = State::Done;
    }
    return c;
}

bool httpsClockReady() {
    constexpr time_t earliest = 1704067200;
    if (time(nullptr) >= earliest) return true;
    configTime(0, 0, "pool.ntp.org");
    const auto start = millis();
    while (millis() - start < 4500 && time(nullptr) < earliest) delay(50);
    return time(nullptr) >= earliest;
}
