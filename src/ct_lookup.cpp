#include "tools.h"
#include "ct_ca.h"
#include "ct_export.h"
#include "ct_page.h"
#include "http_body.h"
#include <ArduinoJson.h>
#include <WiFiClientSecure.h>

#include <cstring>
#include <memory>
#include <new>

namespace {

constexpr char ctEndpoint[] = "https://api.certspotter.com/v1/issuances?domain=";

bool requestPage(WiFiClientSecure& secure, HTTPClient& http, const String& url, const char* key = nullptr) {
    secure.setCACert(certSpotterRoot);
    secure.setHandshakeTimeout(5);
    http.setConnectTimeout(3500);
    http.setTimeout(5000);
    http.setReuse(false);
    if (!http.begin(secure, url)) { output("Could not start CT request."); return false; }
    const char* headers[] = {"Transfer-Encoding"};
    http.collectHeaders(headers, 1);
    http.addHeader("Accept", "application/json");
    http.addHeader("Accept-Encoding", "identity");
    if (key && *key) http.addHeader("Authorization", String("Bearer ") + key);
    const int status = http.GET();
    if (status == HTTP_CODE_OK) return true;
    if (status == 429) output("CT rate limit. Retry later.");
    else if (status > 0) output(String("Cert Spotter HTTP ") + status);
    else output("CT HTTPS failed: " + HTTPClient::errorToString(status));
    return false;
}

bool validDomain(const String& domain) {
    if (!validHost(domain) || domain.indexOf('.') < 0) return false;
    size_t label = 0;
    for (size_t i = 0; i < domain.length(); ++i) {
        char c = domain[i];
        if (c == '.') {
            if (!label || domain[i - 1] == '-') return false;
            label = 0;
        } else {
            if ((c == '-' && !label) || ++label > 63) return false;
        }
    }
    return label && domain[domain.length() - 1] != '-';
}

template<typename Read, typename Ended>
String readPage(Read read, Ended ended, size_t limit) {
    std::unique_ptr<CtPage> page(new (std::nothrow) CtPage);
    if (!page) { output("Not enough memory for CT."); return {}; }
    size_t bytes = 0;
    for (; bytes < limit; ++bytes) {
        int c = read();
        if (c < 0 || !page->consume(c)) break;
        if ((bytes & 1023) == 1023) delay(1);
    }
    const bool complete = page->complete() && ended() && !page->omitted();
    if (!page->count()) {
        if (complete) return "No unexpired issuances returned.";
        output(page->malformed() ? "Invalid CT JSON." : "No usable CT records in response.");
        return {};
    }
    String result = complete ? "Latest entries on this CT page" : "Partial CT results";
    for (size_t i = 0; i < page->count(); ++i) {
        result += '\n';
        result += page->newest(i);
    }
    return result;
}

enum class PageStatus { Ok, Invalid, WriteFailed };

struct StagedCtPage {
    size_t count = 0;
    char cursor[384]{};
};

class CtObjectReader {
public:
    CtObjectReader(HttpBody& body, File& file) : body(body), file(file) {}

    int read() {
        if (failed) return -1;
        const int c = first ? '{' : body.read();
        first = false;
        if (c < 0) return c;
        buffer[used++] = c;
        if (used == sizeof(buffer) && !flush()) return -1;
        return c;
    }

    size_t readBytes(char* target, size_t count) {
        size_t usedBytes = 0;
        while (usedBytes < count) {
            const int c = read();
            if (c < 0) break;
            target[usedBytes++] = static_cast<char>(c);
        }
        return usedBytes;
    }

    bool flush() {
        if (!failed && used) {
            failed = file.write(buffer, used) != used;
            if (used == sizeof(buffer)) delay(1);
        }
        used = 0;
        return !failed;
    }

private:
    HttpBody& body;
    File& file;
    uint8_t buffer[512];
    size_t used = 0;
    bool first = true;
    bool failed = false;
};

int nextJsonToken(HttpBody& body) {
    int c;
    do { c = body.read(); } while (c == ' ' || c == '\t' || c == '\r' || c == '\n');
    return c;
}

// A page is staged separately so an interrupted download cannot corrupt the archive.
PageStatus stagePage(HttpBody& body, File& file, StagedCtPage& page) {
    if (!file.seek(0)) return PageStatus::WriteFailed;
    if (nextJsonToken(body) != '[') return PageStatus::Invalid;
    int token = nextJsonToken(body);
    if (token != ']') {
        StaticJsonDocument<64> filter;
        filter["id"] = true;
        StaticJsonDocument<512> fields;
        do {
            if (token != '{') return PageStatus::Invalid;
            if (page.count && file.print(",\n") != 2) return PageStatus::WriteFailed;
            CtObjectReader object(body, file);
            const auto error = deserializeJson(fields, object, DeserializationOption::Filter(filter));
            if (!object.flush()) return PageStatus::WriteFailed;
            const char* id = fields["id"];
            const size_t length = id ? strlen(id) : 0;
            if (error || length == 0 || length >= sizeof(page.cursor)) return PageStatus::Invalid;
            std::memcpy(page.cursor, id, length + 1);
            ++page.count;
            token = nextJsonToken(body);
            if (token != ',') break;
            token = nextJsonToken(body);
        } while (true);
    }
    return token == ']' && nextJsonToken(body) < 0 && body.complete() ? PageStatus::Ok : PageStatus::Invalid;
}

String afterParameter(const char* cursor) {
    String suffix = "&after=";
    static constexpr char hex[] = "0123456789ABCDEF";
    for (; *cursor; ++cursor) {
        const auto c = static_cast<unsigned char>(*cursor);
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') suffix += static_cast<char>(c);
        else {
            suffix += '%';
            suffix += hex[c >> 4];
            suffix += hex[c & 0x0F];
        }
    }
    return suffix;
}

bool appendPage(File& archive, File& page, bool needsComma) {
    size_t remaining = page.position();
    if (!page.seek(0) || (needsComma && archive.print(",\n") != 2)) return false;
    uint8_t buffer[512];
    while (remaining) {
        const size_t count = remaining < sizeof(buffer) ? remaining : sizeof(buffer);
        if (page.read(buffer, count) != count || archive.write(buffer, count) != count) return false;
        remaining -= count;
        delay(1);
    }
    return true;
}

}  // namespace

void publishCtResult(const String& label, const String& result) {
    if (result.isEmpty()) return;
    output(result);
    noteOsint(label, result);
    saveCtResult(label, result);
}

String parseCtFile(Stream& file) {
    bool eof = false;
    return readPage([&]() { int c = file.read(); eof = c < 0; return c; },
                    [&]() { return eof; }, 1024 * 1024);
}

CtExportResult downloadCtArchive(const String& domain, const char* key, File& archive, File& page) {
    CtExportResult result;
    const String base = ctEndpoint + domain + "&expand=dns_names";
    String cursor;
    while (true) {
        WiFiClientSecure secure;
        HTTPClient http;
        const String url = cursor.isEmpty() ? base : base + afterParameter(cursor.c_str());
        if (!requestPage(secure, http, url, key)) return result;
        HttpBody body(http, 20000);
        StagedCtPage staged;
        const PageStatus status = stagePage(body, page, staged);
        http.end();
        if (status != PageStatus::Ok) {
            result.writeFailed = status == PageStatus::WriteFailed;
            if (!result.writeFailed) output("Incomplete or invalid CT page.");
            return result;
        }
        if (staged.count == 0) {
            result.complete = true;
            return result;
        }
        if (cursor == staged.cursor) {
            output("Cert Spotter repeated a CT page.");
            return result;
        }
        if (!appendPage(archive, page, result.records != 0)) {
            result.writeFailed = true;
            return result;
        }
        archive.flush();
        result.records += staged.count;
        cursor = staged.cursor;
        output(String("CT records saved: ") + result.records);
        refreshConsole();
    }
}

void lookupCt(String domain, bool all) {
    domain.toLowerCase();
    if (domain.endsWith(".")) domain.remove(domain.length() - 1);
    if (!validDomain(domain)) { output(all ? "Usage: ct-all <domain>" : "Usage: ct <domain>"); return; }
    if (!requireWifi()) return;
    if (!httpsClockReady()) { output("CT clock sync failed."); return; }
    if (all) {
        saveCtArchive(domain);
        return;
    }

    WiFiClientSecure secure;
    HTTPClient http;
    if (!requestPage(secure, http, ctEndpoint + domain + "&expand=dns_names")) return;
    HttpBody body(http, 8000);
    const String result = readPage([&]() { return body.read(); }, [&]() { return body.complete(); }, 128 * 1024);
    http.end();
    publishCtResult("CT " + domain, result);
}
