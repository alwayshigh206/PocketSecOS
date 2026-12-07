#include "tools.h"
#include "ct_ca.h"
#include "ct_page.h"
#include "http_body.h"
#include <WiFiClientSecure.h>

#include <memory>
#include <new>

namespace {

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

void lookupCt(String domain) {
    domain.toLowerCase();
    if (domain.endsWith(".")) domain.remove(domain.length() - 1);
    if (!validDomain(domain)) { output("Usage: ct <domain>"); return; }
    if (!requireWifi()) return;
    if (!httpsClockReady()) { output("CT clock sync failed."); return; }

    WiFiClientSecure secure;
    secure.setCACert(certSpotterRoot);
    secure.setHandshakeTimeout(5);
    HTTPClient http;
    http.setConnectTimeout(3500);
    http.setTimeout(5000);
    http.setReuse(false);
    String url = "https://api.certspotter.com/v1/issuances?domain=" + domain + "&expand=dns_names";
    if (!http.begin(secure, url)) { output("Could not start CT request."); return; }
    const char* headers[] = {"Transfer-Encoding"};
    http.collectHeaders(headers, 1);
    http.addHeader("Accept", "application/json");
    http.addHeader("Accept-Encoding", "identity");
    const int status = http.GET();
    String result;
    if (status == HTTP_CODE_OK) {
        HttpBody body(http, 8000);
        result = readPage([&]() { return body.read(); }, [&]() { return body.complete(); }, 128 * 1024);
    } else if (status == 429) output("CT rate limit. Retry later.");
    else if (status > 0) output(String("Cert Spotter HTTP ") + status);
    else output("CT HTTPS failed: " + HTTPClient::errorToString(status));
    http.end();
    publishCtResult("CT " + domain, result);
}
