#include "osint.h"
#include "http_body.h"
#include "osint_ca.h"
#include "tools.h"

#include <ArduinoJson.h>
#include <WiFiClientSecure.h>
#include <mbedtls/platform_util.h>

namespace osint {
namespace {

constexpr char dnsEndpoint[] = "https://cloudflare-dns.com/dns-query?name=";
constexpr char dnsAccept[] = "application/dns-json";
constexpr char virusTotalKeyPath[] = "/virustotal.key";
constexpr size_t maxBodyBytes = 512 * 1024;

class JsonBodyReader {
public:
    explicit JsonBodyReader(HttpBody& body) : body(body) {}

    int read() {
        if (consumed == maxBodyBytes) return -1;
        ++consumed;
        return body.read();
    }

    size_t readBytes(char* buffer, size_t count) {
        size_t used = 0;
        while (used < count) {
            const int c = read();
            if (c < 0) break;
            buffer[used++] = static_cast<char>(c);
        }
        return used;
    }

private:
    HttpBody& body;
    size_t consumed = 0;
};

bool allowedRdapRedirect(const String& location) {
    static constexpr const char* registries[] = {
        "https://rdap.arin.net/", "https://rdap.db.ripe.net/",
        "https://rdap.apnic.net/", "https://rdap.lacnic.net/", "https://rdap.afrinic.net/",
    };
    for (const char* registry : registries) {
        if (location.startsWith(registry)) return true;
    }
    return false;
}

bool getJson(String url, const char* source, const JsonDocument& filter, JsonDocument& result,
             const char* accept = "application/json", const char* key = nullptr, bool rdap = false) {
    if (!requireWifi()) return false;
    if (!httpsClockReady()) {
        output("Clock sync failed. HTTPS requires the correct time.");
        return false;
    }
    const String label(source);
    constexpr int maxRedirects = 3;
    for (int redirects = 0; redirects <= maxRedirects; ++redirects) {
        WiFiClientSecure client;
        client.setCACert(osintRoots);
        client.setHandshakeTimeout(7);
        HTTPClient http;
        http.setConnectTimeout(5000);
        http.setTimeout(8000);
        http.setReuse(false);
        http.setFollowRedirects(HTTPC_DISABLE_FOLLOW_REDIRECTS);
        if (!http.begin(client, url)) {
            output(label + " endpoint unavailable.");
            return false;
        }
        const char* headers[] = {"Transfer-Encoding", "Location"};
        http.collectHeaders(headers, 2);
        http.addHeader("Accept", accept);
        if (key) http.addHeader("x-apikey", key);
        const int status = http.GET();
        if (status == HTTP_CODE_OK) {
            if (http.getSize() > static_cast<int>(maxBodyBytes)) {
                output(label + " response too large.");
                return false;
            }
            HttpBody body(http, 12000);
            JsonBodyReader reader(body);
            const auto error = deserializeJson(result, reader, DeserializationOption::Filter(filter),
                                               DeserializationOption::NestingLimit(20));
            if (!error) return true;
            output(label + " response could not be read: " + error.c_str());
            return false;
        }
        if (rdap && (status == 301 || status == 302 || status == 303 || status == 307 || status == 308)) {
            url = http.header("Location");
            if (redirects < maxRedirects && allowedRdapRedirect(url)) continue;
            output("RDAP registry redirect could not be followed.");
        } else if (status == 404) output(label + " has no matching record.");
        else if (status == 429) output(label + " rate limit. Retry later.");
        else if (key && (status == 401 || status == 403)) output("VirusTotal rejected access. See help vt.");
        else if (status > 0) output(label + " HTTP " + status);
        else output(label + " HTTPS failed: " + HTTPClient::errorToString(status));
        return false;
    }
    return false;
}

void publish(const String& query, const String& result) {
    output(result);
    noteOsint(query, result);
}

struct VirusTotalKey {
    char text[132]{};

    ~VirusTotalKey() { mbedtls_platform_zeroize(text, sizeof(text)); }

    const char* load() {
        if (!readCardText(virusTotalKeyPath, text, sizeof(text))) return nullptr;
        char* start = text;
        while (isspace(static_cast<unsigned char>(*start))) ++start;
        char* end = start + strlen(start);
        while (end > start && isspace(static_cast<unsigned char>(end[-1]))) --end;
        *end = '\0';
        if (end == start || end - start > 128) return nullptr;
        for (const char* c = start; c < end; ++c) {
            if (*c < '!' || *c > '~') return nullptr;
        }
        return start;
    }
};

}  // namespace

void checkInternet() {
    StaticJsonDocument<64> filter;
    filter["Status"] = true;
    StaticJsonDocument<96> response;
    if (getJson(String(dnsEndpoint) + "example.com&type=A", "Cloudflare DNS", filter, response, dnsAccept)) {
        if ((response["Status"] | -1) == 0) output("Internet: HTTPS and public DNS OK.");
        else output("Internet: HTTPS OK, public DNS check failed.");
    }
}

void lookupDns(const String& kind, const String& domain) {
    StaticJsonDocument<192> filter;
    filter["Status"] = true;
    filter["Answer"][0]["data"] = true;
    DynamicJsonDocument response(8192);
    if (!getJson(dnsEndpoint + domain + "&type=" + kind, "Cloudflare DNS", filter, response, dnsAccept)) return;
    const int status = response["Status"] | -1;
    if (status < 0) { output("Unexpected Cloudflare DNS response."); return; }
    String result;
    if (status) result = String("DNS result code ") + status;
    else {
        int count = 0;
        for (JsonObjectConst answer : response["Answer"].as<JsonArrayConst>()) {
            const char* value = answer["data"];
            if (!value) continue;
            if (count++) result += '\n';
            result.concat(value, strnlen(value, 96));
            if (count == 7) break;
        }
        if (result.isEmpty()) result = "No records.";
    }
    publish(kind + " " + domain, result);
}

void lookupRdap(const String& address) {
    constexpr const char* fields[] = {"name", "handle", "startAddress", "endAddress", "country"};
    StaticJsonDocument<192> filter;
    for (const char* field : fields) filter[field] = true;
    DynamicJsonDocument response(1536);
    if (!getJson("https://rdap.arin.net/registry/ip/" + address, "RDAP", filter, response,
                 "application/rdap+json", nullptr, true)) return;
    String result;
    for (const char* field : fields) {
        const char* value = response[field];
        if (!value) continue;
        if (result.length()) result += '\n';
        result += field;
        result += ": ";
        result.concat(value, strnlen(value, 64));
    }
    if (result.isEmpty()) output("No RDAP network fields.");
    else publish("rdap " + address, result);
}

void lookupAsn(const String& address) {
    StaticJsonDocument<192> filter;
    filter["data"]["prefix"] = true;
    filter["data"]["asns"][0] = true;
    DynamicJsonDocument response(2048);
    if (!getJson("https://stat.ripe.net/data/network-info/data.json?resource=" + address,
                 "RIPEstat", filter, response)) return;
    const JsonObjectConst data = response["data"].as<JsonObjectConst>();
    if (data.isNull()) { output("Unexpected RIPEstat response."); return; }
    const char* prefix = data["prefix"] | "Unknown";
    String origins;
    int count = 0;
    for (JsonVariantConst asn : data["asns"].as<JsonArrayConst>()) {
        const uint32_t number = asn.as<uint32_t>();
        if (!number) continue;
        if (count++) origins += ", ";
        origins += String("AS") + number;
        if (count == 8) break;
    }
    publish("asn " + address, String("Prefix: ") + prefix + "\nOrigin: " +
                              (origins.isEmpty() ? "No observed ASN" : origins.c_str()));
}

void lookupVirusTotal(String hash) {
    VirusTotalKey storage;
    const char* key = storage.load();
    if (!key) { output(virusTotalKeyHelp); return; }

    constexpr const char* fields[] = {"malicious", "suspicious", "harmless", "undetected"};
    StaticJsonDocument<256> filter;
    auto attributes = filter["data"]["attributes"];
    attributes["sha256"] = true;
    for (const char* field : fields) attributes["last_analysis_stats"][field] = true;
    DynamicJsonDocument response(1024);
    hash.toLowerCase();
    if (!getJson("https://www.virustotal.com/api/v3/files/" + hash, "VirusTotal",
                 filter, response, "application/json", key)) return;

    const JsonObjectConst found = response["data"]["attributes"].as<JsonObjectConst>();
    const char* sha256 = found["sha256"];
    const JsonObjectConst stats = found["last_analysis_stats"].as<JsonObjectConst>();
    if (!sha256 || stats.isNull()) { output("Unexpected VirusTotal response."); return; }
    String result = "SHA256: ";
    result.concat(sha256, strnlen(sha256, 64));
    for (const char* field : fields) result += String("\n") + field + ": " + (stats[field] | 0U);
    publish("VirusTotal " + hash, result);
}

}  // namespace osint
