#include "tools.h"
#include "http_body.h"

#include <HTTPClient.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include "lan_inventory.h"

#include <cctype>
#include <memory>
#include <new>

namespace {

void checkService(const String& args) {
    const int split = args.indexOf(' ');
    String host = args.substring(0, split);
    String portText = split < 0 ? String() : args.substring(split + 1);
    portText.trim();
    if (split <= 0 || !validHost(host) || portText.isEmpty() || portText.length() > 5) {
        output("Usage: tcp <host> <port>");
        return;
    }
    for (size_t i = 0; i < portText.length(); ++i) {
        if (!isdigit(static_cast<unsigned char>(portText[i]))) {
            output("TCP port must be 1-65535.");
            return;
        }
    }
    const long port = portText.toInt();
    if (port < 1 || port > 65535) { output("TCP port must be 1-65535."); return; }
    if (!requireWifi()) return;
    WiFiClient client;
    const auto start = millis();
    if (client.connect(host.c_str(), port, 2500)) {
        output(String("TCP reachable in ") + (millis() - start) + " ms");
        client.stop();
    } else output("TCP connection failed or timed out.");
}

void showBody(HTTPClient& http) {
    HttpBody body(http);
    char text[513]{};
    size_t used = 0;
    while (used < sizeof(text) - 1) {
        const int c = body.read();
        if (c < 0) break;
        text[used++] = c ? static_cast<char>(c) : '.';
    }
    if (used) output(text);
    if (!body.complete()) output(used == sizeof(text) - 1 ? "[body preview]" : "[incomplete body]");
}

void request(String url, bool headersOnly) {
    const bool tls = url.startsWith("https://");
    if ((!tls && !url.startsWith("http://")) || url.length() > 512) {
        output("Usage: http <http(s)://URL>");
        return;
    }
    const int prefix = tls ? 8 : 7;
    const int slash = url.indexOf('/', prefix);
    String authority = url.substring(prefix, slash < 0 ? url.length() : slash);
    if (authority.isEmpty() || authority.indexOf('@') >= 0 || url.indexOf('#') >= 0) {
        output("Use a URL without credentials or fragment.");
        return;
    }
    for (size_t i = 0; i < url.length(); ++i) {
        const auto c = static_cast<unsigned char>(url[i]);
        if (c <= 32 || c >= 127) { output("Percent-encode the URL first."); return; }
    }
    if (!requireWifi()) return;
    std::unique_ptr<char[]> ca;
    WiFiClient plain;
    WiFiClientSecure secure;
    if (tls) {
        constexpr size_t capacity = 8192;
        ca.reset(new (std::nothrow) char[capacity]);
        if (!ca || !readCardText("/http-ca.pem", ca.get(), capacity)) {
            output("HTTPS needs CA PEM /http-ca.pem.");
            return;
        }
        if (!httpsClockReady()) { output("HTTPS clock sync failed."); return; }
        secure.setCACert(ca.get());
        secure.setHandshakeTimeout(5);
    }
    HTTPClient http;
    http.setConnectTimeout(2500);
    http.setTimeout(4000);
    http.setReuse(false);
    if (!http.begin(tls ? static_cast<WiFiClient&>(secure) : plain, url)) {
        output("Invalid HTTP URL.");
        return;
    }
    const char* keys[] = {"Content-Type", "Transfer-Encoding", "Location"};
    http.collectHeaders(keys, 3);
    const int status = headersOnly ? http.sendRequest("HEAD") : http.GET();
    if (status < 0) output("HTTP failed: " + HTTPClient::errorToString(status));
    else {
        output(String("HTTP ") + status);
        for (const char* key : keys) {
            if (http.hasHeader(key)) output(String(key) + ": " + http.header(key).substring(0, 144));
        }
        if (!headersOnly && status != 204 && status != 304 && http.getSize() != 0) {
            showBody(http);
        }
    }
    http.end();
}
}

bool validHost(const String& host) {
    if (host.isEmpty() || host.length() > 253) return false;
    for (size_t i = 0; i < host.length(); ++i) {
        const unsigned char c = host[i];
        if (!isalnum(c) && c != '.' && c != '-') return false;
    }
    return true;
}

bool diagnosticCommand(const String& name, const String& arg) {
    if (name == "tcp") checkService(arg);
    else if (name == "lan" || name == "lan-save") runLanInventory(arg, name == "lan-save");
    else if (name == "http" || name == "head") request(arg, name == "head");
    else return false;
    return true;
}
