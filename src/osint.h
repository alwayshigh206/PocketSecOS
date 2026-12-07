#pragma once

#include <Arduino.h>

namespace osint {

constexpr char virusTotalKeyHelp[] = "microSD root: /virustotal.key\nPlain text, one API key on one line.";

void checkInternet();
void lookupDns(const String& kind, const String& domain);
void lookupRdap(const String& address);
void lookupAsn(const String& address);
void lookupVirusTotal(String hash);

}  // namespace osint
