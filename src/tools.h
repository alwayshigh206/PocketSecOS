#pragma once
#include <Arduino.h>

void output(const String& text);
void refreshConsole();
void networkBegin();
void networkTick();
bool networkCommand(const String& name, const String& arg);
bool passwordPending();
void finishJoin(const char* password);
void cancelJoin();
bool setServer(const String& address);
String serverAddress();
bool storageCommand(const String& name, const String& arg);
void loadConfig(bool quiet);
bool readSshPrivateKey(char* buffer, size_t capacity);
void readSensor(const String& name);
String transcript();
void startBluetooth();
void bluetoothTick();

bool requireWifi();
bool validHost(const String& host);
bool diagnosticCommand(const String& name, const String& arg);
bool startWifiWatch();
void stopWifiWatch();
void showWifiWatch();
void tickWifiWatch();
void observeWatchedAp(const uint8_t* bssid, int channel, int security);
void watchAlert(const String& text);
void noteOsint(const String& query, const String& result);
void clearOsint();
bool readCardText(const char* path, char* buffer, size_t capacity);
void runScript(const String& path);
void executeLocalCommand(const String& command);

void lookupCt(String domain, bool all);
String parseCtFile(Stream& file);
void publishCtResult(const String& label, const String& result);
void saveCtResult(const String& label, const String& result);
