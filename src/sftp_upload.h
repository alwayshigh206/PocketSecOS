#pragma once

#include "sd_card.h"

#include <Arduino.h>
#include <FS.h>
#include <libssh/libssh.h>

class SftpUpload {
public:
    enum class Status { Running, Complete, Failed };

    SftpUpload(ssh_channel channel, const String& source, const String& destination, size_t expectedSize);
    Status poll();
    void cancel() { cancelled = true; }

    const char* error() const { return failure; }
    const char* leftover() const { return temporaryMayExist ? temporary.c_str() : nullptr; }
    size_t transferred() const { return offset; }
    size_t total() const { return totalBytes; }

private:
    enum class Phase { Init, Open, Write, Close, Rename, Remove };

    MountedCard card;
    fs::File local;
    ssh_channel channel;
    String destination;
    String temporary;
    Status status = Status::Running;
    Phase phase = Phase::Init;
    const char* failure = nullptr;
    bool cancelled = false;
    bool temporaryMayExist = false;

    uint8_t packet[4096];
    uint8_t handle[256];
    size_t handleLength = 0;
    size_t outgoing = 0;
    size_t sent = 0;
    size_t received = 0;
    size_t expected = 4;
    uint32_t requestId = 0;
    uint32_t activity = 0;
    size_t totalBytes = 0;
    size_t offset = 0;
    size_t blockLength = 0;

    void beginPacket(Phase next, uint8_t type);
    void putNumber(uint32_t value);
    void putString(const void* data, size_t size);
    void putPath(const String& path);
    void openRemote();
    void writeNextBlock();
    void closeRemote();
    void removeTemporary();
    void handleReply();
    Status fail(const char* reason);
};
