#include "sftp_upload.h"

#include <SD.h>
#include <algorithm>
#include <cstring>

namespace {

enum PacketType : uint8_t {
    Init = 1, Version = 2, Open = 3, Close = 4, Write = 6, Remove = 13, Rename = 18,
    StatusReply = 101, Handle = 102
};
constexpr uint32_t protocolVersion = 3;
constexpr uint32_t createExclusive = 0x02 | 0x08 | 0x20; // SSH_FXF_WRITE | CREAT | EXCL
constexpr uint32_t permissionsAttribute = 0x04;
constexpr uint32_t noSuchFile = 2;

uint32_t readNumber(const uint8_t* bytes) {
    return (uint32_t(bytes[0]) << 24) | (uint32_t(bytes[1]) << 16) | (uint32_t(bytes[2]) << 8) | bytes[3];
}

void writeNumber(uint8_t* bytes, uint32_t value) {
    bytes[0] = value >> 24;
    bytes[1] = value >> 16;
    bytes[2] = value >> 8;
    bytes[3] = value;
}

}  // namespace

SftpUpload::SftpUpload(ssh_channel channel, const String& source, const String& destination, size_t expectedSize)
    : channel(channel), destination(destination) {
    if (!card.ready) { fail("Could not mount microSD."); return; }
    local = SD.open(source);
    if (!local || local.isDirectory() || local.size() != expectedSize) {
        fail("Selected report changed or is unavailable.");
        return;
    }
    totalBytes = expectedSize;
    const int slash = destination.lastIndexOf('/');
    temporary = destination.substring(0, slash + 1) + ".pocketsec-" + String(esp_random(), HEX) + ".part";
    if (temporary.isEmpty() || destination.isEmpty() || destination.length() > 1024) {
        fail("Invalid SFTP destination path.");
        return;
    }
    beginPacket(Phase::Init, Init);
    putNumber(protocolVersion);
}

void SftpUpload::beginPacket(Phase next, uint8_t type) {
    phase = next;
    outgoing = 5;
    sent = received = 0;
    expected = 4;
    packet[4] = type;
    activity = millis();
    if (next != Phase::Init) putNumber(++requestId);
}

void SftpUpload::putNumber(uint32_t value) {
    writeNumber(packet + outgoing, value);
    outgoing += 4;
}

void SftpUpload::putString(const void* data, size_t size) {
    putNumber(size);
    std::memcpy(packet + outgoing, data, size);
    outgoing += size;
}

void SftpUpload::putPath(const String& path) {
    putString(path.c_str(), path.length());
}

void SftpUpload::openRemote() {
    beginPacket(Phase::Open, Open);
    putPath(temporary);
    putNumber(createExclusive);
    putNumber(permissionsAttribute);
    putNumber(0600);
    temporaryMayExist = true;
}

void SftpUpload::writeNextBlock() {
    if (offset == totalBytes || cancelled || failure) {
        closeRemote();
        return;
    }
    blockLength = std::min<size_t>(2048, totalBytes - offset);
    beginPacket(Phase::Write, Write);
    putString(handle, handleLength);
    putNumber(0); // High 32 bits of the offset for a FAT32 file.
    putNumber(static_cast<uint32_t>(offset));
    putNumber(blockLength);
    if (local.read(packet + outgoing, blockLength) != blockLength) {
        failure = "Could not read the entire report.";
        closeRemote();
        return;
    }
    outgoing += blockLength;
}

void SftpUpload::closeRemote() {
    beginPacket(Phase::Close, Close);
    putString(handle, handleLength);
}

void SftpUpload::removeTemporary() {
    beginPacket(Phase::Remove, Remove);
    putPath(temporary);
}

SftpUpload::Status SftpUpload::fail(const char* reason) {
    failure = reason;
    return status = Status::Failed;
}

void SftpUpload::handleReply() {
    const auto type = packet[4];
    if (phase == Phase::Init) {
        if (type != Version || expected < 9 || readNumber(packet + 5) != protocolVersion) fail("Server does not support SFTP v3.");
        else if (cancelled) fail("Report upload cancelled.");
        else openRemote();
        return;
    }

    if (expected < 13 || readNumber(packet + 5) != requestId) {
        fail("Invalid SFTP reply.");
        return;
    }
    const uint32_t value = readNumber(packet + 9);
    if (phase == Phase::Open && type == Handle) {
        if (!value || value > sizeof(handle) || expected != 13 + value) { fail("Invalid SFTP file handle."); return; }
        handleLength = value;
        std::memcpy(handle, packet + 13, value);
        writeNextBlock();
        return;
    }
    if (type != StatusReply || (phase == Phase::Open && !value)) { fail("Unexpected SFTP reply."); return; }

    switch (phase) {
    case Phase::Open:
        // An exclusive open can fail because a different file already exists at the random path.
        temporaryMayExist = false;
        fail("Cannot create the remote temporary file.");
        break;
    case Phase::Write:
        if (value) failure = "Server rejected a report block.";
        else offset += blockLength;
        writeNextBlock();
        break;
    case Phase::Close:
        if (value) failure = "Server could not close the report.";
        if (failure || cancelled) removeTemporary();
        else {
            beginPacket(Phase::Rename, Rename);
            putPath(temporary);
            putPath(destination);
        }
        break;
    case Phase::Rename:
        if (!value) {
            temporaryMayExist = false;
            status = Status::Complete;
        } else {
            failure = "Cannot publish report. Check name and permissions.";
            removeTemporary();
        }
        break;
    case Phase::Remove:
        if (!value || value == noSuchFile) temporaryMayExist = false;
        fail(failure ? failure : "Report upload cancelled.");
        break;
    default:
        break;
    }
}

SftpUpload::Status SftpUpload::poll() {
    if (status != Status::Running) return status;
    if (millis() - activity >= 15000) return fail("SFTP transfer timed out.");
    if (sent < outgoing) {
        if (!sent) writeNumber(packet, outgoing - 4);
        const int count = ssh_channel_write(channel, packet + sent, outgoing - sent);
        if (count < 0 && count != SSH_AGAIN) return fail("Could not send SFTP request.");
        if (count > 0) { sent += count; activity = millis(); }
        return status;
    }

    const int count = ssh_channel_read_nonblocking(channel, packet + received, expected - received, 0);
    if (count < 0 && count != SSH_AGAIN) return fail("Could not read SFTP reply.");
    if (count <= 0) {
        if (ssh_channel_is_eof(channel) || ssh_channel_is_closed(channel)) return fail("SFTP channel closed.");
        return status;
    }
    received += count;
    activity = millis();
    if (received == expected) {
        if (expected == 4) {
            const uint32_t size = readNumber(packet);
            if (!size || size > sizeof(packet) - 4) return fail("Invalid SFTP packet length.");
            expected += size;
        } else handleReply();
    }
    return status;
}
