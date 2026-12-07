#include "ssh_client.h"
#include "sftp_upload.h"
#include "tools.h"

#include <Preferences.h>
#include <WiFi.h>
#include <libssh/libssh.h>
#include <libssh_esp32.h>
#include <mbedtls/sha256.h>
#include <mbedtls/platform_util.h>

#include <array>
#include <cctype>
#include <memory>
#include <new>

namespace remote {
namespace {

enum class Step { Idle, Connect, Verify, Password, Authenticate, Open, Pty, ShellRequest, Interactive, Sftp, Transfer };
enum class Escape { None, Start, Csi, String, StringEnd };

struct Target {
    String host;
    String user;
    int port = 22;
};

constexpr size_t historyRows = 48;
std::array<std::array<char, columns + 1>, historyRows> history{};
size_t top = 0;
size_t current = 0;
size_t column = 0;
size_t offset = 0;
Escape escape = Escape::None;
bool redraw = false;

ssh_session session = nullptr;
ssh_channel channel = nullptr;
ssh_key privateKey = nullptr;
bool usePrivateKey = false;
Step step = Step::Idle;
uint32_t started = 0;
char keySlot[15]{};
String fingerprint;
char password[128]{};
std::array<uint8_t, 128> pending{};
size_t pendingLength = 0;
String uploadSource;
String uploadDestination;
size_t uploadSize = 0;
uint32_t uploadProgressAt = 0;
std::unique_ptr<SftpUpload> upload;


bool parseTarget(String args, bool withUser, Target& target) {
    args.trim();
    const int space = args.indexOf(' ');
    String endpoint = space < 0 ? args : args.substring(0, space);
    if (space >= 0) {
        String port = args.substring(space + 1);
        port.trim();
        if (port.isEmpty() || port.length() > 5) return false;
        for (size_t i = 0; i < port.length(); ++i) {
            if (!isdigit(static_cast<unsigned char>(port[i]))) return false;
        }
        target.port = port.toInt();
        if (target.port < 1 || target.port > 65535) return false;
    }

    int at = endpoint.indexOf('@');
    if (withUser) {
        if (at <= 0 || at > 48) return false;
        target.user = endpoint.substring(0, at);
        for (size_t i = 0; i < target.user.length(); ++i) {
            const unsigned char c = target.user[i];
            if (!isalnum(c) && c != '.' && c != '_' && c != '-') return false;
        }
    }
    target.host = endpoint.substring(withUser ? at + 1 : 0);
    target.host.toLowerCase();
    if (target.host.endsWith(".")) target.host.remove(target.host.length() - 1);
    if (target.host.isEmpty()) return false;
    for (size_t i = 0; i < target.host.length(); ++i) {
        const unsigned char c = target.host[i];
        if (!isalnum(c) && c != '.' && c != '-') return false;
    }
    return true;
}

bool slotFor(const Target& target, char (&slot)[15]) {
    const String endpoint = target.host + ":" + target.port;
    unsigned char hash[32];
    if (mbedtls_sha256_ret(reinterpret_cast<const unsigned char*>(endpoint.c_str()),
                           endpoint.length(), hash, 0) != 0) return false;
    for (size_t i = 0; i < 7; ++i) snprintf(slot + 2 * i, 3, "%02x", hash[i]);
    return true;
}

void advance(Step next) {
    step = next;
    started = millis();
    redraw = true;
}

void finish(const char* message, bool detail = false) {
    if (detail && session) output(ssh_get_error(session));
    if (upload && upload->leftover()) output(String("Remote temporary file: ") + upload->leftover());
    upload.reset();
    uploadSource = "";
    uploadDestination = "";
    uploadSize = 0;
    if (channel) {
        ssh_channel_free(channel);
        channel = nullptr;
    }
    if (session) {
        ssh_disconnect(session);
        ssh_free(session);
        session = nullptr;
    }
    ssh_key_free(privateKey);
    privateKey = nullptr;
    mbedtls_platform_zeroize(password, sizeof(password));
    mbedtls_platform_zeroize(pending.data(), pending.size());
    fingerprint = "";
    pendingLength = 0;
    advance(Step::Idle);
    output(message);
}

void promptAuthentication() {
    output(usePrivateKey ? "Key passphrase (or empty) + Enter." : "SSH password + Enter.");
    advance(Step::Password);
}

void newline() {
    current = (current + 1) % history.size();
    if (current == top) top = (top + 1) % history.size();
    history[current].fill(0);
    column = 0;
}

void put(char c) {
    if (column == columns) newline();
    history[current][column++] = c;
}

void receive(uint8_t byte) {
    switch (escape) {
    case Escape::Start:
        if (byte == '[') escape = Escape::Csi;
        else if (byte == ']' || byte == 'P' || byte == '^' || byte == '_') escape = Escape::String;
        else escape = Escape::None;
        return;
    case Escape::Csi:
        if (byte >= 0x40 && byte <= 0x7e) escape = Escape::None;
        return;
    case Escape::String:
        if (byte == '\a') escape = Escape::None;
        else if (byte == '\033') escape = Escape::StringEnd;
        return;
    case Escape::StringEnd:
        escape = byte == '\\' ? Escape::None : Escape::String;
        return;
    case Escape::None:
        break;
    }

    if (byte == '\033') escape = Escape::Start;
    else if (byte == '\r') column = 0;
    else if (byte == '\n') newline();
    else if (byte == '\b' && column) --column;
    else if (byte == '\t') {
        size_t spaces = 8 - column % 8;
        while (spaces--) put(' ');
    } else if (byte >= ' ' && byte <= '~') put(static_cast<char>(byte));
    else if (byte >= 0xc0) put('?');
}

void checkHost() {
    ssh_key key = nullptr;
    unsigned char* hash = nullptr;
    size_t size = 0;
    if (ssh_get_server_publickey(session, &key) == SSH_OK &&
        ssh_get_publickey_hash(key, SSH_PUBLICKEY_HASH_SHA256, &hash, &size) == SSH_OK) {
        char* text = ssh_get_fingerprint_hash(SSH_PUBLICKEY_HASH_SHA256, hash, size);
        if (text) {
            fingerprint = text;
            ssh_string_free_char(text);
        }
    }
    ssh_key_free(key);
    ssh_clean_pubkey_hash(&hash);
    if (fingerprint.isEmpty()) { finish("Could not read SSH host key."); return; }

    Preferences pins;
    if (!pins.begin("ssh-pins")) { finish("SSH host key storage unavailable."); return; }
    String known = pins.getString(keySlot, "");
    if (known == fingerprint) {
        promptAuthentication();
    } else if (pins.isKey(keySlot)) {
        output("Received " + fingerprint);
        finish("SSH host key changed. Rejected.");
    } else {
        output("New SSH host key. Compare SHA256.");
        output(fingerprint);
        output("Type yes to trust. Fn+\x60 cancels.");
        advance(Step::Verify);
    }
}

void pollShell() {
    if (pendingLength) {
        const int sent = ssh_channel_write(channel, pending.data(), pendingLength);
        if (sent == SSH_ERROR) { finish("SSH send failed.", true); return; }
        if (sent > 0) {
            pendingLength -= sent;
            memmove(pending.data(), pending.data() + sent, pendingLength);
            mbedtls_platform_zeroize(pending.data() + pendingLength, sent);
        }
    }

    uint8_t bytes[256];
    bool received = false;
    for (int stream = 0; stream < 2; ++stream) {
        int count = ssh_channel_read_nonblocking(channel, bytes, sizeof(bytes), stream);
        if (count == SSH_ERROR) { finish("SSH read failed.", true); return; }
        for (int index = 0; index < count; ++index) receive(bytes[index]);
        received |= count > 0;
    }
    if (received) redraw = true;
    // Leave the last screen visible until the user returns with Fn+backtick.
    if (!received && (ssh_channel_is_eof(channel) || ssh_channel_is_closed(channel))) {
        const char ended[] = "\r\n[SSH ended. Fn+\x60 to return]";
        for (const char c : ended) receive(c);
        ssh_channel_free(channel);
        channel = nullptr;
        ssh_disconnect(session);
        ssh_free(session);
        session = nullptr;
        pendingLength = 0;
        mbedtls_platform_zeroize(pending.data(), pending.size());
        offset = 0;
        redraw = true;
    }
}

bool openSession(const Target& target, bool useKey) {
    if (step != Step::Idle) { output("SSH session already active."); return false; }
    if (WiFi.status() != WL_CONNECTED) { output("Join a Wi-Fi network first."); return false; }
    if (!slotFor(target, keySlot)) { output("Could not identify SSH endpoint."); return false; }
    static bool initialized = false;
    if (!initialized) {
        libssh_begin();
        initialized = true;
    }
    session = ssh_new();
    if (!session) { output("Could not allocate SSH session."); return false; }
    bool processConfig = false;
    long timeout = 8;
    if (ssh_options_set(session, SSH_OPTIONS_PROCESS_CONFIG, &processConfig) != SSH_OK ||
        ssh_options_set(session, SSH_OPTIONS_HOST, target.host.c_str()) != SSH_OK ||
        ssh_options_set(session, SSH_OPTIONS_USER, target.user.c_str()) != SSH_OK ||
        ssh_options_set(session, SSH_OPTIONS_PORT, &target.port) != SSH_OK ||
        ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &timeout) != SSH_OK) {
        finish("Could not configure SSH.", true);
        return false;
    }
    ssh_set_blocking(session, 0);
    usePrivateKey = useKey;
    output("Opening SSH to " + target.host + ":" + target.port);
    advance(Step::Connect);
    return true;
}

}  // namespace

Mode mode() {
    switch (step) {
    case Step::Idle: return Mode::Local;
    case Step::Verify: return Mode::VerifyHost;
    case Step::Password: return Mode::Password;
    case Step::Interactive: return Mode::Shell;
    default: return Mode::Busy;
    }
}

bool validTarget(const String& args) {
    Target target;
    return parseTarget(args, true, target);
}

void start(const String& args, bool useKey) {
    Target target;
    if (!parseTarget(args, true, target)) {
        output(useKey ? "Usage: ssh-key user@host [port]" : "Usage: ssh user@host [port]");
        return;
    }
    openSession(target, useKey);
}

void startUpload(const String& args, bool useKey, const String& source, const String& destination, size_t size) {
    Target target;
    if (!parseTarget(args, true, target) || !openSession(target, useKey)) return;
    uploadSource = source;
    uploadDestination = destination;
    uploadSize = size;
}

void forget(const String& args) {
    Target target;
    char slot[15]{};
    if (!parseTarget(args, false, target) || !slotFor(target, slot)) {
        output("Usage: ssh-forget host [port]");
        return;
    }
    Preferences pins;
    if (!pins.begin("ssh-pins")) { output("SSH host key storage unavailable."); return; }
    if (!pins.isKey(slot)) output("No saved SSH key for this endpoint.");
    else if (pins.remove(slot)) output("Removed saved SSH host key.");
    else output("Could not remove SSH host key.");
}

void submit(const char* input) {
    if (step == Step::Verify) {
        if (strcmp(input, "yes") != 0) { cancel(); return; }
        Preferences pins;
        if (!pins.begin("ssh-pins") || pins.putString(keySlot, fingerprint) != fingerprint.length()) {
            finish("Could not save SSH host key.");
            return;
        }
        promptAuthentication();
    } else if (step == Step::Password) {
        if (usePrivateKey) {
            constexpr size_t capacity = 8192;
            std::unique_ptr<char[]> key(new (std::nothrow) char[capacity]);
            if (!key) { finish("Could not allocate SSH key buffer."); return; }
            bool loaded = readSshPrivateKey(key.get(), capacity);
            bool imported = loaded && ssh_pki_import_privkey_base64(key.get(), input, nullptr,
                                                                    nullptr, &privateKey) == SSH_OK;
            mbedtls_platform_zeroize(key.get(), capacity);
            if (!imported) {
                finish(loaded ? "Invalid key or passphrase." : "Cannot read /ssh.key from microSD.");
                return;
            }
        } else {
            snprintf(password, sizeof(password), "%s", input);
        }
        advance(Step::Authenticate);
    }
}

void cancel() {
    if (upload) upload->cancel();
    else if (step != Step::Idle) finish("SSH session closed.");
}

void tick() {
    if (step == Step::Idle || !session) return;
    if (WiFi.status() != WL_CONNECTED) { finish("SSH connection lost."); return; }
    if (step != Step::Interactive && step != Step::Transfer && millis() - started > 15000) {
        if (step != Step::Verify && step != Step::Password) { finish("SSH timed out."); return; }
        if (millis() - started > 120000) { finish("SSH prompt timed out."); return; }
    }

    int result;
    switch (step) {
    case Step::Connect:
        result = ssh_connect(session);
        if (result == SSH_OK) checkHost();
        else if (result != SSH_AGAIN) finish("SSH connection failed.", true);
        break;
    case Step::Authenticate:
        result = usePrivateKey ? ssh_userauth_publickey(session, nullptr, privateKey) :
                                ssh_userauth_password(session, nullptr, password);
        if (result == SSH_AUTH_AGAIN) break;
        mbedtls_platform_zeroize(password, sizeof(password));
        ssh_key_free(privateKey);
        privateKey = nullptr;
        if (result != SSH_AUTH_SUCCESS) { finish("SSH authentication failed."); break; }
        channel = ssh_channel_new(session);
        if (!channel) { finish("Could not allocate SSH channel."); break; }
        advance(Step::Open);
        break;
    case Step::Open:
        result = ssh_channel_open_session(channel);
        if (result == SSH_OK) advance(uploadSource.isEmpty() ? Step::Pty : Step::Sftp);
        else if (result != SSH_AGAIN) finish("SSH channel failed.", true);
        break;
    case Step::Pty:
        result = ssh_channel_request_pty_size(channel, "dumb", columns, rows);
        if (result == SSH_OK) advance(Step::ShellRequest);
        else if (result != SSH_AGAIN) finish("Server rejected SSH terminal.", true);
        break;
    case Step::ShellRequest:
        result = ssh_channel_request_shell(channel);
        if (result == SSH_OK) {
            history = {};
            top = current = column = offset = 0;
            escape = Escape::None;
            advance(Step::Interactive);
        } else if (result != SSH_AGAIN) finish("Server rejected SSH shell.", true);
        break;
    case Step::Interactive:
        pollShell();
        break;
    case Step::Sftp:
        result = ssh_channel_request_sftp(channel);
        if (result == SSH_OK) {
            upload.reset(new (std::nothrow) SftpUpload(channel, uploadSource, uploadDestination, uploadSize));
            if (!upload) { finish("Could not allocate report upload."); break; }
            output("Uploading " + uploadSource);
            uploadProgressAt = millis();
            advance(Step::Transfer);
        } else if (result != SSH_AGAIN) finish("Server rejected SFTP.", true);
        break;
    case Step::Transfer: {
        const auto status = upload->poll();
        if (status == SftpUpload::Status::Failed) finish(upload->error());
        else if (status == SftpUpload::Status::Complete) {
            output("Uploaded " + uploadDestination);
            output(String("Bytes sent: ") + upload->transferred());
            finish("Report upload complete.");
        } else if (millis() - uploadProgressAt >= 1000) {
            output(String("Sent ") + upload->transferred() + "/" + upload->total() + " bytes");
            uploadProgressAt = millis();
        }
        break;
    }
    default:
        break;
    }
}

void send(uint8_t byte) {
    if (!channel || step != Step::Interactive || pendingLength == pending.size()) return;
    pending[pendingLength++] = byte;
    if (offset) {
        offset = 0;
        redraw = true;
    }
}

void scroll(int direction) {
    size_t count = (current + history.size() - top) % history.size() + 1;
    if (direction > 0 && offset + rows < count) ++offset;
    else if (direction < 0 && offset) --offset;
    redraw = true;
}

const char* row(size_t index) {
    size_t count = (current + history.size() - top) % history.size() + 1;
    if (index >= count) return "";
    const size_t start = count > rows ? count - rows - offset : 0;
    return history[(top + start + index) % history.size()].data();
}

bool takeRedraw() {
    bool result = redraw;
    redraw = false;
    return result;
}

}  // namespace remote
