// SPDX-License-Identifier: GPL-3.0-or-later
#include "services/wifi_radio.h"
#include "runtime/child.h"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <glob.h>
#include <map>
#include <poll.h>
#include <sstream>
#include <stdexcept>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#ifdef __ANDROID__
#include <sys/system_properties.h>
#endif

namespace droidvm {
namespace {
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
constexpr size_t max_message = 128u << 10; // MAX_MESSAGE_SIZE in radio.rs
constexpr size_t max_networks = 200;
void need(bool ok, const char* why) { if (!ok) throw std::runtime_error(why); }
Json::Value event(const char* op) { Json::Value value; value["op"] = op; return value; }
Json::Value failed(const char* reason) { auto value = event("failed"); value["reason"] = reason; return value; }
std::string encode(const Json::Value& value) {
    Json::StreamWriterBuilder builder; builder["indentation"] = "";
    return Json::writeString(builder, value);
}
std::optional<Json::Value> decode(const std::string& text) {
    Json::CharReaderBuilder builder;
    const std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
    Json::Value value;
    try { if (!reader->parse(text.data(), text.data() + text.size(), &value, nullptr) || !value.isObject()) return {}; }
    catch (const Json::Exception&) { return {}; }
    return value;
}
int digit(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
bool is_hex(const Json::Value& value, size_t low, size_t high) { // sizes in bytes
    if (!value.isString()) return false;
    const auto text = value.asString();
    return text.size() % 2 == 0 && text.size() >= 2 * low && text.size() <= 2 * high &&
        std::all_of(text.begin(), text.end(), [](char c) { return digit(c) >= 0; });
}
std::string hex(const std::string& bytes) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (const unsigned char c : bytes) { out.push_back(digits[c >> 4]); out.push_back(digits[c & 15]); }
    return out;
}
std::string unhex(const std::string& text) {
    std::string out;
    for (size_t i = 0; i + 1 < text.size(); i += 2) out.push_back(static_cast<char>(digit(text[i]) * 16 + digit(text[i + 1])));
    return out;
}
std::map<std::string, std::string> fields(const std::string& text) {
    std::map<std::string, std::string> out;
    std::istringstream in(text);
    for (std::string line; std::getline(in, line);)
        if (const auto at = line.find('='); at != std::string::npos) out.emplace(line.substr(0, at), line.substr(at + 1));
    return out;
}
std::string without_colons(std::string mac) { std::erase(mac, ':'); return mac; }
int number(const std::string& text) { try { return std::stoi(text); } catch (const std::exception&) { return 0; } }
sockaddr_un address(const std::string& path) {
    sockaddr_un out{};
    out.sun_family = AF_UNIX;
    need(path.size() < sizeof(out.sun_path), "Wi-Fi socket path is too long");
    std::copy(path.begin(), path.end(), out.sun_path);
    return out;
}

// Android is running: its Wi-Fi service joins networks, through a helper of the app.
class Framework final : public WifiBackend {
public:
    explicit Framework(const std::string& apk) {
        Fd null(open("/dev/null", O_RDWR | O_CLOEXEC));
        need(null.get() >= 0, "cannot open /dev/null");
        ChildOptions options;
        // app_process takes the class path from its environment.
        options.argv = {"/system/bin/env", "CLASSPATH=" + apk, "/system/bin/app_process", "/system/bin",
                        "--nice-name=droidvm-wifi", "cn.classfun.droidvm.daemon.wifi.WifiRadioHelper"};
        options.stdio = {-1, -1, null.get()};
        child_ = std::make_unique<Child>(options);
        for (const int fd : {child_->stdin_fd(), child_->stdout_fd()}) fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    }
    ~Framework() override {
        // The helper gives the radio back when its input ends.
        child_->close_stdin();
        for (int i = 0; i < 30 && !child_->poll_exit(); ++i) std::this_thread::sleep_for(100ms);
        child_->stop();
    }
    int fd() const override { return child_->stdout_fd(); }
    void request(const Json::Value& message) override {
        const auto line = encode(message) + "\n"; // far below PIPE_BUF: whole or not at all
        need(write(child_->stdin_fd(), line.data(), line.size()) == static_cast<ssize_t>(line.size()), "the Wi-Fi helper does not respond");
    }
    std::vector<Json::Value> handle() override {
        std::vector<Json::Value> out;
        char buffer[16384];
        for (;;) {
            const auto n = read(child_->stdout_fd(), buffer, sizeof(buffer));
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            need(n > 0, "the Wi-Fi helper exited");
            pending_.append(buffer, static_cast<size_t>(n));
            for (size_t end; (end = pending_.find('\n')) != std::string::npos; pending_.erase(0, end + 1))
                if (auto value = decode(pending_.substr(0, end))) out.push_back(std::move(*value));
            need(pending_.size() <= max_message, "the Wi-Fi helper sent an oversized message");
        }
        return out;
    }
private:
    std::unique_ptr<Child> child_;
    std::string pending_;
};

// Android is stopped: the display sentinel's wpa_supplicant (android_wifi.cpp) holds the radio.
class Supplicant final : public WifiBackend {
public:
    explicit Supplicant(const std::string& control) : session_(control.substr(0, control.rfind("/control/"))),
            path_(session_ + "/control/guest"), marker_(session_ + "/guest-network"),
            socket_(socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)) {
        need(socket_.get() >= 0, "cannot create the Wi-Fi control socket");
        unlink(path_.c_str());
        const auto local = address(path_), peer = address(control);
        need(bind(socket_.get(), reinterpret_cast<const sockaddr*>(&local), sizeof(local)) == 0, "cannot bind the Wi-Fi control socket");
        // The supplicant runs as AID_WIFI and answers to this path.
        (void)chown(path_.c_str(), 1010, 1010);
        (void)chmod(path_.c_str(), 0770);
        if (connect(socket_.get(), reinterpret_cast<const sockaddr*>(&peer), sizeof(peer)) != 0) {
            unlink(path_.c_str());
            need(false, "the Wi-Fi supplicant is not ready");
        }
        try {
            need(command("ATTACH") == "OK\n", "the Wi-Fi supplicant refused events");
            host_ssid_ = network_ssid("0");
        } catch (...) { unlink(path_.c_str()); throw; }
    }
    ~Supplicant() override {
        try { leave(); command("DETACH"); } catch (const std::exception&) {}
        unlink(marker_.c_str());
        unlink(path_.c_str());
    }
    int fd() const override { return socket_.get(); }
    void request(const Json::Value& message) override {
        const auto op = message["op"].asString();
        if (op == "scan") {
            command("SCAN"); // "FAIL-BUSY" means that results are on their way
            scan_by_ = Clock::now() + 6s;
        } else if (op == "connect") join(message);
        else if (op == "disconnect") leave();
    }
    std::vector<Json::Value> handle() override {
        receive();
        const auto now = Clock::now();
        if (now >= next_status_) {
            next_status_ = now + 3s;
            need(command("PING") == "PONG\n", "the Wi-Fi supplicant went away");
            if (joined_) signal();
        }
        // Reacting can queue more events; those wait, so that this always returns.
        for (auto events = std::exchange(events_, {}); !events.empty(); events.pop_front()) react(events.front());
        if (scan_by_ && now >= *scan_by_) networks();
        if (join_by_ && now >= *join_by_) fail("other");
        if (lost_by_ && now >= *lost_by_) { lost_by_.reset(); leave(); out_.push_back(event("disconnected")); }
        return std::exchange(out_, {});
    }
private:
    const std::string session_, path_, marker_;
    Fd socket_;
    std::string host_ssid_, network_; // network_: the guest's entry in the supplicant
    std::deque<std::string> events_;
    std::vector<Json::Value> out_;
    bool joined_ = false;
    std::optional<Clock::time_point> scan_by_, join_by_, lost_by_;
    Clock::time_point next_status_{};

    // One datagram; false when none is waiting. Events are queued.
    bool datagram(std::optional<std::string>* reply) {
        std::array<char, 8192> buffer;
        const auto n = recv(socket_.get(), buffer.data(), buffer.size(), 0);
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) return false;
        need(n >= 0, "the Wi-Fi supplicant went away");
        std::string text(buffer.data(), static_cast<size_t>(n));
        if (!text.empty() && text.front() == '<') {
            if (const auto end = text.find('>'); end != std::string::npos && events_.size() < 256) events_.push_back(text.substr(end + 1));
            return true;
        }
        if (reply) *reply = std::move(text);
        return true;
    }
    void receive() { while (datagram(nullptr)) {} }
    std::string command(const std::string& text) {
        receive();
        need(send(socket_.get(), text.data(), text.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(text.size()), "the Wi-Fi supplicant went away");
        const auto until = Clock::now() + 3s;
        for (std::optional<std::string> reply; Clock::now() < until;) { // an empty reply is one too
            pollfd ready{socket_.get(), POLLIN, 0};
            (void)poll(&ready, 1, 200);
            while (!reply && datagram(&reply)) {}
            if (reply) return *reply;
        }
        throw std::runtime_error("the Wi-Fi supplicant does not respond");
    }
    bool ok(const std::string& text) { return command(text) == "OK\n"; }
    std::string network_ssid(const std::string& id) {
        const auto text = command("GET_NETWORK " + id + " ssid");
        if (text.size() >= 2 && text.front() == '"' && text.back() == '"') return hex(text.substr(1, text.size() - 2));
        return text.starts_with("FAIL") ? std::string() : text;
    }
    void networks() {
        scan_by_.reset();
        auto list = Json::Value(Json::arrayValue);
        // id, bssid, freq, level, flags and ssid; a full SCAN_RESULTS does not fit a reply.
        const std::string mask = " MASK=0x1887";
        auto reply = command("BSS FIRST" + mask);
        for (size_t i = 0; i < max_networks && reply.starts_with("id="); ++i) {
            if (auto entry = wifi_bss(reply); !entry.isNull()) list.append(std::move(entry));
            reply = command("BSS NEXT-" + fields(reply)["id"] + mask);
        }
        auto message = event("networks");
        message["list"] = std::move(list);
        out_.push_back(std::move(message));
    }
    void join(const Json::Value& message) {
        drop();
        const auto ssid = message["ssid"].asString(), security = message["security"].asString(), key = message["key"].asString();
        auto id = command("ADD_NETWORK");
        while (!id.empty() && id.back() == '\n') id.pop_back();
        if (id.empty() || id.find_first_not_of("0123456789") != std::string::npos) return fail("other");
        network_ = id;
        const auto set = [&](const std::string& setting) { return ok("SET_NETWORK " + network_ + " " + setting); };
        bool ready = set("ssid " + ssid) && set("scan_ssid 1"); // finds hidden networks too
        if (security == "open") ready = ready && set("key_mgmt NONE");
        else if (security == "psk") ready = ready && set("key_mgmt WPA-PSK WPA-PSK-SHA256") && set("psk " + key) && set("ieee80211w 1");
        else ready = ready && set("key_mgmt SAE") && set("sae_password \"" + unhex(key) + "\"") && set("ieee80211w 2");
        if (!ready) return fail("other");
        if (ssid != host_ssid_) {
            // Tells AndroidWifiKeeper that the phone's own network is not lost.
            Fd marker(open(marker_.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600));
            // Writing marks every new choice, so that the phone asks for an address again.
            if (marker.get() < 0 || write(marker.get(), "1", 1) != 1) return fail("other");
        }
        if (!ok("SELECT_NETWORK " + network_)) return fail("other");
        events_.clear(); // of the previous network
        join_by_ = Clock::now() + 25s;
    }
    // Forgets the guest's network without choosing another one.
    void drop() {
        joined_ = false; join_by_.reset(); lost_by_.reset();
        if (network_.empty()) return;
        const auto id = std::exchange(network_, {});
        command("REMOVE_NETWORK " + id);
    }
    void leave() {
        const bool away = !network_.empty();
        drop();
        if (away) command("SELECT_NETWORK 0"); // the phone's own
        unlink(marker_.c_str());
    }
    void fail(const char* reason) { leave(); out_.push_back(failed(reason)); }
    void signal() {
        const auto poll = fields(command("SIGNAL_POLL"));
        if (!poll.contains("RSSI")) return;
        auto message = event("signal");
        message["signal"] = number(poll.at("RSSI"));
        message["mbps"] = poll.contains("LINKSPEED") ? std::max(0, number(poll.at("LINKSPEED"))) : 0;
        out_.push_back(std::move(message));
    }
    void react(const std::string& text) {
        if (text.starts_with("CTRL-EVENT-SCAN-RESULTS")) { if (scan_by_) networks(); }
        else if (text.starts_with("CTRL-EVENT-CONNECTED")) {
            if (network_.empty()) return;
            // On Android a plain STATUS announces the connection again, without end.
            const auto status = fields(command("STATUS-NO_EVENTS"));
            if (!status.contains("id") || status.at("id") != network_) return;
            lost_by_.reset();
            if (joined_) return;
            joined_ = true; join_by_.reset();
            const auto poll = fields(command("SIGNAL_POLL"));
            auto message = event("connected");
            message["bssid"] = status.contains("bssid") ? without_colons(status.at("bssid")) : "020000000001";
            message["freq"] = status.contains("freq") ? number(status.at("freq")) : 0;
            message["signal"] = poll.contains("RSSI") ? number(poll.at("RSSI")) : -60;
            out_.push_back(std::move(message));
            signal();
        } else if (text.starts_with("CTRL-EVENT-DISCONNECTED")) {
            if (joined_ && !lost_by_) lost_by_ = Clock::now() + 6s; // it reconnects by itself first
        } else if (join_by_ && text.starts_with("CTRL-EVENT-SSID-TEMP-DISABLED ") && text.find("id=" + network_ + " ") != std::string::npos) {
            const bool key = text.find("reason=WRONG_KEY") != std::string::npos || text.find("reason=AUTH_FAILED") != std::string::npos;
            fail(key ? "password" : "other");
        } else if (join_by_ && text.starts_with("CTRL-EVENT-NETWORK-NOT-FOUND")) {
            if (*join_by_ - Clock::now() < 15s) fail("not_found"); // after a few scans
        }
    }
};

std::string control_socket() {
    glob_t matches{};
    std::string out;
    timespec newest{}; // a crash can leave an older session behind
    if (glob("/data/local/tmp/droidvm-wifi-*/control/wlan*", 0, nullptr, &matches) == 0)
        for (size_t i = 0; i < matches.gl_pathc; ++i) {
            struct stat info{};
            if (stat(matches.gl_pathv[i], &info) != 0 || !S_ISSOCK(info.st_mode)) continue;
            if (!out.empty() && std::pair(info.st_mtim.tv_sec, info.st_mtim.tv_nsec) <= std::pair(newest.tv_sec, newest.tv_nsec)) continue;
            out = matches.gl_pathv[i]; newest = info.st_mtim;
        }
    globfree(&matches);
    return out;
}
}

std::unique_ptr<WifiBackend> wifi_supplicant(const std::string& control) { return std::make_unique<Supplicant>(control); }
std::string wifi_unescape(const std::string& text) {
    std::string out;
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] != '\\' || i + 1 >= text.size()) { out.push_back(text[i]); continue; }
        switch (const char c = text[++i]) {
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            case 't': out.push_back('\t'); break;
            case 'e': out.push_back('\033'); break;
            case 'x':
                if (i + 2 < text.size() && digit(text[i + 1]) >= 0 && digit(text[i + 2]) >= 0) {
                    out.push_back(static_cast<char>(digit(text[i + 1]) * 16 + digit(text[i + 2])));
                    i += 2;
                }
                break;
            default: out.push_back(c);
        }
    }
    return out;
}
Json::Value wifi_bss(const std::string& reply) {
    const auto values = fields(reply);
    const auto get = [&](const char* key) { const auto at = values.find(key); return at == values.end() ? std::string() : at->second; };
    const auto ssid = hex(wifi_unescape(get("ssid"))), bssid = without_colons(get("bssid")), flags = get("flags");
    if (ssid.empty() || ssid.size() > 64 || ssid.find_first_not_of('0') == std::string::npos || !is_hex(bssid, 6, 6)) return {};
    const auto has = [&](const char* text) { return flags.find(text) != std::string::npos; };
    const bool psk = has("PSK"), sae = has("SAE");
    const char* security = nullptr;
    if (psk && sae) security = "psk_sae";
    else if (sae) security = "sae";
    else if (psk) security = "psk";
    else if (has("EAP")) security = "enterprise";
    else if (!has("WEP") && !has("OWE") && !has("WPA") && !has("RSN")) security = "open";
    if (!security) return {};
    Json::Value out;
    out["ssid"] = ssid; out["bssid"] = bssid; out["security"] = security;
    out["freq"] = number(get("freq")); out["signal"] = number(get("level"));
    return out;
}
bool wifi_request_valid(const Json::Value& message) {
    if (!message.isObject() || !message["op"].isString()) return false;
    const auto op = message["op"].asString();
    if (op == "scan" || op == "disconnect") return true;
    if (op != "connect" || !is_hex(message["ssid"], 1, 32) || !message["security"].isString()) return false;
    const auto security = message["security"].asString();
    const auto& key = message["key"];
    if (security == "open") return is_hex(key, 0, 0);
    if (security == "psk") return is_hex(key, 32, 32);
    if (security != "sae" || !is_hex(key, 1, 128)) return false;
    // It becomes part of a control command.
    const auto password = unhex(key.asString());
    return std::none_of(password.begin(), password.end(), [](unsigned char c) { return c < 0x20 || c == 0x7f; });
}

WifiRadio::WifiRadio(std::string socket_path, Hooks hooks) : path_(std::move(socket_path)), hooks_(std::move(hooks)),
        listener_(socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)), wake_(eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK)) {
    need(listener_.get() >= 0 && wake_.get() >= 0, "cannot create the Wi-Fi card's socket");
    unlink(path_.c_str());
    const auto local = address(path_);
    need(bind(listener_.get(), reinterpret_cast<const sockaddr*>(&local), sizeof(local)) == 0 &&
         chmod(path_.c_str(), 0600) == 0 && listen(listener_.get(), 1) == 0, "cannot listen for the Wi-Fi card");
    worker_ = std::thread(&WifiRadio::run, this);
}
WifiRadio::~WifiRadio() {
    const uint64_t one = 1;
    (void)!write(wake_.get(), &one, sizeof(one));
    if (worker_.joinable()) worker_.join();
    unlink(path_.c_str());
}
void WifiRadio::run() {
    const auto log = [&](const std::string& text) { if (hooks_.log) hooks_.log(text); };
    Fd card;
    std::unique_ptr<WifiBackend> backend;
    auto mode = Mode::none;
    std::string problem; // logged once, not on every attempt
    Clock::time_point open_at{};
    std::optional<Clock::time_point> release_at;
    bool linked = false; // the guest is joining or has joined a network
    const auto to_card = [&](const Json::Value& message) {
        const auto op = message["op"].asString();
        if (op == "failed" || op == "disconnected") linked = false;
        const auto text = encode(message);
        if (card.get() < 0 || text.size() > max_message) return;
        if (send(card.get(), text.data(), text.size(), MSG_NOSIGNAL | MSG_DONTWAIT) < 0 && errno != EAGAIN) card = Fd();
    };
    const auto lost = [&] {
        backend.reset();
        release_at.reset();
        if (linked) to_card(event("disconnected"));
        linked = false;
    };
    const auto guarded = [&](const std::function<void()>& work) {
        try { work(); }
        catch (const std::exception& error) {
            if (problem != error.what()) log(problem = error.what());
            open_at = Clock::now() + hooks_.reopen;
            lost();
        }
    };
    std::vector<char> buffer(max_message);
    for (;;) {
        pollfd ready[] = {{wake_.get(), POLLIN, 0}, {listener_.get(), POLLIN, 0}, {card.get(), POLLIN, 0}, {backend ? backend->fd() : -1, POLLIN, 0}};
        if (poll(ready, 4, 1000) < 0 && errno != EINTR) break;
        if (ready[0].revents) break;
        if (const auto now = hooks_.mode(); now != mode) {
            // Android took the radio back or let go of it.
            if (backend) lost();
            mode = now;
            open_at = {};
            problem.clear();
        }
        if (ready[1].revents) {
            Fd next(accept4(listener_.get(), nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK));
            if (next.get() >= 0) card = std::move(next);
        }
        if (!backend && mode != Mode::none && card.get() >= 0 && Clock::now() >= open_at)
            guarded([&] {
                backend = hooks_.open(mode);
                if (backend) { problem.clear(); log(mode == Mode::framework ? "using Android's Wi-Fi service" : "using the standalone Wi-Fi supplicant"); }
                else open_at = Clock::now() + hooks_.reopen;
            });
        if (ready[2].revents && ready[2].fd == card.get()) {
            const auto n = recv(card.get(), buffer.data(), buffer.size(), 0);
            if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR)) {
                card = Fd();
                if (linked) release_at = Clock::now() + hooks_.linger;
                linked = false;
            } else if (n > 0) {
                const auto message = decode(std::string(buffer.data(), static_cast<size_t>(n)));
                if (message && wifi_request_valid(*message)) {
                    const auto op = (*message)["op"].asString();
                    if (op == "disconnect") {
                        if (linked) release_at = Clock::now() + hooks_.linger;
                        linked = false;
                    } else if (backend) {
                        if (op == "connect") { linked = true; release_at.reset(); }
                        guarded([&] { backend->request(*message); });
                    } else if (op == "scan") { auto none = event("networks"); none["list"] = Json::Value(Json::arrayValue); to_card(none); }
                    else to_card(failed("other"));
                } else if (message && (*message)["op"] == "connect") to_card(failed("other"));
            }
        }
        if (backend) guarded([&] { for (const auto& message : backend->handle()) if (linked || message["op"] == "networks") to_card(message); });
        if (release_at && Clock::now() >= *release_at) {
            release_at.reset();
            if (backend) guarded([&] { backend->request(event("disconnect")); });
        }
    }
}
WifiRadio::Hooks wifi_radio_hooks(std::string apk, std::function<void(const std::string&)> log) {
    WifiRadio::Hooks hooks;
    hooks.log = std::move(log);
    hooks.mode = [] {
#ifdef __ANDROID__
        char value[PROP_VALUE_MAX]{};
        __system_property_get("init.svc.zygote", value);
        if (std::strcmp(value, "running") != 0) return control_socket().empty() ? WifiRadio::Mode::none : WifiRadio::Mode::supplicant;
        char booted[PROP_VALUE_MAX]{};
        __system_property_get("sys.boot_completed", booted);
        return std::strcmp(booted, "1") == 0 ? WifiRadio::Mode::framework : WifiRadio::Mode::none;
#else
        return WifiRadio::Mode::none;
#endif
    };
    hooks.open = [apk = std::move(apk)](WifiRadio::Mode mode) -> std::unique_ptr<WifiBackend> {
        if (mode == WifiRadio::Mode::framework) return std::make_unique<Framework>(apk);
        const auto control = control_socket();
        need(!control.empty(), "the Wi-Fi supplicant is not running");
        return wifi_supplicant(control);
    };
    return hooks;
}
}
