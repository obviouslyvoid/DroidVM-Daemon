// SPDX-License-Identifier: GPL-3.0-or-later
#include "services/wifi_radio.h"
#include <atomic>
#include <cstdlib>
#include <iostream>
#include <mutex>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
using namespace droidvm;
using namespace std::chrono_literals;
namespace {
int failures = 0;
void check(bool ok, const char* what) { if (!ok) { std::cerr << "FAIL: " << what << '\n'; ++failures; } }
const std::string ssid = "486f6d65", key(64, 'a'); // "Home"
Json::Value parse(const std::string& text) {
    Json::Value out; Json::CharReaderBuilder builder;
    const std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
    if (!reader->parse(text.data(), text.data() + text.size(), &out, nullptr)) return {};
    return out;
}
Json::Value join(const std::string& name = ssid) {
    Json::Value out; out["op"] = "connect"; out["ssid"] = name; out["security"] = "psk"; out["key"] = key;
    return out;
}
Json::Value op(const char* name) { Json::Value out; out["op"] = name; return out; }
sockaddr_un at(const std::string& path) { sockaddr_un out{}; out.sun_family = AF_UNIX; path.copy(out.sun_path, sizeof(out.sun_path) - 1); return out; }

struct Radio {
    std::mutex mutex;
    std::vector<std::string> requests;
    std::vector<Json::Value> events;
    std::atomic<WifiRadio::Mode> mode{WifiRadio::Mode::framework};
    std::atomic<int> opened{0}, open{0};
    std::atomic<bool> dead{false};
    std::string seen() { std::lock_guard lock(mutex); std::string out; for (const auto& r : requests) out += r + " "; requests.clear(); return out; }
    void emit(Json::Value value) { std::lock_guard lock(mutex); events.push_back(std::move(value)); }
};
struct FakeBackend final : WifiBackend {
    Radio& radio; Fd event{eventfd(0, EFD_NONBLOCK)};
    explicit FakeBackend(Radio& r) : radio(r) { ++radio.opened; ++radio.open; }
    ~FakeBackend() override { --radio.open; }
    int fd() const override { return event.get(); }
    void request(const Json::Value& m) override { std::lock_guard lock(radio.mutex); radio.requests.push_back(m["op"].asString()); }
    std::vector<Json::Value> handle() override {
        if (radio.dead) throw std::runtime_error("gone");
        std::lock_guard lock(radio.mutex); return std::exchange(radio.events, {});
    }
};
struct Card {
    Fd fd{socket(AF_UNIX, SOCK_SEQPACKET, 0)};
    explicit Card(const std::string& path) { const auto peer = at(path); check(connect(fd.get(), reinterpret_cast<const sockaddr*>(&peer), sizeof(peer)) == 0, "the card connects"); }
    void send(const Json::Value& m) { const auto text = m.toStyledString(); check(::send(fd.get(), text.data(), text.size(), MSG_NOSIGNAL) > 0, "the card sends"); }
    Json::Value next(int timeout = 3000) {
        pollfd ready{fd.get(), POLLIN, 0};
        if (poll(&ready, 1, timeout) <= 0) return {};
        char buffer[65536]; const auto n = recv(fd.get(), buffer, sizeof(buffer), 0);
        return n > 0 ? parse(std::string(buffer, static_cast<size_t>(n))) : Json::Value();
    }
};
template <class F> bool eventually(F&& f, std::chrono::milliseconds limit = 4s) {
    for (const auto until = std::chrono::steady_clock::now() + limit; std::chrono::steady_clock::now() < until; std::this_thread::sleep_for(20ms)) if (f()) return true;
    return false;
}
void service(const std::string& dir) {
    Radio radio;
    std::mutex log_mutex; std::string log;
    WifiRadio::Hooks hooks;
    hooks.mode = [&] { return radio.mode.load(); };
    hooks.open = [&](WifiRadio::Mode) { return std::make_unique<FakeBackend>(radio); };
    hooks.log = [&](const std::string& text) { std::lock_guard lock(log_mutex); log += text + "\n"; };
    hooks.reopen = 200ms; hooks.linger = 1500ms;
    const auto path = dir + "/card.sock";
    {
        WifiRadio service(path, hooks);
        struct stat info{};
        check(stat(path.c_str(), &info) == 0 && (info.st_mode & 0777) == 0600, "only root reaches the socket");
        std::this_thread::sleep_for(1200ms);
        check(radio.opened == 0, "the radio is left alone until a card appears");
        Card card(path);
        card.send(op("scan"));
        check(eventually([&] { return radio.seen().find("scan") != std::string::npos; }), "a scan reaches the radio");
        auto bad = join(); bad["key"] = "zz"; card.send(bad);
        check(card.next()["op"] == "failed" && radio.seen().empty(), "an invalid key is refused");
        card.send(join());
        check(eventually([&] { return radio.seen().find("connect") != std::string::npos; }), "a join reaches the radio");
        radio.emit(op("connected"));
        check(card.next()["op"] == "connected", "the card learns of the connection");
        card.send(op("disconnect")); std::this_thread::sleep_for(100ms); card.send(join());
        check(eventually([&] { return radio.seen() == "connect "; }), "switching networks keeps the radio in between");
        card.send(op("disconnect"));
        check(eventually([&] { return radio.seen() == "disconnect "; }), "leaving a network gives the radio back");
        card.send(join()); eventually([&] { return !radio.seen().empty(); });
        radio.mode = WifiRadio::Mode::supplicant;
        check(card.next()["op"] == "disconnected" && eventually([&] { return radio.opened == 2 && radio.open == 1; }), "a new owner of the radio takes over");
        card.send(join()); eventually([&] { return !radio.seen().empty(); });
        radio.dead = true;
        check(card.next()["op"] == "disconnected", "a dead radio disconnects the guest");
        radio.dead = false;
        check(eventually([&] { return radio.open == 1; }), "a dead radio is opened again");
        radio.mode = WifiRadio::Mode::none; eventually([&] { return radio.open == 0; });
        card.send(op("scan"));
        const auto none = card.next();
        check(none["op"] == "networks" && none["list"].empty(), "without a radio there are no networks");
        card.send(join());
        check(card.next()["op"] == "failed", "without a radio joining fails at once");
    }
    check(radio.open == 0 && access(path.c_str(), F_OK) != 0, "stopping releases everything");
    check(log.find(ssid) == std::string::npos && log.find(key) == std::string::npos && log.find("Home") == std::string::npos, "the log names no network");
}
// Speaks wpa_supplicant's control protocol.
struct FakeSupplicant {
    Fd fd{socket(AF_UNIX, SOCK_DGRAM, 0)}, stop{eventfd(0, 0)};
    std::mutex mutex; std::vector<std::string> commands;
    std::string outcome = "ok";
    std::thread worker;
    explicit FakeSupplicant(const std::string& path) {
        const auto local = at(path);
        check(bind(fd.get(), reinterpret_cast<const sockaddr*>(&local), sizeof(local)) == 0, "fake supplicant listens");
        worker = std::thread([this] { run(); });
    }
    ~FakeSupplicant() { const uint64_t one = 1; (void)!write(stop.get(), &one, sizeof(one)); worker.join(); }
    bool saw(const std::string& text) { std::lock_guard lock(mutex); for (const auto& c : commands) if (c == text) return true; return false; }
    void run() {
        for (;;) {
            pollfd ready[] = {{fd.get(), POLLIN, 0}, {stop.get(), POLLIN, 0}};
            poll(ready, 2, -1);
            if (ready[1].revents) return;
            char buffer[4096]; sockaddr_un from{}; socklen_t size = sizeof(from);
            const auto n = recvfrom(fd.get(), buffer, sizeof(buffer), 0, reinterpret_cast<sockaddr*>(&from), &size);
            if (n <= 0) continue;
            const std::string text(buffer, static_cast<size_t>(n));
            std::string mode;
            { std::lock_guard lock(mutex); commands.push_back(text); mode = outcome; }
            const auto reply = [&](const std::string& out) { sendto(fd.get(), out.data(), out.size(), 0, reinterpret_cast<sockaddr*>(&from), size); };
            if (text == "PING") reply("PONG\n");
            else if (text == "GET_NETWORK 0 ssid") reply("\"Phone\"");
            else if (text == "ADD_NETWORK") reply("1\n");
            else if (text == "SCAN") { reply("OK\n"); reply("<3>CTRL-EVENT-SCAN-RESULTS "); }
            else if (text.starts_with("BSS FIRST")) reply("id=4\nbssid=02:aa:00:00:00:01\nfreq=2437\nlevel=-45\nflags=[WPA2-PSK+SAE-CCMP][ESS]\nssid=Caf\\xc3\\xa9\n");
            else if (text.starts_with("BSS NEXT-4 ")) reply("id=7\nbssid=02:aa:00:00:00:02\nfreq=5180\nlevel=-70\nflags=[WEP][ESS]\nssid=old\n");
            else if (text.starts_with("BSS NEXT-")) reply("");
            else if (text == "STATUS") { // like on Android
                reply("<3>CTRL-EVENT-CONNECTED - Connection to 02:aa:00:00:00:01 completed [id=1 id_str=]"); reply("wpa_state=COMPLETED\n");
            } else if (text == "STATUS-NO_EVENTS") reply("bssid=02:aa:00:00:00:01\nfreq=2437\nssid=Home\nid=1\nwpa_state=COMPLETED\n");
            else if (text == "SIGNAL_POLL") reply("RSSI=-44\nLINKSPEED=866\n");
            else if (text == "SELECT_NETWORK 1") {
                reply("OK\n");
                if (mode == "ok") reply("<3>CTRL-EVENT-CONNECTED - Connection to 02:aa:00:00:00:01 completed [id=1 id_str=]");
                else reply("<3>CTRL-EVENT-SSID-TEMP-DISABLED id=1 ssid=\"Home\" auth_failures=1 duration=10 reason=WRONG_KEY");
            } else reply("OK\n");
        }
    }
};
void supplicant(const std::string& dir) {
    mkdir((dir + "/control").c_str(), 0700);
    const auto control = dir + "/control/wlan0", marker = dir + "/guest-network";
    FakeSupplicant fake(control);
    const auto wait = [](WifiBackend& backend, const char* name) {
        Json::Value found;
        eventually([&] { for (auto& e : backend.handle()) if (e["op"] == name) found = e; return !found.isNull(); });
        return found;
    };
    {
        const auto backend = wifi_supplicant(control);
        backend->request(op("scan"));
        const auto networks = wait(*backend, "networks");
        check(networks["list"].size() == 1 && networks["list"][0]["ssid"] == "436166c3a9" && networks["list"][0]["security"] == "psk_sae" &&
              networks["list"][0]["bssid"] == "02aa00000001" && networks["list"][0]["signal"] == -45, "networks are listed");
        backend->request(join());
        check(access(marker.c_str(), F_OK) == 0, "the keeper is told about the guest's network");
        const auto connected = wait(*backend, "connected");
        check(connected["freq"] == 2437 && connected["bssid"] == "02aa00000001", "a join is reported");
        check(fake.saw("SET_NETWORK 1 ssid " + ssid) && fake.saw("SET_NETWORK 1 psk " + key), "name and key are passed as hexadecimal");
        backend->request(op("disconnect"));
        check(fake.saw("REMOVE_NETWORK 1") && fake.saw("SELECT_NETWORK 0") && access(marker.c_str(), F_OK) != 0, "the phone's network returns");
        { std::lock_guard lock(fake.mutex); fake.outcome = "wrong"; }
        backend->request(join());
        check(wait(*backend, "failed")["reason"] == "password" && access(marker.c_str(), F_OK) != 0, "a wrong password is reported");
        backend->request(join("50686f6e65")); // the network the phone is on
        check(access(marker.c_str(), F_OK) != 0, "the phone's own network stays with the keeper");
    }
    check(access((dir + "/control/guest").c_str(), F_OK) != 0, "no socket is left behind");
}
void values() {
    check(wifi_unescape("a\\x00\\\\\\\"\\n\\e") == std::string("a\0\\\"\n\033", 6), "supplicant names are decoded");
    check(wifi_bss("id=1\nbssid=02:aa:00:00:00:01\nflags=[ESS]\nssid=\n").isNull(), "hidden networks are left out");
    check(wifi_bss("id=1\nbssid=02:aa:00:00:00:01\nflags=[ESS]\nssid=a\n")["security"] == "open", "open network");
    check(wifi_bss("id=1\nbssid=02:aa:00:00:00:01\nflags=[WPA2-EAP-CCMP][ESS]\nssid=a\n")["security"] == "enterprise", "enterprise network");
    auto sae = join(); sae["security"] = "sae"; sae["key"] = "70617373";
    check(wifi_request_valid(sae), "WPA3 password");
    sae["key"] = "61220a5345545f"; check(!wifi_request_valid(sae), "a password cannot carry another command");
    auto name = join(); name["ssid"] = std::string(66, 'a'); check(!wifi_request_valid(name), "long name");
    check(!wifi_request_valid(op("reboot")) && !wifi_request_valid(Json::Value(1)), "unknown request");
}
}
int main() {
    char dir[] = "/tmp/wifi-radio-XXXXXX";
    const char* base = std::getenv("TMPDIR");
    std::string path = base ? std::string(base) + "/wifi-radio-XXXXXX" : dir;
    if (!mkdtemp(path.data())) return 2;
    values(); service(path); supplicant(path);
    (void)!std::system(("rm -r '" + path + "'").c_str());
    std::cout << (failures ? "failed\n" : "ok\n");
    return failures != 0;
}
