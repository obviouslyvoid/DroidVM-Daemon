// SPDX-License-Identifier: GPL-3.0-or-later
#include "android_wifi.h"
#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#ifndef _WIN32
#include "common/fd.h"
#include <dirent.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#ifdef __ANDROID__
#include "runtime/child.h"
#include <arpa/inet.h>
#include <cerrno>
#include <poll.h>
#include <sys/socket.h>
#include <sys/system_properties.h>
#include <sys/un.h>
#include <thread>
#endif

namespace droidvm {
namespace {
using namespace std::chrono_literals;
std::string trim(std::string s) {
    const auto first = s.find_first_not_of(" \r\n\t");
    if (first == std::string::npos) return {};
    return s.substr(first, s.find_last_not_of(" \r\n\t") - first + 1);
}
std::vector<std::string> words(const std::string& s) {
    std::istringstream in(s); std::vector<std::string> out;
    for (std::string word; in >> word;) out.push_back(word);
    std::sort(out.begin(), out.end());
    return out;
}
[[maybe_unused]] void need(bool ok, const char* why) { if (!ok) throw std::runtime_error(std::string("Wi-Fi takeover: ") + why); }
}

bool android_wifi_config_matches(const std::string& config, const std::string& ssid) {
    std::istringstream in(config);
    unsigned networks = 0, matches = 0, ssids = 0;
    bool inside = false;
    for (std::string line; std::getline(in, line);) {
        line = trim(line);
        if (line.empty() || line.front() == '#') continue;
        if (line == "network={") { if (inside) return false; inside = true; ++networks; }
        else if (line == "}") { if (!inside) return false; inside = false; }
        else if (line.starts_with("ssid=")) {
            if (!inside) return false;
            ++ssids;
            auto value = line.substr(5);
            if (value.size() >= 2 && value.front() == '"' && value.back() == '"') {
                value = value.substr(1, value.size() - 2);
                // Ambiguous escapes require another adapter, not guessing.
                if (value.find_first_of("\\\"") != std::string::npos) return false;
            } else {
                if (value.size() % 2 || value.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos) return false;
                std::string decoded;
                for (size_t i = 0; i < value.size(); i += 2) decoded += static_cast<char>(std::stoul(value.substr(i, 2), nullptr, 16));
                value = decoded;
            }
            if (value == ssid) ++matches;
        }
    }
    return !inside && networks == 1 && ssids == 1 && matches == 1 && !ssid.empty();
}

bool android_wifi_lease_matches(const Json::Value& plan, const std::string& event, unsigned& lease) {
    std::istringstream in(event);
    std::vector<std::string> fields;
    for (std::string line; std::getline(in, line);) fields.push_back(trim(line));
    if (fields.size() != 6 || (fields[0] != "bound" && fields[0] != "renew") ||
        fields[1] != plan["ip"].asString() || fields[2] != plan["mask"].asString() ||
        words(fields[3]) != words(plan["gateway"].asString()) ||
        words(fields[4]) != words(plan["dns"].asString()) || fields[5].empty() ||
        fields[5].find_first_not_of("0123456789") != std::string::npos) return false;
    try {
        const auto seconds = std::stoull(fields[5]);
        if (seconds < 60 || seconds > 0x7fffffff) return false;
        lease = static_cast<unsigned>(seconds);
        return true;
    } catch (...) { return false; }
}

#ifndef _WIN32
namespace {
// Only what a session creates; anything else keeps the directory.
bool remove_session(const std::string& directory) {
    const auto control = directory + "/control";
    if (DIR* dir = opendir(control.c_str())) {
        while (const auto* entry = readdir(dir)) unlinkat(dirfd(dir), entry->d_name, 0); // sockets
        closedir(dir);
    }
    for (const char* name : {"/guest-network", "/supplicant.conf", "/dhcp.sh", "/lease", "/lease.tmp"})
        unlink((directory + name).c_str());
    rmdir(control.c_str());
    return rmdir(directory.c_str()) == 0;
}
}
int android_wifi_remove_stale(const std::string& root) {
    constexpr std::string_view prefix = "droidvm-wifi-";
    std::vector<std::string> found;
    if (DIR* dir = opendir(root.c_str())) {
        while (const auto* entry = readdir(dir)) {
            const std::string name = entry->d_name;
            if (name.starts_with(prefix) && name.size() == prefix.size() + 6) found.push_back(root + "/" + name);
        }
        closedir(dir);
    }
    int removed = 0;
    for (const auto& path : found) {
        // Others can write to root, so only this user's real directories count.
        Fd directory(open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        struct stat info{};
        if (directory.get() < 0 || fstat(directory.get(), &info) != 0 || info.st_uid != geteuid()) continue;
        if (flock(directory.get(), LOCK_EX | LOCK_NB) == 0 && remove_session(path)) ++removed;
    }
    return removed;
}
#endif

std::optional<AndroidWifiLease> android_wifi_guest_lease(const std::string& event) {
    std::istringstream in(event);
    std::vector<std::string> fields;
    for (std::string line; std::getline(in, line);) fields.push_back(trim(line));
    if (fields.size() != 6 || (fields[0] != "bound" && fields[0] != "renew")) return {};
    // These come from a foreign network and become command arguments.
    const auto parse = [](const std::string& text) -> std::optional<unsigned> {
        std::istringstream parts(text); unsigned out = 0; int count = 0;
        for (std::string part; std::getline(parts, part, '.'); ++count) {
            if (part.empty() || part.size() > 3 || part.find_first_not_of("0123456789") != std::string::npos || std::stoi(part) > 255) return {};
            out = out << 8 | static_cast<unsigned>(std::stoi(part));
        }
        if (count != 4 || text.back() == '.') return {};
        return out;
    };
    const auto gateways = words(fields[3]);
    if (gateways.empty()) return {};
    const auto ip = parse(fields[1]), mask = parse(fields[2]), gateway = parse(gateways.front());
    if (!ip || !mask || !gateway || !*mask || (~*mask & (~*mask + 1)) != 0 || *ip >> 24 == 0 || *ip >> 24 == 127 || *ip >> 28 >= 14 || *gateway == 0) return {};
    AndroidWifiLease lease{fields[1], gateways.front(), 0};
    for (auto bits = *mask; bits & 0x80000000u; bits <<= 1) ++lease.prefix;
    return lease;
}

void AndroidWifiKeeper::connected(unsigned lease) {
    selected_ = associated_ = confirmed_ = true;
    lease_until_ = link_.now() + std::chrono::seconds(lease) - 15s;
}

std::string AndroidWifiKeeper::check() {
    try { return step(); }
    catch (const std::exception& error) { return error.what(); }
}

std::string AndroidWifiKeeper::hold(const std::string& why) {
    held_ = why; retry_at_ = link_.now() + 60s;
    selected_ = associated_ = confirmed_ = false; confirm_by_.reset();
    link_.stop_dhcp();
    link_.disconnect();
    return why;
}

std::string AndroidWifiKeeper::step() {
    const auto now = link_.now();
    const bool dynamic = plan_["dynamic"].asBool();
    if (retry_at_) {
        if (now < *retry_at_) return held_;
        retry_at_.reset();
    }
    if (!link_.supplicant_alive()) {
        selected_ = associated_ = false;
        if (!relaunch_at_ || now >= *relaunch_at_) { relaunch_at_ = now + 10s; link_.launch_supplicant(); }
        return "Wi-Fi supplicant exited, restarting it";
    }
    if (link_.guest_network()) {
        // The radio is where a guest wants it. Start over once it is back.
        if (!guest_ && dynamic) link_.stop_dhcp();
        guest_ = true;
        link_.serve_guest();
        selected_ = associated_ = confirmed_ = false; confirm_by_.reset(); dhcp_at_.reset();
        return "a VM is using another Wi-Fi network";
    }
    if (guest_) { link_.restore_address(); guest_ = false; }
    if (dynamic) {
        if (const auto event = link_.lease_event()) {
            unsigned lease = 0;
            if (android_wifi_lease_matches(plan_, *event, lease)) {
                confirmed_ = true; confirm_by_.reset();
                lease_until_ = now + std::chrono::seconds(lease) - 15s;
            } else if (event->starts_with("bound\n") || event->starts_with("renew\n")) {
                return hold("the network assigned a different address, gateway or DNS");
            } else {
                confirmed_ = false; // deconfig, leasefail or nak
            }
        }
        if (now >= lease_until_) confirmed_ = false;
    }
    if (!selected_ && !(selected_ = link_.select_network())) return "Wi-Fi supplicant is not ready";
    if (!link_.associated()) {
        associated_ = false; confirm_by_.reset();
        return "Wi-Fi is not connected";
    }
    const bool returned = !associated_;
    associated_ = true;
    if (dynamic) {
        // An idle DHCP client can take a while to notice the network is back.
        if (returned && !confirmed_) { link_.stop_dhcp(); dhcp_at_.reset(); }
        if (!link_.dhcp_alive() && (!dhcp_at_ || now >= *dhcp_at_)) { dhcp_at_ = now + 10s; link_.launch_dhcp(); }
        if (!confirmed_) {
            if (!confirm_by_) confirm_by_ = now + 30s;
            if (now >= *confirm_by_) return hold("DHCP did not confirm the address");
            return "waiting for DHCP";
        }
    }
    return link_.address_present() ? std::string() : "the IPv4 address disappeared";
}

#ifdef __ANDROID__
namespace {
constexpr const char* config_path = "/data/vendor/wifi/wpa/wpa_supplicant.conf";
constexpr const char* wifi_store_path = "/data/misc/apexdata/com.android.wifi/WifiConfigStore.xml";
constexpr const char* supplicant_path = "/vendor/bin/hw/wpa_supplicant";
constexpr const char* cli_path = "/vendor/bin/wpa_cli";
constexpr const char* iw_path = "/system/bin/iw";

std::string xml_unescape(std::string s) {
    const std::pair<const char*, const char*> reps[] = {
        {"&quot;", "\""}, {"&apos;", "'"}, {"&lt;", "<"}, {"&gt;", ">"}, {"&amp;", "&"}
    };
    for (const auto& [from, to] : reps) {
        for (size_t pos = 0; (pos = s.find(from, pos)) != std::string::npos;) {
            s.replace(pos, std::char_traits<char>::length(from), to);
            pos += std::char_traits<char>::length(to);
        }
    }
    return s;
}
std::string xml_string_tag(const std::string& block, const std::string& name) {
    const std::string open = "<string name=\"" + name + "\">";
    const auto start = block.find(open);
    if (start == std::string::npos) return {};
    const auto end = block.find("</string>", start + open.size());
    if (end == std::string::npos) return {};
    return xml_unescape(block.substr(start + open.size(), end - (start + open.size())));
}
std::string strip_quotes(std::string s) {
    if (s.size() >= 2 && s.front() == '"' && s.back() == '"') return s.substr(1, s.size() - 2);
    return s;
}
// Build a single network={} block for ssid from Android's WifiConfigStore.xml (Android 14+ / Samsung).
// Android stores an SSID either quoted, or as unquoted hex when it is not valid UTF-8.
std::string ssid_bytes(const std::string& stored) {
    if (stored.size() >= 2 && stored.front() == '"' && stored.back() == '"') return stored.substr(1, stored.size() - 2);
    const auto digit = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; };
    if (stored.empty() || stored.size() % 2) return stored;
    std::string out;
    for (size_t i = 0; i < stored.size(); i += 2) {
        const int high = digit(stored[i]), low = digit(stored[i + 1]);
        if (high < 0 || low < 0) return stored;
        out.push_back(static_cast<char>(high * 16 + low));
    }
    return out;
}
std::string hex(const std::string& bytes) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (const unsigned char c : bytes) { out.push_back(digits[c >> 4]); out.push_back(digits[c & 15]); }
    return out;
}
// The WifiConfiguration.SECURITY_TYPE_* values of a stored network.
std::set<int> security_types(const std::string& block) {
    static const std::string tag = "<int name=\"SecurityType\" value=\"";
    std::set<int> out;
    for (size_t pos = 0; (pos = block.find(tag, pos)) != std::string::npos;) {
        pos += tag.size();
        out.insert(std::atoi(block.c_str() + pos));
    }
    return out;
}
std::string build_network_block_from_store(const std::string& xml, const std::string& target_ssid) {
    constexpr int open = 0, wpa2 = 2, wpa3 = 4, owe = 6;
    bool unsupported = false;
    size_t pos = 0;
    while ((pos = xml.find("<WifiConfiguration>", pos)) != std::string::npos) {
        const auto end = xml.find("</WifiConfiguration>", pos);
        if (end == std::string::npos) break;
        const auto block = xml.substr(pos, end - pos);
        pos = end + 20;
        const auto ssid = ssid_bytes(xml_string_tag(block, "SSID"));
        if (ssid != target_ssid) continue;
        const auto stored = xml_string_tag(block, "PreSharedKey");
        const auto secret = strip_quotes(stored);
        const bool raw_key = stored == secret; // 64 hex digits, no passphrase
        need(std::none_of(secret.begin(), secret.end(), [](unsigned char c) { return c < 0x20; }), "invalid saved Wi-Fi key");
        const auto types = security_types(block);
        // A store without security types only tells protected networks from open ones.
        const bool use_wpa2 = !secret.empty() && (types.empty() || types.contains(wpa2));
        const bool use_wpa3 = !secret.empty() && !raw_key && types.contains(wpa3);
        const bool use_owe = secret.empty() && types.contains(owe);
        const bool use_open = secret.empty() && (types.empty() || types.contains(open));
        std::string out = "\nnetwork={\n\tssid=" + hex(ssid) + "\n";
        if (use_wpa2 || use_wpa3) {
            out += std::string("\tkey_mgmt=") + (use_wpa2 ? use_wpa3 ? "WPA-PSK SAE" : "WPA-PSK" : "SAE") + "\n";
            if (use_wpa2) out += raw_key ? "\tpsk=" + secret + "\n" : "\tpsk=\"" + secret + "\"\n";
            if (use_wpa3) out += "\tsae_password=\"" + secret + "\"\n";
            // WPA3 requires protected management frames; with WPA2 they are optional.
            if (use_wpa3) out += use_wpa2 ? "\tieee80211w=1\n" : "\tieee80211w=2\n";
        } else if (use_owe && !use_open) {
            out += "\tkey_mgmt=OWE\n\tieee80211w=2\n";
        } else if (use_open) {
            out += "\tkey_mgmt=NONE\n";
        } else {
            unsupported = true; // WEP, enterprise, WAPI, ...
            continue;
        }
        out += "}\n";
        return out;
    }
    need(!unsupported, "this Wi-Fi network's security type is not supported (use WPA2, WPA3 or an open network)");
    return {};
}
std::string wpa_ctrl_command(const std::string& ctrl_dir, const std::string& iface, const std::string& cmd) {
    const std::string server_path = ctrl_dir + "/" + iface;
    const std::string client_path = ctrl_dir + "/cli-" + std::to_string(getpid()) + ".sock";
    unlink(client_path.c_str());
    Fd sock(socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0));
    need(sock.get() >= 0, "cannot create wpa ctrl socket");
    sockaddr_un local{};
    local.sun_family = AF_UNIX;
    need(client_path.size() < sizeof(local.sun_path), "wpa ctrl client path too long");
    std::copy(client_path.begin(), client_path.end(), local.sun_path);
    need(bind(sock.get(), reinterpret_cast<sockaddr*>(&local), sizeof(local)) == 0, "cannot bind wpa ctrl client socket");
    (void)chown(client_path.c_str(), 1010, 1010);
    (void)chmod(client_path.c_str(), 0770);
    sockaddr_un peer{};
    peer.sun_family = AF_UNIX;
    need(server_path.size() < sizeof(peer.sun_path), "wpa ctrl server path too long");
    std::copy(server_path.begin(), server_path.end(), peer.sun_path);
    const auto sent = sendto(sock.get(), cmd.data(), cmd.size(), 0, reinterpret_cast<sockaddr*>(&peer), sizeof(peer));
    if (sent != static_cast<ssize_t>(cmd.size())) { unlink(client_path.c_str()); need(false, "cannot send wpa ctrl command"); }
    pollfd pfd{sock.get(), POLLIN, 0};
    const int ready = poll(&pfd, 1, 2000);
    if (ready <= 0) { unlink(client_path.c_str()); need(false, "wpa ctrl reply timed out"); }
    char buf[4096]{};
    const auto n = recv(sock.get(), buf, sizeof(buf) - 1, 0);
    unlink(client_path.c_str());
    need(n > 0, "wpa ctrl reply failed");
    return std::string(buf, static_cast<size_t>(n));
}
using Clock = std::chrono::steady_clock;
std::string run(std::vector<std::string> args, std::chrono::milliseconds timeout = 3s) {
    ChildOptions options; options.argv = std::move(args);
    Child child(options);
    const auto result = child.communicate({}, timeout, 1u << 20);
    // Do not propagate stdout/stderr: vendor tools can print credentials.
    need(result.exit_code == 0 && !result.timed_out && !result.truncated, "helper command failed or timed out");
    return result.output;
}
std::string file(const std::string& path) {
    Fd fd(open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    need(fd.get() >= 0, "cannot read required file");
    std::string text; char buffer[4096];
    for (;;) {
        const auto n = read(fd.get(), buffer, sizeof(buffer));
        if (n < 0 && errno == EINTR) continue;
        need(n >= 0 && text.size() + static_cast<size_t>(n) <= (1u << 20), "invalid or oversized file");
        if (!n) return text;
        text.append(buffer, static_cast<size_t>(n));
    }
}
void create(const std::string& path, const std::string& data, mode_t mode, bool wifi = false) {
    Fd fd(open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, mode));
    need(fd.get() >= 0, "cannot create private file");
    if (wifi) need(fchown(fd.get(), 1010, 1010) == 0, "cannot set Wi-Fi file owner");
    for (size_t pos = 0; pos < data.size();) {
        const auto n = write(fd.get(), data.data() + pos, data.size() - pos);
        if (n < 0 && errno == EINTR) continue;
        need(n > 0, "cannot write private file"); pos += static_cast<size_t>(n);
    }
}
std::string field(const std::string& text, const std::string& prefix) {
    std::istringstream in(text);
    for (std::string line; std::getline(in, line);) {
        line = trim(line);
        if (line.starts_with(prefix)) return trim(line.substr(prefix.size()));
    }
    return {};
}
bool ipv4(const std::string& text) { in_addr addr{}; return inet_pton(AF_INET, text.c_str(), &addr) == 1; }
std::string property(const char* name) { char value[PROP_VALUE_MAX]{}; __system_property_get(name, value); return value; }

class Wifi final : public AndroidWifiSession, private AndroidWifiLink {
public:
    explicit Wifi(Json::Value plan) : plan_(std::move(plan)), keeper_(*this, plan_) {}
    ~Wifi() override { try { stop(); } catch (...) {} }
    void prepare() {
        auto config = file(config_path);
        std::string extra_block;
        if (!android_wifi_config_matches(config, plan_["ssid"].asString())) {
            extra_block = build_network_block_from_store(file(wifi_store_path), plan_["ssid"].asString());
            need(!extra_block.empty(), "persisted network not found in supplicant config or WifiConfigStore");
        }
        android_wifi_remove_stale();
        char path[] = "/data/local/tmp/droidvm-wifi-XXXXXX";
        need(mkdtemp(path) != nullptr, "cannot create session directory");
        directory_ = path;
        lock_ = Fd(open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        need(lock_.get() >= 0 && flock(lock_.get(), LOCK_EX | LOCK_NB) == 0, "cannot lock session directory");
        // Parent remains root-owned, while the vendor process drops to AID_WIFI.
        need(chmod(path, 0711) == 0, "cannot make session traversable");
        const auto control = directory_ + "/control";
        need(mkdir(control.c_str(), 0770) == 0 && chown(control.c_str(), 1010, 1010) == 0 && chmod(control.c_str(), 0770) == 0,
             "cannot create Wi-Fi control directory");
        // Never give a standalone process write access to Android's configuration.
        std::istringstream lines(config); std::string copy;
        for (std::string line; std::getline(lines, line);)
            if (!trim(line).starts_with("update_config=")) copy += line + "\n";
        copy += "\nupdate_config=0\n" + extra_block;
        create(directory_ + "/supplicant.conf", copy, 0400, true);
        create(directory_ + "/dhcp.sh", "#!/system/bin/sh\n"
            "cd \"${0%/*}\" || exit 1\n"
            "umask 077\n"
            "printf '%s\\n' \"$1\" \"$ip\" \"$subnet\" \"$router\" \"$dns\" \"$lease\" > lease.tmp || exit 1\n"
            "/system/bin/mv -f lease.tmp lease\n", 0700);
    }
    void start() override {
        need(!supplicant_, "session already started");
        const auto until = Clock::now() + 8s;
        while (property("init.svc.wpa_supplicant") != "stopped") {
            need(Clock::now() < until, "framework supplicant did not exit");
            std::this_thread::sleep_for(100ms);
        }
        need(property("init.svc.zygote") == "stopped", "zygote must exit before Wi-Fi handoff");
        launch_supplicant();
        const auto connected_by = Clock::now() + 25s;
        bool selected = false;
        for (;;) {
            need(!supplicant_->poll_exit(), "standalone supplicant exited");
            need(Clock::now() < connected_by, "AP association timed out");
            if (!selected) selected = select_network();
            if (selected && field(cli("status"), "wpa_state=") == "COMPLETED") break;
            std::this_thread::sleep_for(250ms);
        }
        unsigned lease = 0;
        if (plan_["dynamic"].asBool()) {
            launch_dhcp();
            const auto deadline = Clock::now() + 20s;
            while (!lease) {
                need(dhcp_alive(), "DHCP client exited");
                const auto event = lease_event();
                if (event && !event->starts_with("deconfig\n"))
                    need(android_wifi_lease_matches(plan_, *event, lease), "DHCP address, gateway or DNS changed");
                need(Clock::now() < deadline, "DHCP did not confirm the retained address");
                if (!lease) std::this_thread::sleep_for(200ms);
            }
            // The kernel would drop the address and its routes with the lease, and
            // nothing could restore them. The keeper tracks the lease instead.
            run({"/system/bin/ip", "addr", "change", plan_["cidr"].asString(), "dev", iface(), "valid_lft", "forever", "preferred_lft", "forever"});
        }
        need(associated(), "not associated to the original network");
        need(address_present(), "retained IPv4 address disappeared");
        run({"/system/bin/ping", "-c", "1", "-W", "2", plan_["gateway"].asString()}, 3s);
        keeper_.connected(lease);
    }
    std::string check() override {
        need(supplicant_ != nullptr, "session not started");
        return keeper_.check();
    }
    void stop() override {
        // Android configures the interface anew; only the guest's address must not stay.
        try { drop_guest_address(); } catch (const std::exception&) {}
        if (dhcp_) { dhcp_->stop(); dhcp_.reset(); }
        if (supplicant_) { supplicant_->stop(); supplicant_.reset(); }
        if (directory_.empty()) return;
        remove_session(directory_);
        directory_.clear(); lock_ = Fd();
    }
private:
    Json::Value plan_;
    std::string directory_;
    Fd lock_; // while held, the directory is not stale
    std::unique_ptr<Child> supplicant_, dhcp_;
    timespec lease_stamp_{}, chosen_{};
    bool away_ = false; // on a guest's network, without the original address
    std::string guest_address_;
    std::vector<std::string> routes_; // of the original network
    AndroidWifiKeeper keeper_;
    std::string iface() const { return plan_["interface"].asString(); }
    std::unique_ptr<Child> launch(std::vector<std::string> argv) {
        Fd null(open("/dev/null", O_RDWR | O_CLOEXEC)); need(null.get() >= 0, "cannot open null stdio");
        ChildOptions options; options.argv = std::move(argv); options.stdio = {null.get(), null.get(), null.get()};
        return std::make_unique<Child>(options);
    }
    std::string cli(const std::string& command, const std::string& value = {}) {
        if (access(cli_path, X_OK) == 0) {
            std::vector<std::string> args{cli_path, "-p", directory_ + "/control", "-i", iface(), command};
            if (!value.empty()) args.push_back(value);
            return run(std::move(args));
        }
        std::string wire = command;
        for (char& c : wire) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        if (!value.empty()) wire += " " + value;
        return wpa_ctrl_command(directory_ + "/control", iface(), wire);
    }
    Time now() override { return Clock::now(); }
    bool supplicant_alive() override { return supplicant_ && !supplicant_->poll_exit(); }
    bool guest_network() override { return access((directory_ + "/guest-network").c_str(), F_OK) == 0; }
    void launch_supplicant() override {
        unlink((directory_ + "/guest-network").c_str());
        unlink((directory_ + "/control/" + iface()).c_str());
        supplicant_ = launch({supplicant_path, "-i", iface(), "-D", "nl80211", "-c", directory_ + "/supplicant.conf", "-O", directory_ + "/control"});
    }
    bool select_network() override {
        try {
            // The preflight accepted exactly one matching network block.
            return trim(cli("ping")) == "PONG" && trim(cli("ap_scan", "1")) == "OK" &&
                trim(cli("select_network", "0")) == "OK" && trim(cli("reconnect")) == "OK";
        } catch (const std::exception&) { return false; }
    }
    void disconnect() override { need(trim(cli("disconnect")) == "OK", "cannot disconnect"); }
    bool associated() override {
        if (access(iw_path, X_OK) == 0) {
            const auto link = run({iw_path, "dev", iface(), "link"});
            return link.starts_with("Connected to ") && field(link, "SSID:") == plan_["ssid"].asString();
        }
        const auto st = cli("status");
        return field(st, "wpa_state=") == "COMPLETED" && field(st, "ssid=") == plan_["ssid"].asString();
    }
    bool address_present() override {
        const auto addresses = run({"/system/bin/ip", "-4", "-o", "addr", "show", "dev", iface()});
        return addresses.find("inet " + plan_["cidr"].asString() + " ") != std::string::npos;
    }
    bool dhcp_alive() override { return dhcp_ && !dhcp_->poll_exit(); }
    void launch_dhcp() override { run_dhcp({"-r", plan_["ip"].asString()}); }
    void run_dhcp(const std::vector<std::string>& extra) {
        unlink((directory_ + "/lease").c_str());
        lease_stamp_ = {};
        std::vector<std::string> args{plan_["busybox"].asString(), "udhcpc", "-f", "-i", iface(), "-s", directory_ + "/dhcp.sh"};
        args.insert(args.end(), extra.begin(), extra.end());
        dhcp_ = launch(std::move(args));
    }
    // Android keeps the routes of an interface in a table named after it.
    std::vector<std::string> route(std::vector<std::string> words) {
        std::vector<std::string> args{"/system/bin/ip", "-4", "route"};
        args.insert(args.end(), words.begin(), words.end());
        for (const auto& word : {std::string("table"), iface()}) args.push_back(word);
        return args;
    }
    void drop_guest_address() {
        if (guest_address_.empty()) return;
        run({"/system/bin/ip", "addr", "del", std::exchange(guest_address_, {}), "dev", iface()});
    }
    void serve_guest() override {
        if (!plan_["busybox"].isString()) return; // bridged VMs do without
        struct stat chosen{};
        if (stat((directory_ + "/guest-network").c_str(), &chosen) != 0) return;
        if (!away_) {
            std::istringstream lines(run(route({"show"})));
            routes_.clear();
            for (std::string line; std::getline(lines, line);) if (!trim(line).empty()) routes_.push_back(trim(line));
            away_ = true;
            // Traffic must not leave with an address of the other network.
            run({"/system/bin/ip", "addr", "del", plan_["cidr"].asString(), "dev", iface()});
        }
        if (chosen.st_mtim.tv_sec != chosen_.tv_sec || chosen.st_mtim.tv_nsec != chosen_.tv_nsec) {
            chosen_ = chosen.st_mtim;
            stop_dhcp();
            drop_guest_address();
        }
        const auto status = cli("status");
        if (field(status, "wpa_state=") != "COMPLETED" || field(status, "id=") == "0") return;
        if (!dhcp_alive()) run_dhcp({});
        const auto event = lease_event();
        const auto lease = event ? android_wifi_guest_lease(*event) : std::nullopt;
        if (!lease) return;
        const auto address = lease->ip + "/" + std::to_string(lease->prefix);
        if (address != guest_address_) {
            drop_guest_address();
            run({"/system/bin/ip", "addr", "add", address, "dev", iface()});
            guest_address_ = address;
        }
        run(route({"replace", lease->gateway, "dev", iface(), "scope", "link"}));
        run(route({"replace", "default", "via", lease->gateway, "dev", iface()}));
    }
    void restore_address() override {
        if (!away_) return;
        stop_dhcp();
        drop_guest_address();
        chosen_ = {};
        run(route({"flush"}));
        run({"/system/bin/ip", "addr", "replace", plan_["cidr"].asString(), "dev", iface(), "valid_lft", "forever", "preferred_lft", "forever"});
        // Link routes first: the default route needs one to its gateway.
        for (const bool gateway : {false, true})
            for (const auto& line : routes_) {
                if ((line.find(" via ") != std::string::npos) != gateway) continue;
                std::vector<std::string> args{"replace"};
                std::istringstream in(line);
                for (std::string word; in >> word;) args.push_back(word);
                if (line.find(" dev ") == std::string::npos) { args.push_back("dev"); args.push_back(iface()); }
                run(route(std::move(args)));
            }
        away_ = false;
    }
    void stop_dhcp() override { if (dhcp_) { dhcp_->stop(); dhcp_.reset(); } }
    std::optional<std::string> lease_event() override {
        struct stat info{};
        if (stat((directory_ + "/lease").c_str(), &info) != 0 ||
            (info.st_mtim.tv_sec == lease_stamp_.tv_sec && info.st_mtim.tv_nsec == lease_stamp_.tv_nsec)) return {};
        auto event = file(directory_ + "/lease");
        lease_stamp_ = info.st_mtim;
        return event;
    }
};
}

Json::Value android_wifi_plan() {
    // Inventory sysfs first, so a phone without Wi-Fi does not need iw installed.
    std::vector<std::string> interfaces;
    DIR* directory = opendir("/sys/class/net"); need(directory != nullptr, "cannot enumerate interfaces");
    while (const auto* item = readdir(directory)) {
        const std::string name = item->d_name;
        struct stat info{};
        if (stat(("/sys/class/net/" + name + "/phy80211").c_str(), &info) == 0) interfaces.push_back(name);
    }
    closedir(directory);
    Json::Value plan;
    if (access(iw_path, X_OK) == 0) {
        for (const auto& iface : interfaces) {
            const auto link = run({iw_path, "dev", iface, "link"});
            if (!link.starts_with("Connected to ")) continue;
            need(plan.isNull(), "multiple associated Wi-Fi interfaces are unsupported");
            plan["interface"] = iface; plan["ssid"] = field(link, "SSID:");
        }
    } else if (!interfaces.empty()) {
        const auto status = run({"/system/bin/cmd", "wifi", "status"});
        const auto connected = field(status, "Wifi is connected to ");
        if (!connected.empty()) {
            const auto ssid = strip_quotes(connected);
            std::string iface = interfaces.front();
            if (std::find(interfaces.begin(), interfaces.end(), "wlan0") != interfaces.end()) iface = "wlan0";
            plan["interface"] = iface; plan["ssid"] = ssid;
        }
    }
    if (plan.isNull()) return plan;
    need(access(supplicant_path, X_OK) == 0, "vendor supplicant unavailable");
    need(property("init.svc.wpa_supplicant") == "running", "unrecognized framework supplicant service");
    if (!android_wifi_config_matches(file(config_path), plan["ssid"].asString())) {
        need(!build_network_block_from_store(file(wifi_store_path), plan["ssid"].asString()).empty(),
             "saved network not found in supplicant config or WifiConfigStore");
    }
    const auto iface = plan["interface"].asString();
    const auto addresses = run({"/system/bin/ip", "-4", "-o", "addr", "show", "dev", iface});
    const auto inet = addresses.find(" inet ");
    need(inet != std::string::npos && addresses.find(" inet ", inet + 1) == std::string::npos, "expected one retained IPv4 address");
    const auto end = addresses.find(' ', inet + 6);
    const auto cidr = addresses.substr(inet + 6, end - inet - 6);
    const auto slash = cidr.find('/');
    need(slash != std::string::npos && ipv4(cidr.substr(0, slash)), "invalid IPv4 address");
    const int prefix = std::stoi(cidr.substr(slash + 1));
    need(prefix > 0 && prefix <= 32, "invalid IPv4 prefix");
    in_addr mask{htonl(0xffffffffu << (32 - prefix))}; char mask_text[INET_ADDRSTRLEN]{};
    inet_ntop(AF_INET, &mask, mask_text, sizeof(mask_text));
    plan["ip"] = cidr.substr(0, slash); plan["cidr"] = cidr; plan["mask"] = mask_text;
    plan["dynamic"] = addresses.find(" dynamic ") != std::string::npos;
    const auto routes = run({"/system/bin/ip", "-4", "route", "show", "table", "all", "dev", iface});
    auto gateway = field(routes, "default via "); gateway = gateway.substr(0, gateway.find(' '));
    need(ipv4(gateway), "IPv4 gateway unavailable"); plan["gateway"] = gateway;
    const auto connectivity = run({"/system/bin/dumpsys", "-t", "2", "connectivity"});
    std::istringstream lines(connectivity); std::string dns;
    for (std::string line; std::getline(lines, line);) {
        if (line.find("NetworkAgentInfo{") == std::string::npos || line.find("InterfaceName: " + iface + " ") == std::string::npos) continue;
        const auto begin = line.find("DnsAddresses: [ "); need(begin != std::string::npos, "DNS baseline unavailable");
        const auto close = line.find(']', begin); need(close != std::string::npos, "invalid DNS baseline");
        auto values = line.substr(begin + 16, close - begin - 16);
        for (char& c : values) if (c == ',' || c == '/') c = ' ';
        for (const auto& value : words(values)) if (ipv4(value)) dns += (dns.empty() ? "" : " ") + value;
    }
    need(!dns.empty(), "retained IPv4 DNS unavailable"); plan["dns"] = dns;
    {
        for (const char* path : {"/data/adb/ksu/bin/busybox", "/data/adb/magisk/busybox", "/data/adb/ap/bin/busybox"}) {
            if (access(path, X_OK) != 0) continue;
            const auto applets = run({path, "--list"});
            if (("\n" + applets).find("\nudhcpc\n") != std::string::npos) { plan["busybox"] = path; break; }
        }
        need(!plan["dynamic"].asBool() || plan["busybox"].isString(), "DHCP renewal client unavailable");
    }
    run({"/system/bin/ping", "-c", "1", "-W", "2", gateway}, 3s);
    return plan;
}
std::unique_ptr<AndroidWifiSession> android_wifi_prepare(const Json::Value& plan) {
    if (plan.isNull()) return {};
    auto wifi = std::make_unique<Wifi>(plan);
    wifi->prepare();
    return wifi;
}
#else
Json::Value android_wifi_plan() { return {}; }
std::unique_ptr<AndroidWifiSession> android_wifi_prepare(const Json::Value&) { return {}; }
#endif
}
