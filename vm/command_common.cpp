// SPDX-License-Identifier: GPL-3.0-or-later
#include "command_common.h"
#include "build_metadata.h"
#include <unicode/utf8.h>
#include <unicode/utf16.h>
#include <algorithm>
#include <stdexcept>

namespace droidvm::vm::command {
namespace {
// String.hashCode over UTF-16 units.
uint32_t java_hash(const std::string& text) {
    uint32_t hash = 0;
    int32_t offset = 0, length = static_cast<int32_t>(text.size());
    while (offset < length) {
        UChar32 c;
        U8_NEXT(text.data(), offset, length, c);
        if (c < 0) c = 0xfffd;
        if (c > 0xffff) {
            hash = 31 * hash + U16_LEAD(c);
            hash = 31 * hash + U16_TRAIL(c);
        } else hash = 31 * hash + static_cast<uint32_t>(c);
    }
    return hash;
}
}

std::string trim(const std::string& text) {
    size_t first = 0, last = text.size();
    while (first < last && static_cast<unsigned char>(text[first]) <= 0x20) ++first;
    while (last > first && static_cast<unsigned char>(text[last - 1]) <= 0x20) --last;
    return text.substr(first, last - first);
}
// Object values in the HashMap order a sequentially filled map has. Ties
// within one bucket fall back to key order, since jsoncpp does not keep the
// source order.
std::vector<const Json::Value*> items(const Json::Value& value) {
    std::vector<const Json::Value*> out;
    if (value.isArray()) {
        for (const auto& entry : value) out.push_back(&entry);
        return out;
    }
    if (!value.isObject()) return out;
    const auto names = value.getMemberNames();
    uint32_t capacity = 16;
    while (names.size() > capacity / 4 * 3) capacity *= 2;
    std::vector<std::pair<uint32_t, size_t>> order;
    for (size_t i = 0; i < names.size(); ++i) {
        auto hash = java_hash(names[i]);
        order.emplace_back((hash ^ (hash >> 16)) & (capacity - 1), i);
    }
    std::stable_sort(order.begin(), order.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
    for (const auto& [bucket, index] : order) out.push_back(&value[names[index]]);
    return out;
}
std::string data_dir(const HostFacts& host) {
    return host.data_dir.empty() ? std::string("/data/data/" DROIDVM_PACKAGE_NAME) : host.data_dir;
}
std::string optimized_path(std::string path, const HostFacts& host) {
    if (!host.optimize_sdcard) return path;
    constexpr std::string_view storage_prefix = "/storage/emulated/";
    if (path.starts_with(storage_prefix)) return "/data/media/" + path.substr(storage_prefix.size());
    constexpr std::string_view sdcard_prefix = "/sdcard/";
    if (path.starts_with(sdcard_prefix)) return "/data/media/0/" + path.substr(sdcard_prefix.size());
    constexpr std::string_view mnt_user_prefix = "/mnt/user/";
    if (path.starts_with(mnt_user_prefix)) {
        const auto emulated = path.find("/emulated/");
        if (emulated != std::string::npos) return "/data/media/" + path.substr(emulated + 10);
    }
    return path;
}
std::string qemu_option_value(const std::string& value) {
    if (value.find('\0') != std::string::npos) throw std::invalid_argument("NUL in QEMU option value");
    std::string result;
    for (char c : value) { result += c; if (c == ',') result += ','; }
    return result;
}
std::string crosvm_option_value(const std::string& value) {
    if (value.find('\0') != std::string::npos) throw std::invalid_argument("NUL in crosvm option value");
    if (!value.empty() && value.find_first_of(",[]\"'") == std::string::npos) return value;
    std::string result = "\"";
    for (char c : value) { if (c == '\\' || c == '"') result += '\\'; result += c; }
    return result + '"';
}
namespace {
// Replaces every `key=` value of an option list. A value that contains commas or quotes cannot
// be told from the options after it, so the text up to the next option that vnc_arg() and
// webrtc_arg() write, or else the rest of the argument, goes with it.
void redact(std::string& arg, size_t from, std::string_view key) {
    for (size_t at = from; (at = arg.find(key, at)) != std::string::npos;) {
        const auto value = at + key.size();
        if (at != from && arg[at - 1] != ',') { at = value; continue; }
        auto end = std::min(arg.find(",view-only=", value), arg.find(",stun=", value));
        if (end == std::string::npos && arg.find_first_of("\"'\\", value) == std::string::npos) end = arg.find(',', value);
        if (end == std::string::npos) end = arg.size();
        arg.replace(value, end - value, "***");
        at = value + 3;
    }
}
}
std::string loggable_command(const std::vector<std::string>& argv) {
    std::string line, option;
    for (auto arg : argv) {
        // Both `--vnc-server LIST` and `--vnc-server=LIST`; QEMU takes one or two dashes.
        const auto equals = arg.starts_with("-") ? arg.find('=') : std::string::npos;
        const auto name = equals == std::string::npos ? option : arg.substr(0, equals);
        const size_t list = equals == std::string::npos ? 0 : equals + 1;
        if (name == "--vnc-server") redact(arg, list, "password=");
        else if (name == "--webrtc-server") redact(arg, list, "token=");
        else if ((name == "-object" || name == "--object") && arg.compare(list, 7, "secret,") == 0) {
            // QEMU doubles commas inside a value, and this one is written last.
            if (const auto data = arg.find(",data=", list); data != std::string::npos) arg.replace(data + 6, std::string::npos, "***");
        }
        option = arg;
        if (!line.empty()) line += ' ';
        line += arg;
    }
    return line;
}

std::optional<Screen> find_screen(const Json::Value& config, const char* id) {
    const auto& screens = member(config, "screens");
    if (!screens.isObject() || !screens[id].isObject()) return std::nullopt;
    return Screen{id, &screens[id]};
}
std::vector<Screen> screens_of(const Json::Value& config) {
    std::vector<Screen> out;
    for (const char* id : {gpu0, simplefb}) if (auto screen = find_screen(config, id)) out.push_back(*screen);
    return out;
}
bool screen_enabled(const Json::Value& config, const char* id) {
    const auto screen = find_screen(config, id);
    return screen && screen->enabled();
}
VncBinding vnc_binding(const Screen& screen, const std::map<std::string, VncRun>& run) {
    const auto& vnc = member(*screen.item, "vnc");
    const auto& stored = vnc.isObject() ? vnc : Json::Value::nullSingleton();
    VncBinding out{string(stored, "host", ""), integer(stored, "port", -1), string(stored, "password", "")};
    if (const auto at = run.find(screen.id); at != run.end()) {
        if (at->second.host) out.host = *at->second.host;
        if (at->second.port) out.port = *at->second.port;
        if (at->second.password) out.password = *at->second.password;
    }
    return out;
}
WebrtcBinding webrtc_binding(const Screen& screen) {
    const auto& rtc = member(*screen.item, "webrtc");
    const auto& stored = rtc.isObject() ? rtc : Json::Value::nullSingleton();
    WebrtcBinding out;
    out.host = string(stored, "host", "");
    out.port = integer(stored, "port", -1);
    if (boolean(stored, "token_auth", true)) out.token = string(stored, "token", "");
    out.codec = lower(string(stored, "codec", "auto")) == "h264" ? "h264" : "auto";
    out.bitrate = integer(stored, "bitrate", 0);
    out.adapt = boolean(stored, "adapt", true);
    out.stun = trim(string(stored, "stun", ""));
    return out;
}
bool webrtc_token_valid(const std::string& token) {
    return token.size() <= 128 && token.find_first_not_of(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~") == std::string::npos;
}

bool vnc_options_overridden(const Json::Value& item, Backend backend) {
    std::vector<std::string> args;
    extra_options(item, args);
    for (size_t i = 0; i < args.size(); ++i) {
        const auto& raw = args[i];
        if (raw.find('\0') != std::string::npos) return true;
        const auto separator = raw.find('=');
        auto key = raw.substr(0, separator);
        if (backend == Backend::qemu) {
            if (key.starts_with("--")) key.erase(0, 1);
            if (key == "-vnc" || key == "-display" || key == "-readconfig") return true;
            if (key == "-set") {
                const auto value = separator != std::string::npos ? raw.substr(separator + 1)
                    : i + 1 < args.size() ? args[i + 1] : std::string();
                if (value.starts_with("vnc.")) return true;
            }
        } else if (key == "--vnc-server" || key == "--webrtc-server" || key == "--android-display-service" ||
            key == "--cfg" || key == "--config" || key == "-c") return true;
    }
    return false;
}

std::optional<std::string> resolve_hypervisor(const Json::Value& item, const HostFacts& host, Backend backend) {
    std::string configured = "AUTO";
    if (member(item, "hypervisor").isString()) {
        configured = java_enum(item, "hypervisor", "", hypervisors);
        if (configured.empty()) throw std::invalid_argument("No enum constant VMHypervisor." + member(item, "hypervisor").asString());
    }
    if (configured != "AUTO") return configured;
    // findPreferredHypervisor: device-backed values in enum order that the
    // backend accepts, then SOFT where the backend accepts it.
    if (host.has_kvm) return "KVM";
    if (host.has_gunyah) return "GUNYAH";
    if (backend == Backend::qemu) return "SOFT";
    if (host.has_gzvm) return "GENIEZONE";
    return std::nullopt;
}
void drop_unsupported_protection(const std::string& hypervisor, std::string& protection, std::vector<std::string>& warnings) {
    if (hypervisor != "KVM" || (protection != "PROTECTED_PROTECTED" && protection != "PROTECTED_WITHOUT_FIRMWARE")) return;
    warnings.push_back("protected VMs are not supported on KVM: starting this VM unprotected");
    protection = "PROTECTED_NORMAL";
}
std::optional<std::string> strace_args(const Json::Value& item, const HostFacts& host, std::vector<std::string>& args) {
    if (!boolean(item, "strace", false)) return std::nullopt;
    const auto root = data_dir(host);
    std::optional<std::string> binary;
    if (host.strace_prebuilt_exists) binary = path_join(root, "usr", "bin", "strace");
    else binary = host.strace_in_path;
    if (!binary) return std::nullopt;
    const auto dir = path_join(root, "cache", "strace-" + config::uuid(item));
    for (auto arg : {*binary, std::string("-Tttrvyyff"), std::string("-s"), std::string("8192"), std::string("-o"), path_join(dir, "strace.log")})
        args.push_back(std::move(arg));
    return dir;
}
void process_environment(const Json::Value& item, const HostFacts& host, std::vector<std::pair<std::string, std::string>>& env) {
    const auto root = data_dir(host);
    env.emplace_back("LD_PRELOAD", path_join(root, "lib", "libsimpledump.so") + ":" + path_join(root, "lib", "libcompat_a" + host.android_release + ".so"));
    env.emplace_back("LD_LIBRARY_PATH", path_join(root, "usr", "lib"));
    const auto& configured = member(item, "environment_variables");
    if (!configured.isArray()) return;
    for (const auto& entry : configured) {
        if (!entry.isString()) continue;
        const auto raw = trim(entry.asString());
        const auto separator = raw.find('=');
        if (separator == std::string::npos || separator == 0) continue;
        const auto key = trim(raw.substr(0, separator));
        if (key.empty()) continue;
        env.emplace_back(key, raw.substr(separator + 1));
    }
}
void extra_options(const Json::Value& item, std::vector<std::string>& args) {
    if (!present(item, "extra_options")) return;
    const auto& extra = item["extra_options"];
    if (extra.isNull()) return;
    if (!extra.isArray() && !extra.isObject()) throw std::runtime_error("Cannot iterate over extra_options");
    for (const auto* arg : items(extra)) {
        if (!arg->isString()) throw std::runtime_error("Expected type STRING");
        args.push_back(arg->asString());
    }
}
}
