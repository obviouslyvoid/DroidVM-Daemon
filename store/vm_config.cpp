// SPDX-License-Identifier: GPL-3.0-or-later
// Port of lib/store/vm/{VMConfig,VMScreenConfig,VMSerialConfig,VMXhciConfig}
// load-time migration. DataItem accessors are type-strict; opt(key) != null
// means the key is present, even with a JSON null value.
#include "vm_config.h"
#include "network_config.h"
#include "build_metadata.h"
#include <unicode/ustring.h>
#include <algorithm>
#include <array>
#include <bit>
#include <map>
#include <set>
#include <stdexcept>

namespace droidvm::config {
namespace {
const std::string edk2_firmware = "/data/data/" DROIDVM_PACKAGE_NAME "/usr/share/droidvm/edk2-gunyah.fd";
bool present(const Json::Value& object, const char* key) { return object.isObject() && object.isMember(key); }
void erase(Json::Value& object, const char* key) { if (object.isObject()) object.removeMember(key); }
Json::Value& child(Json::Value& parent, const char* key) {
    if (!parent[key].isObject()) parent[key] = Json::Value(Json::objectValue);
    return parent[key];
}
Json::Value& array_child(Json::Value& parent, const char* key) {
    if (!parent[key].isArray()) parent[key] = Json::Value(Json::arrayValue);
    return parent[key];
}
int narrow(int64_t value) { return std::bit_cast<int32_t>(static_cast<uint32_t>(value)); }
std::string upper(const std::string& text) {
    UErrorCode status = U_ZERO_ERROR;
    int32_t length = 0;
    u_strFromUTF8(nullptr, 0, &length, text.data(), static_cast<int32_t>(text.size()), &status);
    if (status != U_BUFFER_OVERFLOW_ERROR && U_FAILURE(status)) return text;
    std::u16string wide(static_cast<size_t>(length), u'\0');
    status = U_ZERO_ERROR;
    u_strFromUTF8(wide.data(), length, nullptr, text.data(), static_cast<int32_t>(text.size()), &status);
    if (U_FAILURE(status)) return text;
    status = U_ZERO_ERROR;
    const auto needed = u_strToUpper(nullptr, 0, wide.data(), length, "", &status);
    std::u16string upper(static_cast<size_t>(needed), u'\0');
    status = U_ZERO_ERROR;
    u_strToUpper(upper.data(), needed, wide.data(), length, "", &status);
    if (U_FAILURE(status)) return text;
    std::string result(static_cast<size_t>(needed) * 3, '\0');
    int32_t written = 0;
    status = U_ZERO_ERROR;
    u_strToUTF8(result.data(), static_cast<int32_t>(result.size()), &written, upper.data(), needed, &status);
    if (U_FAILURE(status)) return text;
    result.resize(static_cast<size_t>(written));
    return result;
}
const std::vector<const char*> display_backends{"NONE", "SIMPLEFB", "VIRTIO_GPU"};
const std::vector<const char*> serial_hardware{"SERIAL", "SBSA", "VIRTIO_CONSOLE"};
const std::vector<const char*> serial_backends{"SINK", "APP_CONSOLE", "FILE", "UNIX", "UNIX_STREAM", "PTY", "STDOUT", "SYSLOG", "USB_ACM"};
const std::vector<const char*> peripheral_types{"VIRTIO_SOUND", "INTEL_HDA", "VIRTIO_CAMERA", "XHCI_USB", "VIRTIO_GYROSCOPE", "VIRTIO_GNSS", "VIRTIO_VIBRATOR", "USB_CAMERA", "GOLDFISH_BATTERY", "SCREEN_ROTATION"};
constexpr const char* gpu0 = "gpu-0";
constexpr const char* simplefb = "simplefb";

void migrate_boot(Json::Value& item) {
    if (present(item, "boot")) return;
    const bool legacy = present(item, "use_uefi") || !string(item, "kernel").empty() || !string(item, "initrd").empty() ||
        !string(item, "cmdline").empty() || !string(item, "bios").empty();
    if (!legacy) return;
    auto& boot = child(item, "boot");
    auto uefi = boolean(item, "use_uefi", true);
    // Legacy QEMU: use_uefi=false + bios + no kernel booted custom firmware.
    if (!uefi && string(item, "kernel").empty() && !string(item, "bios").empty()) uefi = true;
    boot["protocol"] = uefi ? "uefi" : "linux";
    child(boot, "uefi")["firmware"] = string(item, "bios");
    child(boot, "linux")["kernel"] = string(item, "kernel");
    child(boot, "linux")["initrd"] = string(item, "initrd");
    child(boot, "linux")["cmdline"] = string(item, "cmdline");
}
void migrate_nic_forwards(Json::Value& item) {
    const auto& forwards = member(item, "port_forwards");
    const auto& nics = member(item, "networks");
    if (!present(item, "port_forwards") || !forwards.isArray() || forwards.empty() || !present(item, "networks") || !nics.isArray()) {
        erase(item, "port_forwards");
        return;
    }
    // Forwards were keyed by network only; they land on its first NIC.
    std::map<std::string, Json::ArrayIndex> nic_by_network;
    for (Json::ArrayIndex i = 0; i < nics.size(); ++i) {
        if (!nics[i].isObject()) continue;
        const auto id = string(nics[i], "network_id");
        if (!id.empty()) nic_by_network.emplace(id, i);
    }
    const auto rows = forwards;
    for (const auto& forward : rows) {
        if (!forward.isObject() || !boolean(forward, "enabled", true)) continue;
        const auto at = nic_by_network.find(string(forward, "network_id"));
        if (at == nic_by_network.end()) continue;
        auto& lease = child(item["networks"][at->second], "dhcp4_lease");
        lease["enabled"] = true; // offset is allocated at start
        auto proto = string(forward, "protocol", "tcp");
        if (proto.empty()) proto = "tcp";
        Json::Value row;
        row["proto"] = proto;
        row["host"] = std::to_string(integer(forward, "host_port", 0));
        row["guest"] = std::to_string(integer(forward, "guest_port", 0));
        array_child(lease, "forwards").append(std::move(row));
    }
    erase(item, "port_forwards");
}
Json::Value& screen(Json::Value& item, const char* id) { return child(child(item, "screens"), id); }
const Json::Value* find_screen(const Json::Value& item, const char* id) {
    const auto& screens = member(item, "screens");
    if (!screens.isObject() || !screens[id].isObject()) return nullptr;
    return &screens[id];
}
void migrate_screens(Json::Value& item) {
    const bool pre_screens = !present(item, "screens");
    if (pre_screens) {
        const auto display = boolean(item, "display_enabled", false);
        const auto backend = java_enum(item, "display_backend", "NONE", display_backends);
        const auto want_native = boolean(item, "native_display_enabled", false), want_vnc = boolean(item, "vnc_enabled", false);
        const auto gpu_enabled = boolean(item, "gpu_enabled", false);
        const char* bound = nullptr;
        if (display && backend == "VIRTIO_GPU") bound = gpu0;
        else if (display && backend == "SIMPLEFB") bound = simplefb;
        if (!bound && want_vnc && !want_native && gpu_enabled) bound = gpu0;
        screen(item, gpu0)["enabled"] = bound == gpu0;
        screen(item, simplefb)["enabled"] = bound == simplefb;
        screen(item, gpu0)["exporter"] = "none";
        screen(item, simplefb)["exporter"] = "none";
        const char* exporter = want_native ? "native" : want_vnc ? "vnc" : "none";
        if (bound && std::string(exporter) != "none") screen(item, bound)["exporter"] = exporter;
        const char* home = bound ? bound : gpu_enabled ? gpu0 : simplefb;
        const auto host = string(item, "vnc_host"), password = string(item, "vnc_password");
        const auto port = integer(item, "vnc_port", -1);
        const auto auth = boolean(item, "vnc_password_auth", false);
        auto& vnc = child(screen(item, home), "vnc");
        vnc["host"] = host; vnc["port"] = Json::Int64(port);
        vnc["password_auth"] = auth; vnc["password"] = password;
        for (const char* key : {"display_enabled", "display_backend", "native_display_enabled", "vnc_enabled",
                                "vnc_host", "vnc_port", "vnc_password_auth", "vnc_password"}) erase(item, key);
    }
    constexpr std::array geometry{"display_width", "display_height", "display_refresh_rate", "display_dpi_h", "display_dpi_v"};
    bool legacy = false;
    for (const char* key : geometry) legacy = legacy || present(item, key);
    if (legacy) {
        const auto width = integer(item, "display_width", 1280), height = integer(item, "display_height", 720);
        const auto refresh = integer(item, "display_refresh_rate", 120);
        const auto dpi_h = integer(item, "display_dpi_h", 160), dpi_v = integer(item, "display_dpi_v", 160);
        auto& gpu = screen(item, gpu0);
        gpu["width"] = Json::Int64(width); gpu["height"] = Json::Int64(height); gpu["refresh_rate"] = Json::Int64(refresh);
        gpu["dpi_h"] = Json::Int64(dpi_h); gpu["dpi_v"] = Json::Int64(dpi_v);
        auto& fb = screen(item, simplefb);
        fb["width"] = Json::Int64(width); fb["height"] = Json::Int64(height); fb["poll_hz"] = Json::Int64(30);
        for (const char* key : geometry) erase(item, key);
    }
    if (!pre_screens && !present(item, "gpu_enabled")) return;
    const auto accelerated = boolean(item, "gpu_enabled", false);
    const auto* gpu = find_screen(item, gpu0);
    if (!accelerated && gpu && boolean(*gpu, "enabled", false)) item["gpu_backend"] = "gpu_2d";
    erase(item, "gpu_enabled");
}
void ensure_serial_defaults(Json::Value& item) {
    auto& ports = array_child(item, "serial_ports");
    std::array<bool, 5> have{};
    bool console = false;
    for (const auto& port : ports) {
        const auto num = narrow(integer(port, "num", 1));
        if (java_enum(port, "hardware", "SERIAL", serial_hardware) == "SERIAL" && num >= 1 && num < 5) have[static_cast<size_t>(num)] = true;
        if (boolean(port, "console", false)) console = true;
    }
    for (int num = 1; num < 5; ++num) {
        if (have[static_cast<size_t>(num)]) continue;
        Json::Value port;
        port["hardware"] = "serial"; port["num"] = num;
        port["backend"] = num == 1 ? "app_console" : "sink";
        // The console is single-select; never add a second flag.
        if (num == 1 && !console) port["console"] = true;
        port["fixed"] = true;
        ports.append(std::move(port));
    }
}
std::vector<Json::ArrayIndex> controllers(const Json::Value& item) {
    std::vector<Json::ArrayIndex> result;
    const auto& rows = member(item, "peripherals");
    if (!rows.isArray()) return result;
    for (Json::ArrayIndex i = 0; i < rows.size(); ++i)
        if (java_enum(rows[i], "type", "VIRTIO_SOUND", peripheral_types) == "XHCI_USB") result.push_back(i);
    return result;
}
int64_t controller_index(const std::string& id) {
    if (!id.starts_with("xhci-")) return -1;
    try { return java_long(std::string_view(id).substr(5)); } catch (const std::invalid_argument&) { return -1; }
}
std::string next_controller_id(Json::Value& item) {
    auto next = integer(item, "xhci_next", 0);
    for (const auto index : controllers(item)) {
        const auto value = controller_index(string(item["peripherals"][index], "id"));
        if (value >= next) next = static_cast<int64_t>(static_cast<uint64_t>(value) + 1);
    }
    item["xhci_next"] = Json::Int64(static_cast<int64_t>(static_cast<uint64_t>(next) + 1));
    return "xhci-" + std::to_string(next);
}
void migrate_xhci(Json::Value& item) {
    // Ids first, so a half-converted entry has one before anything counts.
    for (const auto index : controllers(item)) {
        if (!string(item["peripherals"][index], "id").empty()) continue;
        const auto id = next_controller_id(item);
        item["peripherals"][index]["id"] = id;
    }
    if (!controllers(item).empty()) return;
    // The counter proves this fold already ran; never regrow a removed controller.
    if (integer(item, "xhci_next", -1) >= 0 || !boolean(item, "usb", false)) return;
    Json::Value controller;
    controller["type"] = "xhci_usb";
    controller["id"] = next_controller_id(item);
    controller["usb2_ports"] = 8; controller["usb3_ports"] = 8;
    array_child(item, "peripherals").append(std::move(controller));
}
}
std::string java_enum(const Json::Value& object, const char* key, const char* fallback, const std::vector<const char*>& names) {
    const auto& field = member(object, key);
    if (!field.isString()) return fallback;
    const auto name = upper(field.asString());
    for (const auto* candidate : names) if (name == candidate) return name;
    return fallback;
}
Json::Value migrate_vm(Json::Value item) {
    if (!item.isObject()) throw std::invalid_argument("VM config must be an object");
    if (!item.isMember("use_uefi") && string(item, "kernel") == edk2_firmware) {
        item["use_uefi"] = true;
        item.removeMember("kernel");
    }
    migrate_boot(item);
    migrate_nic_forwards(item);
    migrate_screens(item);
    ensure_serial_defaults(item);
    migrate_xhci(item);
    return item;
}
Json::Value vm_streams(const Json::Value& config) {
    Json::Value result(Json::arrayValue);
    for (const char* name : {"stdout", "stderr", "stdio"}) result.append(name);
    const auto backend = java_enum(config, "backend", "CROSVM", {"CROSVM", "QEMU", "AVF"});
    if (backend == "QEMU") {
        result.append("uart");
        if (boolean(config, "agent_mode", false)) result.append("agent");
        return result;
    }
    if (backend == "AVF") {
        result.append("uart");
        return result;
    }
    // One text console per app-console serial port, as CrosvmBackendInstance.
    std::set<std::string> seen;
    for (const auto& port : member(config, "serial_ports")) {
        if (java_enum(port, "backend", "SINK", serial_backends) != "APP_CONSOLE") continue;
        const auto hardware = java_enum(port, "hardware", "SERIAL", serial_hardware);
        const auto num = std::to_string(narrow(integer(port, "num", 1)));
        const auto name = (hardware == "SBSA" ? "sbsa" : hardware == "VIRTIO_CONSOLE" ? "vcon" : "serial") + num;
        if (seen.insert(name).second) result.append(name);
    }
    return result;
}
namespace {
// Display text for a host access finding: valid UTF-8 without control characters, bounded.
std::string display(const std::string& text) {
    constexpr size_t limit = 512;
    std::string result;
    size_t i = 0;
    while (i < text.size() && result.size() < limit) {
        const auto lead = static_cast<unsigned char>(text[i]);
        const size_t length = lead < 0x80 ? 1 : (lead & 0xe0) == 0xc0 ? 2 : (lead & 0xf0) == 0xe0 ? 3 : (lead & 0xf8) == 0xf0 ? 4 : 0;
        bool valid = length != 0 && length <= text.size() - i && (length > 1 || (lead >= 0x20 && lead != 0x7f));
        for (size_t j = 1; valid && j < length; ++j) valid = (static_cast<unsigned char>(text[i + j]) & 0xc0) == 0x80;
        if (!valid) { result += '?'; ++i; continue; }
        result.append(text, i, length);
        i += length;
    }
    if (i < text.size()) result += "...";
    return result;
}
Json::Value finding(const char* kind, const std::string& option, const std::string& value) {
    Json::Value row(Json::objectValue);
    row["kind"] = kind; row["option"] = display(option); row["value"] = display(value);
    return row;
}
// The VM backends accept both arrays and objects for these lists.
template<class Visit> void entries(const Json::Value& value, const std::string& key, Visit visit) {
    if (value.isArray()) {
        for (Json::ArrayIndex i = 0; i < value.size(); ++i) visit(key + "[" + std::to_string(i) + "]", value[i]);
    } else if (value.isObject()) {
        for (const auto& name : value.getMemberNames()) visit(key + "." + name, value[name]);
    }
}
// Exactly the entries crosvm and QEMU export.
bool exported_dir(const Json::Value& dir) { return !string(dir, "path").empty() && !string(dir, "tag").empty(); }
// A superset of the entries the VM process environment receives.
bool environment_entry(const Json::Value& entry) { return entry.isString() && entry.asString().find('=') != std::string::npos; }
bool host_serial_port(const Json::Value& port) {
    const auto backend = java_enum(port, "backend", "SINK", serial_backends);
    return (backend == "FILE" || backend == "UNIX" || backend == "UNIX_STREAM" || backend == "PTY") && !string(port, "path").empty();
}
bool extra_arguments(const Json::Value& extra) { return (extra.isArray() || extra.isObject()) ? !extra.empty() : !extra.isNull(); }
struct BootFile { const char* section; const char* key; };
constexpr BootFile boot_files[] = {{"uefi", "firmware"}, {"uefi", "vars"}, {"linux", "kernel"}, {"linux", "initrd"}};
}
Json::Value vm_host_access(const Json::Value& vm, const TrustedPath& trusted_boot_file) {
    Json::Value result(Json::arrayValue);
    // QEMU exports a directory as its own (root) user; crosvm maps it to the app unless root_access.
    const bool qemu = java_enum(vm, "backend", "CROSVM", {"CROSVM", "QEMU", "AVF"}) == "QEMU";
    entries(member(vm, "shared_dirs"), "shared_dirs", [&](const std::string& option, const Json::Value& dir) {
        if (!exported_dir(dir)) return;
        auto row = finding("shared_dir", option, string(dir, "path") + " (tag " + string(dir, "tag") + ")");
        row["root_access"] = qemu || boolean(dir, "root_access", false);
        result.append(std::move(row));
    });
    const auto& environment = member(vm, "environment_variables");
    if (environment.isArray()) for (Json::ArrayIndex i = 0; i < environment.size(); ++i) {
        if (environment_entry(environment[i]))
            result.append(finding("environment_variable", "environment_variables[" + std::to_string(i) + "]", environment[i].asString()));
    }
    const auto& extra = member(vm, "extra_options");
    if (extra.isArray() || extra.isObject()) {
        entries(extra, "extra_options", [&](const std::string& option, const Json::Value& argument) {
            result.append(finding("extra_option", option, argument.isString() ? argument.asString() : "(not a string)"));
        });
    } else if (!extra.isNull()) result.append(finding("extra_option", "extra_options", "(invalid)"));
    const auto& ports = member(vm, "serial_ports");
    if (ports.isArray()) for (Json::ArrayIndex i = 0; i < ports.size(); ++i) {
        if (host_serial_port(ports[i]))
            result.append(finding("serial_port", "serial_ports[" + std::to_string(i) + "]",
                java_enum(ports[i], "backend", "SINK", serial_backends) + " " + string(ports[i], "path")));
    }
    if (trusted_boot_file) {
        const auto& boot = member(vm, "boot");
        for (const auto& file : boot_files) {
            const auto path = string(member(boot, file.section), file.key);
            if (!path.empty() && !trusted_boot_file(path))
                result.append(finding("boot_file", std::string("boot.") + file.section + "." + file.key, path));
        }
    }
    return result;
}
Json::Value strip_vm_host_access(Json::Value vm, const TrustedPath& trusted_boot_file) {
    if (!vm.isObject()) return vm;
    // Change only what vm_host_access reports, so a configuration without findings stays identical.
    bool exported = false;
    entries(member(vm, "shared_dirs"), "", [&](const std::string&, const Json::Value& dir) { exported = exported || exported_dir(dir); });
    if (exported) vm.removeMember("shared_dirs");
    bool assignments = false;
    if (member(vm, "environment_variables").isArray())
        for (const auto& entry : member(vm, "environment_variables")) assignments = assignments || environment_entry(entry);
    if (assignments) vm.removeMember("environment_variables");
    if (extra_arguments(member(vm, "extra_options"))) vm.removeMember("extra_options");
    if (member(vm, "serial_ports").isArray()) {
        for (auto& port : vm["serial_ports"]) {
            if (!host_serial_port(port)) continue;
            // A PTY without a path is allocated by the VMM; the other backends become a sink.
            if (java_enum(port, "backend", "SINK", serial_backends) != "PTY") port["backend"] = "sink";
            port.removeMember("path");
        }
    }
    if (trusted_boot_file && member(vm, "boot").isObject()) {
        auto& boot = vm["boot"];
        for (const auto& file : boot_files) {
            if (!member(boot, file.section).isObject()) continue;
            auto& section = boot[file.section];
            const auto path = string(section, file.key);
            if (!path.empty() && !trusted_boot_file(path)) section.removeMember(file.key);
        }
    }
    return vm;
}
}
