// SPDX-License-Identifier: GPL-3.0-or-later
// Port of daemon/vm/backend/CrosvmBackendInstance.buildCommand and the
// launch environment. DataItem semantics as in store/vm_config.cpp.
#include "crosvm_command.h"
#include "command_common.h"
#include "gnss_port.h"
#include <algorithm>
#include <bit>
#include <cctype>
#include <climits>
#include <set>
#include <stdexcept>

namespace droidvm::vm {
namespace {
using namespace command;
const Names gpu_apis{"NONE", "VULKAN", "EGL", "OPENGLES", "ANGLE", "VULKAN_SYSTEM", "VULKAN_TURNIP", "VULKAN_PANVK", "DRM2KGSL", "VULKAN_RADV_XCLIPSE", "VULKAN_CUSTOM"};
const Names gpu_modes{"NONE", "OPENGL", "VULKAN", "NATIVE"};
const Names blit_providers{"TURNIP", "PANVK", "SYSTEM", "OFF", "RADV_XCLIPSE", "CUSTOM"};
const Names lend_modes{"DISABLED", "SINGLE", "CHUNKED"};
const Names sound_modes{"SPEAKER", "MICROPHONE"};
const Names sound_buffers{"LOW", "NORMAL", "SAFE"};
const Names sound_underruns{"SILENCE", "REPEAT", "WSOLA", "LPC"};
const Names serial_hardware{"SERIAL", "SBSA", "VIRTIO_CONSOLE"};
const Names serial_backends{"SINK", "APP_CONSOLE", "FILE", "UNIX", "UNIX_STREAM", "PTY", "STDOUT", "SYSLOG", "USB_ACM"};
const Names kms_planes{"SPLIT", "SINGLE"};
const Names virtio_transports{"PCI", "MMIO", "CUSTOM"};
// VmmLogLevel: what --log-level crosvm does with no flag, and what a filter
// may be at most.
constexpr const char* vmm_log_level_key = "log_level";
constexpr const char* vmm_log_level_default = "info";
constexpr size_t vmm_log_level_max = 256;
bool vmm_level(const std::string& text) {
    const auto l = lower(text);
    return l == "off" || l == "error" || l == "warn" || l == "info" || l == "debug" || l == "trace";
}
bool vmm_target(const std::string& text) {
    if (text.empty()) return false;
    for (const char c : text)
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '-' || c == '.' || c == ':' || c == '*')) return false;
    return true;
}
// VpuDecoderBackend / VpuEncoderBackend (the same three names).
const Names vpu_backends{"MEDIACODEC", "AUTO", "MSM_VIDC"};
// CrosvmBackendInstance.quotable: a value inside a double-quoted crosvm key
// cannot carry its own quote or an escape, so a backslash becomes a space and
// a double quote a single one.
std::string quotable(std::string value) {
    for (auto& c : value) {
        if (c == '\\') c = ' ';
        else if (c == '"') c = '\'';
    }
    return value;
}
// NativeDisplay.MOTION_DEVICE_NAME
constexpr const char* motion_device_name = "DroidVM Motion Sensors";
// NativeDisplay.VIBRATOR_DEVICE_NAME
constexpr const char* vibrator_device_name = "DroidVM Vibrator";
// Guards loops that Java would only finish by exhausting its heap.
constexpr int64_t max_cpu_entries = 1 << 20;

int narrow(int64_t value) { return std::bit_cast<int32_t>(static_cast<uint32_t>(value)); }
// String.split(literal) without trailing empties; callers skip empties anyway.
std::vector<std::string> split(const std::string& text, char separator) {
    std::vector<std::string> parts;
    size_t begin = 0;
    while (true) {
        const auto at = text.find(separator, begin);
        parts.push_back(text.substr(begin, at == std::string::npos ? std::string::npos : at - begin));
        if (at == std::string::npos) break;
        begin = at + 1;
    }
    return parts;
}
std::optional<int64_t> parse_long(const std::string& text) {
    try { return config::java_long(text); } catch (const std::invalid_argument&) { return std::nullopt; }
}
// Integer.parseInt
std::optional<int32_t> parse_int(const std::string& text) {
    const auto value = parse_long(text);
    if (!value || *value < INT32_MIN || *value > INT32_MAX) return std::nullopt;
    return static_cast<int32_t>(*value);
}
// --- CpuUtils / CpuPlacementPlan ---
using CpuList = std::vector<int32_t>;
CpuList parse_cpu_set(const std::string& spec) {
    std::set<int32_t> set;
    for (auto part : split(spec, ',')) {
        part = trim(part);
        if (part.empty()) continue;
        const auto dash = part.find('-', 1);
        if (dash == std::string::npos) {
            if (const auto value = parse_int(part)) set.insert(*value);
            continue;
        }
        const auto lo = parse_int(trim(part.substr(0, dash))), hi = parse_int(trim(part.substr(dash + 1)));
        if (!lo || !hi || *lo > *hi) continue;
        if (int64_t(*hi) - *lo >= max_cpu_entries || *hi == INT32_MAX) throw std::runtime_error("CPU set range too large");
        for (int32_t i = *lo; i <= *hi; ++i) set.insert(i);
        if (static_cast<int64_t>(set.size()) > max_cpu_entries) throw std::runtime_error("CPU set too large");
    }
    return {set.begin(), set.end()};
}
// CpuUtils.compactRanges(joinCsv(sorted)), including its int overflow at MAX_VALUE.
std::string compact_ranges(CpuList nums) {
    std::sort(nums.begin(), nums.end());
    nums.erase(std::unique(nums.begin(), nums.end()), nums.end());
    if (nums.empty()) return "";
    std::string out;
    int32_t start = nums[0], prev = start;
    for (size_t i = 1; i <= nums.size(); ++i) {
        const int32_t cur = i < nums.size() ? nums[i] : INT32_MIN;
        if (cur == static_cast<int32_t>(static_cast<uint32_t>(prev) + 1)) { prev = cur; continue; }
        if (!out.empty()) out += ',';
        if (start == prev) out += decimal(start);
        else out += decimal(start) + "-" + decimal(prev);
        start = prev = cur;
    }
    return out;
}
std::map<int32_t, CpuList> parse_affinity(const std::string& spec) {
    std::map<int32_t, CpuList> out;
    if (trim(spec).empty()) return out;
    for (auto assignment : split(spec, ':')) {
        assignment = trim(assignment);
        if (assignment.empty()) continue;
        const auto eq = assignment.find('=');
        if (eq == std::string::npos || eq == 0) continue;
        const auto vcpu = parse_int(trim(assignment.substr(0, eq)));
        if (!vcpu || *vcpu < 0) continue;
        auto hosts = parse_cpu_set(assignment.substr(eq + 1));
        if (hosts.empty()) continue;
        out[*vcpu] = std::move(hosts);
    }
    return out;
}
// CpuPlacementPlan.autoAffinity (cpu_pin_auto): one host core per vCPU on this
// phone. The vcpus strongest cores (capacity, then maximum frequency, then the
// higher index), leaving cpu0 and cpu1 to Android while the rest are enough,
// given out in ascending core order so vCPU 0 gets the weakest. Empty (no
// pinning) when the phone has fewer cores than vCPUs. For a guest that must
// not float: an XNU guest on Gunyah flushes some TLB entries on the current
// physical core only, so a vCPU the hypervisor moves leaves stale ones behind.
std::map<int32_t, CpuList> auto_affinity(int64_t vcpus, const std::vector<CpuCore>& cores) {
    std::map<int32_t, CpuList> out;
    const auto count = static_cast<int64_t>(cores.size());
    if (vcpus < 1 || count < vcpus) return out;
    std::vector<CpuCore> pool;
    for (const auto& core : cores)
        if (core.index > 1 || count - 2 < vcpus) pool.push_back(core);
    std::sort(pool.begin(), pool.end(), [](const CpuCore& a, const CpuCore& b) {
        if (a.capacity != b.capacity) return a.capacity > b.capacity;
        if (a.max_frequency_khz != b.max_frequency_khz) return a.max_frequency_khz > b.max_frequency_khz;
        return a.index > b.index;
    });
    std::set<int32_t> chosen;
    for (int64_t i = 0; i < vcpus; ++i) chosen.insert(pool[static_cast<size_t>(i)].index);
    int32_t vcpu = 0;
    for (const auto index : chosen) out[vcpu++] = CpuList{index};
    return out;
}
// A disk row's "options": extra crosvm disk parameters, comma-separated
// key[=value] pairs appended after the daemon's own. Only parameters that
// cannot reach the host are taken: a key of [a-z0-9_-] and a value of
// [A-Za-z0-9_.:+-] (so no path), and never path or backing-chain, which would
// replace the retained descriptor and chain the daemon hands crosvm. A key the
// daemon already set (lock, ro, type) or one given twice keeps its first value.
std::string disk_option_key(std::string key) {
    for (auto& c : key) c = c == '_' ? '-' : static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return key;
}
// Appends option unless its key is already in keys; the daemon's own options go through here first.
void append_disk_option(std::string& arg, std::set<std::string>& keys, const std::string& option) {
    const auto eq = option.find('=');
    if (!keys.insert(disk_option_key(option.substr(0, eq))).second) return;
    arg += ',';
    arg += option;
}
// The options that pass, trimmed and in order; each dropped one is described in warnings.
std::vector<std::string> accepted_disk_options(const std::string& options, std::vector<std::string>& warnings) {
    std::vector<std::string> accepted;
    for (auto option : split(options, ',')) {
        option = trim(option);
        if (option.empty()) continue;
        const auto eq = option.find('=');
        const auto key = trim(option.substr(0, eq));
        const auto value = eq == std::string::npos ? std::string() : trim(option.substr(eq + 1));
        const char* why = nullptr;
        if (key.empty() || !std::all_of(key.begin(), key.end(), [](unsigned char c) {
                return std::islower(c) || std::isdigit(c) || c == '_' || c == '-'; }))
            why = "the key is not a crosvm disk parameter name";
        else if (eq != std::string::npos && (value.empty() || !std::all_of(value.begin(), value.end(), [](unsigned char c) {
                return std::isalnum(c) || c == '_' || c == '.' || c == ':' || c == '+' || c == '-'; })))
            why = "the value may only hold letters, digits and _ . : + -";
        else if (const auto normal = disk_option_key(key); normal == "path" || normal == "backing-chain")
            why = "the daemon sets the disk's file and backing chain itself";
        if (why) {
            warnings.push_back("disk option '" + option + "' dropped: " + why);
            continue;
        }
        accepted.push_back(eq == std::string::npos ? key : key + "=" + value);
    }
    return accepted;
}
void append_disk_options(std::string& arg, std::set<std::string>& keys, const std::string& options,
                         std::vector<std::string>& warnings) {
    for (const auto& option : accepted_disk_options(options, warnings)) append_disk_option(arg, keys, option);
}
// CpuPlacementPlan.formatAffinity: "vcpu=cores:vcpu=cores", ranges compacted.
std::string format_affinity(const std::map<int32_t, CpuList>& affinity) {
    std::string text;
    for (const auto& [vcpu, hosts] : affinity) {
        if (hosts.empty()) continue;
        if (!text.empty()) text += ':';
        text += decimal(vcpu) + "=" + compact_ranges(hosts);
    }
    return text;
}
std::map<int32_t, int64_t> parse_capacity(const std::string& spec) {
    std::map<int32_t, int64_t> out;
    for (auto pair : split(spec, ',')) {
        pair = trim(pair);
        if (pair.empty()) continue;
        const auto eq = pair.find('=');
        if (eq == std::string::npos || eq == 0) continue;
        const auto vcpu = parse_int(trim(pair.substr(0, eq)));
        if (!vcpu) continue;
        const auto cap = parse_long(trim(pair.substr(eq + 1)));
        if (cap && *vcpu >= 0 && *cap > 0) out[*vcpu] = *cap;
    }
    return out;
}
// CpuPlacementPlan.perfRequestsFit: crosvm's virtual cpufreq needs every vCPU
// below cpu_count bound, and each one's host cores in a single frequency
// domain (it reads each core's frequency table and panics when a vCPU's cores
// differ, or when a vCPU has none). A core of unknown frequency has no table.
bool perf_requests_fit(const std::map<int32_t, CpuList>& affinity, int64_t vcpus, const HostFacts& host) {
    std::map<int, int64_t> frequency;
    for (const auto& core : host.cpu_cores) if (core.max_frequency_khz > 0) frequency[core.index] = core.max_frequency_khz;
    for (int64_t vcpu = 0; vcpu < vcpus; ++vcpu) {
        if (vcpu > INT32_MAX) return false;
        const auto bound = affinity.find(static_cast<int32_t>(vcpu));
        if (bound == affinity.end() || bound->second.empty()) return false;
        int64_t domain = 0;
        for (const auto cpu : bound->second) {
            const auto at = frequency.find(cpu);
            if (at == frequency.end() || (domain != 0 && domain != at->second)) return false;
            domain = at->second;
        }
    }
    return true;
}
// pin_default: whether a VM that does not mention cpu_pin_auto is pinned.
void cpu_placement(const Json::Value& item, const HostFacts& host, bool pin_default, std::vector<std::string>& args) {
    auto affinity = parse_affinity(string(item, "cpu_affinity", ""));
    // CpuPlacementPlan.of: with no affinity of its own, cpu_pin_auto still pins
    // one core per vCPU, chosen on this phone; capacity, clusters and the
    // virtual cpufreq then follow as for any pinned VM.
    if (affinity.empty() && boolean(item, "cpu_pin_auto", pin_default))
        affinity = auto_affinity(std::max<int64_t>(integer(item, "cpu_count", 1), 1), host.cpu_cores);
    if (affinity.empty()) return;
    std::map<int32_t, int64_t> capacity;
    std::vector<CpuList> clusters;
    if (boolean(item, "cpu_topology_auto", true)) {
        std::map<int, int64_t> by_index;
        for (const auto& core : host.cpu_cores) by_index[core.index] = core.capacity;
        for (const auto& [vcpu, hosts] : affinity) {
            int64_t min = 0;
            for (const auto cpu : hosts) {
                const auto at = by_index.find(cpu);
                if (at == by_index.end() || at->second <= 0) continue;
                min = min == 0 ? at->second : std::min(min, at->second);
            }
            if (min > 0) capacity[vcpu] = min;
        }
        const int vcpus = narrow(std::max<int64_t>(integer(item, "cpu_count", 1), 1));
        std::map<int64_t, CpuList> by_capacity;
        for (const auto& [vcpu, cap] : capacity) by_capacity[cap].push_back(vcpu);
        if (!by_capacity.empty()) {
            if (vcpus > max_cpu_entries) throw std::runtime_error("vCPU count too large for cluster derivation");
            auto& weakest = by_capacity.begin()->second;
            for (int vcpu = 0; vcpu < vcpus; ++vcpu) if (!capacity.contains(vcpu)) weakest.push_back(vcpu);
            std::sort(weakest.begin(), weakest.end());
            for (auto& [cap, members] : by_capacity) clusters.push_back(members);
        }
    } else {
        capacity = parse_capacity(string(item, "cpu_capacity", ""));
        for (const auto& group : split(string(item, "cpu_clusters", ""), ';')) {
            auto members = parse_cpu_set(group);
            if (!members.empty()) clusters.push_back(std::move(members));
        }
    }
    auto text = format_affinity(affinity);
    args.push_back("--cpu-affinity");
    args.push_back(text);
    if (!capacity.empty()) {
        text.clear();
        for (const auto& [vcpu, cap] : capacity) {
            if (!text.empty()) text += ',';
            text += decimal(vcpu) + "=" + decimal(cap);
        }
        args.push_back("--cpu-capacity");
        args.push_back(text);
    }
    if (clusters.size() > 1) {
        for (const auto& cluster : clusters) {
            if (cluster.empty()) continue;
            args.push_back("--cpu-cluster");
            args.push_back(compact_ranges(cluster));
        }
    }
    // Per-vCPU performance requests: skipped on Exynos/KVM where --virt-cpufreq-upstream
    // emits OPP DT nodes without a clocks property (causing cpufreq-dt probe failures in
    // stock Linux guests) while host EAS already scales vCPU frequencies natively.
    if (!(host.has_sgpu.has_value() && *host.has_sgpu) && boolean(item, "cpu_perf_requests", true) &&
        perf_requests_fit(affinity, std::max<int64_t>(integer(item, "cpu_count", 1), 1), host))
        args.push_back("--virt-cpufreq-upstream");
}

// --- VMScreenConfig ---
bool has_gpu_device(const Json::Value& config) { return screen_enabled(config, gpu0); }
// DisplayTransportCap.optionsFor; tokens double as identities.
std::vector<const char*> transport_options(const std::string& id, const std::string& exporter) {
    if (exporter == "NATIVE") return id == gpu0 ? std::vector<const char*>{"cpu", "gpu", "zero"} : std::vector<const char*>{"cpu", "gpu"};
    if (exporter == "VNC") return {"cpu", "gpu", "gpu-hw"};
    // crosvm refuses gpu here: it forbids the encoder, and WebRTC sends nothing without one.
    if (exporter == "WEBRTC") return {"cpu", "gpu-hw"};
    return {};
}
bool transport_implemented(const std::string& exporter, const std::string& cap) {
    if (exporter == "NATIVE") return cap == "cpu" || cap == "gpu";
    if (exporter == "VNC") return cap == "cpu" || cap == "gpu" || cap == "gpu-hw";
    if (exporter == "WEBRTC") return cap == "cpu" || cap == "gpu-hw";
    return false;
}
std::string transport_default(const std::string& id, const std::string& exporter) {
    std::string best = "cpu";
    for (const char* option : transport_options(id, exporter)) if (transport_implemented(exporter, option)) best = option;
    return best;
}
// VMScreenConfig.getTransportCap
std::string transport_cap(const Screen& screen) {
    const auto exporter = screen.exporter();
    const auto stored = lower(string(*screen.item, "transport_cap", ""));
    for (const char* option : transport_options(screen.id, exporter)) if (stored == option) return stored;
    return transport_default(screen.id, exporter);
}
// DisplayTransportCap.emittedToken
std::optional<std::string> emitted_token(const Screen& screen) {
    const auto exporter = screen.exporter();
    const auto options = transport_options(screen.id, exporter);
    const auto ceiling = transport_cap(screen), top = transport_default(screen.id, exporter);
    int ceiling_at = -1, top_at = -1;
    for (int i = 0; i < static_cast<int>(options.size()); ++i) {
        if (ceiling == options[i]) ceiling_at = i;
        if (top == options[i]) top_at = i;
    }
    if (ceiling_at < 0 || ceiling_at >= top_at) return std::nullopt;
    return ceiling;
}
std::string transport_cap_arg(const Screen& screen) {
    const auto token = emitted_token(screen);
    return token ? ",transport-cap=" + *token : "";
}
bool has_gpu_blit_binding(const Json::Value& config) {
    for (const auto& screen : screens_of(config)) {
        if (!screen.enabled() || screen.exporter() == "NONE") continue;
        const auto exporter = screen.exporter();
        if (exporter == "NATIVE" || ((exporter == "VNC" || exporter == "WEBRTC") && transport_cap(screen) != "cpu")) return true;
    }
    return false;
}

std::string gpu_mode(const Json::Value& item) {
    const auto mode = java_enum(item, "gpu_mode", "NONE", gpu_modes);
    if (mode != "NONE") return mode;
    const auto api = java_enum(item, "gpu_api", "NONE", gpu_apis);
    if (api == "EGL" || api == "OPENGLES" || api == "ANGLE") return "OPENGL";
    if (api == "VULKAN" || api == "VULKAN_SYSTEM" || api == "VULKAN_TURNIP" || api == "VULKAN_PANVK" ||
        api == "VULKAN_RADV_XCLIPSE" || api == "VULKAN_CUSTOM") return "VULKAN";
    if (api == "DRM2KGSL") return "NATIVE";
    return "NONE";
}
void guest_pool_options(std::string& pre_alloc, const Json::Value& item, int64_t guest_pool) {
    if (guest_pool <= 0) return;
    const auto step = integer(item, "gpu_guest_step_mb", 0);
    if (!pre_alloc.empty()) pre_alloc += ',';
    pre_alloc += "gpu-guest-mb=" + decimal(guest_pool);
    pre_alloc += ",gpu-guest-prealloc-mb=" + decimal(integer(item, "gpu_guest_prealloc_mb", guest_pool));
    pre_alloc += ",gpu-guest-step-mb=" + decimal(step);
    pre_alloc += ",gpu-guest-max-grants=" + decimal(integer(item, "gpu_guest_max_grants", 0));
}
// GuestPoolSizing.bootGuestPoolMb
int64_t boot_guest_pool_mb(const Json::Value& item) {
    if (!has_gpu_device(item)) return 0;
    const auto pvm = java_enum(item, "protected_vm", "PROTECTED_WITHOUT_FIRMWARE", protections);
    if (pvm == "PROTECTED_NORMAL" || pvm == "PSEUDO_UNPROTECTED") return 0;
    const auto pool = std::max<int64_t>(integer(item, "gpu_guest_pool_mb", 0), 0);
    const auto backend = java_enum(item, "gpu_backend", "NONE", gpu_backends);
    if (backend == "GPU_GFXSTREAM") return boolean(item, "gpu_udmabuf", true) ? pool : 0;
    if (backend == "GPU_VIRGLRENDERER") return pool;
    return 0;
}

// VpuConfig: one App switch for the whole virtio-media transport -- the two
// pools and every media device -- plus the pool sizes. Configs written before
// the keys existed keep the App's own defaults (off, 320/192 MiB); the system
// properties, when set, override the switch and the host pool for this launch.
//
// 320 MiB of media_host holds 26 4K NV12 buffers (12,441,600 B each): the 22
// ffmpeg's v4l2 camera input asks for, plus four. 192 MiB of media_guest
// holds 16: the 11 a 4K encode's driver-owned OUTPUT queue needs, plus five.
// Both are whole 2 MiB huge pages.
constexpr int64_t default_vpu_host_pool_mb = 320; // VpuConfig.DEFAULT_HOST_POOL_MB
constexpr int64_t default_vpu_guest_pool_mb = 192; // VpuConfig.DEFAULT_GUEST_POOL_MB
constexpr int64_t max_vpu_host_pool_mb = 65536; // checkInputField(etMediaHostPoolMb, false, 1, 65536)
struct VpuPlan {
    bool enabled = false;
    int64_t host_pool_mb = default_vpu_host_pool_mb;
    // VpuConfig.hostPoolIsDefaulted: the switch is on and the stored size is
    // one crosvm cannot be given (zero or less, or over the editor's limit).
    std::optional<int64_t> defaulted_from;
};
VpuPlan vpu_plan(const Json::Value& item, const HostFacts& host) {
    VpuPlan plan;
    plan.enabled = boolean(item, "vpu_enabled", false);
    const auto pool = integer(item, "vpu_host_pool_mb", default_vpu_host_pool_mb);
    plan.host_pool_mb = pool > 0 && pool <= max_vpu_host_pool_mb ? pool : default_vpu_host_pool_mb;
    if (plan.host_pool_mb != pool) plan.defaulted_from = pool;
    if (host.virtio_media_override) plan.enabled = *host.virtio_media_override;
    if (host.virtio_media_host_mb_override) {
        plan.host_pool_mb = *host.virtio_media_host_mb_override;
        plan.defaulted_from.reset();
    }
    if (!plan.enabled) plan.defaulted_from.reset();
    return plan;
}
// VpuConfig.guestPoolApplies: a guest-owned pool exists only where the host
// cannot otherwise read guest memory.
bool media_guest_pool_applies(const std::string& protection) {
    return protection == "PROTECTED_PROTECTED" || protection == "PROTECTED_WITHOUT_FIRMWARE";
}

struct Builder {
    const Json::Value& item;
    const CrosvmRun& run;
    const BootPlan& boot;
    const HostFacts& host;
    std::string data_dir;
    std::vector<std::string> args;
    bool gunyah = false;
    std::string vm_id() const { return config::uuid(item); }
    // XRING O1: a Mali GPU, and guests run through XHEE behind /dev/kvm. Two things follow for
    // venus there. The Mali Vulkan driver has no nullDescriptor, so zink cannot run on it and
    // a guest's GL has to stay with virgl; and XHEE maps a guest's memory once, when it starts,
    // so venus' transport buffers have to come from a pool that is part of that memory.
    bool xring_o1() const { return host.soc_name && *host.soc_name == "O1"; }
    // Samsung Exynos / Xclipse (sgpu): importing udmabuf into sgpu triggers a kernel kCFI panic,
    // and pKVM forbids dynamic memslot removal. Venus runs over a static PCI BAR memfd backed by
    // VK_EXT_external_memory_host (AMDGPU_GEM_USERPTR) with udmabuf=false.
    bool xclipse() const { return host.has_sgpu.has_value() && *host.has_sgpu; }
    // VirtioTransport.fromItem: how the guest finds its virtio devices. A
    // config without the key is a PCI VM, what crosvm does with no flag.
    bool mmio() const { return java_enum(item, "virtio_transport", "PCI", virtio_transports) == "MMIO"; }
    // Whether [device_class] (block, input, net, gpu, snd, media, console) goes
    // to virtio-mmio: all of them on an MMIO VM, the ones listed in virtio_mmio
    // on a CUSTOM VM (a guest with drivers for both buses, such as macOS).
    bool mmio_for(const char* device_class) const {
        const auto transport = java_enum(item, "virtio_transport", "PCI", virtio_transports);
        if (transport == "MMIO") return true;
        if (transport != "CUSTOM") return false;
        const auto& list = member(item, "virtio_mmio");
        if (list.isArray()) for (const auto& value : list)
            if (value.isString() && value.asString() == device_class) return true;
        return false;
    }
    // A device the extra options add by hand (e.g. "--virtio-snd").
    bool extra_has(const char* option) const {
        const auto& options = member(item, "extra_options");
        if (options.isArray()) for (const auto& value : options) if (value.isString() && value.asString() == option) return true;
        return false;
    }
    // MotionSensors.rowOf: the first VIRTIO_GYROSCOPE row (crosvm has one motion device).
    const Json::Value* motion_row() const {
        const auto& list = member(item, "peripherals");
        if (!list.isArray()) return nullptr;
        for (const auto& peripheral : list)
            if (java_enum(peripheral, "type", "VIRTIO_SOUND", peripheral_types) == "VIRTIO_GYROSCOPE") return &peripheral;
        return nullptr;
    }
    std::string run_path() const { return path_join(data_dir, "run"); }

    void strace(CrosvmLaunch& launch) { launch.strace_dir = strace_args(item, host, args); }
    void hypervisor_args(const std::string& hypervisor, std::string& def_protected, CrosvmLaunch& launch) {
        args.push_back("--hypervisor");
        if (hypervisor == "KVM") {
            args.push_back("kvm");
            if (xring_o1()) {
                // One --pre-alloc for the whole VM (argh rejects a repeated option): venus'
                // transport pool, and with the VPU switch on the media_host pool the codecs
                // and cameras serve their buffers from, as on Gunyah. No media_guest pool:
                // the host reads this guest's memory.
                std::string pre_alloc;
                if (has_gpu_device(item) && java_enum(item, "gpu_backend", "NONE", gpu_backends) == "GPU_VIRGLRENDERER" &&
                    gpu_mode(item) == "VULKAN") {
                    // Guarded like the Gunyah pools below: a zero pool is a VM that asked for
                    // no pre-allocation, and venus-host-mb=0 is not the same thing -- crosvm
                    // reads it as a reservation request of zero bytes and refuses it, taking
                    // the whole command line down with it.
                    if (const auto pool = integer(item, "gpu_venus_pool_mb", 256); pool > 0)
                        pre_alloc = "venus-host-mb=" + decimal(pool);
                }
                if (const auto vpu = vpu_plan(item, host); vpu.enabled) {
                    if (!pre_alloc.empty()) pre_alloc += ',';
                    pre_alloc += "media-host-mb=" + decimal(vpu.host_pool_mb);
                }
                if (!pre_alloc.empty()) {
                    args.push_back("--pre-alloc");
                    args.push_back(pre_alloc);
                }
            }
            return;
        }
        if (hypervisor == "GENIEZONE") { args.push_back("geniezone"); return; }
        if (hypervisor != "GUNYAH") throw std::invalid_argument("Unsupported hypervisor: " + hypervisor);
        const bool has_gpu = has_gpu_device(item);
        const auto backend = java_enum(item, "gpu_backend", "NONE", gpu_backends);
        const bool gfxstream = has_gpu && backend == "GPU_GFXSTREAM";
        const bool drm2kgsl = has_gpu && backend == "GPU_VIRGLRENDERER" && gpu_mode(item) == "NATIVE";
        const bool venus = has_gpu && backend == "GPU_VIRGLRENDERER" && gpu_mode(item) == "VULKAN";
        args.push_back("gunyah");
        const auto guest_pool = boot_guest_pool_mb(item);
        // One --pre-alloc for the whole VM: argh rejects a repeated option.
        std::string pre_alloc;
        if (gfxstream) {
            const bool udmabuf = boolean(item, "gpu_udmabuf", true);
            const auto host_pool = integer(item, "gpu_host_pool_mb", 0);
            if (host_pool > 0 || udmabuf) {
                pre_alloc = "gfx-host-mb=" + decimal(host_pool);
                if (udmabuf) guest_pool_options(pre_alloc, item, guest_pool);
            }
        }
        const auto pool_args = [&](const char* key, int64_t pool) {
            if (pool > 0) {
                if (!pre_alloc.empty()) pre_alloc += ',';
                pre_alloc += std::string(key) + "=" + decimal(pool);
            }
            guest_pool_options(pre_alloc, item, guest_pool);
        };
        if (drm2kgsl) pool_args("drm-host-mb", integer(item, "gpu_drm2kgsl_pool_mb", 64));
        if (venus) pool_args("venus-host-mb", integer(item, "gpu_venus_pool_mb", 256));
        // The virtio-media pools, from the VPU switch and nothing else: gunyah
        // refuses a virtio-media device without media_host, and no GPU device
        // is needed for either (a VPU-only VM is a real configuration).
        // media_host is consume_system_mem on the crosvm side, inside --mem;
        // media_guest is the guest driver's own pool beside the RAM, only where
        // the host cannot read guest memory, and boot_guest_prealloc_mb()
        // budgets it for the huge-page reserve.
        if (const auto vpu = vpu_plan(item, host); vpu.enabled) {
            if (vpu.defaulted_from)
                launch.warnings.push_back("video acceleration is on with a stored host pool size of " + decimal(*vpu.defaulted_from) +
                    ": using media-host-mb=" + decimal(vpu.host_pool_mb) + " instead, which crosvm requires before it will create a virtio-media device on gunyah");
            if (!pre_alloc.empty()) pre_alloc += ',';
            pre_alloc += "media-host-mb=" + decimal(vpu.host_pool_mb);
            if (const auto guest = boot_media_guest_mb(item); guest > 0) pre_alloc += ",media-guest-mb=" + decimal(guest);
        }
        if (!pre_alloc.empty()) {
            args.push_back("--pre-alloc");
            args.push_back(pre_alloc);
        }
        def_protected = "PROTECTED_WITHOUT_FIRMWARE";
    }
    void disks(CrosvmLaunch& launch) {
        if (!present(item, "disks")) return;
        for (const auto* disk : items(item["disks"])) {
            auto path = string(*disk, "path", "");
            if (path.empty()) continue;
            if (!run.preserve_disk_paths && !run.disk_fds) path = optimized_path(std::move(path), host);
            const bool readonly = boolean(*disk, "readonly", false);
            const auto bus = java_enum(*disk, "bus", "VIRTIO", disk_buses);
            if (bus == "PFLASH") continue; // Not implemented by the legacy crosvm backend either.
            std::string backing;
            if (run.disk_backing_fds && bus != "PMEM") {
                const auto found = run.disk_backing_fds->find(path);
                if (!run.disk_fds || found == run.disk_backing_fds->end() || found->second.size() > 10)
                    throw std::invalid_argument("Missing or excessive retained crosvm backing chain");
                backing = ",backing-chain=[";
                for (const auto fd : found->second) {
                    if (fd < 3) throw std::invalid_argument("Invalid retained crosvm backing descriptor");
                    if (backing.back() != '[') backing += ',';
                    backing += "/proc/self/fd/" + std::to_string(fd);
                }
                backing += ']';
            }
            if (run.disk_fds) {
                const auto found = run.disk_fds->find(path);
                if (found == run.disk_fds->end() || found->second < 3)
                    throw std::invalid_argument("Missing retained crosvm disk descriptor");
                path = "/proc/self/fd/" + std::to_string(found->second);
            }
            auto arg = crosvm_option_value(path) + backing;
            std::set<std::string> keys{"path"};
            if (!backing.empty()) keys.insert("backing-chain");
            if (bus == "SCSI") {
                append_disk_option(arg, keys, "lock=false");
                if (readonly) append_disk_option(arg, keys, "ro=true");
                args.push_back("--scsi-block");
            } else if (bus == "PMEM") {
                if (readonly) append_disk_option(arg, keys, "ro=true");
                args.push_back("--pmem");
            } else if (bus == "CDROM") {
                args.push_back("--scsi-block");
                append_disk_option(arg, keys, "ro=true");
                append_disk_option(arg, keys, "type=cdrom");
                append_disk_option(arg, keys, "lock=false");
            } else if (bus == "VIRTIO") {
                append_disk_option(arg, keys, "lock=false");
                if (readonly) append_disk_option(arg, keys, "ro=true");
                // A disk is the one virtio device crosvm moves to MMIO one at a time.
                args.push_back(mmio_for("block") ? "--virtio-mmio-block" : "--block");
            } else continue;
            append_disk_options(arg, keys, string(*disk, "options", ""), launch.warnings);
            args.push_back(arg);
        }
    }
    void networks(CrosvmLaunch& launch) {
        if (!present(item, "networks")) return;
        for (const auto* net : items(item["networks"])) {
            const auto tap = string(*net, "tap_name", "");
            if (tap.empty()) continue;
            const auto attached = run.nic_transports.find(tap);
            if (attached != run.nic_transports.end() && !attached->second.transport.empty()) {
                if (attached->second.transport == "vhost-user") {
                    if (net == wifi_card(item)) launch.warnings.push_back("a gVisor network cannot carry a Wi-Fi card; " + tap + " is a wired card for this run");
                    if (!string(*net, "mac_address", "").empty())
                        launch.warnings.push_back("crosvm vhost-user-net ignores host-side mac option for " + tap);
                    args.push_back("--vhost-user-net");
                    args.push_back(attached->second.socket_path);
                    continue;
                }
                throw std::runtime_error("crosvm does not support userspace network transport '" + attached->second.transport + "' (requires TAP or vhost-user)");
            }
            auto arg = "tap-name=" + tap;
            const auto mac = string(*net, "mac_address", "");
            if (!mac.empty()) arg += ",mac=" + mac;
            if (net == wifi_card(item)) {
                if (run.wifi_socket_path) {
                    args.push_back("--usb-wifi");
                    args.push_back("control=" + *run.wifi_socket_path + "," + arg);
                    continue;
                }
                launch.warnings.push_back("the Wi-Fi card is not available; " + tap + " is a wired card for this run");
            }
            args.push_back("--net");
            args.push_back(arg);
        }
    }
    void shared_dirs() {
        if (!present(item, "shared_dirs")) return;
        for (const auto* dir : items(item["shared_dirs"])) {
            const auto path = string(*dir, "path", ""), tag = string(*dir, "tag", "");
            if (path.empty() || tag.empty()) continue;
            auto arg = path + ":" + tag + ":type=fs:cache=" + lower(java_enum(*dir, "cache", "AUTO", dir_caches)) +
                ":timeout=" + decimal(integer(*dir, "timeout", 5)) + ":writeback=" + java_bool(boolean(*dir, "writeback", false)) +
                ":posix_acl=" + java_bool(boolean(*dir, "posix_acl", true));
            if (!boolean(*dir, "root_access", false)) {
                const int uid = host.app_uid;
                if (uid <= 0 || !host.app_gids) continue;
                arg += ":uid=" + decimal(uid) + ":gid=" + decimal(uid);
                if (!host.app_gids->empty()) {
                    std::string joined;
                    for (const auto gid : *host.app_gids) joined += (joined.empty() ? "" : ",") + decimal(gid);
                    arg += ":supp_gids=" + joined;
                }
            }
            args.push_back("--shared-dir");
            args.push_back(arg);
        }
    }
    bool has_screen_rotation_peripheral() const {
        const auto& list = member(item, "peripherals");
        return list.isArray() && std::any_of(list.begin(), list.end(), [](const auto& peripheral) {
            return java_enum(peripheral, "type", "VIRTIO_SOUND", peripheral_types) == "SCREEN_ROTATION";
        });
    }

    bool gpu_boot_bar(bool gunyah) const {
        return gunyah && screen_enabled(item, gpu0) &&
            boolean(item, "gpu_boot_bar", has_screen_rotation_peripheral());
    }

    void gpu(bool gunyah) {
        const bool gpu_screen = screen_enabled(item, gpu0), fb_screen = screen_enabled(item, simplefb);
        const auto api = java_enum(item, "gpu_api", "NONE", gpu_apis);
        if (!gpu_screen && !fb_screen) return;
        if (gpu_screen) {
            const auto& screen = *find_screen(item, gpu0)->item;
            const auto backend = java_enum(item, "gpu_backend", "NONE", gpu_backends);
            const bool gfxstream = backend == "GPU_GFXSTREAM";
            std::string arg = backend == "GPU_2D" ? "2d" : backend == "GPU_GFXSTREAM" ? "gfxstream" : backend == "GPU_VIRGLRENDERER" ? "virglrenderer" : "none";
            if (gfxstream) arg += ",context-types=gfxstream-vulkan";
            arg += ",displays=[[mode=windowed[" + decimal(integer(screen, "width", 1280)) + "," + decimal(integer(screen, "height", 720)) + "]";
            arg += ",refresh-rate=" + decimal(integer(screen, "refresh_rate", 120));
            arg += ",dpi=[" + decimal(integer(screen, "dpi_h", 160)) + "," + decimal(integer(screen, "dpi_v", 160)) + "]]]";
            const auto bar = decimal(integer(item, "gpu_pci_bar_size", 0x100000000LL));
            if (gfxstream) {
                arg += ",vulkan=true,gles=true";
                arg += ",pci-bar-size=" + bar;
                const bool udmabuf = !xclipse() && boolean(item, "gpu_udmabuf", true);
                if (!udmabuf && boolean(item, "gpu_dynamic_vram", false)) {
                    arg += ",vram-limit=" + decimal(integer(item, "gpu_vram_quota_mb", 2048));
                    arg += ",vram-folio-threshold-kb=" + decimal(integer(item, "gpu_vram_folio_threshold_kb", 1024));
                    arg += ",pool-blob-max-kb=" + decimal(integer(item, "gpu_pool_blob_max_kb", 4096));
                }
                if (gunyah) arg += ",gunyah-pvm=true";
                if (udmabuf) arg += ",udmabuf=true";
                else if (xclipse()) arg += ",udmabuf=false";
            } else if (gpu_mode(item) == "NATIVE") {
                arg += ",context-types=drm,vulkan=false,egl=true,gles=true,udmabuf=true,pci-bar-size=" + bar;
            } else if (gpu_mode(item) == "VULKAN") {
                if (xclipse()) {
                    // Static PCI BAR memfd size: power-of-two MiB clamped to [128 MiB, 1 GiB].
                    const int64_t req_mb = std::clamp<int64_t>(integer(item, "gpu_venus_pool_mb", 512), 128, 1024);
                    const uint64_t bar_bytes = std::bit_ceil(static_cast<uint64_t>(req_mb)) * 1024ULL * 1024ULL;
                    // Expose virgl2 alongside venus so stock Linux libgbm/Mutter gets hardware GL
                    // (without falling back to llvmpipe/SIGILL) while Vulkan/GTK4 clients use
                    // Venus on the selected host Vulkan ICD (RADV-Xclipse / System / Custom).
                    arg += ",context-types=virgl2:venus,vulkan=true,egl=true,gles=true,udmabuf=false,pci-bar-size=" +
                        decimal(static_cast<int64_t>(bar_bytes));
                } else {
                    arg += std::string(",context-types=") + (xring_o1() ? "virgl2:venus" : "venus") +
                        ",vulkan=true,egl=true,gles=true,udmabuf=true,pci-bar-size=" + bar;
                }
            } else if (gpu_mode(item) == "OPENGL" && xclipse()) {
                arg += ",context-types=virgl2,vulkan=false,egl=true,gles=true,udmabuf=false";
            } else {
                arg += ",vulkan=" + java_bool(api == "VULKAN");
                if (api == "EGL") arg += ",egl=true";
                else if (api == "OPENGLES" || api == "ANGLE") arg += ",gles=true";
            }
            if (item.isMember("gpu_vram_mb") && !item["gpu_vram_mb"].isNull()) {
                const auto mb = integer(item, "gpu_vram_mb", 0);
                if (mb < 1 || mb > 1048576) throw std::invalid_argument("invalid gpu_vram_mb");
                arg += ",vram-mb=" + decimal(mb);
            }
            args.push_back("--gpu");
            args.push_back(arg);
        }
        if (fb_screen || gpu_boot_bar(gunyah)) {
            const auto& fb = *find_screen(item, fb_screen ? simplefb : gpu0)->item;
            args.push_back("--simplefb");
            args.push_back("width=" + decimal(integer(fb, "width", 1280)) + ",height=" + decimal(integer(fb, "height", 720)) +
                ",poll-hz=" + decimal(integer(fb, "poll_hz", 30)) + (gpu_boot_bar(gunyah) ? ",gpu-boot-bar=true" : ""));
        }
    }
    std::string vnc_arg(const Screen& screen) const {
        const auto vnc = vnc_binding(screen, run.vnc);
        std::string arg;
        if (!vnc.host.empty()) arg += "host=" + vnc.host + ",";
        arg += "port=" + decimal(std::max<int64_t>(vnc.port, 1));
        if (!vnc.password.empty()) arg += ",password=" + vnc.password;
        arg += ",view-only=" + java_bool(!screen.input_enabled());
        arg += ",screen=" + screen.id;
        return arg;
    }
    std::string webrtc_arg(const Screen& screen, const WebrtcBinding& rtc) const {
        if (rtc.port < 1 || rtc.port > 65535) throw std::invalid_argument("WebRTC port is not assigned for screen " + screen.id);
        if (!webrtc_token_valid(rtc.token))
            throw std::invalid_argument("WebRTC token may only use letters, digits, '-', '_', '.' and '~'");
        std::string arg;
        if (!rtc.host.empty()) arg += "host=" + crosvm_option_value(rtc.host) + ",";
        arg += "port=" + decimal(rtc.port);
        if (!rtc.token.empty()) arg += ",token=" + rtc.token;
        if (!rtc.stun.empty()) arg += ",stun=[" + crosvm_option_value(rtc.stun) + "]";
        arg += ",view-only=" + java_bool(!screen.input_enabled());
        arg += ",screen=" + screen.id;
        arg += ",codec=" + rtc.codec;
        // crosvm refuses a bitrate outside 500..=100000 kbit/s; anything else means "derive".
        if (rtc.bitrate >= 500 && rtc.bitrate <= 100000) arg += ",bitrate=" + decimal(rtc.bitrate);
        if (!rtc.adapt) arg += ",adapt=false";
        return arg;
    }
    void exporters_args(CrosvmLaunch& launch) {
        launch.kms = crosvm_kms_screen(item);
        for (const auto& screen : screens_of(item)) {
            if (!screen.enabled()) continue;
            const auto exporter = screen.exporter();
            if (exporter == "KMS") {
                // takeover=external: the daemon already owns the panel; crosvm only
                // verifies DRM master and never touches Android services itself.
                // On Exynos/Xclipse, /dev/dri/card0 is render-only sgpu and /dev/dri/card1 is exynos-drm.
                const bool sgpu = xclipse();
                const auto card = string(*screen.item, "kms_card", sgpu ? "/dev/dri/card1" : kms_card_default);
                const auto planes = lower(java_enum(*screen.item, "kms_planes", sgpu ? "SINGLE" : "SPLIT", kms_planes));
                args.push_back("--kms-display");
                args.push_back("card=" + crosvm_option_value(card) + ",screen=" + screen.id + ",takeover=external,planes=" + planes);
            } else if (exporter == "NATIVE") {
                args.push_back("--android-display-service");
                args.push_back("name=droidvm_disp_" + vm_id() + "_" + screen.id + ",screen=" + screen.id + transport_cap_arg(screen));
            } else if (exporter == "VNC") {
                args.push_back("--vnc-server");
                args.push_back(vnc_arg(screen) + transport_cap_arg(screen));
                const auto binding = vnc_binding(screen, run.vnc);
                launch.vnc_endpoints.push_back({screen.id, binding.host, std::max<int64_t>(binding.port, 1),
                    binding.password, screen.input_enabled(), ""});
            } else if (exporter == "WEBRTC") {
                const auto rtc = webrtc_binding(screen);
                args.push_back("--webrtc-server");
                args.push_back(webrtc_arg(screen, rtc) + transport_cap_arg(screen));
                launch.webrtc_endpoints.push_back({screen.id, rtc.host, rtc.port, rtc.token, screen.input_enabled()});
            }
        }
    }
    // NativeDisplay.inputSocketPath; ids are canonical UUIDs and fixed screen ids.
    std::string socket_path(const std::string& screen, const char* channel, bool per_screen) const {
        const std::string tag = !per_screen ? "" : screen == gpu0 ? "_g0" : screen == simplefb ? "_sfb" : "_" + screen;
        auto path = path_join(run_path(), "dvmin_" + vm_id() + tag + "_" + channel + ".sock");
        // NativeDisplay.requireBindablePath, reached through startListening in start().
        if (path.size() > 107)
            throw std::invalid_argument("unix socket path is " + decimal(static_cast<int64_t>(path.size())) + " bytes, over the 107 sun_path allows: " + path);
        return path;
    }
    // The KMS screen's touch is the host digitizer itself: crosvm grabs the evdev
    // node (EVIOCGRAB) because Android's input stack is frozen while it owns the
    // panel. No socket exists for it, so the UI bridge has nothing to feed.
    void kms_inputs(const Screen& screen) {
        if (screen.input_enabled() && run.kms_touch_device) {
            auto arg = "evdev[path=" + crosvm_option_value(*run.kms_touch_device);
            auto width = integer(*screen.item, "kms_touch_width_mm", 0);
            auto height = integer(*screen.item, "kms_touch_height_mm", 0);
            if (width <= 0 || height <= 0) {
                const auto px_w = integer(*screen.item, "width", 0);
                const auto px_h = integer(*screen.item, "height", 0);
                const auto dpi_h = integer(*screen.item, "dpi_h", 0);
                const auto dpi_v = integer(*screen.item, "dpi_v", 0);
                if (px_w > 0 && px_h > 0 && dpi_h > 0 && dpi_v > 0) {
                    width = std::max<int64_t>(1, (px_w * 254 + dpi_h * 5) / (dpi_h * 10));
                    height = std::max<int64_t>(1, (px_h * 254 + dpi_v * 5) / (dpi_v * 10));
                }
            }
            if (width > 0 && height > 0) arg += ",width-mm=" + decimal(width) + ",height-mm=" + decimal(height);
            args.push_back("--input");
            args.push_back(arg + "]");
        }
        for (const auto& key_dev : run.kms_key_devices) {
            args.push_back("--input");
            args.push_back("evdev[path=" + crosvm_option_value(key_dev) + "]");
        }
    }
    void inputs(CrosvmLaunch& launch) {
        for (const auto& screen : screens_of(item)) {
            // WebRTC input arrives over its DataChannel into crosvm's own per-binding devices.
            if (!screen.enabled() || screen.exporter() == "NONE" || screen.exporter() == "KMS" ||
                screen.exporter() == "WEBRTC" || !screen.input_enabled()) continue;
            launch.touch_screens.push_back(screen.id);
            if (screen.exporter() == "NATIVE") launch.native_input_screens.push_back(screen.id);
        }
        args.push_back("--input");
        args.push_back("mouse[path=" + socket_path("", "ms", false) + "]");
        const auto& natives = launch.native_input_screens;
        // NativeDisplayInputBridge.bindAll order: channel, then its screens.
        for (const auto& id : launch.touch_screens) launch.input_sockets.push_back({id, 0, socket_path(id, "mt", true)});
        for (const auto& id : natives) launch.input_sockets.push_back({id, 1, socket_path(id, "kbd", true)});
        launch.input_sockets.push_back({"", 2, socket_path("", "ms", false)});
        for (const auto& id : natives) launch.input_sockets.push_back({id, 3, socket_path(id, "tab", true)});
        for (const auto& id : launch.touch_screens) {
            args.push_back("--input");
            args.push_back("multi-touch[path=" + socket_path(id, "mt", true) + ",name=DroidVM Touch (" + id + ")]");
            if (std::find(natives.begin(), natives.end(), id) == natives.end()) continue;
            args.push_back("--input");
            args.push_back("absolute-mouse[path=" + socket_path(id, "tab", true) + ",name=DroidVM Tablet (" + id + ")]");
            args.push_back("--input");
            args.push_back("keyboard[path=" + socket_path(id, "kbd", true) + ",name=DroidVM Keyboard (" + id + ")]");
        }
    }
    // The VM's motion sensors (a VIRTIO_GYROSCOPE row, or the VM-level
    // motion_sensor switch from before the row existed): crosvm reads the
    // phone's own sensors (host-sensors), and a console that corrects them
    // overrides them through the SENSOR socket, which exists whenever the input
    // bridge does. Without a bridge nothing can override, so no path.
    //
    // Emitted after the other input devices: on an MMIO VM the input windows
    // follow the command line order, so the screens' devices keep their
    // addresses whether or not this one is there.
    void motion_sensors(CrosvmLaunch& launch) {
        const auto* row = motion_row();
        if (!row && !boolean(item, "motion_sensor", false)) return;
        std::string spec = "motion[";
        if (launch.input_bridge) {
            const auto path = socket_path("", "sen", false);
            launch.input_sockets.push_back({"", 4, path});
            spec += "path=" + path + ",";
        }
        spec += "host-sensors=true";
        // MotionSensors.magnetometer: only a row can carry it; on by default.
        if (row && boolean(*row, "magnetometer", true)) {
            if (host.crosvm_motion_magnetometer) spec += ",magnetometer=true";
            else launch.warnings.push_back("this crosvm's motion device has no magnetometer; the motion sensors start without it");
        }
        spec += std::string(",name=") + motion_device_name + "]";
        args.push_back("--input");
        args.push_back(spec);
    }
    // The vibrator (a VIRTIO_VIBRATOR row; one per VM): crosvm's virtio-input
    // device that declares FF_RUMBLE and only listens. Its socket is the
    // daemon's like the console's devices, so it rides the same bridge; a VM
    // exporting no screen has no bridge and so no vibrator. After the motion
    // sensors, for the reason motion_sensors() gives.
    void vibrator(CrosvmLaunch& launch) {
        const auto& list = member(item, "peripherals");
        bool wanted = false;
        if (list.isArray()) for (const auto& peripheral : list)
            wanted = wanted || java_enum(peripheral, "type", "VIRTIO_SOUND", peripheral_types) == "VIRTIO_VIBRATOR";
        if (!wanted) return;
        if (!launch.input_bridge) {
            launch.warnings.push_back("peripheral virtio_vibrator skipped: the VM exports no screen, so there is no input bridge for its socket");
            return;
        }
        if (!host.crosvm_input_vibrator) {
            launch.warnings.push_back("this crosvm has no vibrator input device; the VM starts without its vibrator");
            return;
        }
        const auto path = socket_path("", "vib", false);
        launch.input_sockets.push_back({"", input_channel_vibrator, path});
        args.push_back("--input");
        args.push_back("vibrator[path=" + path + ",name=" + vibrator_device_name + "]");
    }
    // Each natively exported screen's pen: crosvm's stylus device (tip and
    // eraser, pressure, hover distance, tilt, barrel buttons), which the console
    // fills from the phone's stylus. After the vibrator, for the reason
    // motion_sensors() gives.
    void pens(CrosvmLaunch& launch) {
        for (const auto& id : launch.native_input_screens) {
            const auto path = socket_path(id, "pen", true);
            launch.input_sockets.push_back({id, input_channel_pen, path});
            args.push_back("--input");
            args.push_back("stylus[path=" + path + ",name=DroidVM Pen (" + id + ")]");
        }
    }
    // The VM's trackpad, which the console's TRACKPAD mode drives: crosvm's
    // multi-finger trackpad with no buttons (the guest's taps click). A square
    // as wide as the phone's screen is long, in twentieths of a millimetre, so
    // guests get its real size; contact size only when the phone's panel
    // reports it. One per VM, as the relative mouse; emitted last of the input
    // devices, for the reason motion_sensors() gives.
    void trackpad(CrosvmLaunch& launch) {
        if (!host.crosvm_trackpad_contacts) {
            launch.warnings.push_back("this crosvm's trackpad has no contacts option; the console's trackpad mode has no device");
            return;
        }
        const auto path = socket_path("", "tp", false);
        launch.input_sockets.push_back({"", input_channel_trackpad, path});
        const auto side = decimal(host.trackpad_side_units);
        auto spec = "trackpad[path=" + path + ",width=" + side + ",height=" + side + ",res=" + decimal(trackpad_units_per_mm) +
            ",contacts=" + decimal(trackpad_contacts);
        if (host.crosvm_trackpad_touch_size) spec += std::string(",touch-size=") + (host.touch_contact_size ? "true" : "false");
        // The waveforms a guest's driver can send back, which the phone's motor
        // plays; no guest's own driver reads them, so a guest without one sees
        // the trackpad it always did.
        if (host.crosvm_trackpad_haptics) spec += ",haptics=true";
        args.push_back("--input");
        args.push_back(spec + ",name=DroidVM Trackpad]");
    }
    // On an MMIO VM, crosvm's switches that move the input devices, the network
    // cards and the GPU to virtio-mmio (the disks moved one by one in disks()).
    // A switch already among the extra options -- how such a VM was configured
    // before the setting existed -- is not repeated.
    void virtio_transport(CrosvmLaunch& launch) {
        std::set<std::string> extra;
        const auto& options = member(item, "extra_options");
        if (options.isArray()) for (const auto& option : options) if (option.isString()) extra.insert(option.asString());
        for (const auto& [name, flag] : {std::pair{"input", "--virtio-mmio-input"}, std::pair{"net", "--virtio-mmio-net"},
                                         std::pair{"gpu", "--virtio-mmio-gpu"}})
            if (mmio_for(name) && !extra.contains(flag)) args.push_back(flag);
        // The sound card's switch only when there is a card: it moves every
        // --virtio-snd the peripheral list emits.
        bool sound = extra.contains("--virtio-snd");
        const auto& list = member(item, "peripherals");
        if (list.isArray()) for (const auto& peripheral : list)
            sound = sound || java_enum(peripheral, "type", "VIRTIO_SOUND", peripheral_types) == "VIRTIO_SOUND";
        if (sound && mmio_for("snd") && !extra.contains("--virtio-mmio-snd")) {
            if (host.crosvm_virtio_mmio_snd) args.push_back("--virtio-mmio-snd");
            else launch.warnings.push_back("this crosvm has no --virtio-mmio-snd; the sound card stays on PCI");
        }
        // The virtio-console switch only when there is a console device: it
        // moves the configured virtio-console ports and the GNSS receiver's
        // named port (serials()), which a guest without PCI (iPadOS) could not
        // otherwise reach.
        bool console = run.gnss_input_fd && host.crosvm_serial_name;
        const auto& ports = member(item, "serial_ports");
        if (ports.isArray()) for (const auto& port : ports)
            console = console || java_enum(port, "hardware", "SERIAL", serial_hardware) == "VIRTIO_CONSOLE";
        if (console && mmio_for("console") && !extra.contains("--virtio-mmio-console")) {
            if (host.crosvm_virtio_mmio_console) args.push_back("--virtio-mmio-console");
            else launch.warnings.push_back("this crosvm has no --virtio-mmio-console; the virtio-console ports stay on PCI");
        }
    }
    // The virtio-media devices (the VPU's codecs, virtio-media cameras, or ones
    // the extra options add) to virtio-mmio. After they are emitted, since the
    // switch only means something when there is one.
    void virtio_mmio_media(CrosvmLaunch& launch) {
        if (!mmio_for("media") || extra_has("--virtio-mmio-media")) return;
        if (std::find(args.begin(), args.end(), "--virtio-media") == args.end() && !extra_has("--virtio-media")) return;
        if (host.crosvm_virtio_mmio_media) args.push_back("--virtio-mmio-media");
        else launch.warnings.push_back("this crosvm has no --virtio-mmio-media; the video devices stay on PCI");
    }
    // HostAudioTable.PATH; the dump path is a literal in the Java too.
    // HostAudioDevices.ATTR_SEPARATOR: a host_device key is the endpoint, then
    // what the stream is for as attr=value,... after '#'. Passed to crosvm as
    // is, except the latency mode (performance=) when the installed crosvm's
    // AAudio backend does not know it: it would refuse the whole card.
    std::string sound_key(std::string key, bool& stripped) const {
        if (host.crosvm_sound_performance) return key;
        const auto hash = key.find('#');
        if (hash == std::string::npos) return key;
        std::string kept;
        bool dropped = false;
        for (const auto& pair : split(key.substr(hash + 1), ',')) {
            const auto eq = pair.find('=');
            if (eq != std::string::npos && eq > 0 && trim(pair.substr(0, eq)) == "performance") { dropped = true; continue; }
            if (!kept.empty()) kept += ',';
            kept += pair;
        }
        if (!dropped) return key;
        stripped = true;
        key.resize(hash);
        return kept.empty() ? key : key + '#' + kept;
    }
    std::string sound_config(const std::vector<const Json::Value*>& endpoints, const Json::Value& peripheral, bool& stripped) const {
        std::vector<const Json::Value*> outputs, inputs;
        for (const auto* endpoint : endpoints) (java_enum(*endpoint, "mode", "SPEAKER", sound_modes) == "MICROPHONE" ? inputs : outputs).push_back(endpoint);
        const bool kms_no_zygote = crosvm_kms_screen(item) && boolean(item, "kms_stop_zygote", xclipse());
        if (kms_no_zygote) {
            // While zygote/system_server is stopped, AAudio capture (mic) blocks for ~42 s,
            // whereas AAudio playback (speaker) works without system_server.
            if (outputs.empty()) {
                return "backend=null,capture=false,num_output_devices=0,num_input_devices=0";
            }
            return "backend=aaudio,capture=false,num_output_devices=" +
                decimal(static_cast<int64_t>(outputs.size())) + ",num_input_devices=0" +
                ",underrun=" + lower(java_enum(peripheral, "underrun", "SILENCE", sound_underruns));
        }
        std::string cfg = host.viosnd_dump_exists ? "backend=file" : "backend=aaudio";
        if (host.viosnd_dump_exists) cfg += ",playback_path=" + path_join(data_dir, "cache") + ",playback_size=4194304";
        cfg += ",capture=" + java_bool(!inputs.empty());
        cfg += ",num_output_devices=" + decimal(static_cast<int64_t>(outputs.size()));
        cfg += ",num_input_devices=" + decimal(static_cast<int64_t>(inputs.size()));
        cfg += ",device_table=" + path_join(data_dir, "run", "audio_devices");
        const auto append = [&](const char* field, const std::vector<const Json::Value*>& list) {
            if (list.empty()) return;
            cfg += std::string(",") + field + "=[";
            for (size_t i = 0; i < list.size(); ++i) {
                std::string key;
                if (present(*list[i], "host_device")) {
                    const auto& value = (*list[i])["host_device"];
                    if (!value.isString()) throw std::runtime_error("Expected type STRING");
                    key = value.asString();
                }
                if (key.empty()) key = "DEFAULT|system default";
                key = sound_key(std::move(key), stripped);
                cfg += std::string(i == 0 ? "" : ",") + "[host_device=\"" + key + "\"]";
            }
            cfg += "]";
        };
        append("output_device_config", outputs);
        append("input_device_config", inputs);
        cfg += ",underrun=" + lower(java_enum(peripheral, "underrun", "SILENCE", sound_underruns));
        const auto buffer = java_enum(peripheral, "buffer", "NORMAL", sound_buffers);
        cfg += ",guest_outstanding_packets=" + std::string(buffer == "LOW" ? "2" : buffer == "SAFE" ? "12" : "6");
        cfg += ",uid=" + decimal(host.app_uid);
        return cfg;
    }
    void peripherals(CrosvmLaunch& launch) {
        const auto& list = member(item, "peripherals");
        if (!list.isArray()) return;
        static const Json::Value empty_object(Json::objectValue);
        int camera_seen = 0;
        bool uvc_skipped = false;
        bool battery_done = false;
        for (const auto& peripheral : list) {
            const auto type = java_enum(peripheral, "type", "VIRTIO_SOUND", peripheral_types);
            // GOLDFISH_BATTERY: crosvm's goldfish battery, which mirrors the
            // phone's (charge level, charging, health). crosvm has one battery
            // device, so one per VM; a VM configured before the row existed
            // passes --battery among its extra options, and then the row adds
            // nothing. sbs=true shows the same battery a second way, as a Smart
            // Battery on an I2C bus: Fedora, Debian and the like build no
            // goldfish driver, but do have one for that. Guests that use the
            // device tree and know neither, and ACPI guests, never notice it.
            if (type == "GOLDFISH_BATTERY") {
                if (battery_done) continue;
                battery_done = true;
                if (extra_has("--battery")) {
                    launch.warnings.push_back("peripheral goldfish_battery: --battery is among the extra options");
                    continue;
                }
                args.push_back("--battery");
                args.push_back(host.crosvm_sbs_battery ? "type=goldfish,sbs=true" : "type=goldfish");
                continue;
            }
            // USB_CAMERA: one emulated USB (UVC) camera per row on crosvm's
            // xHCI. A row left on "follow the system" hands over its position
            // among the USB camera rows instead of an id, which is what makes
            // two default rows land on two different cameras rather than both
            // on the back one.
            if (type == "USB_CAMERA") {
                std::string key;
                if (present(peripheral, "host_device")) {
                    const auto& value = peripheral["host_device"];
                    if (!value.isString()) throw std::runtime_error("Expected type STRING");
                    key = value.asString();
                }
                // An older crosvm refuses the unknown flag and the VM would not
                // start at all; leave the camera out rather than the VM.
                if (!host.crosvm_uvc_camera) { uvc_skipped = true; continue; }
                args.push_back("--uvc-camera");
                args.push_back(key.empty() ? decimal(camera_seen) : key);
                ++camera_seen;
                continue;
            }
            // VIRTIO_CAMERA: a host camera as a virtio-media capture device,
            // one /dev/videoN, served out of the media_host pool the VPU switch
            // buys -- so a device of the video unit, attached only while the
            // switch is on (PeripheralType.isAttachedTo). The VM starts
            // without the row and the launcher says which condition said no.
            if (type == "VIRTIO_CAMERA") {
                const char* skipped = nullptr;
                if (!host.crosvm_media_camera) skipped = "peripheral virtio_camera skipped: this crosvm has no virtio-media camera device";
                else if (!vpu_plan(item, host).enabled) skipped = "peripheral virtio_camera skipped: the camera needs this VM's video acceleration (VPU) switch, and it is off";
                else if (!gunyah && !xring_o1()) skipped = "peripheral virtio_camera skipped: it serves buffers from the media_host pool, which only a Gunyah VM is passed";
                else if (host.app_uid <= 0) skipped = "cannot resolve app uid; camera device skipped";
                if (skipped) { launch.warnings.push_back(skipped); continue; }
                args.push_back("--virtio-media");
                args.push_back(camera_config(peripheral));
                continue;
            }
            // VIRTIO_GYROSCOPE is motion_sensors(), after the other input
            // devices; XHCI_USB and the unbacked types only log.
            if (type != "VIRTIO_SOUND") continue;
            if (host.app_uid <= 0) continue;
            std::vector<const Json::Value*> endpoints;
            const auto& rows = member(peripheral, "endpoints");
            if (present(peripheral, "endpoints")) {
                const auto size = rows.isArray() || rows.isObject() ? rows.size() : 0;
                for (Json::ArrayIndex i = 0; i < size; ++i) endpoints.push_back(rows.isArray() ? &rows[i] : &empty_object);
            }
            if (endpoints.empty()) continue;
            args.push_back("--virtio-snd");
            bool stripped = false;
            args.push_back(sound_config(endpoints, peripheral, stripped));
            if (stripped) launch.warnings.push_back("this crosvm's AAudio backend has no latency mode; the sound card's endpoints start in its default");
        }
        if (uvc_skipped) launch.warnings.push_back("peripheral usb_camera skipped: this crosvm has no --uvc-camera");
    }
    // CrosvmBackendInstance.buildCameraConfig. "Let the host pick" (an empty
    // host_device) leaves camera_id out: camera_id="" would parse as a camera
    // whose id is the empty string. The card is what the guest reads back as
    // the V4L2 card name: the host's own label for the camera, or a fixed one
    // for a row saved before the picker ran. Both are quoted, so a comma in a
    // label stays inside the value.
    std::string camera_config(const Json::Value& peripheral) const {
        const auto text = [&](const char* key) {
            if (!present(peripheral, key)) return std::string();
            const auto& value = peripheral[key];
            if (!value.isString()) throw std::runtime_error("Expected type STRING");
            return value.asString();
        };
        std::string cfg = "kind=camera";
        if (const auto id = text("host_device"); !id.empty()) cfg += ",camera_id=\"" + quotable(id) + "\"";
        auto label = text("host_label");
        if (label.empty()) label = "DroidVM camera";
        cfg += ",card=\"" + quotable(label) + "\",uid=" + decimal(host.app_uid);
        return cfg;
    }
    // Whether a USB_CAMERA row will be on the command line: it hangs off
    // crosvm's xHCI, so the VM keeps its USB controller for it.
    bool uvc_camera() const {
        if (!host.crosvm_uvc_camera || !member(item, "peripherals").isArray()) return false;
        for (const auto& peripheral : item["peripherals"])
            if (java_enum(peripheral, "type", "VIRTIO_SOUND", peripheral_types) == "USB_CAMERA") return true;
        return false;
    }
    // VpuConfig.codecDevicesAttached and appendCodecDevices: what the switch
    // itself buys, a hardware decoder and encoder (VpuConfig.CODEC_KINDS, in
    // that order: the encoder was appended so a guest's decoder node keeps its
    // number), each a helper under the app uid. After the camera rows, so the
    // cameras keep their /dev/videoN when codecs come or go. vpu_codec_enabled
    // (default on) takes only these away, never the pools or a camera. Only
    // Gunyah gets the media-host-mb pool (hypervisor_args), and crosvm refuses
    // a virtio-media device without it, so KVM/GenieZone get none.
    void codec_devices(CrosvmLaunch& launch) {
        if (!vpu_plan(item, host).enabled || !boolean(item, "vpu_codec_enabled", true)) return;
        if (!gunyah && !xring_o1()) {
            launch.warnings.push_back("codec devices skipped: they serve buffers from the media_host pool, which only a Gunyah VM is passed");
            return;
        }
        if (host.app_uid <= 0) {
            launch.warnings.push_back("cannot resolve app uid; codec devices skipped");
            return;
        }
        for (const char* kind : codec_kinds) {
            args.push_back("--virtio-media");
            args.push_back(codec_config(kind, launch));
        }
    }
    static constexpr const char* codec_kinds[] = {"decoder", "encoder"};
    // CrosvmBackendInstance.buildCodecConfig. The card is the name crosvm's
    // helper falls back to, passed explicitly so the guest's name for its
    // device is decided here. The backend choice (VpuDecoderBackend /
    // VpuEncoderBackend; MediaCodec, crosvm's default, adds nothing) goes in
    // the spelling the installed crosvm knows: backend=NAME where it has the
    // backend table, else vidc=true for the decoder's msm_vidc, else nothing
    // and the launcher says the device keeps MediaCodec.
    std::string codec_config(const std::string& kind, CrosvmLaunch& launch) const {
        auto cfg = "kind=" + kind + ",card=\"" + quotable("droidvm " + kind) + "\",uid=" + decimal(host.app_uid);
        const auto backend = java_enum(item, kind == "decoder" ? "vpu_decoder_backend" : "vpu_encoder_backend", "MEDIACODEC", vpu_backends);
        if (backend == "MEDIACODEC") return cfg;
        const auto name = backend == "AUTO" ? "auto" : "msm-vidc";
        if (host.crosvm_media_backend) return cfg + ",backend=" + name;
        if (kind == "decoder" && backend == "MSM_VIDC" && host.crosvm_media_vidc) return cfg + ",vidc=true";
        launch.warnings.push_back("this crosvm cannot choose the " + kind + "'s backend (" + name + "); it keeps MediaCodec");
        return cfg;
    }
    void serials(CrosvmLaunch& launch) {
        const auto& ports = member(item, "serial_ports");
        struct Arg { std::string type = "sink"; std::optional<std::string> path, input; bool interactive = false; };
        std::vector<Arg> resolved;
        std::vector<const Json::Value*> list;
        for (Json::ArrayIndex i = 0; ports.isArray() && i < ports.size(); ++i) {
            const auto& port = ports[i];
            const SerialRun none;
            const auto& state = i < run.serials.size() ? run.serials[i] : none;
            const auto backend = java_enum(port, "backend", "SINK", serial_backends);
            const auto path = string(port, "path", "");
            Arg arg;
            if (backend == "APP_CONSOLE") {
                if (state.pipe) {
                    arg.type = "file";
                    arg.path = "/proc/self/fd/" + decimal(state.pipe->first);
                    arg.input = "/proc/self/fd/" + decimal(state.pipe->second);
                    arg.interactive = true;
                }
            } else if (backend == "PTY") {
                arg.type = "pty";
                if (!path.empty()) arg.path = path;
                arg.interactive = true;
            } else if (backend == "FILE") { arg.type = "file"; arg.path = path; }
            else if (backend == "UNIX") { arg.type = "unix"; arg.path = path; }
            else if (backend == "UNIX_STREAM") { arg.type = "unix-stream"; arg.path = path; arg.interactive = true; }
            else if (backend == "STDOUT") arg.type = "stdout";
            else if (backend == "SYSLOG") arg.type = "syslog";
            else if (backend == "USB_ACM" && state.acm_dev_path) { arg.type = "dev"; arg.path = *state.acm_dev_path; arg.interactive = true; }
            resolved.push_back(std::move(arg));
            list.push_back(&port);
        }
        int console = -1;
        for (size_t i = 0; i < list.size() && console < 0; ++i) if (boolean(*list[i], "console", false)) console = static_cast<int>(i);
        for (size_t i = 0; i < resolved.size() && console < 0; ++i) if (resolved[i].interactive) console = static_cast<int>(i);
        for (size_t i = 0; i < list.size(); ++i) {
            const auto hardware = java_enum(*list[i], "hardware", "SERIAL", serial_hardware);
            const auto& arg = resolved[i];
            auto serial = "type=" + arg.type + ",hardware=" + (hardware == "SBSA" ? "sbsa" : hardware == "VIRTIO_CONSOLE" ? "virtio-console" : "serial") +
                ",num=" + decimal(narrow(integer(*list[i], "num", 1)));
            if (arg.path) serial += ",path=" + *arg.path;
            if (arg.input) serial += ",input=" + *arg.input;
            if (static_cast<int>(i) == console) {
                serial += ",console";
                if (hardware != "VIRTIO_CONSOLE") serial += ",earlycon";
            }
            args.push_back("--serial");
            args.push_back(serial);
        }
        gnss_serial(launch, list);
    }
    // The GNSS receiver's port, after the configured ones: a sink for what the
    // guest writes, its input the daemon's pipe, under a virtio-console number
    // no configured port uses (crosvm keys serials by type and number).
    void gnss_serial(CrosvmLaunch& launch, const std::vector<const Json::Value*>& configured) {
        if (!run.gnss_input_fd) return;
        if (!host.crosvm_serial_name) {
            launch.warnings.push_back("this crosvm cannot name a serial port; the VM starts without its GNSS receiver");
            return;
        }
        int num = 0;
        for (const auto* port : configured)
            if (java_enum(*port, "hardware", "SERIAL", serial_hardware) == "VIRTIO_CONSOLE")
                num = std::max(num, narrow(integer(*port, "num", 1)));
        args.push_back("--serial");
        args.push_back("type=sink,hardware=virtio-console,num=" + decimal(num + 1) + ",name=" + gnss_port_name +
            ",input=/proc/self/fd/" + decimal(*run.gnss_input_fd));
        launch.preserve_fds.push_back(*run.gnss_input_fd);
        launch.gnss = true;
    }

    // PCI MSI/MSI-X on Gunyah and Exynos (pci_msi, on unless switched off): crosvm's
    // --mbi-spis puts a GICv2m-style MSI frame in front of mbi_spis SPIs, so
    // each virtio-pci queue and the xHCI get an edge interrupt of their own
    // instead of sharing INTx lines. Each guest finds the frame or not (Linux
    // by the device tree's msi-parent, Windows by the GIC MSI Frame
    // edk2-gunyah writes into the MADT), and one that knows neither keeps
    // INTx. A count the user put in extra_options wins.
    //
    // On the Exynos KVM a shared INTx line can lose an interrupt for good under
    // load, which kills the guest's USB controller; an MSI has a line to itself.
    //
    // Gunyah takes a VM's irqfds only from the device tree at start, which
    // grows it by about 9 KB; EDK2's PrePi copies the tree into the room after
    // its image header, which edk2-gunyah kept at 32 KB until a7903f0. An older
    // image would copy the tree over its own code, so a firmware without
    // mbi_min_firmware_code_offset of room boots without MSI instead.
    static constexpr int mbi_spis = 64;
    static constexpr int64_t mbi_min_firmware_code_offset = 0x20000;
    void mbi(CrosvmLaunch& launch) {
        if (!(gunyah || xclipse()) || !boolean(item, "pci_msi", true)) return;
        const auto& options = member(item, "extra_options");
        if (options.isArray()) for (const auto& option : options) if (option.isString() && option.asString() == "--mbi-spis") return;
        if (!host.crosvm_mbi_spis) {
            launch.warnings.push_back("this crosvm has no --mbi-spis; PCI devices keep INTx");
            return;
        }
        if (boot.uefi && host.firmware_code_offset < mbi_min_firmware_code_offset) {
            launch.warnings.push_back("PCI MSI off: the firmware starts its code at " + decimal(host.firmware_code_offset) +
                ", under " + decimal(mbi_min_firmware_code_offset) + " (an older edk2-gunyah)");
            return;
        }
        args.push_back("--mbi-spis");
        args.push_back(decimal(mbi_spis));
    }

    // --log-level <filter> when the VM asked for a level other than crosvm's
    // own info. A top-level option: between the binary and `run`, where argh
    // takes it (extra_options land after `run`, where it is refused). The VMM
    // forwards its level to every device helper it starts, so this is what
    // makes a debug! in the media helpers readable. A value that is not a
    // filter is dropped with a warning: the VM boots at info rather than not.
    void log_level(CrosvmLaunch& launch) {
        try {
            if (const auto filter = vmm_log_level(item)) {
                args.push_back("--log-level");
                args.push_back(*filter);
            }
        } catch (const std::invalid_argument& error) {
            launch.warnings.push_back(std::string(error.what()) + "; the VM keeps crosvm's default of info");
        }
    }

    int64_t pflash_block_size() const {
        const auto size = host.pflash_vars_size;
        for (int64_t block : {262144, 65536, 4096}) if (size > 0 && size % block == 0) return block;
        return 262144;
    }

    void command(CrosvmLaunch& launch) {
        strace(launch);
        const auto& name = member(item, "name");
        if (!name.isString()) throw std::invalid_argument("VM name is not a string");
        args.push_back(path_join(data_dir, "usr", "bin", "crosvm"));
        args.push_back("--extended-status");
        log_level(launch);
        for (auto arg : {std::string("run"), std::string("--name"), name.asString()}) args.push_back(std::move(arg));
        args.push_back("--mem");
        args.push_back(decimal(std::max<int64_t>(integer(item, "memory_mb", 512), 64)));
        args.push_back("--cpus");
        args.push_back(decimal(std::max<int64_t>(integer(item, "cpu_count", 1), 1)));
        // GenieZone shows the guest the PMU of whichever core a vCPU is on. Windows
        // stops with 0x5C (0x9000, ...) when a later vCPU starts on a core with fewer
        // counters than the boot vCPU had, which a floating VM on big and little cores
        // runs into at random. Auto pinning gives vCPU 0 the weakest core, with the
        // fewest. Firmware boots only: nothing here tells Windows from another guest.
        // Xclipse phones pin by default too: a floating vCPU ends up on the little cores.
        const bool pin_default = access("/sys/module/sgpu", F_OK) == 0 || (boot.uefi && integer(item, "cpu_count", 1) > 1 &&
            resolve_hypervisor(item, host, Backend::crosvm) == "GENIEZONE");
        cpu_placement(item, host, pin_default, args);
        if (run.gpu_cgroup_path) {
            args.push_back("--gpu-cgroup-path");
            args.push_back(*run.gpu_cgroup_path);
        }
        const auto hypervisor = resolve_hypervisor(item, host, Backend::crosvm);
        if (!hypervisor) throw std::runtime_error("No supported hypervisor found for CROSVM backend");
        gunyah = *hypervisor == "GUNYAH";
        std::string def_protected = "PROTECTED_NORMAL";
        hypervisor_args(*hypervisor, def_protected, launch);
        auto protection = java_enum(item, "protected_vm", def_protected.c_str(), protections);
        if (protection == "PSEUDO_UNPROTECTED" && *hypervisor != "GUNYAH") protection = "PROTECTED_NORMAL";
        drop_unsupported_protection(*hypervisor, protection, launch.warnings);
        if (protection == "PROTECTED_PROTECTED") args.push_back("--protected-vm");
        else if (protection == "PROTECTED_WITHOUT_FIRMWARE") args.push_back("--protected-vm-without-firmware");
        else if (protection == "PSEUDO_UNPROTECTED") args.push_back("--protected-vm-pseudo-unprotected");
        if (!boolean(item, "balloon", false)) args.push_back("--no-balloon");
        if (!boolean(item, "pmu", false)) args.push_back("--no-pmu");
        if (!boolean(item, "rng", false)) args.push_back("--no-rng");
        if (!boolean(item, "smt", false)) args.push_back("--no-smt");
        bool xhci = false;
        if (member(item, "peripherals").isArray())
            for (const auto& peripheral : item["peripherals"]) xhci = xhci || java_enum(peripheral, "type", "VIRTIO_SOUND", peripheral_types) == "XHCI_USB";
        if (!xhci && !uvc_camera() && !has_screen_rotation_peripheral() && !run.wifi_socket_path) args.push_back("--no-usb");
        // Android builds of crosvm have no seccomp policies, so its sandbox cannot start.
        // Older configs may still store a "sandbox" key; it is ignored.
        args.push_back("--disable-sandbox");
        if (boolean(item, "hugepages", true)) args.push_back("--hugepages");
        const auto& lend = member(item, "prepare_lend_mthp");
        const auto mthp = lend.isBool() ? (lend.asBool() ? "CHUNKED" : "DISABLED") : java_enum(item, "prepare_lend_mthp", "CHUNKED", lend_modes);
        if (mthp == "SINGLE" || mthp == "CHUNKED") {
            args.push_back("--prepare-lend-mthp-mode");
            args.push_back(mthp == "SINGLE" ? "single" : "chunked");
        }
        auto swiotlb = integer(item, "swiotlb_mb", 0);
        if (protection != "PROTECTED_PROTECTED" && protection != "PROTECTED_WITHOUT_FIRMWARE") swiotlb = 0;
        if (swiotlb > 0) {
            args.push_back("--swiotlb");
            args.push_back(decimal(swiotlb));
        }
        if (!boot.initrd.empty()) { args.push_back("--initrd"); args.push_back(boot.initrd); }
        if (!boot.cmdline.empty()) { args.push_back("--params"); args.push_back(boot.cmdline); }
        if (run.control_socket_path) { args.push_back("--socket"); args.push_back(*run.control_socket_path); }
        if (host.soc_name) { args.push_back("--smbios"); args.push_back("processor-version=" + *host.soc_name); }
        disks(launch);
        networks(launch);
        shared_dirs();
        gpu(*hypervisor == "GUNYAH");
        exporters_args(launch);
        for (const auto& screen : screens_of(item)) {
            const auto exporter = screen.exporter();
            if (screen.enabled() && exporter == "KMS") kms_inputs(screen);
            else launch.input_bridge = launch.input_bridge || (screen.enabled() && exporter != "NONE" && exporter != "WEBRTC");
        }
        if (launch.input_bridge) inputs(launch);
        motion_sensors(launch);
        vibrator(launch);
        if (launch.input_bridge) {
            pens(launch);
            trackpad(launch);
        }
        virtio_transport(launch);
        peripherals(launch);
        codec_devices(launch);
        virtio_mmio_media(launch);
        serials(launch);
        mbi(launch);
        extra_options(item, args);
        if (boot.uefi) {
            args.push_back(boot.firmware.empty() ? path_join(data_dir, "/usr/share/droidvm/edk2-gunyah.fd") : boot.firmware);
            if (boot.vars_enabled) {
                const auto vars = boot.vars.empty() ? path_join(data_dir, "/usr/share/droidvm/edk2-gunyah.vars.fd") : boot.vars;
                args.push_back("--pflash");
                args.push_back("path=" + vars + ",block_size=" + decimal(pflash_block_size()));
            }
        } else if (!boot.kernel.empty()) args.push_back(boot.kernel);
    }

    void environment(CrosvmLaunch& launch) const {
        auto& env = launch.env;
        process_environment(item, host, env);
        if (has_screen_rotation_peripheral()) env.emplace_back("DROIDVM_HID_SENSOR", "1");
        const auto turnip = path_join(data_dir, "usr", "lib", "libvulkan_freedreno.so");
        const auto radv_xclipse = path_join(data_dir, "usr", "lib", "vulkan.radeon.so");
        const auto custom_vk = trim(string(item, "gpu_custom_vulkan_path", ""));
        const bool is_xclipse = xclipse();
        const bool non_adreno = xring_o1() || is_xclipse || (host.has_kgsl.has_value() && !*host.has_kgsl);
        // applyGfxstreamEnv
        if (has_gpu_device(item)) {
            const auto backend = java_enum(item, "gpu_backend", "NONE", gpu_backends);
            const bool gfxstream = backend == "GPU_GFXSTREAM";
            const bool venus = backend == "GPU_VIRGLRENDERER" && gpu_mode(item) == "VULKAN";
            if (gfxstream || venus) {
                if (gfxstream) env.emplace_back("GFXSTREAM_DEVICE_LOCAL_MEMORY_TYPE", "1");
                const auto api = java_enum(item, "gpu_api", "NONE", gpu_apis);
                if (api == "VULKAN_CUSTOM" && !custom_vk.empty()) {
                    env.emplace_back("ANDROID_EMU_VK_LOADER_PATH", custom_vk);
                } else if (api == "VULKAN_RADV_XCLIPSE" && host.radv_xclipse_exists) {
                    env.emplace_back("ANDROID_EMU_VK_LOADER_PATH", radv_xclipse);
                } else if (is_xclipse) {
                    // Default to bundled RADV-Xclipse unless System Vulkan was explicitly chosen.
                    if (api != "VULKAN_SYSTEM" && host.radv_xclipse_exists)
                        env.emplace_back("ANDROID_EMU_VK_LOADER_PATH", radv_xclipse);
                } else if (api != "VULKAN_SYSTEM" && api != "VULKAN_PANVK" && host.turnip_exists && !non_adreno) {
                    env.emplace_back("ANDROID_EMU_VK_LOADER_PATH", turnip);
                } else if (gfxstream && api != "VULKAN_PANVK") {
                    // Android system Vulkan HALs (e.g. Mali-G925) reject OpaqueFd image format
                    // queries used by gfxstream's Android default; AHardwareBuffer is native.
                    env.emplace_back("GFXSTREAM_EXTERNAL_MEMORY_MODE", "AndroidAHB");
                }
                if (is_xclipse) {
                    env.emplace_back("CROSVM_PKVM_STATIC_BAR", "1");
                    env.emplace_back("VKR_DISABLE_UDMABUF", "1");
                } else {
                    launch.udmabuf_limit_mb = integer(item, "gpu_udmabuf_limit_mb", 4096);
                }
            } else if (is_xclipse) {
                env.emplace_back("VKR_DISABLE_UDMABUF", "1");
            }
        }
        // virtio-media imports guest-owned buffers out of media_guest through
        // udmabuf as well, whole, on a VM that may have no renderer at all.
        if (!launch.udmabuf_limit_mb && !is_xclipse && vpu_plan(item, host).enabled)
            launch.udmabuf_limit_mb = integer(item, "gpu_udmabuf_limit_mb", 4096);
        // applyDisplayBlitEnv
        if (has_gpu_blit_binding(item)) {
            auto provider = java_enum(item, "display_blit_provider", "TURNIP", blit_providers);
            if (provider == "TURNIP" && is_xclipse)
                provider = host.radv_xclipse_exists ? "RADV_XCLIPSE" : "SYSTEM";
            else if (provider == "TURNIP" && non_adreno)
                provider = "SYSTEM";
            if (provider == "TURNIP") {
                if (host.turnip_exists) env.emplace_back("CROSVM_DISPLAY_VULKAN_LIBRARY", turnip);
            } else if (provider == "RADV_XCLIPSE") {
                if (host.radv_xclipse_exists) env.emplace_back("CROSVM_DISPLAY_VULKAN_LIBRARY", radv_xclipse);
                else if (host.system_vulkan_hal) env.emplace_back("CROSVM_DISPLAY_VULKAN_LIBRARY", "libvulkan.so");
            } else if (provider == "CUSTOM") {
                if (!custom_vk.empty()) env.emplace_back("CROSVM_DISPLAY_VULKAN_LIBRARY", custom_vk);
                else if (host.system_vulkan_hal) env.emplace_back("CROSVM_DISPLAY_VULKAN_LIBRARY", "libvulkan.so");
            } else if (provider == "SYSTEM") {
                // Android's linker namespace blocks direct dlopen of /vendor/lib64/hw/vulkan.*.so
                // from the system namespace; libvulkan.so bridges into the vendor HAL via sphal,
                // matching vulkan_blit_probe.cpp. Keep host.system_vulkan_hal as the presence gate.
                if (host.system_vulkan_hal) env.emplace_back("CROSVM_DISPLAY_VULKAN_LIBRARY", "libvulkan.so");
            } else env.emplace_back("GPU_DISPLAY_COPY_MODE", "cpu");
        }
        // applyGpuRtPrioEnv
        if (has_gpu_device(item)) {
            const auto prio = string(item, "gpu_rt_prio", "");
            if (!prio.empty() && run.gpu_cgroup_path) env.emplace_back("CROSVM_GPU_RT_PRIO", prio);
            else if (is_xclipse && launch.kms && prio.empty()) env.emplace_back("CROSVM_GPU_RT_PRIO", "1");
        }
        // Held touch contacts need the 40 ms SYN_REPORT keepalive for Windows
        // long-press (crosvm 0863c89); it is opt-in on the crosvm side.
        if (launch.kms && run.kms_touch_device) env.emplace_back("CROSVM_TOUCH_KEEPALIVE", "1");
    }
};
}

bool crosvm_retained_chain_supported(const Json::Value& caps) {
    if (!caps.isObject() || caps["schema"] != "droidvm-disk-capabilities-v1" ||
        caps["backing_chain"] != "explicit-paths-v1" || !caps["max_backing_depth"].isUInt() ||
        caps["max_backing_depth"].asUInt() < 10) return false;
    for (const auto* name : {"proc_fd", "raw", "qcow2", "block", "scsi"})
        if (!caps[name].isBool() || !caps[name].asBool()) return false;
    return true;
}
const Json::Value* wifi_card(const Json::Value& config) {
    if (!present(config, "networks")) return nullptr;
    for (const auto* nic : items(config["networks"]))
        if (!string(*nic, "tap_name", "").empty() && java_enum(*nic, "card", "WIRED", {"WIRED", "WIFI"}) == "WIFI") return nic;
    return nullptr;
}
CrosvmLaunch crosvm_command(const Json::Value& config, const CrosvmRun& run, const BootPlan& boot, const HostFacts& host) {
    if (!config.isObject()) throw std::invalid_argument("VM config must be an object");
    Builder builder{config, run, boot, host, data_dir(host), {}};
    CrosvmLaunch launch;
    builder.command(launch);
    if (vnc_options_overridden(config, Backend::crosvm))
        for (auto& endpoint : launch.vnc_endpoints) endpoint.unavailable_reason = "unsupported";
    launch.argv = std::move(builder.args);
    if (run.disk_fds) for (const auto& [path, fd] : *run.disk_fds) launch.preserve_fds.push_back(fd);
    if (run.disk_backing_fds) for (const auto& [path, chain] : *run.disk_backing_fds) for (const auto fd : chain) {
        if (std::find(launch.preserve_fds.begin(), launch.preserve_fds.end(), fd) == launch.preserve_fds.end())
            launch.preserve_fds.push_back(fd);
    }
    builder.environment(launch);
    return launch;
}
std::string disk_options(const std::string& options, std::vector<std::string>& warnings) {
    std::string joined;
    for (const auto& option : accepted_disk_options(options, warnings)) joined += (joined.empty() ? "" : ",") + option;
    return joined;
}
bool crosvm_kms_screen(const Json::Value& config) {
    bool kms = false, other = false;
    for (const auto& screen : screens_of(config)) {
        if (!screen.enabled()) continue;
        const auto exporter = screen.exporter();
        if (exporter == "KMS") {
            // crosvm's gpu.rs replaces the whole display backend list with KMS, so
            // a second exporter on any screen would silently lose its frames.
            if (screen.id != gpu0) throw std::invalid_argument("KMS export is only available on the gpu-0 screen");
            kms = true;
        } else if (exporter != "NONE") other = true;
    }
    if (kms && other) throw std::invalid_argument("KMS export cannot be combined with another exporter on this VM");
    return kms;
}
bool resolves_to_gunyah(const Json::Value& item, const HostFacts& host) {
    // VMHypervisor.resolveConfigured with optEnum (unknown names are AUTO);
    // both backends prefer KVM, then Gunyah.
    const auto configured = java_enum(item, "hypervisor", "AUTO", hypervisors);
    if (configured != "AUTO") return configured == "GUNYAH";
    if (host.has_kvm) return false;
    return host.has_gunyah;
}
std::string screen_transport_cap(const Json::Value& config, const std::string& id) {
    const auto screen = find_screen(config, id.c_str());
    if (!screen) return transport_default(id, "NONE");
    return transport_cap(*screen);
}
namespace {
bool allocates_pci_boot_fb(const Json::Value& item) {
    // Matches crosvm#23: Gunyah crosvm allocates the 64 MiB PCI BAR4 linear boot
    // framebuffer outside --mem only when a virtio-gpu device is attached and
    // simplefb is not enabled (never for headless VMs, simplefb, or QEMU).
    return java_enum(item, "backend", "CROSVM", {"CROSVM", "QEMU", "AVF"}) == "CROSVM" &&
        has_gpu_device(item) && !screen_enabled(item, simplefb);
}
}
int64_t boot_guest_prealloc_mb(const Json::Value& item) {
    constexpr int64_t boot_shared_headroom_mb = 64;
    int64_t mb = boot_media_guest_mb(item);
    if (allocates_pci_boot_fb(item)) mb += boot_shared_headroom_mb;
    const auto pool = boot_guest_pool_mb(item);
    if (pool <= 0) return mb;
    return mb + std::max<int64_t>(std::min<int64_t>(integer(item, "gpu_guest_prealloc_mb", pool), pool), 0);
}
bool virtio_camera_attached(const Json::Value& item, const HostFacts& host) {
    // On the XRING O1 the media_host pool is passed to a KVM VM as well (hypervisor_args).
    const bool pool = resolves_to_gunyah(item, host) || (host.soc_name && *host.soc_name == "O1");
    return host.crosvm_media_camera && vpu_plan(item, host).enabled && pool && host.app_uid > 0;
}
int64_t boot_media_guest_mb(const Json::Value& item) {
    if (!boolean(item, "vpu_enabled", false)) return 0;
    if (!media_guest_pool_applies(java_enum(item, "protected_vm", "PROTECTED_WITHOUT_FIRMWARE", protections))) return 0;
    return std::max<int64_t>(integer(item, "vpu_guest_pool_mb", default_vpu_guest_pool_mb), 0);
}
}
namespace droidvm::vm {
bool resolve_auto_pin(Json::Value& vm, const std::vector<CpuCore>& cores) {
    if (!vm.isObject() || !command::boolean(vm, "cpu_pin_auto", false)) return false;
    std::map<int32_t, CpuList> own;
    try {
        own = parse_affinity(command::string(vm, "cpu_affinity", ""));
    } catch (const std::exception&) {
        return false; // an affinity too large to read is the user's; leave the VM as it came
    }
    if (own.empty()) {
        const auto affinity = auto_affinity(std::max<int64_t>(command::integer(vm, "cpu_count", 1), 1), cores);
        if (affinity.empty()) return false; // too few cores here: pinned at launch, or floats
        vm["cpu_affinity"] = format_affinity(affinity);
    }
    vm.removeMember("cpu_pin_auto");
    return true;
}
std::string parse_vmm_log_level(const std::string& raw) {
    const auto refuse = [&](const std::string& value, const std::string& why) {
        return std::invalid_argument(std::string(vmm_log_level_key) + " '" + value + "' is not a crosvm --log-level filter: " + why);
    };
    const auto not_a_level = [](const std::string& part) {
        return "'" + part + "' is not a level (off, error, warn, info, debug, trace); a directive with no '=' must be one";
    };
    const auto filter = command::trim(raw);
    if (filter.empty()) throw refuse(raw, "it is empty");
    if (filter.size() > vmm_log_level_max)
        throw refuse(filter, "it is " + std::to_string(filter.size()) + " characters, over the " + std::to_string(vmm_log_level_max) + " this accepts");
    auto directives = filter;
    // env_logger takes an optional message regex after the directives: the
    // rest of the string, only checked for shape.
    if (const auto slash = filter.find('/'); slash != std::string::npos) {
        directives = filter.substr(0, slash);
        const auto regex = filter.substr(slash + 1);
        if (regex.empty()) throw refuse(filter, "the '/' has no regex after it");
        for (const char c : regex)
            if (static_cast<unsigned char>(c) <= ' ' || static_cast<unsigned char>(c) > '~')
                throw refuse(filter, "the regex after '/' has whitespace or control characters");
    }
    if (directives.empty()) throw refuse(filter, "it has no directive before the '/'");
    size_t begin = 0;
    while (true) {
        const auto comma = directives.find(',', begin);
        const auto directive = directives.substr(begin, comma == std::string::npos ? std::string::npos : comma - begin);
        if (directive.empty()) throw refuse(filter, "it has an empty directive (a stray or doubled comma)");
        if (const auto eq = directive.find('='); eq == std::string::npos) {
            if (!vmm_level(directive)) throw refuse(filter, not_a_level(directive));
        } else {
            const auto target = directive.substr(0, eq), level = directive.substr(eq + 1);
            if (!vmm_target(target)) throw refuse(filter, "'" + target + "' is not a module path (letters, digits, '_', '-', '.' and ':')");
            if (!vmm_level(level)) throw refuse(filter, not_a_level(level));
        }
        if (comma == std::string::npos) break;
        begin = comma + 1;
    }
    return filter;
}
std::optional<std::string> vmm_log_level(const Json::Value& item) {
    auto stored = command::trim(command::string(item, vmm_log_level_key, vmm_log_level_default));
    if (stored.empty()) stored = vmm_log_level_default;
    const auto filter = parse_vmm_log_level(stored);
    if (command::lower(filter) == vmm_log_level_default) return std::nullopt;
    return filter;
}
}
