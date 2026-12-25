// SPDX-License-Identifier: GPL-3.0-or-later
#include "android_display.h"
#include "common/wire.h"
#include "hugepage_processes.h"
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <csignal>
#include <cstdlib>
#include <mutex>
#include <sstream>
#include <thread>
#include <tuple>
#ifndef _WIN32
#include "common/fd.h"
#include <cerrno>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/klog.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/input.h>
#endif
#ifdef __ANDROID__
#include "runtime/child.h"
#include <sys/system_properties.h>
#endif
#endif

#ifdef _WIN32
// Linux signal numbers for the portable state machine; never sent on Windows.
#ifndef SIGSTOP
#define SIGSTOP 19
#endif
#ifndef SIGCONT
#define SIGCONT 18
#endif
#endif

namespace droidvm {
namespace {
using namespace std::chrono_literals;
constexpr const char* default_composer = "vendor.qti.hardware.display.composer";
constexpr const char* composer_candidates[] = {
    "vendor.hwcomposer-3",
    "vendor.qti.hardware.display.composer",
    "vendor.hwcomposer-2-4",
    "vendor.hwcomposer-2-3",
    "vendor.hwcomposer-2-2",
    "vendor.hwcomposer-2-1"
};
constexpr const char* surfaceflinger = "surfaceflinger";
constexpr const char* system_suspend = "system_suspend";
constexpr const char* wake_lock_name = "droidvm_android_display";
constexpr const char* brightness_paths[] = {
    "/sys/class/backlight/panel0-backlight/brightness",
    "/sys/class/backlight/panel/brightness"
};
constexpr const char* stability_keys[] = {"scout", "nativehang", "nativehangII", "qcom_hang_task"};
constexpr const char* network_dependencies[] = {"netd", "wificond", "vendor.ipacm"};
constexpr const char* extra_framework_services[] = {"audioserver", "cameraserver", "media"};
constexpr unsigned watchdog_kick_seconds = 120;
constexpr int auto_restore_min = 60, auto_restore_max = 86400, auto_restore_default = 1800;
constexpr auto restore_wait = 180s;

void require(bool value, ErrorCode code, const std::string& message) { if (!value) throw ServiceError(code, message); }
void access(const CallContext& caller, bool mutation) {
    require(caller.authenticated && !caller.principal.empty(), ErrorCode::unauthenticated, "Authentication required");
    require(caller.administrator && (!mutation || caller.manage_tasks), ErrorCode::permission_denied, "Administrator permission required");
}
bool token(const Json::Value& value, size_t limit = 128) {
    if (!value.isString()) return false;
    const auto text = value.asString();
    return !text.empty() && text.size() <= limit && text.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:-") == std::string::npos;
}
std::string trim(std::string text) {
    while (!text.empty() && static_cast<unsigned char>(text.back()) <= 0x20) text.pop_back();
    while (!text.empty() && static_cast<unsigned char>(text.front()) <= 0x20) text.erase(0, 1);
    return text;
}
std::string svc(const std::string& name) { return "init.svc." + name; }
std::string stability_key(const char* name) { return std::string("persist.sys.stability.") + name + ".enable"; }
// ctl.start/ctl.stop, then wait for init to report the state (crosvm used 8 s).
void service(const AndroidDisplayIo& io, const std::string& name, bool start) {
    io.set_property(start ? "ctl.start" : "ctl.stop", name);
    const char* wanted = start ? "running" : "stopped";
    const auto until = io.wall_ms() + 8000;
    while (io.property(svc(name)) != wanted) {
        if (io.wall_ms() >= until) throw std::runtime_error("service " + name + " did not become " + wanted);
        io.sleep(50ms);
    }
}
void signal_server(const AndroidDisplayIo& io, const AndroidDisplayPlan& plan, int number) {
    if (io.start_ticks(plan.server_pid).value_or("") != plan.server_start) throw std::runtime_error("system_server identity changed");
    io.signal(plan.server_pid, number);
}
std::string detect_composer(const AndroidDisplayIo& io) {
    for (const char* name : composer_candidates) {
        const auto state = io.property(svc(name));
        if (!state.empty()) return name;
    }
    return default_composer;
}
std::optional<int> panel_brightness(const AndroidDisplayIo& io) {
    for (const char* path : brightness_paths) {
        const auto text = io.read(path);
        if (!text) continue;
        try { return std::stoi(trim(*text)); } catch (...) {}
    }
    return std::nullopt;
}
std::optional<std::string> operstate(const AndroidDisplayIo& io, const std::string& interface) {
    if (interface.empty()) return std::nullopt;
    const auto text = io.read("/sys/class/net/" + interface + "/operstate");
    return text ? std::optional(trim(*text)) : std::nullopt;
}
Json::Value network_json(const AndroidDisplayIo& io, const std::string& interface) {
    if (interface.empty()) return Json::Value();
    Json::Value out; out["interface"] = interface;
    const auto state = operstate(io, interface);
    out["operstate"] = state ? Json::Value(*state) : Json::Value();
    return out;
}
}

AndroidWatchdogStatus android_display_probe_watchdog(const std::function<bool(const std::string&)>& exists,
                                                    const std::function<std::string()>& verify_hangdetect) {
    try {
        for (const char* path : {"/dev/Monitor_Hang", "/sys/class/misc/Monitor_Hang", "/sys/module/hangdetect"})
            if (exists(path)) return {true, verify_hangdetect()};
        return {false, {}};
    } catch (const std::exception& error) {
        return {true, std::string("watchdog probe: ") + error.what()};
    }
}

std::unique_ptr<AndroidWatchdog> android_display_arm_watchdog(const AndroidDisplayIo& io, const AndroidDisplayPlan& plan) {
    const auto status = io.watchdog_status();
    if (!status.reason.empty()) throw std::runtime_error(status.reason);
    if (status.required != plan.watchdog_required) throw std::runtime_error("watchdog presence changed before sentinel startup");
    if (!status.required) return {};
    auto watchdog = io.open_watchdog();
    if (!watchdog) throw std::runtime_error("watchdog adapter unavailable");
    watchdog->kick(watchdog_kick_seconds);
    return watchdog;
}

std::optional<AndroidDisplayNetwork> android_display_network(const std::string& dump) {
    std::istringstream lines(dump);
    std::string id;
    for (std::string line; std::getline(lines, line);) {
        line = trim(line);
        constexpr std::string_view prefix = "Active default network: ";
        if (line.starts_with(prefix)) { id = trim(line.substr(prefix.size())); break; }
    }
    if (id == "none") return AndroidDisplayNetwork{};
    if (id.empty() || id.find_first_not_of("0123456789") != std::string::npos) return std::nullopt;
    lines.clear(); lines.seekg(0);
    for (std::string line; std::getline(lines, line);) {
        line = trim(line);
        if (!line.starts_with("NetworkAgentInfo{network{" + id + "}")) continue;
        const auto begin = line.find("Capabilities: ");
        if (begin == std::string::npos) return std::nullopt;
        const auto caps = line.substr(begin + 14, line.find(' ', begin + 14) - (begin + 14));
        return AndroidDisplayNetwork{true, ("&" + caps + "&").find("&VALIDATED&") != std::string::npos};
    }
    return std::nullopt;
}

Json::Value AndroidDisplayPlan::json() const {
    Json::Value out;
    out["daemon_pid"] = daemon_pid; out["daemon_start"] = daemon_start;
    out["server_pid"] = server_pid; out["server_start"] = server_start;
    out["suspend_running"] = suspend_running; out["secondary_running"] = secondary_running;
    out["zygote_running"] = zygote_running; out["stop_zygote"] = stop_zygote;
    out["watchdog_required"] = watchdog_required;
    out["watchdog_kind"] = watchdog_kind;
    out["composer_service"] = composer_service;
    out["pkvm_safe_stop"] = pkvm_safe_stop;
    out["vol_combo_seconds"] = vol_combo_seconds;
    out["thermal_limit_deci_c"] = thermal_limit_deci_c;
    out["rescue_adapter"] = rescue_adapter;
    out["network_services"] = Json::Value(Json::arrayValue);
    for (const auto& name : network_services) out["network_services"].append(name);
    out["network_default"] = network_default; out["network_validated"] = network_validated;
    out["wifi"] = wifi;
    out["stability"] = Json::Value(Json::arrayValue);
    for (const auto& [key, value] : stability) { Json::Value row; row.append(key); row.append(value); out["stability"].append(row); }
    out["lock_directory"] = lock_directory; out["network_interface"] = network_interface;
    out["auto_restore_seconds"] = auto_restore_seconds; out["restore_on_network_loss"] = restore_on_network_loss;
    return out;
}
AndroidDisplayPlan AndroidDisplayPlan::parse(const Json::Value& value) {
    if (!value.isObject() || !value["daemon_pid"].isInt() || !value["server_pid"].isInt() || !value["stability"].isArray())
        throw std::runtime_error("invalid display plan");
    AndroidDisplayPlan plan;
    plan.daemon_pid = value["daemon_pid"].asInt(); plan.daemon_start = value["daemon_start"].asString();
    plan.server_pid = value["server_pid"].asInt(); plan.server_start = value["server_start"].asString();
    plan.suspend_running = value["suspend_running"].asBool(); plan.secondary_running = value["secondary_running"].asBool();
    plan.zygote_running = value.get("zygote_running", true).asBool(); plan.stop_zygote = value.get("stop_zygote", false).asBool();
    plan.watchdog_required = value.get("watchdog_required", true).asBool();
    plan.watchdog_kind = value.get("watchdog_kind", "").asString();
    plan.composer_service = value.get("composer_service", default_composer).asString();
    if (plan.composer_service.empty()) plan.composer_service = default_composer;
    plan.pkvm_safe_stop = value.get("pkvm_safe_stop", false).asBool();
    plan.vol_combo_seconds = value.get("vol_combo_seconds", 5).asInt();
    plan.thermal_limit_deci_c = value.get("thermal_limit_deci_c", 500).asInt();
    plan.rescue_adapter = value.get("rescue_adapter", "").asString();
    for (const auto& name : value["network_services"]) {
        if (!name.isString() || std::find(std::begin(network_dependencies), std::end(network_dependencies), name.asString()) == std::end(network_dependencies))
            throw std::runtime_error("invalid network service in display plan");
        plan.network_services.push_back(name.asString());
    }
    plan.network_default = value.get("network_default", false).asBool();
    plan.network_validated = value.get("network_validated", false).asBool();
    plan.wifi = value["wifi"];
    for (const auto& row : value["stability"]) {
        if (!row.isArray() || row.size() != 2) throw std::runtime_error("invalid display plan");
        plan.stability.emplace_back(row[0].asString(), row[1].asString());
    }
    plan.lock_directory = value["lock_directory"].asString(); plan.network_interface = value["network_interface"].asString();
    plan.auto_restore_seconds = value["auto_restore_seconds"].asInt(); plan.restore_on_network_loss = value["restore_on_network_loss"].asBool();
    return plan;
}

void android_display_restore(const AndroidDisplayIo& io, const AndroidDisplayPlan& plan, AndroidWatchdog* watchdog,
                             const std::function<void(const std::string&)>& progress, AndroidWifiSession* wifi) {
    AndroidRescueRestart rescue(io, plan.rescue_adapter);
    // A second supplicant must never compete for the interface during boot.
    if (wifi) { progress("stop independent Wi-Fi"); wifi->stop(); }
    std::vector<std::string> failures;
    auto attempt = [&](const char* label, const std::function<void()>& work) {
        progress(label);
        if (watchdog) {
            try { watchdog->kick(watchdog_kick_seconds); }
            catch (const std::exception& error) { failures.push_back(std::string("watchdog: ") + error.what()); }
        }
        try { work(); } catch (const std::exception& error) { failures.push_back(std::string(label) + ": " + error.what()); }
    };
    // SurfaceFlinger cannot reuse the frozen framework's layer handles (it
    // crashed in a vendor library when it tried): rebuild Android userspace.
    if (plan.secondary_running) attempt("stop zygote_secondary", [&] { service(io, "zygote_secondary", false); });
    bool stopped = true;
    attempt("stop zygote", [&] {
        try { service(io, "zygote", false); }
        catch (...) {
            // init refused: do not leave the old framework frozen.
            stopped = false;
            try { signal_server(io, plan, SIGCONT); } catch (...) {}
            throw;
        }
    });
    bool framework_exited = false;
    if (stopped) attempt("old framework exit", [&] {
        const auto until = io.wall_ms() + 8000;
        while (io.start_ticks(plan.server_pid).value_or("") == plan.server_start) {
            if (io.wall_ms() >= until) throw std::runtime_error("old system_server did not exit");
            io.sleep(50ms);
        }
        framework_exited = true;
    });
    // ctl.stop/start does not run zygote's onrestart dependency actions.
    // Reset netd's old network IDs before the new ConnectivityService starts.
    // Never ctl.restart netd: its onrestart would restart zygote in turn.
    if (framework_exited) {
#ifdef __ANDROID__
        if (plan.stop_zygote) {
            attempt("abort fuse", [&] {
                ChildOptions options; options.argv = {"/system/bin/vdc", "volume", "abort_fuse"};
                Child child(options);
                (void)child.communicate({}, 10s, 4096);
            });
            for (const char* name : extra_framework_services) {
                if (!io.property(svc(name)).empty()) {
                    attempt((std::string("restart ") + name).c_str(), [&] {
                        io.set_property("ctl.restart", name);
                    });
                }
            }
        }
#endif
        for (auto it = plan.network_services.rbegin(); it != plan.network_services.rend(); ++it)
            attempt(("stop " + *it).c_str(), [&] { service(io, *it, false); });
        for (const auto& name : plan.network_services)
            attempt(("start " + name).c_str(), [&] { service(io, name, true); });
    }
    const std::string active_composer = plan.composer_service.empty() ? default_composer : plan.composer_service;
    attempt("start composer", [&] { service(io, active_composer, true); });
    attempt("start surfaceflinger", [&] { service(io, surfaceflinger, true); });
    if (plan.zygote_running) attempt("start zygote", [&] {
        // Never alter boot accounting while the old framework may still write it.
        if (framework_exited) rescue.arm();
        try { service(io, "zygote", true); }
        catch (...) { rescue.cancel(); throw; }
    });
    if (plan.secondary_running) attempt("start zygote_secondary", [&] { service(io, "zygote_secondary", true); });
    attempt("wake unlock", [&] { io.write("/sys/power/wake_unlock", wake_lock_name); });
    if (plan.suspend_running) attempt("start system_suspend", [&] { service(io, system_suspend, true); });
    for (const auto& [key, value] : plan.stability) attempt(key.c_str(), [&] { io.set_property(key, value); });
    // SystemServer startup itself needs suspend/secondary services. Waiting for
    // noteBoot before restoring those dependencies would stall its registration.
    attempt("verify controlled framework restart", [&] { rescue.finish(plan.server_pid, plan.server_start); });
    // "running" only means init forked a process: require the compositor boot
    // handshake and ten seconds without a display/framework restart.
    // Even if accounting or another step reported an error, keep feeding the
    // hardware watchdog while the restored framework boots. Earlier failures
    // still fail the receipt; they must not skip recovery/readiness work.
    attempt("verify framework", [&] {
        const auto sf_pid = io.property("init.svc_debug_pid." + std::string(surfaceflinger));
        const auto composer_pid = io.property("init.svc_debug_pid." + active_composer);
        if (sf_pid.empty() || composer_pid.empty()) throw std::runtime_error("missing restored service PID");
        const auto deadline = io.wall_ms() + 90000;
        std::optional<std::tuple<int, std::string, uint64_t>> stable;
        bool network_ready = false;
        for (;;) {
            if (watchdog) watchdog->kick(watchdog_kick_seconds);
            if (io.property(svc(surfaceflinger)) != "running" || io.property(svc(active_composer)) != "running" ||
                io.property("init.svc_debug_pid." + std::string(surfaceflinger)) != sf_pid ||
                io.property("init.svc_debug_pid." + active_composer) != composer_pid)
                throw std::runtime_error("Android display service died during restoration");
            std::optional<std::pair<int, std::string>> server;
            for (const int pid : io.processes("system_server"))
                if (const auto start = io.start_ticks(pid)) server = std::pair{pid, *start};
            const bool ready = io.property("service.bootanim.exit") == "1" && io.property(svc("bootanim")) == "stopped" &&
                io.property("sys.boot_completed") == "1";
            if (server) {
                if (server->first == plan.server_pid && server->second == plan.server_start)
                    throw std::runtime_error("old system_server survived framework restart");
                if (stable) {
                    const auto& [pid, start, since] = *stable;
                    if (pid != server->first || start != server->second || !ready) throw std::runtime_error("Android framework became unstable after boot");
                    if (io.wall_ms() - since >= 10000) {
                        progress("verify network");
                        std::optional<AndroidDisplayNetwork> network;
                        try { network = io.network_status(); } catch (const std::exception&) {}
                        network_ready = network && (!plan.network_default || network->default_present) &&
                            (!plan.network_validated || network->validated);
                        if (network_ready) return;
                    }
                } else if (ready) stable = std::tuple{server->first, server->second, io.wall_ms()};
            } else if (stable) throw std::runtime_error("Android framework exited after boot");
            if (io.wall_ms() >= deadline) throw std::runtime_error(stable && !network_ready ?
                "Android default network/validation did not recover within 90 seconds" : "Android framework boot did not complete within 90 seconds");
            io.sleep(1s);
        }
    });
    if (!failures.empty()) {
        std::string joined;
        for (const auto& failure : failures) joined += (joined.empty() ? "" : "; ") + failure;
        throw std::runtime_error("restoration failed: " + joined);
    }
}

struct AndroidDisplayService::Impl : std::enable_shared_from_this<Impl> {
    enum class Phase { idle, stopping, stopped, restoring };
    TaskService& tasks;
    AndroidDisplayIo io;
    std::mutex mutex;
    std::condition_variable changed;
    Phase phase = Phase::idle;
    std::string owner_kind, owner_vm, owner_name, progress, network_interface;
    uint64_t revision = 1, since = 0, restore_at = 0;
    bool restore_on_network_loss = false;
    Json::Value last_restore;
    std::shared_ptr<AndroidSentinel> sentinel;
    int watching = 0; // the pid the sentinel confirmed
    std::thread reader;
    std::optional<std::pair<uint64_t, AndroidWatchdogStatus>> watchdog_cache; // observed at, status
    // The ABI check cannot see the driver's caller check; only the sentinel's
    // first kick, made before any mutation, proves this daemon may feed it.
    std::string watchdog_kick = "unproven", kick_rejection;
    Impl(TaskService& service, AndroidDisplayIo options) : tasks(service), io(std::move(options)) {
        if (io.android) require(io.property && io.set_property && io.read && io.write && io.processes && io.self_pid && io.start_ticks &&
            io.stopped && io.signal && io.sleep && io.wall_ms && io.uptime_ms && io.default_interface && io.network_status && io.wifi_plan && io.prepare_wifi && io.watchdog_status && io.rescue_status && io.open_watchdog && io.spawn_sentinel,
            ErrorCode::unavailable, "Android display IO is incomplete");
        if (!io.wall_ms) io.wall_ms = [] {
            return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
        };
    }
    ~Impl() {
        // The reader thread may hold the last reference and destroy this Impl itself.
        if (!reader.joinable()) return;
        if (reader.get_id() == std::this_thread::get_id()) reader.detach();
        else reader.join();
    }
    static const char* phase_name(Phase phase) {
        switch (phase) {
            case Phase::stopping: return "stopping";
            case Phase::stopped: return "stopped";
            case Phase::restoring: return "restoring";
            default: return "android";
        }
    }
    AndroidWatchdogStatus watchdog_status_cached() {
        const auto now = io.wall_ms();
        if (!watchdog_cache || now - watchdog_cache->first > 30000) {
            const auto status = io.watchdog_status();
            if (watchdog_cache && watchdog_cache->second.required != status.required) watchdog_kick = "unproven";
            watchdog_cache = std::pair{now, status};
        }
        return watchdog_cache->second;
    }
    AndroidWatchdogStatus watchdog_status() {
        if (watchdog_kick == "rejected") return {true, "hangdetect rejected DroidVM's kick: " + kick_rejection};
        return watchdog_status_cached();
    }
    void join_reader_locked() { if (reader.joinable() && phase == Phase::idle) reader.join(); }
    Json::Value snapshot_locked() {
        Json::Value out;
        out["capability"] = AndroidDisplayService::capability;
        out["supported"] = io.android;
        out["expected"]["revision"] = std::to_string(revision);
        out["state"] = phase_name(phase);
        if (owner_kind.empty()) out["owner"] = Json::Value();
        else {
            out["owner"]["kind"] = owner_kind;
            out["owner"]["vmId"] = owner_vm.empty() ? Json::Value() : Json::Value(owner_vm);
            out["owner"]["vmName"] = owner_name.empty() ? Json::Value() : Json::Value(owner_name);
        }
        out["sinceMs"] = since ? Json::Value(std::to_string(since)) : Json::Value();
        out["autoRestoreAtMs"] = restore_at ? Json::Value(std::to_string(restore_at)) : Json::Value();
        out["restoreOnNetworkLoss"] = restore_on_network_loss;
        out["progress"] = progress;
        out["lastRestore"] = last_restore;
        if (!io.android) {
            out["network"] = Json::Value(); out["panelLit"] = Json::Value();
            out["watchdog"]["verified"] = false; out["watchdog"]["reason"] = "unsupported-host"; out["watchdog"]["kick"] = "unproven";
            out["services"]["surfaceflinger"] = ""; out["services"]["composer"] = "";
            return out;
        }
        out["network"] = network_json(io, phase == Phase::idle ? io.default_interface() : network_interface);
        const auto brightness = panel_brightness(io);
        out["panelLit"] = brightness ? Json::Value(*brightness > 0) : Json::Value();
        const auto watchdog = phase == Phase::idle ? watchdog_status() : AndroidWatchdogStatus{watchdog_kick != "not-required", {}};
        out["watchdog"]["verified"] = watchdog.reason.empty();
        out["watchdog"]["reason"] = watchdog.reason.empty() ? Json::Value() : Json::Value(watchdog.reason);
        out["watchdog"]["kick"] = watchdog.required ? watchdog_kick : "not-required";
        out["services"]["surfaceflinger"] = io.property(svc(surfaceflinger));
        out["services"]["composer"] = io.property(svc(detect_composer(io)));
        return out;
    }
    void set_progress(const std::string& text) { std::lock_guard lock(mutex); progress = text; }
    // Reader thread: the sentinel reports progress and the final outcome.
    void watch_sentinel(std::shared_ptr<AndroidSentinel> handle) {
        std::string outcome = "failed sentinel exited without a result";
        for (;;) {
            const auto line = handle->read_line(1s);
            if (!line) continue;
            if (line->empty()) break;
            if (line->starts_with("wifi ")) {
                // The session and its VM continue without a network.
                if (io.log) io.log("Wi-Fi: " + line->substr(5));
                continue;
            }
            if (line->starts_with("watching ")) {
                std::lock_guard lock(mutex);
                watching = std::atoi(line->c_str() + 9);
                changed.notify_all();
                continue;
            }
            if (line->starts_with("progress ")) {
                std::string own_reason;
                {
                    std::lock_guard lock(mutex);
                    progress = line->substr(9);
                    // Everything but a VM exit means the sentinel has begun restoring by itself.
                    if (phase == Phase::stopped && progress != "vm-exited") {
                        phase = Phase::restoring; own_reason = progress; changed.notify_all();
                    }
                }
                if (!own_reason.empty() && io.log) io.log("Android display: restoring by itself: " + own_reason);
                continue;
            }
            if (*line == "restored" || line->starts_with("failed ")) { outcome = *line; break; }
        }
        if (outcome != "restored" && io.log) io.log("Android display: " + outcome);
        std::lock_guard lock(mutex);
        Json::Value result;
        result["ok"] = outcome == "restored";
        result["uncertain"] = outcome.starts_with("failed sentinel");
        result["message"] = outcome == "restored" ? Json::Value() : Json::Value(outcome.substr(7));
        result["atMs"] = std::to_string(io.wall_ms());
        last_restore = result;
        phase = Phase::idle; owner_kind.clear(); owner_vm.clear(); owner_name.clear(); progress.clear();
        since = 0; restore_at = 0; network_interface.clear();
        sentinel.reset();
        ++revision;
        changed.notify_all();
    }
    // The stop sequence. Restoration is armed (sentinel ready) before the first
    // mutation; a partial failure hands the partial state to the sentinel.
    void begin(const std::string& kind, const std::string& vm_id, const std::string& vm_name, int auto_restore, bool network_loss, bool stop_zygote = false) {
        AndroidDisplayPlan plan;
        std::shared_ptr<AndroidSentinel> handle;
        {
            std::unique_lock lock(mutex);
            require(io.android, ErrorCode::unavailable, "Android display takeover is not available on this host");
            require(phase == Phase::idle, ErrorCode::conflict, "Android display is already stopped or being restored");
            join_reader_locked();
            const std::string active_composer = detect_composer(io);
            require(io.property(svc(surfaceflinger)) == "running", ErrorCode::unavailable, "SurfaceFlinger is not running");
            require(io.property(svc(active_composer)) == "running", ErrorCode::unavailable, "display composer (" + active_composer + ") is not running");
            const auto servers = io.processes("system_server");
            require(servers.size() == 1, ErrorCode::unavailable, "expected exactly one system_server");
            require(!io.stopped(servers[0]), ErrorCode::unavailable, "system_server is already frozen");
            const auto brightness = panel_brightness(io);
            require(brightness && *brightness > 0, ErrorCode::unavailable, "the Android panel is dark; wake the screen first");
            const auto watchdog = watchdog_status();
            require(watchdog.reason.empty(), ErrorCode::unavailable, "Android watchdog unavailable: " + watchdog.reason);
            plan.watchdog_required = watchdog.required;
            plan.composer_service = active_composer;
#ifndef _WIN32
            plan.pkvm_safe_stop = (::access("/sys/module/sgpu", F_OK) == 0);
            if (watchdog.required) {
                plan.watchdog_kind = (::access("/dev/Monitor_Hang", F_OK) == 0) ? "hangdetect" : "softdog";
            }
#endif
            const auto rescue = io.rescue_status();
            require(rescue.reason.empty(), ErrorCode::unavailable, rescue.reason);
            plan.rescue_adapter = rescue.adapter;
            plan.daemon_pid = io.self_pid();
            plan.daemon_start = io.start_ticks(plan.daemon_pid).value_or("");
            plan.server_pid = servers[0];
            plan.server_start = io.start_ticks(servers[0]).value_or("");
            require(!plan.server_start.empty(), ErrorCode::unavailable, "system_server identity unavailable");
            plan.suspend_running = io.property(svc(system_suspend)) == "running";
            plan.secondary_running = io.property(svc("zygote_secondary")) == "running";
            plan.zygote_running = io.property(svc("zygote")) == "running";
            require(plan.zygote_running, ErrorCode::unavailable, "zygote is not running");
            plan.stop_zygote = stop_zygote;
            for (const char* name : network_dependencies)
                if (io.property(svc(name)) == "running") plan.network_services.emplace_back(name);
            const auto network = io.network_status();
            if (network.has_value()) {
                plan.network_default = network->default_present;
                plan.network_validated = network->validated;
            } else if (network_loss) {
                require(false, ErrorCode::unavailable, "Android default network status unavailable");
            }
            for (const char* name : stability_keys) plan.stability.emplace_back(stability_key(name), io.property(stability_key(name)));
            plan.network_interface = io.default_interface();
            if (plan.stop_zygote) {
                try {
                    plan.wifi = io.wifi_plan();
                    if (!plan.wifi.isNull()) plan.network_interface = plan.wifi["interface"].asString();
                } catch (const std::exception&) {
                    if (network_loss) throw;
                    plan.wifi = Json::Value();
                }
            }
            plan.auto_restore_seconds = auto_restore;
            plan.restore_on_network_loss = network_loss && !plan.network_interface.empty();
            phase = Phase::stopping; owner_kind = kind; owner_vm = vm_id; owner_name = vm_name;
            progress = "arming"; network_interface = plan.network_interface;
            restore_on_network_loss = plan.restore_on_network_loss;
            ++revision;
        }
        auto fail = [&](const std::string& message, bool armed) {
            std::lock_guard lock(mutex);
            if (armed) {
                phase = Phase::restoring; progress = "restoring";
                handle->send("restore");
                sentinel = handle;
                if (reader.joinable()) reader.join();
                reader = std::thread([self = shared_from_this(), handle] { self->watch_sentinel(handle); });
            } else {
                phase = Phase::idle; owner_kind.clear(); owner_vm.clear(); owner_name.clear(); progress.clear();
                network_interface.clear(); ++revision;
            }
            changed.notify_all();
            throw ServiceError(ErrorCode::unavailable, message);
        };
        try {
            handle = io.spawn_sentinel(plan);
            const auto ready = handle->read_line(10s);
            if (!ready || *ready != "ready") {
                std::string reason = ready && ready->starts_with("failed ") ? ready->substr(7) : "sentinel did not become ready";
                handle->close();
                if (reason.starts_with("hangdetect kick: ")) {
                    std::lock_guard lock(mutex);
                    watchdog_kick = "rejected"; kick_rejection = reason.substr(17);
                }
                fail("Android display sentinel: " + reason, false);
            }
            std::lock_guard lock(mutex);
            watchdog_kick = plan.watchdog_required ? "accepted" : "not-required";
        } catch (const ServiceError&) { throw; }
        catch (const std::exception& error) { fail(std::string("Android display sentinel: ") + error.what(), false); }
        try {
            set_progress("wake lock");
            io.write("/sys/power/wake_lock", wake_lock_name);
            if (plan.suspend_running) { set_progress("stop system_suspend"); service(io, system_suspend, false); }
            for (const auto& [key, value] : plan.stability) io.set_property(key, "false");
            set_progress("freeze system_server");
            signal_server(io, plan, SIGSTOP);
            // The panel may have blanked while the framework was still alive.
            const auto brightness = panel_brightness(io);
            if (!brightness || *brightness <= 0) throw std::runtime_error("the Android panel went dark before the display stack was stopped");
            set_progress("stop surfaceflinger");
            service(io, surfaceflinger, false);
            // Stopping SF makes init restart the HAL once; let that settle first.
            io.sleep(2s);
            set_progress("stop composer");
            service(io, plan.composer_service, false);
            if (plan.stop_zygote) {
                // Resume system_server before stopping zygote so it can exit promptly.
                try { signal_server(io, plan, SIGCONT); } catch (...) {}
                set_progress("stop zygote_secondary");
                if (plan.secondary_running) service(io, "zygote_secondary", false);
                set_progress("stop zygote");
                service(io, "zygote", false);
                const auto until = io.wall_ms() + 8000;
                while (io.start_ticks(plan.server_pid).value_or("") == plan.server_start) {
                    if (io.wall_ms() >= until) {
                        // Force-kill lingering system_server (never crosvm).
                        try { signal_server(io, plan, SIGKILL); } catch (...) {}
                        io.sleep(200ms);
                        if (io.start_ticks(plan.server_pid).value_or("") == plan.server_start)
                            throw std::runtime_error("system_server did not exit after stopping zygote");
                        break;
                    }
                    io.sleep(50ms);
                }
#ifndef _WIN32
                sync();
                try { io.write("/proc/sys/vm/drop_caches", "3\n"); } catch (...) {}
#endif
                handle->send("zygote-stopped");
                if (!plan.wifi.isNull()) {
                    set_progress("connect independent Wi-Fi");
                    handle->send("start-wifi");
                    const auto ready = handle->read_line(65s);
                    if (!ready || *ready != "wifi-ready") throw std::runtime_error(
                        ready && ready->starts_with("wifi-failed ") ? ready->substr(12) : "independent Wi-Fi did not become ready");
                }
            }
            // Re-verify display composer did not respawn during zygote/Wi-Fi teardown so
            // /dev/dri/card1 DRM master is guaranteed free for crosvm KMS.
            if (io.property(svc(plan.composer_service)) != "stopped") {
                set_progress("stop composer");
                service(io, plan.composer_service, false);
            }
            // The sentinel may have been asked to give the panel back meanwhile.
            set_progress("confirm");
            handle->send("confirm");
            for (;;) {
                const auto answer = handle->read_line(15s);
                if (answer && answer->starts_with("wifi ")) continue;
                if (answer && *answer == "holding") break;
                throw std::runtime_error(answer && *answer == "canceled" ? "canceled with the volume buttons"
                    : "the sentinel no longer holds the panel" + (answer && !answer->empty() ? " (" + *answer + ")" : std::string()));
            }
        } catch (const std::exception& error) { fail(std::string("Android display stop failed, restoring: ") + error.what(), true); }
        std::lock_guard lock(mutex);
        phase = Phase::stopped; progress = "stopped"; watching = 0;
        since = io.wall_ms();
        restore_at = auto_restore > 0 ? since + static_cast<uint64_t>(auto_restore) * 1000 : 0;
        sentinel = handle;
        if (reader.joinable()) reader.join();
        reader = std::thread([self = shared_from_this(), handle] { self->watch_sentinel(handle); });
        changed.notify_all();
    }
    bool release_locked() {
        if (phase != Phase::stopped || !sentinel) return false;
        phase = Phase::restoring; progress = "restoring";
        sentinel->send("restore");
        changed.notify_all();
        return true;
    }
    Json::Value receipt(const Json::Value& expected, const std::string& kind) {
        Json::Value out;
        out["expected"] = expected; out["kind"] = kind;
        out["state"] = phase_name(phase); out["stopped"] = false; out["restored"] = false; out["uncertain"] = false;
        out["revision"] = Json::Value(); out["network"] = Json::Value(); out["message"] = Json::Value();
        return out;
    }
    TaskCompletion execute(const Json::Value& request, TaskControl& control) {
        const auto& operation = request["operation"];
        const auto kind = operation["kind"].asString();
        Json::Value result;
        { std::lock_guard lock(mutex); result = receipt(request["expected"], kind); }
        try {
            {
                std::lock_guard lock(mutex);
                require(request["expected"]["revision"] == std::to_string(revision), ErrorCode::conflict, "Android display state changed; refresh before retrying");
                if (kind == "restore") {
                    require(phase == Phase::stopped || phase == Phase::restoring, ErrorCode::conflict, "Android display is not stopped");
                    require(owner_kind == "manual", ErrorCode::conflict, "The display is owned by a running VM; stop that VM instead");
                }
            }
            if (!control.enter_commit()) return TaskCompletion::cancelled(result);
            if (kind == "stop") {
                const int auto_restore = operation.get("autoRestoreSeconds", auto_restore_default).asInt();
                begin("manual", "", "", auto_restore, operation.get("restoreOnNetworkLoss", true).asBool(), operation.get("tier", "display") == "zygote");
                std::lock_guard lock(mutex);
                result["state"] = phase_name(phase); result["stopped"] = true;
                result["revision"] = std::to_string(revision); result["network"] = network_json(io, network_interface);
                return TaskCompletion::success(result);
            }
            std::unique_lock lock(mutex);
            release_locked();
            const bool done = changed.wait_for(lock, restore_wait, [&] { return phase == Phase::idle; });
            result["state"] = phase_name(phase);
            result["revision"] = std::to_string(revision);
            if (!done) {
                result["uncertain"] = true; result["message"] = "restoration still running";
                return TaskCompletion::failure(ErrorCode::commit_uncertain, "Android restoration did not finish in time; keep watching the state", result);
            }
            result["restored"] = last_restore["ok"].asBool(); result["uncertain"] = last_restore["uncertain"].asBool();
            result["message"] = last_restore["message"]; result["network"] = network_json(io, io.default_interface());
            if (!result["restored"].asBool())
                return TaskCompletion::failure(result["uncertain"].asBool() ? ErrorCode::commit_uncertain : ErrorCode::unavailable,
                    "Android restoration reported a failure", result);
            return TaskCompletion::success(result);
        } catch (const ServiceError& error) {
            std::lock_guard lock(mutex);
            result["state"] = phase_name(phase); result["message"] = error.what();
            return TaskCompletion::failure(error.code(), error.what(), result);
        } catch (const std::exception& error) {
            std::lock_guard lock(mutex);
            result["state"] = phase_name(phase); result["message"] = error.what();
            return TaskCompletion::failure(ErrorCode::internal, error.what(), result);
        }
    }
};

namespace {
struct Lease final : vm::AndroidDisplayLease {
    std::shared_ptr<AndroidDisplayService::Impl> impl;
    explicit Lease(std::shared_ptr<AndroidDisplayService::Impl> owner) : impl(std::move(owner)) {}
    bool watch(int pid, const std::string& crosvm_bin = {}, const std::string& control_socket = {}) override {
        using Phase = AndroidDisplayService::Impl::Phase;
        std::unique_lock lock(impl->mutex);
        if (!impl->sentinel || impl->phase != Phase::stopped) return false;
        impl->watching = 0;
        impl->sentinel->send("watch " + std::to_string(pid) + "|" + crosvm_bin + "|" + control_socket);
        // Sending proves nothing: the sentinel may have stopped reading a moment ago.
        impl->changed.wait_for(lock, 15s, [&] { return impl->watching == pid || impl->phase != Phase::stopped; });
        return impl->watching == pid && impl->phase == Phase::stopped;
    }
    bool held() const override {
        std::lock_guard lock(impl->mutex);
        return impl->sentinel && impl->phase == AndroidDisplayService::Impl::Phase::stopped;
    }
    ~Lease() override {
        std::lock_guard lock(impl->mutex);
        impl->release_locked();
    }
};
void validate(const Json::Value& request) {
    require(request.isObject() && request.size() == 3 && token(request["requestId"]), ErrorCode::invalid_argument, "Invalid Android display request");
    require(request["expected"].isObject() && request["expected"].size() == 1 && token(request["expected"]["revision"]), ErrorCode::invalid_argument, "Expected revision required");
    const auto& operation = request["operation"];
    require(operation.isObject() && operation["kind"].isString(), ErrorCode::invalid_argument, "Expected Android display operation");
    const auto kind = operation["kind"].asString();
    if (kind == "stop") {
        for (const auto& key : operation.getMemberNames())
            require(key == "kind" || key == "tier" || key == "autoRestoreSeconds" || key == "restoreOnNetworkLoss", ErrorCode::invalid_argument, "Unexpected stop field");
        if (operation.isMember("tier"))
            require(operation["tier"].isString() && (operation["tier"] == "display" || operation["tier"] == "zygote"),
                ErrorCode::invalid_argument, "tier must be display or zygote");
        if (operation.isMember("autoRestoreSeconds"))
            require(operation["autoRestoreSeconds"].isInt() && operation["autoRestoreSeconds"].asInt() >= auto_restore_min &&
                operation["autoRestoreSeconds"].asInt() <= auto_restore_max, ErrorCode::invalid_argument, "autoRestoreSeconds must be 60 to 86400");
        if (operation.isMember("restoreOnNetworkLoss")) require(operation["restoreOnNetworkLoss"].isBool(), ErrorCode::invalid_argument, "restoreOnNetworkLoss must be boolean");
    } else require(kind == "restore" && operation.size() == 1, ErrorCode::invalid_argument, "Unsupported Android display operation");
}
}

AndroidDisplayService::AndroidDisplayService(TaskService& tasks, AndroidDisplayIo io) : impl_(std::make_shared<Impl>(tasks, std::move(io))) {}
AndroidDisplayService::~AndroidDisplayService() {
    std::shared_ptr<AndroidSentinel> handle;
    {
        std::lock_guard lock(impl_->mutex);
        // A stopped manual session must not outlive the daemon unrestored.
        impl_->release_locked();
        handle = impl_->sentinel;
    }
    if (handle) handle->close(); // the detached sentinel finishes on its own
}
Json::Value AndroidDisplayService::snapshot(const CallContext& caller) {
    access(caller, false);
    std::lock_guard lock(impl_->mutex);
    impl_->join_reader_locked();
    return impl_->snapshot_locked();
}
TaskView AndroidDisplayService::start(const CallContext& caller, const Json::Value& request) {
    access(caller, true);
    validate(request);
    TaskSpec spec; spec.kind = "android_display"; spec.resource = "android-display";
    spec.request_id = request["requestId"].asString(); spec.request_signature = wire::stringify(request);
    spec.result_bytes = 8192; spec.background = true;
    const auto ref = impl_->tasks.submit(caller, std::move(spec), [impl = impl_, request](TaskControl& control) { return impl->execute(request, control); });
    return impl_->tasks.get(caller, ref);
}
TaskView AndroidDisplayService::status(const CallContext& caller, const std::string& request_id) {
    access(caller, true);
    require(token(Json::Value(request_id)), ErrorCode::invalid_argument, "Invalid request id");
    const auto found = impl_->tasks.find_request(caller, request_id);
    require(found.has_value(), ErrorCode::task_not_found, "Unknown Android display request");
    return *found;
}
std::unique_ptr<vm::AndroidDisplayLease> AndroidDisplayService::acquire(const std::string& vm_id, const std::string& vm_name, bool stop_zygote) {
    try { impl_->begin("vm", vm_id, vm_name, 0, false, stop_zygote); }
    catch (const ServiceError& error) { throw std::runtime_error(error.what()); }
    return std::make_unique<Lease>(impl_);
}
bool AndroidDisplayService::drain(std::chrono::milliseconds timeout) {
    std::unique_lock lock(impl_->mutex);
    return impl_->changed.wait_for(lock, timeout, [&] { return impl_->phase == Impl::Phase::idle; });
}

#ifndef _WIN32
namespace {
std::optional<std::string> read_small(const std::string& path) {
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return std::nullopt;
    std::string bytes; char buffer[4096];
    for (;;) {
        const auto count = read(fd, buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0 || bytes.size() > 65536) break;
        bytes.append(buffer, static_cast<size_t>(count));
    }
    close(fd);
    return bytes;
}
void write_small(const std::string& path, const std::string& value) {
    const int fd = open(path.c_str(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) throw std::runtime_error("open " + path + ": " + std::strerror(errno));
    const auto count = write(fd, value.data(), value.size());
    const int saved = errno;
    close(fd);
    if (count < 0 || static_cast<size_t>(count) != value.size()) throw std::runtime_error("write " + path + ": " + std::strerror(saved));
}
std::string property_get(const std::string& key) {
#ifdef __ANDROID__
    char value[PROP_VALUE_MAX] = {};
    const int n = __system_property_get(key.c_str(), value);
    return n > 0 ? std::string(value, static_cast<size_t>(n)) : std::string();
#else
    (void)key; return {};
#endif
}
void property_set(const std::string& key, const std::string& value) {
#ifdef __ANDROID__
    if (__system_property_set(key.c_str(), value.c_str()) != 0) throw std::runtime_error("setting property " + key + " failed");
#else
    throw std::runtime_error("property " + key + "=" + value + " unavailable off Android");
#endif
}
std::vector<int> processes_by_comm(const std::string& comm) {
    std::vector<int> out;
    DIR* dir = opendir("/proc");
    if (!dir) return out;
    while (auto* entry = readdir(dir)) {
        char* end = nullptr;
        const long pid = std::strtol(entry->d_name, &end, 10);
        if (!end || *end || pid <= 0) continue;
        const auto name = read_small("/proc/" + std::string(entry->d_name) + "/comm");
        if (name && trim(*name) == comm) out.push_back(static_cast<int>(pid));
    }
    closedir(dir);
    std::sort(out.begin(), out.end());
    return out;
}
bool process_stopped(int pid) {
    const auto status = read_small("/proc/" + std::to_string(pid) + "/status");
    if (!status) return false;
    std::istringstream lines(*status);
    for (std::string line; std::getline(lines, line);)
        if (line.starts_with("State:")) return line.find("T (") != std::string::npos || line.find("t (") != std::string::npos;
    return false;
}
std::string default_route_interface() {
    const auto table = read_small("/proc/net/route");
    if (!table) return {};
    std::istringstream lines(*table);
    std::string header; std::getline(lines, header);
    for (std::string line; std::getline(lines, line);) {
        std::istringstream fields(line);
        std::string iface, destination;
        if (fields >> iface >> destination && destination == "00000000") return iface;
    }
    return {};
}
// Verified against warsaw OS4.0.0.7's hangdetect.ko: HANG_KICK takes a scalar
// timeout in seconds despite its _IOR encoding. Other builds fail closed.
constexpr unsigned long hang_kick = 0x8004700a;
constexpr const char* verified_build = "OS4.0.0.7.XHPCNXM";
struct HangdetectState { double timestamp = 0; unsigned remaining = 0, total = 0; bool armed = false; };
std::string hangdetect_status(HangdetectState* state) {
    if (property_get("ro.build.version.incremental") != verified_build) return "hangdetect ABI unverified on this Android build";
    std::vector<char> log(4u << 20);
    const int n = klogctl(3, log.data(), static_cast<int>(log.size()));
    if (n < 0) return std::string("read kernel log: ") + std::strerror(errno);
    std::string text(log.data(), static_cast<size_t>(n));
    const auto at = text.rfind("hang_detect thread counts down ");
    if (at == std::string::npos) return "no hangdetect status in the kernel log";
    const auto line_start = text.rfind('\n', at);
    const auto line_end = text.find('\n', at);
    const auto line = text.substr(line_start == std::string::npos ? 0 : line_start + 1, line_end == std::string::npos ? std::string::npos : line_end - (line_start == std::string::npos ? 0 : line_start + 1));
    const auto open = line.find('['), close = line.find(']');
    if (open == std::string::npos || close == std::string::npos || close < open) return "kernel timestamp missing";
    double timestamp = 0;
    try { timestamp = std::stod(trim(line.substr(open + 1, close - open - 1))); } catch (...) { return "kernel timestamp invalid"; }
    // printk timestamps exclude suspend; CLOCK_MONOTONIC matches them.
    timespec now{};
    clock_gettime(CLOCK_MONOTONIC, &now);
    const double uptime = static_cast<double>(now.tv_sec) + static_cast<double>(now.tv_nsec) / 1e9;
    if (uptime - timestamp < 0 || uptime - timestamp > 45) return "stale hangdetect status";
    const auto counts = line.substr(line.find("counts down ") + 12);
    const auto comma = counts.find(", status ");
    if (comma == std::string::npos) return "hangdetect state missing";
    const auto pair = counts.substr(0, comma), status = counts.substr(comma + 9);
    const auto colon = pair.find(':');
    if (colon == std::string::npos) return "hangdetect timeout missing";
    unsigned remaining = 0, total = 0;
    try { remaining = static_cast<unsigned>(std::stoul(pair.substr(0, colon))); total = static_cast<unsigned>(std::stoul(trim(pair.substr(colon + 1)))); }
    catch (...) { return "hangdetect counter invalid"; }
    const bool armed = !status.starts_with("0.");
    if (armed && !(status.starts_with("1.") && remaining >= 3 && total >= 3 && total <= 120)) return "unsafe or unsupported hangdetect counter: " + status;
    if (state) *state = {timestamp, remaining, total, armed};
    return {};
}
class Hangdetect final : public AndroidWatchdog {
public:
    Hangdetect() {
        HangdetectState state;
        const auto status = hangdetect_status(&state);
        if (!status.empty()) throw std::runtime_error(status);
        device_ = Fd(open("/dev/Monitor_Hang", O_RDWR | O_CLOEXEC));
        if (device_.get() < 0) throw std::runtime_error(std::string("open /dev/Monitor_Hang: ") + std::strerror(errno));
        restore_seconds_ = state.armed ? state.total * 30 : 0;
    }
    ~Hangdetect() override { try { restore(); } catch (...) {} }
    void kick(unsigned seconds) override {
        // The verified ioctl takes a scalar, not a pointer; only bounded values.
        if (ioctl(device_.get(), hang_kick, static_cast<unsigned long>(seconds)) != 0)
            throw std::runtime_error(std::string("hangdetect kick: ") + std::strerror(errno));
    }
    void restore() override {
        if (!restore_seconds_) return;
        kick(*restore_seconds_);
        restore_seconds_.reset();
    }
private:
    Fd device_;
    std::optional<unsigned> restore_seconds_;
};
std::vector<std::string> discover_softdog_nodes() {
    std::vector<std::string> nodes;
    for (const int pid : processes_by_comm("system_server")) {
        const std::string fd_dir = "/proc/" + std::to_string(pid) + "/fd";
        DIR* dir = opendir(fd_dir.c_str());
        if (!dir) continue;
        while (auto* entry = readdir(dir)) {
            if (entry->d_name[0] == '.') continue;
            char target[256] = {};
            const auto link_path = fd_dir + "/" + entry->d_name;
            const auto n = readlink(link_path.c_str(), target, sizeof(target) - 1);
            if (n <= 0) continue;
            std::string path(target, static_cast<size_t>(n));
            if (path == "/dev/watchdog") continue;
            if ((path.starts_with("/dev/watchdog") || path.starts_with("/dev/softdog")) &&
                std::find(nodes.begin(), nodes.end(), path) == nodes.end()) {
                nodes.push_back(std::move(path));
            }
        }
        closedir(dir);
    }
    if (nodes.empty()) {
        struct stat st{};
        if (stat("/dev/watchdog1", &st) == 0 && S_ISCHR(st.st_mode)) nodes.push_back("/dev/watchdog1");
    }
    return nodes;
}
class SamsungSoftdog final : public AndroidWatchdog {
public:
    SamsungSoftdog() : nodes_(discover_softdog_nodes()) {
        if (nodes_.empty()) throw std::runtime_error("no Samsung softdog node found");
        feeder_ = std::thread([this] {
            while (!stop_.load()) {
                kick_once();
                for (int i = 0; i < 20 && !stop_.load(); ++i) std::this_thread::sleep_for(100ms);
            }
            kick_once();
        });
    }
    ~SamsungSoftdog() override {
        stop_.store(true);
        if (feeder_.joinable()) feeder_.join();
    }
    void kick(unsigned /*seconds*/) override { kick_once(); }
    void restore() override {
        // Keep feeding until the new system_server has re-opened SOFTDOG (EBUSY) or 30 s elapsed.
        const auto deadline = std::chrono::steady_clock::now() + 30s;
        while (std::chrono::steady_clock::now() < deadline) {
            if (!processes_by_comm("system_server").empty() && all_busy()) break;
            std::this_thread::sleep_for(1s);
        }
        stop_.store(true);
        if (feeder_.joinable()) feeder_.join();
    }
private:
    std::vector<std::string> nodes_;
    std::atomic<bool> stop_{false};
    std::thread feeder_;
    void kick_once() {
        for (const auto& path : nodes_) {
            const int fd = open(path.c_str(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
            if (fd < 0) continue; // EBUSY is expected while system_server holds the node
            const char magic = 'V';
            (void)!write(fd, &magic, 1);
            ::close(fd);
        }
    }
    bool all_busy() {
        for (const auto& path : nodes_) {
            const int fd = open(path.c_str(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
            if (fd >= 0) {
                const char magic = 'V';
                (void)!write(fd, &magic, 1);
                ::close(fd);
                return false;
            }
            if (errno != EBUSY) return false;
        }
        return true;
    }
};
void escape_cgroup() {
    try { write_small("/sys/fs/cgroup/cgroup.procs", std::to_string(getpid()) + "\n"); } catch (...) {}
    try { write_small("/proc/self/oom_score_adj", "-1000\n"); } catch (...) {}
}
// Reversible Exynos 2400 session performance manager.
// Clears stale Samsung SSRM cpufreq_max_limit caps while One UI is suspended, keeps Samsung's
// native energy_aware governor intact for thermal efficiency, applies a conservative battery
// temperature ladder, and restores everything cleanly before One UI returns.
// The clock ladder is only used on CPUs with the Exynos 2400's maximum frequencies.
class ExynosPerfSession {
public:
    void apply() {
#ifdef __ANDROID__
        if (active_) return;
        struct stat st{};
        if (stat("/sys/devices/system/cpu/cpufreq_limit/cpufreq_max_limit", &st) != 0) return;
        active_ = true;
        clocks_ = is_exynos2400();
        saved_gpu_ = trim(read_small(gpu_clock_path).value_or(""));
        saved_maps_ = trim(read_small("/proc/sys/vm/max_map_count").value_or(""));
        saved_poll_ = trim(read_small("/sys/module/kvm/parameters/halt_poll_ns").value_or(""));
        saved_shmem_ = extract_bracket(read_small("/sys/kernel/mm/transparent_hugepage/shmem_enabled").value_or(""));
        try { write_small("/proc/sys/vm/max_map_count", "1048576\n"); } catch (...) {}
        try { write_small("/sys/module/kvm/parameters/halt_poll_ns", "20000\n"); } catch (...) {}
        try { write_small("/sys/kernel/mm/transparent_hugepage/shmem_enabled", "advise\n"); } catch (...) {}
        try { write_small("/proc/sys/vm/compact_memory", "1\n"); } catch (...) {}
        level_ = 0;
        lift(0);
#endif
    }
    void tick() {
#ifdef __ANDROID__
        if (!active_) return;
        int bt = 0;
        if (const auto raw = trim(read_small("/sys/class/power_supply/battery/temp").value_or("")); !raw.empty()) {
            try { bt = std::stoi(raw); } catch (...) {}
        }
        int next = level_;
        if (bt >= 465) next = 3;
        else if (bt >= 445) next = std::max(next, 2);
        else if (bt >= 415) next = std::max(next, 1);
        if (level_ == 3 && bt <= 450) next = 2;
        if (level_ == 2 && bt <= 425) next = 1;
        if (level_ == 1 && bt <= 395) next = 0;
        level_ = next;
        lift(level_);
#endif
    }
    void restore() {
#ifdef __ANDROID__
        if (!active_) return;
        active_ = false;
        if (clocks_) for (const char* p : {"policy0", "policy4", "policy7", "policy9"}) {
            const std::string base = std::string("/sys/devices/system/cpu/cpufreq/") + p;
            if (const auto mx = trim(read_small(base + "/cpuinfo_max_freq").value_or("")); !mx.empty())
                try { write_small(base + "/scaling_max_freq", mx + "\n"); } catch (...) {}
        }
        try { write_small("/sys/devices/system/cpu/cpufreq_limit/cpufreq_min_limit", "-1\n"); } catch (...) {}
        try { write_small("/sys/devices/system/cpu/cpufreq_limit/cpufreq_max_limit", "-1\n"); } catch (...) {}
        if (clocks_ && !saved_gpu_.empty()) try { write_small(gpu_clock_path, saved_gpu_ + "\n"); } catch (...) {}
        if (!saved_maps_.empty()) try { write_small("/proc/sys/vm/max_map_count", saved_maps_ + "\n"); } catch (...) {}
        if (!saved_poll_.empty()) try { write_small("/sys/module/kvm/parameters/halt_poll_ns", saved_poll_ + "\n"); } catch (...) {}
        if (!saved_shmem_.empty()) try { write_small("/sys/kernel/mm/transparent_hugepage/shmem_enabled", saved_shmem_ + "\n"); } catch (...) {}
#endif
    }
private:
    bool active_ = false;
    int level_ = 0;
    bool clocks_ = false;
    std::string saved_gpu_, saved_maps_, saved_poll_, saved_shmem_;
    static constexpr const char* gpu_clock_path = "/sys/kernel/gpu/gpu_max_clock";
    static bool is_exynos2400() {
        const std::pair<const char*, const char*> clusters[] = {{"policy4", "2592000"}, {"policy7", "2900000"}, {"policy9", "3207000"}};
        for (const auto& [policy, max] : clusters)
            if (trim(read_small(std::string("/sys/devices/system/cpu/cpufreq/") + policy + "/cpuinfo_max_freq").value_or("")) != max) return false;
        return true;
    }
    static std::string extract_bracket(const std::string& text) {
        const auto a = text.find('['), b = text.find(']');
        return (a != std::string::npos && b != std::string::npos && b > a + 1) ? text.substr(a + 1, b - a - 1) : std::string();
    }
    void lift(int lvl) {
        static constexpr const char* p4[4]  = {"2592000", "2304000", "2016000", "1632000"};
        static constexpr const char* p7[4]  = {"2900000", "2592000", "2208000", "1824000"};
        static constexpr const char* p9[4]  = {"3207000", "2784000", "2400000", "2016000"};
        static constexpr const char* gpu[4] = {"1095000", "900000",  "700000",  "545000"};
        const int idx = std::clamp(lvl, 0, 3);
        try { write_small("/sys/devices/system/cpu/cpufreq_limit/cpufreq_max_limit", "-1\n"); } catch (...) {}
        try { write_small("/sys/devices/system/cpu/cpufreq_limit/cpufreq_min_limit", "-1\n"); } catch (...) {}
        if (!clocks_) return;
        const std::pair<const char*, const char*> clusters[] = {
            {"policy4", p4[idx]}, {"policy7", p7[idx]}, {"policy9", p9[idx]}
        };
        for (const auto& [pol, cap] : clusters) {
            const std::string base = std::string("/sys/devices/system/cpu/cpufreq/") + pol;
            try { write_small(base + "/scaling_max_freq", std::string(cap) + "\n"); } catch (...) {}
        }
        try { write_small(gpu_clock_path, std::string(gpu[idx]) + "\n"); } catch (...) {}
    }
};
uint64_t steady_ms() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
}
std::vector<Fd> open_volume_key_inputs(VolumeCombo& combo) {
    std::vector<Fd> out;
#ifdef __linux__
    const auto bit = [](const unsigned long* bits, unsigned index) {
        return (bits[index / (sizeof(long) * 8)] >> (index % (sizeof(long) * 8))) & 1u;
    };
    for (int idx = 0; idx < 32; ++idx) {
        const std::string dev = "/dev/input/event" + std::to_string(idx);
        Fd fd(open(dev.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC));
        if (fd.get() < 0) continue;
        unsigned long evbits[(EV_MAX + sizeof(long) * 8) / (sizeof(long) * 8)] = {};
        unsigned long keybits[(KEY_MAX + sizeof(long) * 8) / (sizeof(long) * 8)] = {};
        if (ioctl(fd.get(), EVIOCGBIT(0, sizeof(evbits)), evbits) >= 0 && bit(evbits, EV_KEY) &&
            ioctl(fd.get(), EVIOCGBIT(EV_KEY, sizeof(keybits)), keybits) >= 0 &&
            (bit(keybits, KEY_VOLUMEUP) || bit(keybits, KEY_VOLUMEDOWN) || bit(keybits, KEY_POWER))) {
            // The clock steady_clock reads, so event times can be compared with it.
            int clock = CLOCK_MONOTONIC;
            (void)ioctl(fd.get(), EVIOCSCLOCKID, &clock);
            // A button that is already down sends no press event any more.
            unsigned long state[(KEY_MAX + sizeof(long) * 8) / (sizeof(long) * 8)] = {};
            if (ioctl(fd.get(), EVIOCGKEY(sizeof(state)), state) >= 0) {
                if (bit(state, KEY_VOLUMEUP)) combo.key(true, true, steady_ms());
                if (bit(state, KEY_VOLUMEDOWN)) combo.key(false, true, steady_ms());
            }
            out.push_back(std::move(fd));
        }
    }
#endif
    return out;
}
std::string find_udc_name() {
    DIR* dir = opendir("/sys/class/udc");
    if (!dir) return {};
    std::string out;
    while (auto* entry = readdir(dir)) {
        if (entry->d_name[0] == '.') continue;
        out = entry->d_name;
        break;
    }
    closedir(dir);
    return out;
}
bool usb_partner_present() {
    struct stat st{};
    return stat("/sys/class/typec/port0/port0-partner", &st) == 0;
}
bool wait_pidfd_exit(int pidfd, int timeout_ms) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    for (;;) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        const int rem = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        pollfd ev{pidfd, POLLIN, 0};
        const int rc = poll(&ev, 1, std::max(rem, 1));
        if (rc < 0 && errno == EINTR) continue;
        return rc > 0;
    }
}
std::optional<int> read_battery_temp_deci_c() {
    const auto text = read_small("/sys/class/power_supply/battery/temp");
    if (!text) return std::nullopt;
    try { return std::stoi(trim(*text)); } catch (...) { return std::nullopt; }
}
void spawn_usb_guard() {
#ifdef __ANDROID__
    struct stat st{};
    if (stat("/config/usb_gadget/g1/UDC", &st) != 0) return;
    const pid_t child = fork();
    if (child != 0) {
        if (child > 0) { int s = 0; while (waitpid(child, &s, 0) < 0 && errno == EINTR) {} }
        return;
    }
    const pid_t grandchild = fork();
    if (grandchild != 0) _exit(0);
    setsid();
    escape_cgroup();
    const int null_fd = open("/dev/null", O_RDWR);
    if (null_fd >= 0) { dup2(null_fd, 0); dup2(null_fd, 1); dup2(null_fd, 2); if (null_fd > 2) ::close(null_fd); }
    for (int fd = 3; fd < 64; ++fd) ::close(fd);
    int elapsed = 0, bad = 0, step = 0;
    while (elapsed < 600) {
        const auto udc = trim(read_small("/config/usb_gadget/g1/UDC").value_or(""));
        const auto cfg = property_get("sys.usb.config");
        const auto state = property_get("sys.usb.state");
        if (!udc.empty() && state == cfg) {
            bad = 0;
        } else {
            bad += 2;
            if (bad >= 20) {
                ++step;
                if (step % 2 == 1) {
                    auto want = property_get("persist.sys.usb.config");
                    if (want.empty()) want = cfg;
                    try { property_set("sys.usb.config", "none"); } catch (...) {}
                    std::this_thread::sleep_for(2s);
                    if (!want.empty()) { try { property_set("sys.usb.config", want); } catch (...) {} }
                } else {
                    try { write_small("/sys/class/usb_notify/usb_control/usb_data_enabled", "0\n"); } catch (...) {}
                    std::this_thread::sleep_for(3s);
                    try { write_small("/sys/class/usb_notify/usb_control/usb_data_enabled", "1\n"); } catch (...) {}
                }
                bad = 0;
                std::this_thread::sleep_for(8s);
                elapsed += 10;
            }
        }
        std::this_thread::sleep_for(2s);
        elapsed += 2;
    }
    _exit(0);
#endif
}
// Double-forked so the sentinel is reparented to init and survives this
// daemon; the pipes are its only link. Nothing here ever kills it.
class RealSentinel final : public AndroidSentinel {
public:
    RealSentinel(const std::string& executable, const AndroidDisplayPlan& plan) {
        int in[2], out[2];
        if (pipe2(in, O_CLOEXEC) != 0) throw std::runtime_error(std::string("pipe: ") + std::strerror(errno));
        if (pipe2(out, O_CLOEXEC) != 0) { ::close(in[0]); ::close(in[1]); throw std::runtime_error(std::string("pipe: ") + std::strerror(errno)); }
        const pid_t child = fork();
        if (child < 0) { ::close(in[0]); ::close(in[1]); ::close(out[0]); ::close(out[1]); throw std::runtime_error(std::string("fork: ") + std::strerror(errno)); }
        if (child == 0) {
            const pid_t grandchild = fork();
            if (grandchild != 0) _exit(grandchild < 0 ? 1 : 0);
            setsid();
            dup2(in[0], 0); dup2(out[1], 1);
            const int null = open("/dev/null", O_WRONLY);
            if (null >= 0) dup2(null, 2);
            signal(SIGPIPE, SIG_IGN);
            // The verified hangdetect driver authorizes kicks by the cmdline
            // system-path prefix. Only the sentinel uses this argv[0]; exec
            // still loads the actual DroidVM executable supplied above.
            execl(executable.c_str(), plan.watchdog_required ? "/system/bin/droidvmd-android-sentinel" : "droidvmd-android-sentinel",
                  "--android-display-sentinel", static_cast<char*>(nullptr));
            _exit(127);
        }
        ::close(in[0]); ::close(out[1]);
        int status = 0;
        while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
        input_ = Fd(in[1]); output_ = Fd(out[0]);
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) throw std::runtime_error("sentinel fork failed");
        send_raw(wire::stringify(plan.json()) + "\n");
    }
    void send(const std::string& line) override { send_raw(line + "\n"); }
    std::optional<std::string> read_line(std::chrono::milliseconds timeout) override {
        std::lock_guard lock(mutex_);
        for (;;) {
            const auto newline = buffer_.find('\n');
            if (newline != std::string::npos) { auto line = buffer_.substr(0, newline); buffer_.erase(0, newline + 1); return line; }
            if (output_.get() < 0) return std::string();
            pollfd event{output_.get(), POLLIN, 0};
            const int ready = poll(&event, 1, static_cast<int>(timeout.count()));
            if (ready < 0 && errno == EINTR) continue;
            if (ready == 0) return std::nullopt;
            char chunk[1024];
            const auto count = read(output_.get(), chunk, sizeof(chunk));
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) { output_ = Fd(); return std::string(); }
            buffer_.append(chunk, static_cast<size_t>(count));
        }
    }
    void close() override { std::lock_guard lock(mutex_); input_ = Fd(); output_ = Fd(); }
private:
    std::mutex mutex_;
    Fd input_, output_;
    std::string buffer_;
    void send_raw(const std::string& bytes) {
        if (input_.get() < 0) return;
        size_t offset = 0;
        while (offset < bytes.size()) {
            const auto count = write(input_.get(), bytes.data() + offset, bytes.size() - offset);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) return; // the sentinel is gone; its own watchdog restores
            offset += static_cast<size_t>(count);
        }
    }
};
}

AndroidDisplayIo android_display_real_io(std::string executable, std::string lock_directory) {
    AndroidDisplayIo io;
#ifdef __ANDROID__
    io.android = true;
#endif
    io.property = property_get;
    io.set_property = property_set;
    io.read = read_small;
    io.write = write_small;
    io.processes = processes_by_comm;
    io.self_pid = [] { return static_cast<int>(getpid()); };
    io.start_ticks = [](int pid) { return hugepage_process_start_ticks(pid); };
    io.stopped = process_stopped;
    io.signal = [](int pid, int number) { if (kill(pid, number) != 0) throw std::runtime_error(std::string("kill: ") + std::strerror(errno)); };
    io.sleep = [](std::chrono::milliseconds duration) { std::this_thread::sleep_for(duration); };
    io.wall_ms = [] { return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count()); };
    io.uptime_ms = [] {
        timespec now{};
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) throw std::runtime_error("cannot read Android uptime");
        return static_cast<uint64_t>(now.tv_sec) * 1000 + static_cast<uint64_t>(now.tv_nsec) / 1000000;
    };
    io.default_interface = default_route_interface;
    io.wifi_plan = android_wifi_plan;
    io.prepare_wifi = android_wifi_prepare;
    io.network_status = []() -> std::optional<AndroidDisplayNetwork> {
#ifdef __ANDROID__
        ChildOptions options; options.argv = {"/system/bin/dumpsys", "-t", "2", "connectivity"};
        Child child(options);
        const auto result = child.communicate({}, 3s, 1u << 20);
        if (result.exit_code != 0 || result.timed_out || result.truncated) return std::nullopt;
        return android_display_network(result.output);
#else
        return std::nullopt;
#endif
    };
    io.watchdog_status = []() -> AndroidWatchdogStatus {
        const auto hd = android_display_probe_watchdog([](const std::string& path) {
            struct stat info{};
            if (lstat(path.c_str(), &info) == 0) return true;
            if (errno == ENOENT) return false;
            throw std::runtime_error("inspect " + path + ": " + std::strerror(errno));
        }, [] { return hangdetect_status(nullptr); });
        if (hd.required) return hd;
        if (!discover_softdog_nodes().empty()) return {true, {}};
        return {false, {}};
    };
    io.open_watchdog = []() -> std::unique_ptr<AndroidWatchdog> {
        struct stat info{};
        if (lstat("/dev/Monitor_Hang", &info) == 0) return std::make_unique<Hangdetect>();
        return std::make_unique<SamsungSoftdog>();
    };
    io.rescue_status = []() -> AndroidRescueStatus {
#ifdef __ANDROID__
        return android_rescue_probe([](const std::string& path) {
            struct stat info{};
            if (stat(path.c_str(), &info) == 0) return true;
            if (errno == ENOENT) return false;
            throw std::runtime_error("cannot inspect crash recovery module");
        }, [](const std::string& path) {
            ChildOptions options; options.argv = {"/system/bin/sha256sum", path};
            Child child(options);
            const auto result = child.communicate({}, 3s, 1024);
            if (result.exit_code != 0 || result.timed_out || result.truncated) throw std::runtime_error("cannot verify crash recovery module fingerprint");
            return result.output.substr(0, result.output.find(' '));
        }, property_get);
#else
        return {};
#endif
    };
    io.spawn_sentinel = [executable, lock_directory](const AndroidDisplayPlan& plan) -> std::unique_ptr<AndroidSentinel> {
        auto copy = plan;
        if (copy.lock_directory.empty()) copy.lock_directory = lock_directory;
        return std::make_unique<RealSentinel>(executable, copy);
    };
    return io;
}

int android_display_sentinel_main() {
    signal(SIGPIPE, SIG_IGN);
    escape_cgroup();
    auto say = [](const std::string& line) { const auto text = line + "\n"; (void)!write(1, text.data(), text.size()); };
    auto fail = [&](const std::string& message) { say("failed " + message); return 1; };
    std::string line;
    for (char c; read(0, &c, 1) == 1 && c != '\n';) line.push_back(c);
    AndroidDisplayPlan plan;
    try { plan = AndroidDisplayPlan::parse(wire::parse(line)); } catch (const std::exception& error) { return fail(error.what()); }
    const auto io = android_display_real_io("/proc/self/exe", plan.lock_directory);
    // Never let two sentinels restore over each other, including a standalone
    // crosvm takeover=display session, which holds the second lock file.
    std::vector<Fd> locks;
    for (const auto& path : {plan.lock_directory + "/android-display.lock", std::string("/data/local/tmp/crosvm-kms.lock")}) {
        Fd lock(open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600));
        if (lock.get() < 0) return fail("open " + path + ": " + std::strerror(errno));
        if (flock(lock.get(), LOCK_EX | LOCK_NB) != 0) return fail("another display session owns the panel (" + path + ")");
        locks.push_back(std::move(lock));
    }
    if (io.start_ticks(plan.daemon_pid).value_or("") != plan.daemon_start) return fail("daemon identity mismatch");
    Fd daemon(static_cast<int>(syscall(SYS_pidfd_open, plan.daemon_pid, 0)));
    if (daemon.get() < 0) return fail(std::string("pidfd_open: ") + std::strerror(errno));
    std::unique_ptr<AndroidWatchdog> watchdog;
    std::unique_ptr<AndroidWifiSession> wifi;
    try {
        watchdog = android_display_arm_watchdog(io, plan);
        AndroidRescueRestart(io, plan.rescue_adapter).verify_access();
        if (!plan.wifi.isNull()) wifi = io.prepare_wifi(plan.wifi);
    }
    catch (const std::exception& error) { return fail(error.what()); }
    say("ready");
    VolumeCombo combo(static_cast<uint64_t>(std::max(plan.vol_combo_seconds, 0)) * 1000);
    auto key_inputs = plan.vol_combo_seconds > 0 ? open_volume_key_inputs(combo) : std::vector<Fd>{};
    // False until the daemon has stopped Android. Restoring before that would start services
    // the daemon is still stopping, and the daemon would launch its VM regardless.
    bool confirmed = false;
    Fd watched;
    std::string watched_bin, watched_sock;
    std::string watched_oom_path, watched_oom_score;
    std::string reason, input;
    const auto started = std::chrono::steady_clock::now();
    auto last_tick = started;
    unsigned link_down = 0;
    unsigned usb_bad_ticks = 0, tsp_ticks = 0;
    bool had_usb_partner = usb_partner_present();
    const std::string udc_name = find_udc_name();
    bool wifi_started = false;
    std::string wifi_state;
    bool stop_loop_armed = false;
    ExynosPerfSession exynos_perf;
    std::optional<std::chrono::steady_clock::time_point> power_since;
    bool screen_blanked = false;
    std::string saved_brightness;
    ::unlink("/data/local/tmp/droidvm-kms-blank");
    while (reason.empty()) {
        std::vector<pollfd> events;
        events.push_back({daemon.get(), POLLIN, 0});
        events.push_back({0, POLLIN, 0});
        const int watched_idx = watched.get() >= 0 ? static_cast<int>(events.size()) : -1;
        if (watched.get() >= 0) events.push_back({watched.get(), POLLIN, 0});
        const size_t key_base = events.size();
        // One entry per key input is expected below, in the same order.
        for (const auto& kfd : key_inputs) events.push_back({kfd.get(), POLLIN, 0});
        const int timeout_ms = combo.pressed() ? 250 : 2000;
        const int count = poll(events.data(), static_cast<nfds_t>(events.size()), timeout_ms);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) { reason = std::string("poll: ") + std::strerror(errno); break; }
#ifdef __linux__
        for (size_t i = 0; i < key_inputs.size(); ++i) {
            const auto revents = events[key_base + i].revents;
            if (revents & (POLLHUP | POLLERR | POLLNVAL)) {
                // Unplugged: poll() would report it forever, and its keys are never released.
                key_inputs[i] = Fd();
                combo.reset();
                power_since.reset();
                continue;
            }
            if (!(revents & POLLIN)) continue;
            struct input_event ev{};
            while (read(key_inputs[i].get(), &ev, sizeof(ev)) == static_cast<ssize_t>(sizeof(ev))) {
                if (ev.type == EV_SYN && ev.code == SYN_DROPPED) {
                    // Events were lost, releases possibly among them.
                    combo.reset();
                    power_since.reset();
                    continue;
                }
                if (ev.type != EV_KEY) continue;
                if (ev.code == KEY_VOLUMEUP || ev.code == KEY_VOLUMEDOWN)
                    combo.key(ev.code == KEY_VOLUMEUP, ev.value != 0,
                        static_cast<uint64_t>(ev.input_event_sec) * 1000 + static_cast<uint64_t>(ev.input_event_usec) / 1000);
                else if (ev.code == KEY_POWER) {
                    if (ev.value == 1 && !power_since) {
                        power_since = std::chrono::steady_clock::now();
                    } else if (ev.value == 0 && power_since) {
                        const auto held = std::chrono::steady_clock::now() - *power_since;
                        power_since.reset();
                        if (held < 700ms) {
                            std::string bl_path, bl_power_path;
                            for (const char* p : brightness_paths) {
                                if (::access(p, F_OK) == 0) {
                                    bl_path = p;
                                    const auto slash = bl_path.rfind('/');
                                    if (slash != std::string::npos) bl_power_path = bl_path.substr(0, slash + 1) + "bl_power";
                                    break;
                                }
                            }
                            screen_blanked = !screen_blanked;
                            if (screen_blanked) {
                                {
                                    const int bfd = open("/data/local/tmp/droidvm-kms-blank", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0644);
                                    if (bfd >= 0) {
                                        const char one[] = "1\n";
                                        (void)write(bfd, one, sizeof(one) - 1);
                                        close(bfd);
                                    }
                                }
                                if (!bl_path.empty()) {
                                    const auto cur = trim(read_small(bl_path).value_or(""));
                                    if (!cur.empty() && cur != "0") saved_brightness = cur;
                                    try { write_small(bl_path, "0\n"); } catch (...) {}
                                }
                                if (!bl_power_path.empty()) {
                                    try { write_small(bl_power_path, "4\n"); } catch (...) {}
                                }
                                try { write_small("/sys/class/sec/tsp/enabled", "0,0\n"); } catch (...) {}
                            } else {
                                ::unlink("/data/local/tmp/droidvm-kms-blank");
                                if (!bl_power_path.empty()) {
                                    try { write_small(bl_power_path, "0\n"); } catch (...) {}
                                }
                                const std::string level = saved_brightness.empty() ? "1200" : saved_brightness;
                                if (!bl_path.empty()) {
                                    try { write_small(bl_path, level + "\n"); } catch (...) {}
                                }
                                try { write_small("/sys/class/sec/tsp/enabled", "2,1\n"); } catch (...) {}
                            }
                        }
                    }
                }
            }
        }
        std::erase_if(key_inputs, [](const Fd& fd) { return fd.get() < 0; });
        // During the takeover the daemon learns of it with its next request.
        if (plan.vol_combo_seconds > 0 && combo.held(steady_ms()) && confirmed) {
            reason = "volume-combo";
            break;
        }
#endif
        const auto now = std::chrono::steady_clock::now();
        if (now - last_tick >= 2s) {
            last_tick = now;
            try { if (watchdog) watchdog->kick(watchdog_kick_seconds); }
            catch (const std::exception& error) { reason = std::string("watchdog: ") + error.what(); break; }
            if (plan.stop_zygote && stop_loop_armed) {
                exynos_perf.tick();
                for (const char* s : {"zygote", "zygote_secondary"}) {
                    if (io.property(svc(s)) == "running") {
                        try { io.set_property("ctl.stop", s); } catch (...) {}
                    }
                }
#ifdef __ANDROID__
                // Keep USB gadget (ADB / USB-C) alive across cable unplug/replug while zygote is stopped.
                const bool has_partner = usb_partner_present();
                const bool replugged = has_partner && !had_usb_partner;
                had_usb_partner = has_partner;
                struct stat udc_st{};
                if (stat("/config/usb_gadget/g1/UDC", &udc_st) == 0) {
                    const auto udc = trim(read_small("/config/usb_gadget/g1/UDC").value_or(""));
                    const auto udc_state = udc_name.empty()
                        ? std::string("configured")
                        : trim(read_small("/sys/class/udc/" + udc_name + "/state").value_or(""));
                    const auto cfg = property_get("sys.usb.config");
                    const auto st = property_get("sys.usb.state");
                    // While zygote is stopped, MediaProvider (ffs.mtp) is dead, so switch once
                    // to pure "adb" (ffs.adb only, zero zygote dependency). On cable replug,
                    // pure "adb" re-enumerates on its own — do NOT reset it mid-handshake.
                    // Only intervene if cable is attached and UDC stays non-configured >= 8 s.
                    const bool healthy = !udc.empty() && cfg == "adb" && st == "adb" &&
                        (!has_partner || udc_state == "configured");
                    if (healthy) {
                        usb_bad_ticks = 0;
                    } else if (cfg != "adb") {
                        try { property_set("sys.usb.config", "none"); } catch (...) {}
                        std::this_thread::sleep_for(500ms);
                        try { property_set("sys.usb.config", "adb"); } catch (...) {}
                        usb_bad_ticks = 0;
                    } else if (has_partner && ++usb_bad_ticks >= 4) {
                        try { property_set("sys.usb.config", "none"); } catch (...) {}
                        std::this_thread::sleep_for(500ms);
                        try { property_set("sys.usb.config", "adb"); } catch (...) {}
                        usb_bad_ticks = 0;
                    }
                    (void)replugged;
                }
#endif
            }
            if (watched.get() >= 0 && plan.pkvm_safe_stop && !screen_blanked) {
                // Periodically re-assert Synaptics touch IC display-on state while KMS owns the panel.
                if (++tsp_ticks >= 2) {
                    tsp_ticks = 0;
                    try { write_small("/sys/class/sec/tsp/enabled", "2,1\n"); } catch (...) {}
                }
            }
            if (confirmed && plan.thermal_limit_deci_c > 0) {
                if (const auto temp = read_battery_temp_deci_c(); temp && *temp >= plan.thermal_limit_deci_c) {
                    reason = "battery-thermal-guard";
                    break;
                }
            }
            if (wifi_started) {
                // Losing Wi-Fi must not cost the user a running VM: report it and keep reconnecting.
                std::string state;
                try { state = wifi->check(); } catch (const std::exception& error) { state = error.what(); }
                if (state != wifi_state) { wifi_state = state; say("wifi " + (state.empty() ? "online" : state)); }
            }
            if (plan.auto_restore_seconds > 0 && now - started >= std::chrono::seconds(plan.auto_restore_seconds)) { reason = "auto-restore deadline"; break; }
            if (plan.restore_on_network_loss) {
                const auto state = operstate(io, plan.network_interface);
                link_down = state && *state == "up" ? 0 : link_down + 1;
                if (link_down >= 15) { reason = "network link lost"; break; }
            }
        }
        if (count == 0) continue;
        if (events[0].revents) { reason = "daemon exited"; break; }
        if (watched_idx >= 0 && events[watched_idx].revents) { watched = Fd(); say("progress vm-exited"); }
        if (events[1].revents) {
            char chunk[256];
            const auto n = read(0, chunk, sizeof(chunk));
            if (n <= 0) { reason = "daemon closed"; break; }
            input.append(chunk, static_cast<size_t>(n));
            for (auto newline = input.find('\n'); newline != std::string::npos && reason.empty(); newline = input.find('\n')) {
                const auto command = input.substr(0, newline);
                input.erase(0, newline + 1);
                if (command == "restore") reason = "requested";
                else if (command == "zygote-stopped") {
                    stop_loop_armed = true;
                    exynos_perf.apply();
                }
                else if (command == "confirm") {
                    if (plan.vol_combo_seconds > 0 && combo.held(steady_ms())) { say("canceled"); reason = "volume-combo"; }
                    else { confirmed = true; say("holding"); }
                }
                else if (command == "start-wifi" && plan.vol_combo_seconds > 0 && combo.held(steady_ms())) {
                    say("wifi-failed canceled with the volume buttons"); reason = "volume-combo";
                }
                else if (command == "start-wifi") {
                    try {
                        if (!wifi || wifi_started) throw std::runtime_error("invalid Wi-Fi handoff request");
                        if (watchdog) watchdog->kick(watchdog_kick_seconds);
                        wifi->start(); wifi_started = true; say("wifi-ready");
                    } catch (const std::exception& error) {
                        say(std::string("wifi-failed ") + error.what()); reason = "Wi-Fi handoff failed";
                    }
                }
                else if (command == "unwatch") { watched = Fd(); watched_bin.clear(); watched_sock.clear(); }
                else if (command.starts_with("watch ")) {
                    const auto payload = command.substr(6);
                    const auto p1 = payload.find('|');
                    const auto p2 = p1 == std::string::npos ? std::string::npos : payload.find('|', p1 + 1);
                    const auto pid_str = p1 == std::string::npos ? payload : payload.substr(0, p1);
                    watched_bin = (p1 != std::string::npos && p2 != std::string::npos) ? payload.substr(p1 + 1, p2 - p1 - 1) : std::string();
                    watched_sock = (p2 != std::string::npos) ? payload.substr(p2 + 1) : std::string();
                    try {
                        const int vpid = std::stoi(pid_str);
                        watched = Fd(static_cast<int>(syscall(SYS_pidfd_open, vpid, 0)));
                        // The daemon lets the VMM run only after this answer.
                        if (watched.get() >= 0) say("watching " + std::to_string(vpid));
                        // A SIGKILL from lmkd or the OOM killer can hard-lock a pKVM host. Only exempt
                        // crosvm while the Android UI is stopped: with the UI running, lmkd kills the
                        // launcher over and over instead.
                        if (plan.stop_zygote) {
                            const auto path = "/proc/" + std::to_string(vpid) + "/oom_score_adj";
                            const auto previous = trim(read_small(path).value_or(""));
                            try { write_small(path, "-1000\n"); watched_oom_path = path; watched_oom_score = previous; } catch (...) {}
                        }
                    } catch (...) { watched = Fd(); }
                }
            }
        }
    }
    say("progress " + reason);
    ::unlink("/data/local/tmp/droidvm-kms-blank");
    exynos_perf.restore();
    if (watched.get() >= 0) {
        // crosvm holds DRM master; the HAL cannot come back while it lives.
        // Under pKVM (Exynos), NEVER send SIGKILL to crosvm (causes spinlock hard lockup).
        // Prefer `crosvm stop <socket>` first for clean immediate VM teardown.
        say("progress stop-vm");
        bool exited = false;
#ifdef __ANDROID__
        if (!watched_bin.empty() && !watched_sock.empty()) {
            try {
                ChildOptions opts;
                opts.argv = {watched_bin, "stop", watched_sock};
                const auto slash = watched_bin.rfind('/');
                if (slash != std::string::npos) {
                    const auto bin_dir = watched_bin.substr(0, slash);
                    const auto usr_slash = bin_dir.rfind('/');
                    if (usr_slash != std::string::npos) {
                        opts.environment = std::vector<std::string>{"LD_LIBRARY_PATH=" + bin_dir.substr(0, usr_slash) + "/lib"};
                    }
                }
                Child stop_cmd(opts);
                (void)stop_cmd.communicate({}, 1500ms, 4096);
            } catch (...) {}
            exited = wait_pidfd_exit(watched.get(), 1500);
        }
#endif
        if (!exited) {
            syscall(SYS_pidfd_send_signal, watched.get(), SIGTERM, nullptr, 0);
            exited = wait_pidfd_exit(watched.get(), plan.pkvm_safe_stop ? 10000 : 5000);
        }
        if (!exited && !plan.pkvm_safe_stop) {
            say("progress kill-vm");
            syscall(SYS_pidfd_send_signal, watched.get(), SIGKILL, nullptr, 0);
            (void)wait_pidfd_exit(watched.get(), 10000);
        }
        // Android's display service crashes while crosvm holds the panel, and init answers a
        // few such crashes with a reboot that also rolls back system updates. A VMM that may
        // not be killed is therefore waited for, however long it takes.
        while (!exited && plan.pkvm_safe_stop) {
            say("progress waiting for the VM to exit");
            try { if (watchdog) watchdog->kick(watchdog_kick_seconds); } catch (...) {}
            syscall(SYS_pidfd_send_signal, watched.get(), SIGTERM, nullptr, 0);
            exited = wait_pidfd_exit(watched.get(), 10000);
        }
        if (!exited && !watched_oom_path.empty()) {
            // crosvm outlives the session: end its exemption before the Android UI returns.
            pollfd state{watched.get(), POLLIN, 0};
            if (poll(&state, 1, 0) == 0) {
                try { write_small(watched_oom_path, (watched_oom_score.empty() ? "0" : watched_oom_score) + "\n"); } catch (...) {}
            }
        }
        watched = Fd();
    }
    int status = 0;
    try { android_display_restore(io, plan, watchdog.get(), [&](const std::string& phase) { say("progress " + phase); }, wifi.get()); }
    catch (const std::exception& error) { say(std::string("failed ") + error.what()); status = 1; }
    locks.clear();
    if (plan.stop_zygote) spawn_usb_guard();
    try { if (watchdog) watchdog->restore(); } catch (const std::exception& error) { if (status == 0) { say(std::string("failed watchdog restore: ") + error.what()); status = 1; } }
    if (status == 0) say("restored");
    return status;
}
#else
AndroidDisplayIo android_display_real_io(std::string, std::string) { return {}; }
int android_display_sentinel_main() { return 1; }
#endif
}
