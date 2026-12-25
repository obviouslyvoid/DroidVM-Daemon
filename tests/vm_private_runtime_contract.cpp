// SPDX-License-Identifier: GPL-3.0-or-later
#include "contracts.h"
#include "common/identity.h"
#include "services/legacy_events.h"
#include "vm/runtime.h"
#include <atomic>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <sstream>
#include <thread>
#include <unistd.h>

using namespace droidvm;
using namespace droidvm::test;
namespace {
struct Fixture {
    std::filesystem::path directory = std::filesystem::temp_directory_path() / ("private-vm-" + random_id(true));
    LegacyEvents events;
    vm::RuntimeContext context;
    std::atomic<int> callbacks{0};
    Fixture() {
        std::filesystem::create_directory(directory);
        context.private_console = true;
        context.owner = getuid();
        context.cache_dir = directory.string();
        context.run_dir = directory.string();
        context.events = &events;
        context.warn = context.info = [&](const std::string&) { ++callbacks; };
        context.state_changed = [&](const std::string&, const std::string&, vm::State) { ++callbacks; };
        context.input_status = [&](const std::string&, const std::string&, std::string) { ++callbacks; };
    }
    ~Fixture() { std::error_code error; std::filesystem::remove_all(directory, error); }
};
Json::Value definition() {
    Json::Value value;
    value["id"] = random_id(true);
    value["name"] = "private-contract";
    value["backend"] = "qemu";
    value["hypervisor"] = "soft";
    value["agent_mode"] = true;
    value["boot"]["protocol"] = "linux";
    value["boot"]["linux"]["source"] = "manual";
    return value;
}
// What config::migrate_vm (ensure_serial_defaults) adds to a VM without serial ports.
Json::Value migration_serial_ports() {
    Json::Value ports(Json::arrayValue);
    for (int num = 1; num < 5; ++num) {
        Json::Value port;
        port["hardware"] = "serial"; port["num"] = num;
        port["backend"] = num == 1 ? "app_console" : "sink";
        if (num == 1) port["console"] = true;
        port["fixed"] = true;
        ports.append(std::move(port));
    }
    return ports;
}
void private_history_has_no_file() {
    Fixture fixture;
    auto value = definition();
    const auto id = value["id"].asString();
    const auto historical = vm::console_log_path(fixture.context.cache_dir, id, "uart");
    { std::ofstream old(historical); old << "historical-output"; }
    auto target = std::make_shared<vm::VmRuntime>(id, value, fixture.context);
    for (const auto& stream : target->streams()) {
        auto* log = target->log(stream);
        check(log && log->path().empty() && log->size() == 0, "private streams never load previous file history");
        log->set_persistent(true); // Cannot accidentally turn a private stream into a file.
        log->append("private-output");
        check(log->contents() == "private-output", "private owner can inspect bounded memory history");
    }
    const auto old_uart = target->log("uart")->read({}, false);
    error(ErrorCode::conflict, [&] { target->prepare_private_console_handoff(target->observation()); });
    check(target->log("uart")->contents() == "private-output", "stopped runtime cannot silently publish a rescue history");
    target->clear_logs();
    target->log("uart")->append("new-rescue-output");
    const auto fresh_uart = target->log("uart")->read(vm::LogCursor{old_uart.generation, 0}, false);
    check(fresh_uart.generation != old_uart.generation && fresh_uart.reset && fresh_uart.bytes == "new-rescue-output",
        "rotated memory history rejects pre-handoff cursors without returning old output");
    std::ifstream old(historical);
    std::string retained; std::getline(old, retained);
    check(retained == "historical-output", "private clearing cannot rewrite or unlink existing public files");
    check(std::distance(std::filesystem::directory_iterator(fixture.directory), std::filesystem::directory_iterator()) == 1,
        "no private output files created");
    check(!target->write_input("gpu-0", 0, "input"), "private runtime rejects public display input");
    check(fixture.callbacks == 0 && fixture.events.drain().empty(), "private history emits no public records");
}
void private_admission_and_worker() {
    Fixture fixture;
    auto value = definition();
    fixture.context.configuration_gate = std::make_shared<ConfigurationGate>();
    std::atomic<int> validations{0}, admissions{0};
    fixture.context.validate_start = std::make_shared<std::function<void(const Json::Value&)>>(
        [&](const Json::Value&) { ++validations; throw std::runtime_error("private-validation-detail"); });
    auto target = std::make_shared<vm::VmRuntime>(value["id"].asString(), value, fixture.context);
    {
        auto transaction = fixture.context.configuration_gate->transaction();
        check(!target->start() && validations == 0, "private runtime retains configuration gate admission");
    }
    check(!target->start() && validations == 1, "private runtime retains start validation");
    check(target->log("stdio")->contents().find("private-validation-detail") != std::string::npos,
        "failed admission diagnostics stay available only to private owner");
    check(fixture.callbacks == 0 && fixture.events.drain().empty(), "failed admission never leaks exception text");

    *fixture.context.validate_start = [&](const Json::Value&) { ++validations; };
    fixture.context.shutting_down = [&] { return ++admissions > 1; };
    // Context is copied at construction. The second runtime exercises the
    // normal STARTING/STOPPED/exited path without launching a real backend.
    auto worker = std::make_shared<vm::VmRuntime>(value["id"].asString(), value, fixture.context);
    worker->log("stdio")->append("private-exit-detail");
    check(worker->start(), "private lifecycle admits worker");
    worker->shutdown(2s);
    check(worker->state() == vm::State::stopped && worker->pid() == -1, "private lifecycle remains stoppable");
    check(fixture.callbacks == 0 && fixture.events.drain().empty(), "state, exit and diagnostic callbacks remain isolated");
}
void isolation_is_not_a_json_option() {
    Fixture fixture;
    fixture.context.private_console = false;
    auto value = definition();
    value["private_console"] = true;
    fixture.context.validate_start = std::make_shared<std::function<void(const Json::Value&)>>(
        [](const Json::Value&) { throw std::runtime_error("ordinary-validation"); });
    auto ordinary = std::make_shared<vm::VmRuntime>(value["id"].asString(), value, fixture.context);
    error(ErrorCode::permission_denied, [&] { ordinary->private_disk_lease(); });
    error(ErrorCode::permission_denied, [&] { ordinary->prepare_private_console_handoff(ordinary->observation()); });
    check(!ordinary->log("uart")->path().empty(), "agent_mode and spoofed JSON cannot enable private isolation");
    check(!ordinary->start() && fixture.callbacks > 0, "ordinary runtime retains public diagnostics");
}
void private_lease_outlives_worker() {
    Fixture fixture;
    const auto path = (fixture.directory / "disk").string();
    { std::ofstream output(path); output << "original"; }
    auto leases = std::make_shared<config::DiskFileLeases>();
    fixture.context.acquire_disks = std::make_shared<vm::RuntimeContext::AcquireDisks>(
        [leases, path](const Json::Value&) { return leases->acquire({{path, true}}); });
    std::shared_ptr<vm::VmRuntime> target;
    std::shared_ptr<config::DiskFileLeases::Lease> retained;
    bool same_lease = false;
    fixture.context.validate_disks = std::make_shared<vm::RuntimeContext::ValidateDisks>(
        [&](const Json::Value&, const config::DiskFileLeases::Lease& admitted,
                const std::function<bool()>&) -> vm::RuntimeContext::DiskImages {
            // Capture deterministically before the worker releases disks, then
            // stop at existing validation without preparing or launching a VMM.
            retained = target->private_disk_lease();
            same_lease = retained && retained.get() == &admitted;
            if (retained) {
                auto output = retained->open_file(path, true);
                check(pwrite(output.get(), "UPDATED!", 8, 0) == 8, "write through original runtime admission");
            }
            throw std::runtime_error("intentional private disk validation rejection");
        });
    const auto value = definition();
    target = std::make_shared<vm::VmRuntime>(value["id"].asString(), value, fixture.context);
    check(!target->private_disk_lease(), "private runtime has no disk lease before admission");
    check(target->start(), "private disk worker starts before controlled validation failure");
    target->shutdown(2s);
    check(same_lease && retained && !target->private_disk_lease(),
        "private owner retains the exact lease after runtime releases its reference");
    {
        auto stopped = target->try_edit();
        check(static_cast<bool>(stopped), "worker completion proved before disk synchronization");
        stopped.retire();
    }
    error(ErrorCode::conflict, [&] { leases->acquire({{path, true}}); });
    retained->sync_writes();
    check(!target->start(), "retired runtime cannot write again after synchronization");
    char bytes[8];
    check(pread(retained->read_fd(path), bytes, 8, 0) == 8 && std::string(bytes, 8) == "UPDATED!",
        "retained lease synchronizes the original worker inode after retirement");
    retained.reset();
    check(static_cast<bool>(leases->acquire({{path, true}})), "exclusive disk ownership releases after retained sync handle");
}
// The code "exited" carries is what the App tells a failure by.
void stop_during_start_is_no_failure() {
    for (const bool stopped : {true, false}) {
        Fixture fixture;
        fixture.context.private_console = false;
        auto leases = std::make_shared<config::DiskFileLeases>();
        fixture.context.acquire_disks = std::make_shared<vm::RuntimeContext::AcquireDisks>(
            [leases](const Json::Value&) { return leases->acquire({}); });
        std::atomic<bool> validating{false};
        fixture.context.validate_disks = std::make_shared<vm::RuntimeContext::ValidateDisks>(
            [&](const Json::Value&, const config::DiskFileLeases::Lease&,
                    const std::function<bool()>& cancelled) -> vm::RuntimeContext::DiskImages {
                validating = true;
                const auto limit = std::chrono::steady_clock::now() + 5s;
                while (stopped && !cancelled() && std::chrono::steady_clock::now() < limit) std::this_thread::yield();
                throw std::runtime_error("disk validation ended");
            });
        const auto value = definition();
        auto target = std::make_shared<vm::VmRuntime>(value["id"].asString(), value, fixture.context);
        check(target->start(), "worker starts");
        const auto limit = std::chrono::steady_clock::now() + 5s;
        while (!validating && std::chrono::steady_clock::now() < limit) std::this_thread::yield();
        if (stopped) check(target->stop(), "a starting VM can be stopped");
        while (target->state() != vm::State::stopped && std::chrono::steady_clock::now() < limit) std::this_thread::yield();
        target->shutdown(2s);
        int exits = 0;
        for (const auto& text : fixture.events.drain()) {
            const auto from = text.find('{');
            Json::Value event;
            std::istringstream input(from == std::string::npos ? "" : text.substr(from));
            if (!Json::parseFromStream(Json::CharReaderBuilder(), input, &event, nullptr)) continue;
            if (event["data"]["event"] != "exited") continue;
            ++exits;
            check(event["data"]["exit_code"].asInt() == (stopped ? 0 : -1), "only a failed start reports a failure");
        }
        check(exits == 1, "one exit is announced");
    }
}
void unsafe_private_channels_refused() {
    Fixture fixture;
    auto expect_refused = [&](Json::Value value) {
        try { vm::VmRuntime target(value["id"].asString(), value, fixture.context); }
        catch (const std::invalid_argument& error) {
            check(std::string(error.what()) == "Invalid private VM configuration", "private rejection text is generic");
            return;
        }
        throw std::runtime_error("unsafe private channels accepted");
    };
    auto value = definition(); value["backend"] = "crosvm"; expect_refused(value);
    value = definition(); value["agent_mode"] = false; expect_refused(value);
    value = definition(); value["strace"] = true; expect_refused(value);
    for (const char* key : {"extra_options", "environment_variables", "networks", "peripherals", "shared_dirs", "serial_ports"}) {
        value = definition(); value[key].append("external-channel"); expect_refused(value);
    }
    // The migration defaults do not open the door to other serial channels.
    value = definition(); value["serial_ports"] = migration_serial_ports();
    value["serial_ports"][1]["backend"] = "file"; expect_refused(value);
    value = definition(); value["serial_ports"] = migration_serial_ports();
    value["serial_ports"][0]["path"] = "/data/local/tmp/console"; expect_refused(value);
    value = definition(); value["serial_ports"] = migration_serial_ports();
    value["serial_ports"].append(value["serial_ports"][3]); expect_refused(value);
    check(fixture.callbacks == 0 && fixture.events.drain().empty(), "unsafe configurations emit no diagnostics");
}
// Managed rescue VMs pass through config::migrate_vm like every VM, which adds the four
// fixed serial ports; refusing them made every WebUI agent operation fail.
void migration_serial_defaults_accepted() {
    Fixture fixture;
    auto value = definition(); value["serial_ports"] = migration_serial_ports();
    vm::VmRuntime target(value["id"].asString(), value, fixture.context);
    check(fixture.callbacks == 0, "accepting the migration serial defaults emits no diagnostics");
}
struct Panel : vm::AndroidDisplayControl {
    std::atomic<int> acquired{0}, released{0};
    std::atomic<bool> held{true}, refuse_watch{false};
    std::atomic<int> refused{0};
    std::mutex mutex;
    std::vector<int> watched;
    struct Lease final : vm::AndroidDisplayLease {
        Panel& panel;
        explicit Lease(Panel& owner) : panel(owner) {}
        bool watch(int pid, const std::string&, const std::string&) override {
            std::lock_guard lock(panel.mutex);
            if (panel.refuse_watch) { ++panel.refused; return false; }
            panel.watched.push_back(pid);
            return true;
        }
        bool held() const override { return panel.held; }
        ~Lease() override { ++panel.released; }
    };
    std::unique_ptr<vm::AndroidDisplayLease> acquire(const std::string&, const std::string&, bool) override {
        ++acquired;
        return std::make_unique<Lease>(*this);
    }
    size_t launches() { std::lock_guard lock(mutex); return watched.size(); }
};
// A crosvm that asks for a reset on its first run and powers off on the next.
struct RebootRig {
    Fixture fixture;
    Panel panel;
    std::shared_ptr<vm::VmRuntime> target;
    std::atomic<bool> rebooting{false};
    explicit RebootRig(bool block_first_reboot = false) {
        const auto bin = fixture.directory / "usr/bin";
        std::filesystem::create_directories(bin);
        const auto first = (fixture.directory / "ran-once").string();
        { std::ofstream script(bin / "crosvm"); script << "#!/bin/sh\ncase \"$*\" in *--name*) ;; *) exit 1 ;; esac\n[ -e '" << first << "' ] && exit 0\n: > '" << first << "'\nexit 32\n"; }
        std::filesystem::permissions(bin / "crosvm", std::filesystem::perms::owner_all);
        fixture.context.private_console = false;
        fixture.context.data_dir = fixture.directory.string();
        fixture.context.android_display = &panel;
        fixture.context.state_changed = [this, block_first_reboot](const std::string&, const std::string&, vm::State state) {
            if (state != vm::State::rebooting) return;
            if (block_first_reboot) panel.held = false;
            rebooting = true;
        };
        Json::Value value;
        value["id"] = random_id(true);
        value["name"] = "reboot-contract";
        value["backend"] = "crosvm";
        value["hypervisor"] = "kvm";
        value["memory_mb"] = 512;
        value["boot"]["protocol"] = "uefi";
        auto& screen = value["screens"]["gpu-0"];
        screen["enabled"] = true; screen["exporter"] = "kms"; screen["width"] = 1080; screen["height"] = 2340;
        target = std::make_shared<vm::VmRuntime>(value["id"].asString(), value, fixture.context);
    }
    ~RebootRig() {
        // The worker publishes "exited" after STOPPED, under the lifecycle lock; the
        // fixture's event log must outlive that.
        target->shutdown(2s);
        target->stop();
    }
    std::string stdio() { return target->log("stdio")->contents(); }
    bool wait(const std::function<bool()>& ready) {
        const auto until = std::chrono::steady_clock::now() + 10s;
        while (!ready()) {
            if (std::chrono::steady_clock::now() > until) return false;
            std::this_thread::sleep_for(5ms);
        }
        return true;
    }
    bool wait_stopped() { return wait([&] { return rebooting && target->state() == vm::State::stopped && target->pid() == -1; }); }
};
void reboot_keeps_the_panel() {
    RebootRig rig;
    check(rig.target->start(), "KMS VM starts");
    check(rig.wait_stopped(), ("VM reboots and then powers off: " + rig.stdio()).c_str());
    check(rig.panel.launches() == 2, "the rebooted VM launched again");
    check(rig.panel.acquired == 1, "a guest reboot does not take the panel twice");
    check(rig.wait([&] { return rig.panel.released == 1; }), "power off gives the panel back once");
}
void stop_while_rebooting_gives_the_panel_back() {
    RebootRig rig;
    check(rig.target->start(), "KMS VM starts");
    check(rig.wait([&] { return rig.rebooting.load(); }) && rig.panel.released == 0, "the panel is kept while rebooting");
    check(rig.target->stop(), "stop is admitted between the two runs");
    check(rig.wait([&] { return rig.panel.released == 1; }), "a cancelled reboot gives the panel back");
    std::this_thread::sleep_for(800ms);
    check(rig.panel.launches() == 1 && rig.target->state() == vm::State::stopped, "the cancelled reboot never launches");
}
void rescue_while_rebooting_stops_the_vm() {
    RebootRig rig(true);
    check(rig.target->start(), "KMS VM starts");
    check(rig.wait_stopped() && rig.wait([&] { return rig.panel.released == 1; }), "a rescued reboot ends the VM");
    check(rig.panel.launches() == 1 && rig.panel.acquired == 1, "a rescued reboot neither launches nor retakes the panel");
    check(rig.stdio().find("took the display back") != std::string::npos, "the reason is logged");
}
// Both volume buttons held while the VM starts: Android is already coming back when crosvm
// would launch. crosvm must never run then, because it would hold the panel Android needs.
void rescue_during_start_never_runs_the_vmm() {
    RebootRig rig;
    rig.panel.refuse_watch = true;
    check(rig.target->start(), "KMS VM start is admitted");
    check(rig.wait([&] { return rig.panel.released == 1 && rig.target->state() == vm::State::stopped; }), "the start ends and gives the panel back");
    check(rig.panel.refused == 1 && rig.panel.launches() == 0, "the launch asked once and was refused");
    check(!std::filesystem::exists(rig.fixture.directory / "ran-once"), "crosvm was never executed");
    check(rig.stdio().find("taking the display back") != std::string::npos, "the reason is logged");
}
}
int main() {
    return run({{"private_history_has_no_file", private_history_has_no_file},
        {"private_admission_and_worker", private_admission_and_worker},
        {"isolation_is_not_a_json_option", isolation_is_not_a_json_option},
        {"private_lease_outlives_worker", private_lease_outlives_worker},
        {"stop_during_start_is_no_failure", stop_during_start_is_no_failure},
        {"unsafe_private_channels_refused", unsafe_private_channels_refused},
        {"migration_serial_defaults_accepted", migration_serial_defaults_accepted},
        {"reboot_keeps_the_panel", reboot_keeps_the_panel},
        {"stop_while_rebooting_gives_the_panel_back", stop_while_rebooting_gives_the_panel_back},
        {"rescue_while_rebooting_stops_the_vm", rescue_while_rebooting_stops_the_vm},
        {"rescue_during_start_never_runs_the_vmm", rescue_during_start_never_runs_the_vmm}});
}
