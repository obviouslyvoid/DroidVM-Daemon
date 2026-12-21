// SPDX-License-Identifier: GPL-3.0-or-later
#include "vm_lifecycle.h"
#include "vm.h"
#include "vm_config.h"
#include "store/network_config.h"
#include "store/vm_config.h"
#include "pkg/plan.h"
#include "vm/crosvm_command.h"
#include "vm/nic.h"
#include <unistd.h>

namespace droidvm {
VmLifecycleService::VmLifecycleService(VmConfigService& config, VmService& runtime)
    : VmLifecycleService(Dependencies{
        [&config](const CallContext& caller) { return config.snapshot(caller); },
        [&config](const CallContext& caller, const Snapshot& observed) {
            return config.replace(caller, observed->revision, observed->document);
        },
        [](const Json::Value& row) {
            vm::HostFacts facts;
            facts.has_kvm = access("/dev/kvm", F_OK) == 0;
            facts.has_gunyah = access("/dev/gunyah", F_OK) == 0;
            return config::java_enum(row, "backend", "CROSVM", {"CROSVM", "QEMU", "AVF"}) == "CROSVM" && vm::resolves_to_gunyah(row, facts);
        },
        [&runtime](const CallContext& caller, const ConfiguredVmStart& request, const Json::Value& row) {
            return runtime.start_configured(caller, request.vm_id, row, request.overrides,
                request.boot_entry.empty() ? std::nullopt : std::optional(request.boot_entry), request.clear_logs, request.observed);
        },
        [&config, &runtime](const CallContext& caller, const Snapshot& observed, const std::string& id) -> Snapshot {
            // A NIC without a MAC boots with a new one from crosvm every time, and the
            // guest with a new DHCP lease; its first start picks one and keeps it.
            auto document = observed->document;
            bool changed = false;
            for (auto& row : document["vms"]) if (config::member(row, "id") == id) changed = vm::assign_missing_macs(row, pkg::random_mac);
            // Only a stopped VM's definition can change; a busy one refuses the start as before.
            if (!changed || runtime.state(caller, id) != VmState::stopped) return observed;
            try { return config.replace(caller, observed->revision, std::move(document)); }
            catch (const ServiceError& error) {
                // An installed write is the definition now. A refused one leaves the start as it
                // was (e.g. a NIC on a network that is gone may not change, and fails at setup).
                if (error.code() == ErrorCode::commit_uncertain) throw;
                return observed;
            }
        }
    }) {}
}
