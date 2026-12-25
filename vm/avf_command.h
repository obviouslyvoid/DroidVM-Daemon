// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "vm/boot_plan.h"
#include "vm/crosvm_command.h"
#include <json/json.h>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

// Android Virtualization Framework (AVF) CLI launch builder.
// Produces the JSON config and argv for `/apex/com.android.virt/bin/vm run`.
// Pure: every host probe and staging path is passed explicitly.
namespace droidvm::vm {
struct AvfRun {
    std::string vm_binary = "/apex/com.android.virt/bin/vm";
    std::string config_path;
    std::string stage_dir; // Writable by shell; used for root_mode relay pid/rc files.
    std::string hypervisor_version; // From ro.boot.hypervisor.version (e.g. "GenieZone").
    bool cpu_count_topology = false; // `vm run` accepts --cpu-topology cpu_count=N, not only one_cpu/match_host.
    std::string apk; // Installed app, holding the launcher for VMs with a network; empty = none.
    bool root_mode = false; // Daemon runs as uid 0 (u:r:su:s0): transition via runcon u:r:shell:s0.
    std::optional<std::string> bootloader_path;
    std::optional<std::string> kernel_path;
    std::optional<std::string> initrd_path;
    std::map<std::string, std::string> staged_disk_paths;
};
struct AvfLaunch {
    std::vector<std::string> argv;
    std::vector<std::pair<std::string, std::string>> env;
    Json::Value vm_config;
    std::vector<std::string> warnings;
};
// Shell single-quote helper exposed for contract tests.
std::string avf_shell_quote(const std::string& value);
// Builds the `vm run` config JSON and argv. Throws std::runtime_error or
// std::invalid_argument on unsupported/incomplete configurations.
AvfLaunch avf_command(const Json::Value& config, const AvfRun& run, const BootPlan& boot, const HostFacts& host);
}
