// SPDX-License-Identifier: GPL-3.0-or-later
#include "vm/avf_command.h"
#include "vm/command_common.h"
#include <algorithm>
#include <cstdint>
#include <stdexcept>

namespace droidvm::vm {
namespace {
using namespace command;

bool has_token_prefix(const std::string& cmdline, const std::string& prefix) {
    size_t pos = 0;
    while (pos < cmdline.size()) {
        while (pos < cmdline.size() && std::isspace(static_cast<unsigned char>(cmdline[pos]))) ++pos;
        if (pos >= cmdline.size()) break;
        size_t end = pos;
        while (end < cmdline.size() && !std::isspace(static_cast<unsigned char>(cmdline[end]))) ++end;
        if (end - pos >= prefix.size() && cmdline.compare(pos, prefix.size(), prefix) == 0) return true;
        pos = end;
    }
    return false;
}

void append_param(std::string& cmdline, const std::string& token) {
    if (!cmdline.empty()) cmdline += ' ';
    cmdline += token;
}

bool is_builtin_linux_kernel(const std::string& kernel_path, const std::string& data) {
    if (kernel_path.empty()) return false;
    if (kernel_path == builtin_kernel()) return true;
    if (kernel_path == path_join(data, "/usr/share/droidvm/vmlinuz")) return true;
    constexpr std::string_view suffix = "/usr/share/droidvm/vmlinuz";
    return kernel_path.size() >= suffix.size() &&
        kernel_path.compare(kernel_path.size() - suffix.size(), suffix.size(), suffix) == 0;
}

bool has_network(const Json::Value& config) {
    const auto& nets = member(config, "networks");
    if (!nets.isArray()) return false;
    for (const auto& nic : nets) {
        if (nic.isObject()) return true;
    }
    return false;
}

std::string build_root_relay_script(const std::vector<std::string>& vm_args, const std::string& stage_dir) {
    std::string vm_cmd;
    for (const auto& arg : vm_args) {
        if (!vm_cmd.empty()) vm_cmd += ' ';
        vm_cmd += avf_shell_quote(arg);
    }
    const auto pid_file = avf_shell_quote(path_join(stage_dir, "in.pid"));
    const auto rc_file = avf_shell_quote(path_join(stage_dir, "rc"));
    // Under u:r:su:s0, virtmgr cannot read/write su:fifo_file pipes passed directly as
    // stdio. Relay stdin and stdout through shell-context /system/bin/cat processes so
    // virtmgr only sees shell:fifo_file pipes. When `vm run` exits, terminate the
    // upstream `cat` so the pipeline never stalls waiting on console input, and propagate
    // `vm run`'s exact exit code.
    return "( exec 3<&0 2>/dev/null; /system/bin/cat <&3 & echo $! > " + pid_file + "; wait $! ) | ( " +
        vm_cmd +
        "; echo $? > " + rc_file +
        "; p=$(/system/bin/cat " + pid_file + " 2>/dev/null)" +
        "; if [ -z \"$p\" ]; then sleep 0.05; p=$(/system/bin/cat " + pid_file + " 2>/dev/null); fi" +
        "; [ -n \"$p\" ] && kill \"$p\" 2>/dev/null" +
        " ) | /system/bin/cat" +
        "; rc=$(/system/bin/cat " + rc_file + " 2>/dev/null)" +
        "; exit \"${rc:-1}\"";
}
}

std::string avf_shell_quote(const std::string& value) {
    std::string quoted;
    quoted.reserve(value.size() + 2);
    quoted.push_back('\'');
    for (const char ch : value) {
        if (ch == '\'') quoted += "'\\''";
        else quoted.push_back(ch);
    }
    quoted.push_back('\'');
    return quoted;
}

AvfLaunch avf_command(const Json::Value& config, const AvfRun& run, const BootPlan& boot, const HostFacts& host) {
    if (run.config_path.empty()) throw std::invalid_argument("AVF launch requires config_path");
    if (run.vm_binary.empty()) throw std::invalid_argument("AVF launch requires vm_binary");
    if (run.root_mode && run.stage_dir.empty()) throw std::invalid_argument("AVF root mode requires stage_dir");

    const auto protection = java_enum(config, "protected_vm", "PROTECTED_NORMAL", protections);
    if (protection == "PROTECTED_PROTECTED" || protection == "PROTECTED_WITHOUT_FIRMWARE") {
        throw std::runtime_error("AVF backend only supports unprotected VMs");
    }

    AvfLaunch result;
    const auto data = data_dir(host);
    auto name = trim(string(config, "name"));
    if (name.empty()) name = "droidvm";
    const auto memory_mb = std::max<int64_t>(integer(config, "memory_mb", 512), 64);
    const auto cpus = std::max<int64_t>(integer(config, "cpu_count", 1), 1);
    // An older `vm` can only give one vCPU or every host CPU.
    const bool all_host_cpus = cpus > 1 && !run.cpu_count_topology;

    Json::Value vm_cfg(Json::objectValue);
    vm_cfg["platform_version"] = "~1.0";
    vm_cfg["protected"] = false;
    vm_cfg["debuggable"] = true;
    vm_cfg["memory_mib"] = Json::Int64(memory_mb);

    if (boot.uefi) {
        const auto bootloader = run.bootloader_path
            ? *run.bootloader_path
            : (boot.firmware.empty() ? path_join(data, "/usr/share/droidvm/edk2-gunyah.fd") : boot.firmware);
        if (bootloader.empty()) throw std::runtime_error("AVF UEFI boot requires a bootloader image");
        vm_cfg["bootloader"] = bootloader;
    } else {
        const auto kernel = run.kernel_path ? *run.kernel_path : boot.kernel;
        if (kernel.empty()) throw std::runtime_error("AVF Linux boot requires a kernel image");
        vm_cfg["kernel"] = kernel;
        const auto initrd = run.initrd_path ? *run.initrd_path : boot.initrd;
        if (!initrd.empty()) vm_cfg["initrd"] = initrd;

        std::string params = trim(boot.cmdline);
        // AVF virtmgr only connects console input to virtio-console (hvc0);
        // serial0 (ttyS0) is output-only. Default to hvc0 for interactive shells.
        if (!has_token_prefix(params, "console=")) append_param(params, "console=hvc0");
        if (all_host_cpus && !has_token_prefix(params, "nr_cpus=") && !has_token_prefix(params, "maxcpus="))
            append_param(params, "nr_cpus=" + decimal(cpus));
        if (run.hypervisor_version == "GenieZone" && is_builtin_linux_kernel(boot.kernel, data)) {
            bool added = false;
            if (!has_token_prefix(params, "swiotlb=")) {
                append_param(params, "swiotlb=noforce");
                added = true;
            }
            if (!has_token_prefix(params, "initcall_blacklist=")) {
                append_param(params, "initcall_blacklist=dma_atomic_pool_init");
                added = true;
            }
            if (added) {
                result.warnings.push_back(
                    "Applied GenieZone Linux 6.18 workaround (swiotlb=noforce initcall_blacklist=dma_atomic_pool_init)");
            }
        }
        if (!params.empty()) vm_cfg["params"] = params;
    }

    const auto& disks = member(config, "disks");
    if (disks.isArray() || disks.isObject()) {
        Json::Value avf_disks(Json::arrayValue);
        for (const auto* slot : items(disks)) {
            const auto path = string(*slot, "path");
            if (path.empty()) continue;
            const auto bus = java_enum(*slot, "bus", "VIRTIO", disk_buses);
            if (bus == "PFLASH") {
                result.warnings.push_back("AVF backend does not support PFLASH disk: " + path);
                continue;
            }
            const auto staged = run.staged_disk_paths.find(path);
            const auto& effective_path = staged != run.staged_disk_paths.end() ? staged->second : path;
            Json::Value entry(Json::objectValue);
            entry["image"] = effective_path;
            entry["writable"] = !boolean(*slot, "readonly", false) && bus != "CDROM";
            avf_disks.append(std::move(entry));
        }
        if (!avf_disks.empty()) vm_cfg["disks"] = std::move(avf_disks);
    }

    result.vm_config = std::move(vm_cfg);

    if (all_host_cpus && boot.uefi)
        result.warnings.push_back("This Android version cannot limit AVF vCPUs; the VM gets every host CPU");
    const auto topology = cpus <= 1 ? std::string("one_cpu")
        : all_host_cpus ? std::string("match_host") : "cpu_count=" + decimal(cpus);

    std::vector<std::string> extra;
    extra_options(config, extra);
    std::vector<std::string> vm_args{run.vm_binary, "run"};
    const bool network = has_network(config);
    if (network && !run.apk.empty() && extra.empty()) {
        // `vm run` takes -n but drops it for a custom VM. The app's launcher takes the same
        // arguments and does turn the network on, but knows none of the user's extra options.
        vm_args = {"/system/bin/app_process", "-Djava.class.path=" + run.apk, "/",
            "cn.classfun.droidvm.lib.run.AvfNetworkRunner"};
        result.warnings.push_back("AVF VMs use Android's shared network (NAT); the networks chosen for this VM do not apply");
    } else if (network) {
        result.warnings.push_back(run.apk.empty()
            ? "This AVF VM starts without a network: the installed app was not found"
            : "This AVF VM starts without a network: extra options cannot be combined with one");
    }
    for (const auto& arg : {std::string("--name"), name, std::string("--cpu-topology"), topology,
             std::string("-m"), decimal(memory_mb)})
        vm_args.push_back(arg);
    if (!boot.uefi) vm_args.push_back("--enable-earlycon");
    if (network) vm_args.push_back("-n");
    vm_args.insert(vm_args.end(), extra.begin(), extra.end());
    vm_args.push_back(run.config_path);

    if (run.root_mode) {
        result.argv = {
            "/system/bin/runcon",
            "u:r:shell:s0",
            "/system/bin/sh",
            "-c",
            build_root_relay_script(vm_args, run.stage_dir),
        };
    } else {
        result.argv = std::move(vm_args);
    }
    return result;
}
}
