// SPDX-License-Identifier: GPL-3.0-or-later
#include "store/vm_config.h"
#include "vm/avf_command.h"
#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace droidvm;
using namespace droidvm::vm;

namespace {
void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error("FAILED: " + message);
}

bool contains(const std::vector<std::string>& argv, const std::string& needle) {
    return std::find(argv.begin(), argv.end(), needle) != argv.end();
}

Json::Value base_avf_vm() {
    Json::Value item(Json::objectValue);
    item["id"] = "vm-avf-1";
    item["name"] = "Test AVF";
    item["backend"] = "AVF";
    item["hypervisor"] = "AUTO";
    item["cpu_count"] = 4;
    item["memory_mb"] = 1024;
    return item;
}
}

int main() {
    try {
        // 1. vm_streams always exposes uart for AVF.
        {
            const auto streams = config::vm_streams(base_avf_vm());
            bool has_uart = false;
            for (const auto& s : streams) if (s.asString() == "uart") has_uart = true;
            require(has_uart, "AVF vm_streams includes uart");
        }

        // 2. Shell quoting escapes single quotes safely.
        {
            require(avf_shell_quote("simple") == "'simple'", "simple shell quote");
            require(avf_shell_quote("a'b c") == "'a'\\''b c'", "escaped single quote");
        }

        // 3. ADB/shell mode UEFI launch with disks and network.
        {
            auto vm = base_avf_vm();
            Json::Value disk1(Json::objectValue);
            disk1["path"] = "/sdcard/root.img";
            disk1["bus"] = "VIRTIO";
            disk1["readonly"] = false;
            Json::Value disk2(Json::objectValue);
            disk2["path"] = "/sdcard/iso.iso";
            disk2["bus"] = "CDROM";
            disk2["readonly"] = false;
            Json::Value disk3(Json::objectValue);
            disk3["path"] = "/sdcard/vars.fd";
            disk3["bus"] = "PFLASH";
            vm["disks"].append(disk1);
            vm["disks"].append(disk2);
            vm["disks"].append(disk3);
            Json::Value nic(Json::objectValue);
            nic["network_id"] = "net-1";
            vm["networks"].append(nic);

            AvfRun run;
            run.config_path = "/data/local/tmp/droidvm/run/avf-1/config.json";
            run.stage_dir = "/data/local/tmp/droidvm/run/avf-1";
            run.root_mode = false;

            BootPlan boot;
            boot.uefi = true;
            HostFacts host;
            host.data_dir = "/data/local/tmp/droidvm";

            const auto launch = avf_command(vm, run, boot, host);
            require(launch.argv.front() == "/apex/com.android.virt/bin/vm", "ADB mode runs vm directly");
            require(contains(launch.argv, "run"), "vm run subcommand");
            require(contains(launch.argv, "match_host"), "multi-cpu uses match_host");
            require(contains(launch.argv, "-n"), "networks adds -n");
            require(!contains(launch.argv, "--enable-earlycon"), "UEFI omits --enable-earlycon");
            require(launch.argv.back() == run.config_path, "config path is last arg");

            require(launch.vm_config["platform_version"].asString() == "~1.0", "platform_version ~1.0");
            require(!launch.vm_config["protected"].asBool(), "protected is false");
            require(launch.vm_config["debuggable"].asBool(), "debuggable is true");
            require(launch.vm_config["memory_mib"].asInt64() == 1024, "memory_mib matches");
            require(launch.vm_config["bootloader"].asString() == "/data/local/tmp/droidvm/usr/share/droidvm/edk2-gunyah.fd",
                    "default UEFI firmware path");
            require(launch.vm_config["disks"].size() == 2, "PFLASH skipped, 2 disks kept");
            require(launch.vm_config["disks"][0]["writable"].asBool(), "VIRTIO disk writable");
            require(!launch.vm_config["disks"][1]["writable"].asBool(), "CDROM disk readonly");
            require(!launch.warnings.empty(), "PFLASH emits warning");
        }

        // 4. Root mode Linux 6.18 on GenieZone auto-applies workaround and runcon relay.
        {
            auto vm = base_avf_vm();
            vm["cpu_count"] = 1;
            vm["name"] = "vm's test";

            AvfRun run;
            run.config_path = "/data/local/tmp/droidvm-avf/id1/config.json";
            run.stage_dir = "/data/local/tmp/droidvm-avf/id1";
            run.hypervisor_version = "GenieZone";
            run.root_mode = true;
            run.kernel_path = "/data/local/tmp/droidvm-avf/id1/vmlinuz";
            run.initrd_path = "/data/local/tmp/droidvm-avf/id1/initrd.img";

            BootPlan boot;
            boot.uefi = false;
            boot.kernel = "/data/data/cn.classfun.droidvm/usr/share/droidvm/vmlinuz";
            boot.initrd = "/data/data/cn.classfun.droidvm/usr/share/droidvm/initramfs.img";
            boot.cmdline = "root=/dev/vda2";
            HostFacts host;

            const auto launch = avf_command(vm, run, boot, host);
            require(launch.argv.size() == 5, "root mode uses runcon sh -c");
            require(launch.argv[0] == "/system/bin/runcon", "runcon binary");
            require(launch.argv[1] == "u:r:shell:s0", "runcon shell context");
            require(launch.argv[2] == "/system/bin/sh", "sh entrypoint");
            require(launch.argv[3] == "-c", "sh -c");
            const auto& script = launch.argv[4];
            require(script.find("'one_cpu'") != std::string::npos, "single cpu uses one_cpu");
            require(script.find("'--enable-earlycon'") != std::string::npos, "Linux enables earlycon");
            require(script.find("'vm'\\''s test'") != std::string::npos, "VM name safely single-quoted");
            require(script.find("exec 3<&0") != std::string::npos, "root relay preserves stdin via fd 3");
            require(script.find("/system/bin/cat <&3") != std::string::npos, "root relay reads fd 3");

            require(launch.vm_config["kernel"].asString() == *run.kernel_path, "staged kernel path used");
            require(launch.vm_config["initrd"].asString() == *run.initrd_path, "staged initrd path used");
            const auto params = launch.vm_config["params"].asString();
            require(params.find("console=hvc0") != std::string::npos, "console=hvc0 added");
            require(params.find("swiotlb=noforce") != std::string::npos, "GenieZone swiotlb=noforce added");
            require(params.find("initcall_blacklist=dma_atomic_pool_init") != std::string::npos,
                    "GenieZone initcall_blacklist added");
        }

        // 5. Protected VM rejected cleanly.
        {
            auto vm = base_avf_vm();
            vm["protected_vm"] = "protected_protected";
            AvfRun run;
            run.config_path = "/tmp/config.json";
            BootPlan boot;
            boot.uefi = true;
            HostFacts host;
            bool threw = false;
            try { (void)avf_command(vm, run, boot, host); }
            catch (const std::runtime_error&) { threw = true; }
            require(threw, "protected AVF VM throws");
        }

        // 6. The configured CPU count reaches the guest, exactly or through nr_cpus.
        {
            const auto vm = base_avf_vm();
            AvfRun run;
            run.config_path = "/tmp/config.json";
            BootPlan boot;
            boot.uefi = false;
            boot.kernel = "/tmp/vmlinuz";
            const HostFacts host;

            const auto older = avf_command(vm, run, boot, host);
            require(contains(older.argv, "match_host"), "an older vm tool gets every host CPU");
            require(older.vm_config["params"].asString().find("nr_cpus=4") != std::string::npos, "Linux is limited by nr_cpus");

            run.cpu_count_topology = true;
            const auto exact = avf_command(vm, run, boot, host);
            require(contains(exact.argv, "cpu_count=4"), "a newer vm tool gets the exact count");
            require(exact.vm_config["params"].asString().find("nr_cpus") == std::string::npos, "no nr_cpus with an exact count");

            boot.cmdline = "maxcpus=2";
            run.cpu_count_topology = false;
            const auto custom = avf_command(vm, run, boot, host);
            require(custom.vm_config["params"].asString().find("nr_cpus") == std::string::npos, "the user's CPU limit is kept");
        }

        // 7. A network needs the app's launcher, which only knows the arguments built here.
        {
            auto vm = base_avf_vm();
            AvfRun run;
            run.config_path = "/tmp/config.json";
            run.apk = "/data/app/x/base.apk";
            BootPlan boot;
            boot.uefi = true;
            const HostFacts host;
            require(avf_command(vm, run, boot, host).argv.front() == run.vm_binary, "no network keeps vm run");

            vm["networks"].append(Json::Value(Json::objectValue));
            const auto launch = avf_command(vm, run, boot, host);
            require(launch.argv.front() == "/system/bin/app_process", "a network uses the launcher");
            require(contains(launch.argv, "-Djava.class.path=/data/app/x/base.apk"), "the launcher comes from the APK");
            require(!contains(launch.argv, "run") && contains(launch.argv, "-n"), "the launcher takes vm run's arguments");
            require(launch.argv.back() == run.config_path, "the launcher gets the config last");

            vm["extra_options"].append("--boost-uclamp");
            const auto extra = avf_command(vm, run, boot, host);
            require(extra.argv.front() == run.vm_binary && contains(extra.argv, "--boost-uclamp"), "extra options keep vm run");
        }

        std::cout << "avf_command_contract: ALL PASSED\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << "\n";
        return 1;
    }
}
