// SPDX-License-Identifier: GPL-3.0-or-later
#include "vm/crosvm_command.h"
#include "vm/qemu_command.h"
#include "store/vm_config.h"
#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace droidvm::vm;
namespace {
void require(bool ok, const char* label) {
    if (!ok) throw std::runtime_error(label);
}
bool has_arg(const std::vector<std::string>& argv, const std::string& value) {
    return std::find(argv.begin(), argv.end(), value) != argv.end();
}
bool has_pair(const std::vector<std::string>& argv, const std::string& flag, const std::string& value) {
    for (size_t i = 0; i + 1 < argv.size(); ++i)
        if (argv[i] == flag && argv[i + 1] == value) return true;
    return false;
}
Json::Value make_vm(const char* backend, const char* hypervisor) {
    Json::Value item(Json::objectValue);
    item["id"] = "11111111-1111-1111-1111-111111111111";
    item["name"] = "test-sdn";
    item["backend"] = backend;
    item["hypervisor"] = hypervisor;
    item["memory_mb"] = 1024;
    item["cpu_count"] = 2;
    item["audio_enabled"] = false;
    Json::Value nic(Json::objectValue);
    nic["tap_name"] = "vm11111111-0";
    nic["mac_address"] = "52:54:00:12:34:56";
    item["networks"].append(nic);
    return item;
}
}

int main() {
    try {
        BootPlan boot;
        boot.uefi = true;
        HostFacts host;
        host.data_dir = "/data/local/tmp/droidvm";
        host.has_kvm = true;

        // 1. QEMU with vhost-user NIC emits memfd memory-backend and vhost-user netdev.
        {
            const auto item = make_vm("QEMU", "SOFT");
            QemuRun run = qemu_sockets(item, host);
            run.nic_transports["vm11111111-0"] = NicTransport{"vhost-user", "/data/local/tmp/droidvm/run/gv-test/vm11111111-0.sock"};
            const auto launch = qemu_command(item, run, boot, host);
            require(has_pair(launch.argv, "-machine", "virt,memory-backend=mem0"), "qemu vhost-user machine memory-backend");
            require(has_pair(launch.argv, "-object", "memory-backend-memfd,id=mem0,size=1024M,share=on"), "qemu vhost-user memfd object");
            require(has_pair(launch.argv, "-chardev", "socket,id=char_vm11111111-0,path=/data/local/tmp/droidvm/run/gv-test/vm11111111-0.sock"), "qemu vhost-user chardev");
            require(has_pair(launch.argv, "-netdev", "vhost-user,id=net_vm11111111-0,chardev=char_vm11111111-0"), "qemu vhost-user netdev");
            require(has_arg(launch.argv, "/data/local/tmp/droidvm/usr/share/droidvm/edk2-qemu.fd"), "qemu uses custom data_dir edk2");
        }

        // 2. QEMU with unix fallback NIC emits -netdev stream unix socket without memfd.
        {
            const auto item = make_vm("QEMU", "SOFT");
            QemuRun run = qemu_sockets(item, host);
            run.nic_transports["vm11111111-0"] = NicTransport{"unix", "/data/local/tmp/droidvm/run/gv-test/vm11111111-0.sock"};
            const auto launch = qemu_command(item, run, boot, host);
            require(has_pair(launch.argv, "-machine", "virt"), "qemu unix fallback keeps plain machine");
            require(!has_arg(launch.argv, "memory-backend-memfd,id=mem0,size=1024M,share=on"), "qemu unix fallback omits memfd");
            require(has_pair(launch.argv, "-netdev", "stream,id=net_vm11111111-0,server=off,addr.type=unix,addr.path=/data/local/tmp/droidvm/run/gv-test/vm11111111-0.sock"), "qemu unix stream netdev");
        }

        // 3. crosvm with vhost-user NIC emits --vhost-user-net.
        {
            const auto item = make_vm("CROSVM", "KVM");
            CrosvmRun run;
            run.nic_transports["vm11111111-0"] = NicTransport{"vhost-user", "/data/local/tmp/droidvm/run/gv-test/vm11111111-0.sock"};
            const auto launch = crosvm_command(item, run, boot, host);
            require(has_pair(launch.argv, "--vhost-user-net", "/data/local/tmp/droidvm/run/gv-test/vm11111111-0.sock"), "crosvm vhost-user-net arg");
            require(!launch.warnings.empty(), "crosvm warns when mac ignored for vhost-user-net");
        }

        // 4. crosvm rejects unix fallback cleanly.
        {
            const auto item = make_vm("CROSVM", "KVM");
            CrosvmRun run;
            run.nic_transports["vm11111111-0"] = NicTransport{"unix", "/data/local/tmp/droidvm/run/gv-test/vm11111111-0.sock"};
            bool threw = false;
            try { (void)crosvm_command(item, run, boot, host); }
            catch (const std::runtime_error&) { threw = true; }
            require(threw, "crosvm must reject unix socket transport");
        }

        // 5. AVF backend accepted by vm_streams / vm_host_access.
        {
            const auto item = make_vm("AVF", "AUTO");
            const auto streams = droidvm::config::vm_streams(item);
            require(streams.isArray() && streams.size() >= 3, "AVF vm_streams works");
        }

        // 6. QEMU abstract unix sockets (@...) emit abstract=on for chardev/qmp/stream.
        {
            const auto item = make_vm("QEMU", "SOFT");
            QemuRun run;
            run.qmp_socket_path = "@droidvm-qemu-test-qmp";
            run.uart_socket_path = "@droidvm-qemu-test-uart";
            run.nic_transports["vm11111111-0"] = NicTransport{"vhost-user", "@droidvm-gv-test-vm11111111-0"};
            const auto launch = qemu_command(item, run, boot, host);
            require(has_pair(launch.argv, "-chardev", "socket,id=char_vm11111111-0,path=droidvm-gv-test-vm11111111-0,abstract=on"), "qemu abstract vhost-user chardev");
            require(has_pair(launch.argv, "-chardev", "socket,id=uart0,path=droidvm-qemu-test-uart,abstract=on,server=on,wait=on"), "qemu abstract uart chardev");
            require(has_pair(launch.argv, "-chardev", "socket,id=qmp0,path=droidvm-qemu-test-qmp,abstract=on,server=on,wait=off"), "qemu abstract qmp chardev");
            require(has_pair(launch.argv, "-mon", "chardev=qmp0,mode=control"), "qemu abstract qmp mon");

            run.nic_transports["vm11111111-0"] = NicTransport{"unix", "@droidvm-gv-test-vm11111111-0"};
            const auto fallback = qemu_command(item, run, boot, host);
            require(has_pair(fallback.argv, "-netdev", "stream,id=net_vm11111111-0,server=off,addr.type=unix,addr.path=droidvm-gv-test-vm11111111-0,addr.abstract=on"), "qemu abstract unix stream netdev");
        }

        std::cout << "Userspace SDN contract checks passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
