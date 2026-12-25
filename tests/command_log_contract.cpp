// SPDX-License-Identifier: GPL-3.0-or-later
// The logged command line keeps every option but no display password or token.
#include "vm/command_common.h"
#include "vm/crosvm_command.h"
#include "vm/qemu_command.h"
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace droidvm::vm;
using command::loggable_command;
namespace {
void require_eq(const std::string& actual, const std::string& expected) {
    if (actual != expected) throw std::runtime_error("expected: " + expected + "\n     got: " + actual);
}
void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}
std::string join(const std::vector<std::string>& argv) {
    std::string line;
    for (const auto& arg : argv) line += (line.empty() ? "" : " ") + arg;
    return line;
}
Json::Value display(const char* backend, const char* exporter) {
    Json::Value item(Json::objectValue);
    item["id"] = "00000000-0000-4000-8000-000000000001";
    item["name"] = "log";
    item["backend"] = backend;
    item["hypervisor"] = "KVM";
    auto& screen = item["screens"]["simplefb"];
    screen["enabled"] = true;
    screen["exporter"] = exporter;
    screen["vnc"]["port"] = 5901;
    screen["vnc"]["password"] = "Sekret,1";
    screen["webrtc"]["port"] = 8001;
    screen["webrtc"]["token"] = "Sekret1";
    return item;
}
// Only the secret may differ between the real command and what is logged.
void check_built(const std::vector<std::string>& argv, const std::string& secret) {
    auto expected = join(argv);
    const auto at = expected.find(secret);
    require(at != std::string::npos, "the real command keeps its secret");
    expected.replace(at, secret.size(), "***");
    require_eq(loggable_command(argv), expected);
}
}

int main() {
    try {
        require_eq(loggable_command({}), "");
        require_eq(loggable_command({"crosvm", "run", "--mem", "3072"}), "crosvm run --mem 3072");
        require_eq(loggable_command({"--vnc-server", "port=5900,password=abc,screen=gpu-0"}),
            "--vnc-server port=5900,password=***,screen=gpu-0");
        require_eq(loggable_command({"--vnc-server=password=abc,port=5900"}), "--vnc-server=password=***,port=5900");
        require_eq(loggable_command({"--vnc-server", "port=1,password=a,b\"c,view-only=false"}),
            "--vnc-server port=1,password=***,view-only=false");
        require_eq(loggable_command({"--vnc-server", "port=1,password=\"a,b\",screen=x"}), "--vnc-server port=1,password=***");
        require_eq(loggable_command({"--webrtc-server", "port=1,token=abc,stun=[s:1],view-only=true"}),
            "--webrtc-server port=1,token=***,stun=[s:1],view-only=true");
        require_eq(loggable_command({"-object", "secret,id=vnc-password,data=a,,b"}), "-object secret,id=vnc-password,data=***");
        // Nothing else is touched, even where it looks alike.
        for (const std::vector<std::string>& argv : std::vector<std::vector<std::string>>{
                {"--vnc-server", "port=5900,view-only=false"}, {"-p", "token=1 password=2"},
                {"--block", "path=/a,password=x"}, {"-object", "memory-backend-memfd,id=mem0,size=1M"}})
            require_eq(loggable_command(argv), join(argv));

        HostFacts host;
        host.has_kvm = true;
        check_built(crosvm_command(display("crosvm", "VNC"), {}, {}, host).argv, "Sekret,1");
        check_built(crosvm_command(display("crosvm", "WEBRTC"), {}, {}, host).argv, "Sekret1");
        check_built(qemu_command(display("qemu", "VNC"), {}, {}, host).argv, "Sekret,1");
        std::cout << "command_log_contract: ALL PASSED\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "FAILED: " << error.what() << "\n";
        return 1;
    }
}
