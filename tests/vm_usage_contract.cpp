// SPDX-License-Identifier: GPL-3.0-or-later
#include "web/vm_read_model.h"
#include <csignal>
#include <iostream>
#include <stdexcept>
#include <string>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {
void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error("FAILED: " + message);
}
constexpr size_t MIB = 1024 * 1024;
// A process with `size` bytes of its own memory in use. Returns once it has them.
pid_t start_process(size_t size) {
    int ready[2];
    require(pipe(ready) == 0, "pipe");
    const auto pid = fork();
    require(pid >= 0, "fork");
    if (pid == 0) {
        auto* memory = static_cast<volatile char*>(mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
        if (memory == MAP_FAILED) _exit(1);
        for (size_t at = 0; at < size; at += 4096) memory[at] = 1;
        if (write(ready[1], "x", 1) != 1) _exit(1);
        for (;;) pause();
    }
    close(ready[1]);
    char byte = 0;
    const auto got = read(ready[0], &byte, 1);
    close(ready[0]);
    require(got == 1, "child started");
    return pid;
}
}

int main() {
    pid_t first = -1, second = -1;
    int result = 0;
    try {
        const auto alone = std::stoull(droidvm::web::vm_process_usage(getpid())["rssBytes"].asString());
        require(alone > 0 && alone < 64 * MIB, "own memory");
        // The VMM of an AVF VM is a descendant of the process the daemon started.
        first = start_process(96 * MIB);
        second = start_process(64 * MIB);
        const auto usage = droidvm::web::vm_process_usage(getpid());
        const auto resident = std::stoull(usage["rssBytes"].asString());
        require(resident >= 96 * MIB, "memory of a child process is reported");
        require(resident < 160 * MIB, "processes are not added up");
        require(droidvm::web::vm_process_usage(0).isNull(), "no process, no usage");
        std::cout << "vm usage contract passed\n";
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        result = 1;
    }
    for (const auto pid : {first, second}) {
        if (pid <= 0) continue;
        kill(pid, SIGKILL);
        waitpid(pid, nullptr, 0);
    }
    return result;
}
