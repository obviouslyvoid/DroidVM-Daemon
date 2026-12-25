// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <memory>
#include <string>

namespace droidvm::vm {
// Android display ownership for a KMS-exported VM. The host service stops the
// Android display stack before crosvm is spawned and restores it after crosvm
// has exited; crosvm itself never mutates Android (takeover=external).
class AndroidDisplayLease {
public:
    virtual ~AndroidDisplayLease() = default;
    // The VMM pid (and optional crosvm binary + control socket for graceful pKVM stop)
    // that the sentinel stops before any forced restoration. Called while the process
    // is still held back from exec. False when the sentinel did not confirm it, because
    // Android is being restored: the VMM must not run then, as nothing would stop it.
    virtual bool watch(int pid, const std::string& crosvm_bin = {}, const std::string& control_socket = {}) = 0;
    // False once Android is being restored, e.g. by the volume-button rescue. A
    // guest reboot keeps its lease and asks this before it launches again.
    virtual bool held() const = 0;
};
class AndroidDisplayControl {
public:
    virtual ~AndroidDisplayControl() = default;
    // Blocks for the stop sequence (seconds). Throws std::runtime_error when
    // Android cannot be stopped; nothing is left half-stopped in that case.
    // Destroying the lease starts restoration without blocking the caller.
    virtual std::unique_ptr<AndroidDisplayLease> acquire(const std::string& vm_id, const std::string& vm_name, bool stop_zygote = false) = 0;
};
}
