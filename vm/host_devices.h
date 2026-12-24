// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <optional>
#include <string>

namespace droidvm::vm {
struct HostDeviceFacts {
    std::optional<bool> kvm, gunyah, geniezone, kgsl, turnip, system_vulkan;
    std::optional<bool> sgpu, radv_xclipse;
    std::optional<std::string> system_vulkan_hal;
};
// Whether the bundled RADV-Xclipse drives this GPU, named the way the sgpu kernel driver does
// ("Samsung Xclipse 940"). True for a name that is not an Xclipse model: it proves nothing.
// The editor's copy of the list is SocIdentity.radvXclipseSupports().
bool radv_xclipse_supports(const std::string& gpu_model);
// Metadata observation only; presence is not a successful driver/device test.
HostDeviceFacts probe_host_devices(const std::string& data_directory,
    const std::string& device_root = "/dev", const std::string& hal_root = "/vendor/lib64/hw",
    const std::string& gpu_model_path = "/sys/kernel/gpu/gpu_model");
}
