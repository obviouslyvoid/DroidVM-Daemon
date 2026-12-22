// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "pkg/windows_operation_validate.h"
#include "services/tasks.h"
#include <json/json.h>
#include <atomic>
#include <functional>
#include <memory>
#include <string>

namespace droidvm {
class ConfigurationService;
}

namespace droidvm::pkg {

struct WindowsOperationContext {
    ConfigurationService* configuration = nullptr;
    std::string data_dir;
    std::string cache_dir; // Defaults to <data_dir>/cache/uup for UUP downloads.
    std::string tool_path; // Optional explicit path (tests or WINTOOL_BIN override).
    std::function<bool()> optimize_sdcard = [] { return false; };
    std::function<void(const char* level, const std::string& text)> log = [](const char*, const std::string&) {};
};

// Runs offline Windows image inspection, creation (ISO/WIM/ESD -> raw/qcow2),
// UUP catalog query, and offline servicing (drivers, certificates, BCD, unattend,
// reset-specialize) through the packaged `wintool` binary.
class WindowsOperationService {
public:
    explicit WindowsOperationService(WindowsOperationContext context);
    ~WindowsOperationService();
    WindowsOperationService(const WindowsOperationService&) = delete;
    WindowsOperationService& operator=(const WindowsOperationService&) = delete;

    std::string resolved_tool() const;
    bool available() const;
    TaskCompletion execute(const CallContext& caller, const Json::Value& request, TaskControl& control);
    void shutdown();

private:
    WindowsOperationContext context_;
    std::shared_ptr<std::atomic<bool>> stopping_ = std::make_shared<std::atomic<bool>>(false);
};

} // namespace droidvm::pkg
