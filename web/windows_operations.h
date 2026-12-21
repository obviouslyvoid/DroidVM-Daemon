// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "http_api.h"
#include "services/tasks.h"

namespace droidvm::web {

using ExecuteWindowsOperation = std::function<TaskCompletion(const CallContext&, const Json::Value&, TaskControl&)>;

BackgroundOperations windows_operations(TaskService& tasks, ExecuteWindowsOperation execute);
Json::Value project_windows_result(const Json::Value& native);

} // namespace droidvm::web
