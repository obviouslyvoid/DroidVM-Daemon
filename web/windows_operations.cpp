// SPDX-License-Identifier: GPL-3.0-or-later
#include "windows_operations.h"
#include "task_adapter.h"
#include "common/wire.h"
#include "pkg/windows_operation_validate.h"
#include <set>

namespace droidvm::web {
namespace {

[[noreturn]] void invalid() { throw ServiceError(ErrorCode::invalid_argument, "Invalid Windows operation"); }

void access(const CallContext& caller) {
    if (!caller.authenticated) throw ServiceError(ErrorCode::unauthenticated, "Authentication required");
    if (!caller.administrator || !caller.manage_tasks || caller.principal.empty())
        throw ServiceError(ErrorCode::permission_denied, "Windows operation permission required");
}

std::string text(const Json::Value& value, size_t limit) {
    if (!value.isString()) invalid();
    auto s = value.asString();
    if (s.empty() || s.size() > limit || s.find('\0') != std::string::npos) invalid();
    return s;
}

std::string id(const Json::Value& value) {
    auto s = text(value, 128);
    if (s.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") != std::string::npos)
        invalid();
    return s;
}

Json::Value validate_operation(const Json::Value& input) {
    if (!input.isObject() || input.size() != 2 || !input["operation"].isObject()) invalid();
    (void)id(input["requestId"]);
    return pkg::validate_windows_operation(input["operation"]);
}

void require_task(const TaskView& task, const CallContext& caller, const std::string& request_id) {
    if (task.kind != "windows_operation" || task.owner != caller.principal || task.request_id != request_id)
        throw ServiceError(ErrorCode::conflict, "Request belongs to another operation");
}

} // namespace

Json::Value project_windows_result(const Json::Value& native) {
    if (!native.isObject() || !native["action"].isString()) return {};
    static const std::set<std::string> valid_actions{
        "inspect-source", "plan-disk", "verify-disk",
        "uup-options", "uup-updates", "uup-variants", "uup-build", "uup-servicing-plan", "build-disk",
        "catalog-search", "catalog-files", "catalog-download", "catalog-install-driver", "catalog-install-package",
        "inspect-disk", "inspect-bcd", "driver-info", "list-disk-files",
        "add-driver", "install-builtin-drivers", "list-builtin-drivers", "remove-driver", "export-driver", "add-root-device", "add-certificate",
        "bcd-set", "bcd-deletevalue", "bcd-default", "bcd-timeout", "bcd-copy", "bcd-add-entry",
        "bcd-delete", "bcd-displayorder", "bcd-export", "bcd-import",
        "list-capabilities", "capability-info", "add-capability", "remove-capability",
        "list-features", "feature-info", "enable-feature", "disable-feature",
        "list-packages", "package-info", "add-package", "remove-package",
        "list-appx", "add-appx", "remove-appx", "optimize-appx", "set-appx-data-file", "set-nonremovable-app",
        "get-system-state", "set-intl", "set-edition", "set-reserved-storage", "component-maintenance",
        "reg-list", "reg-create-key", "reg-delete-key", "reg-delete-value",
        "set-registry", "set-unattend", "apply-unattend", "reset-specialize",
        "get-default-associations", "import-default-associations", "remove-default-associations",
    };
    const auto action = native["action"].asString();
    if (!valid_actions.contains(action)) return {};

    Json::Value result(Json::objectValue);
    result["action"] = action;
    if (native.isMember("message") && (native["message"].isNull() || native["message"].isString()))
        result["message"] = native["message"].isString()
            ? Json::Value(native["message"].asString().substr(0, 512)) : Json::Value();
    if (native.isMember("diskId") && (native["diskId"].isNull() || native["diskId"].isString()))
        result["diskId"] = native["diskId"].isString()
            ? Json::Value(native["diskId"].asString().substr(0, 128)) : Json::Value();
    if (native.isMember("bcdPath") && (native["bcdPath"].isNull() || native["bcdPath"].isString()))
        result["bcdPath"] = native["bcdPath"].isString()
            ? Json::Value(native["bcdPath"].asString().substr(0, 4096)) : Json::Value();
    if (native.isMember("createdGuid") && (native["createdGuid"].isNull() || native["createdGuid"].isString()))
        result["createdGuid"] = native["createdGuid"].isString()
            ? Json::Value(native["createdGuid"].asString().substr(0, 64)) : Json::Value();
    if (native.isMember("outputPath") && (native["outputPath"].isNull() || native["outputPath"].isString()))
        result["outputPath"] = native["outputPath"].isString()
            ? Json::Value(native["outputPath"].asString().substr(0, 4096)) : Json::Value();
    if (native["sourceInfo"].isObject()) result["sourceInfo"] = native["sourceInfo"];
    if (native["uupOptions"].isObject()) result["uupOptions"] = native["uupOptions"];
    if (native["uupCatalog"].isObject()) result["uupCatalog"] = native["uupCatalog"];
    if (native["uupVariants"].isObject()) result["uupVariants"] = native["uupVariants"];
    if (native["catalogSearch"].isObject()) result["catalogSearch"] = native["catalogSearch"];
    if (native["catalogFiles"].isObject()) result["catalogFiles"] = native["catalogFiles"];
    if (native["diskInspection"].isObject()) result["diskInspection"] = native["diskInspection"];
    if (native["bcdObjects"].isArray()) result["bcdObjects"] = native["bcdObjects"];
    if (native["driverDetail"].isObject()) result["driverDetail"] = native["driverDetail"];
    if (native["capabilities"].isArray()) result["capabilities"] = native["capabilities"];
    if (native["diskFiles"].isObject()) result["diskFiles"] = native["diskFiles"];
    if (native["builtinDrivers"].isObject()) result["builtinDrivers"] = native["builtinDrivers"];
    if (native["payload"].isObject()) result["payload"] = native["payload"];
    return result;
}

BackgroundOperations windows_operations(TaskService& tasks, ExecuteWindowsOperation execute) {
    return {
        [&tasks, execute = std::move(execute)](const CallContext& caller, const Json::Value& input) {
            access(caller);
            const auto request = validate_operation(input);
            const auto request_id = input["requestId"].asString();
            const auto resource = request["diskId"].isString()
                ? "disk:" + request["diskId"].asString()
                : "windows:" + request["action"].asString();
            std::string signature;
            try { signature = wire::stringify_bounded(request, TaskSpec::max_signature_bytes); }
            catch (const std::exception&) { invalid(); }
            TaskSpec spec{"windows_operation", resource, 256u << 10, true, true, request_id, std::move(signature)};
            const auto ref = tasks.submit(caller, std::move(spec),
                [caller, request, execute](TaskControl& control) {
                    return execute(caller, request, control);
                });
            const auto view = tasks.get(caller, ref);
            require_task(view, caller, request_id);
            return task_view(view);
        },
        [&tasks](const CallContext& caller, const std::string& request_id) {
            access(caller);
            if (request_id.empty() || request_id.size() > 128 ||
                request_id.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") != std::string::npos)
                invalid();
            const auto found = tasks.find_request(caller, request_id);
            if (!found) return Json::Value();
            require_task(*found, caller, request_id);
            return task_view(*found);
        },
    };
}

} // namespace droidvm::web
