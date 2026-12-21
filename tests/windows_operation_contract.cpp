// SPDX-License-Identifier: GPL-3.0-or-later
#include "pkg/windows_operation.h"
#include "services/configuration.h"
#include "services/tasks.h"
#include "services/vm.h"
#include <cassert>
#include <fcntl.h>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

namespace fs = std::filesystem;
using namespace droidvm;

namespace {

std::string write_mock_wintool(const fs::path& dir) {
    const auto p = dir / "mock_wintool.sh";
    std::ofstream out(p);
#ifdef __ANDROID__
    out << "#!/system/bin/sh\n"
#else
    out << "#!/bin/sh\n"
#endif
        << "cmd=\"$1\"\n"
        << "if [ \"$cmd\" = \"inspect\" ]; then\n"
        << "  printf '{\"source\":\"iso\",\"member\":\"sources/install.wim\",\"compression\":\"LZX\",\"bytes\":4294967296,\"images\":[{\"index\":1,\"name\":\"Windows 11 Pro\",\"edition\":\"Professional\",\"arch\":\"arm64\",\"language\":\"en-US\",\"build\":\"26100\",\"expanded_bytes\":\"12000000000\"}]}\\n'\n"
        << "  exit 0\n"
        << "fi\n"
        << "if [ \"$cmd\" = \"uup\" ] && [ \"$2\" = \"updates\" ]; then\n"
        << "  printf '{\"items\":[{\"id\":\"9600076e-4052-45ba-9d6f-a475e5b22d74\",\"revision\":1,\"architecture\":\"arm64\",\"build\":\"26100.9457\",\"title\":\"2026-09 Security Update\"}],\"total\":1}\\n'\n"
        << "  exit 0\n"
        << "fi\n"
        << "if [ \"$cmd\" = \"plan\" ]; then\n"
        << "  printf '{\"index\":1,\"name\":\"Windows 11 Pro\",\"arch\":\"arm64\",\"format\":\"qcow2\",\"disk_mib\":40960,\"boot_requested\":true,\"partitions\":[{\"kind\":\"esp-fat32\",\"offset\":1048576,\"bytes\":272629760}]}\\n'\n"
        << "  exit 0\n"
        << "fi\n"
        << "if [ \"$cmd\" = \"build\" ] || ([ \"$cmd\" = \"uup\" ] && [ \"$2\" = \"build\" ]); then\n"
        << "  out_path=\"\"\n"
        << "  prev=\"\"\n"
        << "  for a in \"$@\"; do\n"
        << "    if [ \"$prev\" = \"--output\" ]; then out_path=\"$a\"; fi\n"
        << "    prev=\"$a\"\n"
        << "  done\n"
        << "  if [ -n \"$out_path\" ]; then printf 'mock-image' > \"$out_path\"; fi\n"
        << "  printf '{\"phase\":\"apply_windows\",\"done\":500,\"total\":1000}\\n'\n"
        << "  printf '{\"phase\":\"apply_windows\",\"done\":1000,\"total\":1000}\\n'\n"
        << "  printf '{\"phase\":\"complete\",\"result\":{\"ok\":true}}\\n'\n"
        << "  exit 0\n"
        << "fi\n"
        << "printf 'unknown mock command\\n' >&2\n"
        << "exit 2\n";
    out.close();
    chmod(p.c_str(), 0755);
    return p.string();
}

TaskView wait_done(TaskService& tasks, const CallContext& caller, const TaskRef& ref) {
    for (int i = 0; i < 200; ++i) {
        auto view = tasks.get(caller, ref);
        if (task_terminal(view.state)) return view;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    assert(false && "task timed out");
    return {};
}

} // namespace

int main() {
    const auto tmp = fs::temp_directory_path() / ("droidvm_winop_test_" + std::to_string(getpid()));
    fs::remove_all(tmp);
    fs::create_directories(tmp);
    const auto mock = write_mock_wintool(tmp);

    pkg::WindowsOperationContext ctx;
    ctx.tool_path = mock;
    pkg::WindowsOperationService service(ctx);
    assert(service.available());

    TaskService tasks(TaskLimits{.workers = 2, .queued = 16, .records = 32, .background_workers = 1});
    const CallContext admin{"tester", true, true, true};

    // 1. inspect-source
    {
        Json::Value req(Json::objectValue);
        req["action"] = "inspect-source";
        req["sourcePath"] = "/tmp/win11.iso";
        const auto ref = tasks.submit(admin, {"windows_operation", "windows:inspect-source", 64u << 10, true, true},
            [&](TaskControl& ctl) { return service.execute(admin, req, ctl); });
        const auto view = wait_done(tasks, admin, ref);
        assert(view.state == TaskState::succeeded);
        assert(view.result["action"] == "inspect-source");
        assert(view.result["sourceInfo"]["images"].size() == 1);
        assert(view.result["sourceInfo"]["images"][0]["arch"] == "arm64");
        assert(view.result["sourceInfo"]["bytes"] == "4294967296");
    }

    // 2. uup-updates
    {
        Json::Value req(Json::objectValue);
        req["action"] = "uup-updates";
        req["architecture"] = "arm64";
        req["limit"] = 3;
        const auto ref = tasks.submit(admin, {"windows_operation", "windows:uup-updates", 64u << 10, true, true},
            [&](TaskControl& ctl) { return service.execute(admin, req, ctl); });
        const auto view = wait_done(tasks, admin, ref);
        assert(view.state == TaskState::succeeded);
        assert(view.result["uupCatalog"]["total"] == 1);
        assert(view.result["uupCatalog"]["items"][0]["build"] == "26100.9457");
    }

    // 3. build-disk with progress streaming
    {
        Json::Value req(Json::objectValue);
        req["action"] = "build-disk";
        req["sourcePath"] = "/tmp/win11.iso";
        req["index"] = 1;
        req["outputPath"] = (tmp / "win11.qcow2").string();
        req["sizeMib"] = 32768;
        req["format"] = "qcow2";
        const auto ref = tasks.submit(admin, {"windows_operation", "windows:build-disk", 64u << 10, true, true},
            [&](TaskControl& ctl) { return service.execute(admin, req, ctl); });
        const auto view = wait_done(tasks, admin, ref);
        assert(view.state == TaskState::succeeded);
        assert(view.progress.phase == "apply_windows");
        assert(view.progress.completed == 1000);
        assert(view.progress.total.has_value() && *view.progress.total == 1000);
        assert(view.result["outputPath"] == (tmp / "win11.qcow2").string());
    }


    // 3b. Auto-register built disk/ISO outputs in disks.json (deduping symlink aliases, skipping WIM)
    {
        const auto reg_dir = tmp / "registry";
        const auto real_disks = tmp / "real_disks";
        const auto alias_disks = tmp / "alias_disks";
        fs::create_directories(reg_dir);
        fs::create_directories(real_disks);
        fs::create_directory_symlink(real_disks, alias_disks);

        const int dir_fd = open(reg_dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        assert(dir_fd >= 0);
        auto gate = std::make_shared<ConfigurationGate>();
        vm::RuntimeContext runtime;
        runtime.cache_dir = reg_dir.string();
        runtime.data_dir = reg_dir.string();
        runtime.owner = getuid();
        runtime.configuration_gate = gate;
        runtime.shutting_down = [] { return false; };
        VmService vm_service(runtime);
        TaskLimits limits;
        limits.background_workers = 1;
        TaskService reg_tasks(limits, [] { return TaskService::Clock::now(); }, EventLimits{}, gate);
        ConfigurationService configuration(dir_fd, getuid(), gate, vm_service, reg_tasks,
            config::ConfigTransaction::Observer{}, true);

        pkg::WindowsOperationContext reg_ctx;
        reg_ctx.tool_path = mock;
        reg_ctx.configuration = &configuration;
        reg_ctx.cache_dir = (tmp / "uup_cache").string();
        pkg::WindowsOperationService reg_svc(reg_ctx);

        // Build QCOW2 through symlinked folder -> canonical path registered once
        std::string first_id;
        {
            Json::Value req(Json::objectValue);
            req["action"] = "build-disk";
            req["sourcePath"] = "/tmp/win11.iso";
            req["index"] = 1;
            req["outputPath"] = (alias_disks / "win11.qcow2").string();
            req["sizeMib"] = 32768;
            req["format"] = "qcow2";
            const auto ref = reg_tasks.submit(admin, {"windows_operation", "windows:build-disk-reg1", 64u << 10, true, true},
                [&](TaskControl& ctl) { return reg_svc.execute(admin, req, ctl); });
            const auto view = wait_done(reg_tasks, admin, ref);
            assert(view.state == TaskState::succeeded);
            assert(view.result["diskId"].isString() && !view.result["diskId"].asString().empty());
            first_id = view.result["diskId"].asString();
            const auto snap = configuration.disks()->snapshot(admin);
            assert(snap->document["disks"].size() == 1);
            assert(snap->document["disks"][0]["id"].asString() == first_id);
            assert(snap->document["disks"][0]["folder"].asString() == fs::canonical(real_disks).string());
            assert(snap->document["disks"][0]["name"].asString() == "win11.qcow2");
        }

        // Rebuilding to canonical path reuses existing diskId without duplicating
        {
            Json::Value req(Json::objectValue);
            req["action"] = "build-disk";
            req["sourcePath"] = "/tmp/win11.iso";
            req["index"] = 1;
            req["outputPath"] = (real_disks / "win11.qcow2").string();
            req["sizeMib"] = 32768;
            req["format"] = "qcow2";
            const auto ref = reg_tasks.submit(admin, {"windows_operation", "windows:build-disk-reg2", 64u << 10, true, true},
                [&](TaskControl& ctl) { return reg_svc.execute(admin, req, ctl); });
            const auto view = wait_done(reg_tasks, admin, ref);
            assert(view.state == TaskState::succeeded);
            assert(view.result["diskId"].asString() == first_id);
            assert(configuration.disks()->snapshot(admin)->document["disks"].size() == 1);
        }

        // Exporting ISO also registers into disks.json
        {
            Json::Value req(Json::objectValue);
            req["action"] = "build-disk";
            req["sourcePath"] = "/tmp/win11.iso";
            req["index"] = 1;
            req["outputPath"] = (real_disks / "win11.iso").string();
            req["format"] = "iso";
            const auto ref = reg_tasks.submit(admin, {"windows_operation", "windows:build-iso-reg", 64u << 10, true, true},
                [&](TaskControl& ctl) { return reg_svc.execute(admin, req, ctl); });
            const auto view = wait_done(reg_tasks, admin, ref);
            assert(view.state == TaskState::succeeded);
            assert(view.result["diskId"].isString() && !view.result["diskId"].asString().empty());
            assert(configuration.disks()->snapshot(admin)->document["disks"].size() == 2);
        }

        // Exporting WIM does NOT register into disks.json
        {
            Json::Value req(Json::objectValue);
            req["action"] = "build-disk";
            req["sourcePath"] = "/tmp/win11.iso";
            req["index"] = 1;
            req["outputPath"] = (real_disks / "install.wim").string();
            req["format"] = "wim";
            const auto ref = reg_tasks.submit(admin, {"windows_operation", "windows:build-wim-noreg", 64u << 10, true, true},
                [&](TaskControl& ctl) { return reg_svc.execute(admin, req, ctl); });
            const auto view = wait_done(reg_tasks, admin, ref);
            assert(view.state == TaskState::succeeded);
            assert(!view.result.isMember("diskId") || view.result["diskId"].asString().empty());
            assert(configuration.disks()->snapshot(admin)->document["disks"].size() == 2);
        }

        // UUP build to QCOW2 registers into disks.json
        {
            Json::Value req(Json::objectValue);
            req["action"] = "uup-build";
            req["architecture"] = "arm64";
            req["language"] = "en-US";
            req["edition"] = "Professional";
            req["outputKind"] = "qcow2";
            req["outputPath"] = (real_disks / "uup-win11.qcow2").string();
            req["sizeMib"] = 32768;
            const auto ref = reg_tasks.submit(admin, {"windows_operation", "windows:uup-build-reg", 64u << 10, true, true},
                [&](TaskControl& ctl) { return reg_svc.execute(admin, req, ctl); });
            const auto view = wait_done(reg_tasks, admin, ref);
            assert(view.state == TaskState::succeeded);
            assert(view.result["diskId"].isString() && !view.result["diskId"].asString().empty());
            assert(configuration.disks()->snapshot(admin)->document["disks"].size() == 3);
        }

        close(dir_fd);
    }

    // 4. Missing tool returns unavailable cleanly
    {
        pkg::WindowsOperationContext missing_ctx;
        missing_ctx.tool_path = (tmp / "nonexistent_wintool").string();
        pkg::WindowsOperationService missing_svc(missing_ctx);
        assert(!missing_svc.available());
        Json::Value req(Json::objectValue);
        req["action"] = "uup-updates";
        req["architecture"] = "arm64";
        const auto ref = tasks.submit(admin, {"windows_operation", "windows:uup-updates", 64u << 10, true, true},
            [&](TaskControl& ctl) { return missing_svc.execute(admin, req, ctl); });
        const auto view = wait_done(tasks, admin, ref);
        assert(view.state == TaskState::failed);
        assert(view.error == ErrorCode::unavailable);
    }

    // 5. data_dir discovery prefers usr/bin/wintool
    {
        const auto data_dir = tmp / "fake_data";
        fs::create_directories(data_dir / "usr/bin");
        fs::copy_file(mock, data_dir / "usr/bin/wintool");
        chmod((data_dir / "usr/bin/wintool").c_str(), 0755);
        pkg::WindowsOperationContext dir_ctx;
        dir_ctx.data_dir = data_dir.string();
        pkg::WindowsOperationService dir_svc(dir_ctx);
        assert(dir_svc.available());
        assert(dir_svc.resolved_tool() == (data_dir / "usr/bin/wintool").string());
    }

    // 5b. plan-disk + validator checks for new operations
    {
        Json::Value req(Json::objectValue);
        req["action"] = "plan-disk";
        req["sourcePath"] = "/tmp/win11.iso";
        req["index"] = 1;
        req["sizeMib"] = 40960;
        req["format"] = "qcow2";
        req["sectorSize"] = 4096;
        req["dataOnly"] = true;
        const auto norm = pkg::validate_windows_operation(req);
        assert(norm["sectorSize"].asUInt() == 4096);
        assert(norm["dataOnly"].asBool());
        const auto ref = tasks.submit(admin, {"windows_operation", "windows:plan-disk", 64u << 10, true, true},
            [&](TaskControl& ctl) { return service.execute(admin, norm, ctl); });
        const auto view = wait_done(tasks, admin, ref);
        assert(view.state == TaskState::succeeded);
        assert(view.result["payload"]["arch"] == "arm64");

        Json::Value reg(Json::objectValue);
        reg["action"] = "set-registry";
        reg["diskId"] = "disk_1";
        reg["key"] = "HKLM\\SOFTWARE\\Test";
        reg["name"] = "AllowTelemetry";
        reg["valueType"] = "REG_DWORD";
        reg["data"] = "0";
        assert(pkg::validate_windows_operation(reg)["valueType"] == "REG_DWORD");

        Json::Value disp(Json::objectValue);
        disp["action"] = "bcd-displayorder";
        disp["diskId"] = "disk_1";
        disp["objects"].append("{11111111-1111-1111-1111-111111111111}");
        disp["mode"] = "set";
        assert(pkg::validate_windows_operation(disp)["mode"] == "set");
    }

    // 6. Optional live smoke test with real wintool binary (WINTOOL_LIVE_BIN)
    if (const char* live_bin = std::getenv("WINTOOL_LIVE_BIN"); live_bin && *live_bin) {
        pkg::WindowsOperationContext live_ctx;
        live_ctx.tool_path = live_bin;
        pkg::WindowsOperationService live_svc(live_ctx);
        assert(live_svc.available());
        Json::Value req(Json::objectValue);
        req["action"] = "uup-updates";
        req["architecture"] = "arm64";
        req["limit"] = 2;
        const auto ref = tasks.submit(admin, {"windows_operation", "windows:uup-updates", 64u << 10, true, true},
            [&](TaskControl& ctl) { return live_svc.execute(admin, req, ctl); });
        TaskView view;
        for (int i = 0; i < 600; ++i) {
            view = tasks.get(admin, ref);
            if (task_terminal(view.state)) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        assert(view.state == TaskState::succeeded);
        assert(view.result["uupCatalog"]["items"].isArray());
        assert(!view.result["uupCatalog"]["items"].empty());
        std::cout << "LIVE uup-updates OK: top build="
                  << view.result["uupCatalog"]["items"][0]["build"].asString() << "\n";
    }

    fs::remove_all(tmp);
    std::cout << "windows_operation_contract: ALL PASSED\n";
    return 0;
}
