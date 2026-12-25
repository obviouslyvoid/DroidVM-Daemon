// SPDX-License-Identifier: GPL-3.0-or-later
#include "windows_operation.h"
#include "windows_disk_fs.h"
#include "windows_driver_archive.h"
#include "common/fd.h"
#include "common/identity.h"
#include "common/process.h"
#include "common/wire.h"
#include "services/configuration.h"
#include "store/disk_config.h"
#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <map>
#include <poll.h>
#include <set>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace droidvm::pkg {
namespace {

std::string path_join(const std::string& a, const std::string& b) {
    if (a.empty()) return b;
    if (a.back() == '/') return a + b;
    return a + "/" + b;
}

struct TempDirGuard {
    std::string path;
    ~TempDirGuard() {
        if (!path.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
        }
    }
};

std::string make_temp_dir(const std::string& base_cache_dir, const char* prefix) {
    static std::atomic<uint64_t> seq{0};
    std::string root = !base_cache_dir.empty() ? base_cache_dir : std::string("/data/local/tmp/droidvm-win-cache");
    std::string dir = path_join(root, std::string(prefix) + "-" + std::to_string(getpid()) + "-" + std::to_string(++seq));
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    if (ec) throw std::runtime_error("Failed to create temp directory: " + ec.message());
    return dir;
}

struct ProcessOutcome {
    int exit_code = -1;
    bool cancelled = false;
    std::string stdout_text;
    std::string stderr_text;
    Json::Value last_result;
    std::string worker_error;
    std::string worker_error_code;
    std::string worker_failed_phase;
};

std::string progress_unit_for(const std::string& phase) {
    if (phase == "apply_windows" || phase == "fetch" || phase == "download" ||
        phase == "transfer" || phase == "resume_transfer" ||
        phase == "verify_package" || phase == "plan_download" ||
        phase == "write_wim" || phase == "write_esd" || phase == "write_iso") {
        return "bytes";
    }
    if (phase == "verified_files" || phase == "read_manifest" ||
        phase == "verify_resources" || phase == "index_cabinets" ||
        phase == "verify_ntfs_projection") {
        return "files";
    }
    if (phase == "convert_disk") return "percent";
    return "items";
}

std::string qemu_img_format_for(const std::string& fmt) {
    if (fmt == "vhd") return "vpc";
    if (fmt == "vhdx") return "vhdx";
    if (fmt == "raw") return "raw";
    return "qcow2";
}

std::optional<TaskCompletion> convert_disk_with_qemu_img(
    const std::string& data_dir,
    const std::string& src_fmt,
    const std::string& src_path,
    const std::string& dst_fmt,
    const std::string& dst_path,
    TaskControl& control,
    const std::atomic<bool>& stopping) {
    std::string qemu_img = data_dir.empty()
        ? std::string("qemu-img")
        : path_join(data_dir, "usr/bin/qemu-img");
    if (!data_dir.empty() && access(qemu_img.c_str(), X_OK) != 0) {
        return TaskCompletion::failure(ErrorCode::unavailable,
            "qemu-img binary not available for " + dst_fmt + " conversion");
    }
    const std::string qemu_out_fmt = qemu_img_format_for(dst_fmt);
    std::vector<std::string> args = {
        "convert", "-p", "-f", src_fmt, "-O", qemu_out_fmt, src_path, dst_path
    };
    std::vector<char*> argv;
    argv.reserve(args.size() + 2);
    argv.push_back(qemu_img.data());
    for (auto& a : args) argv.push_back(a.data());
    argv.push_back(nullptr);

    Fd devnull(open("/dev/null", O_RDONLY | O_CLOEXEC));
    droidvm_process_options opts{};
    opts.argv = argv.data();
    opts.stdio[0] = devnull.get();
    opts.stdio[1] = -1;
    opts.stdio[2] = -1;
    opts.new_process_group = 1;

    droidvm_process_result spawned{};
    if (droidvm_process_spawn(&opts, &spawned) != 0) {
        return TaskCompletion::failure(ErrorCode::unavailable,
            "Failed to launch qemu-img (errno=" + std::to_string(spawned.exec_errno) + ")");
    }
    Fd out_fd(spawned.pipes[1]);
    Fd err_fd(spawned.pipes[2]);
    const pid_t pid = spawned.pid;
    if (out_fd.get() >= 0) fcntl(out_fd.get(), F_SETFL, O_NONBLOCK);
    if (err_fd.get() >= 0) fcntl(err_fd.get(), F_SETFL, O_NONBLOCK);

    control.progress({"convert_disk", "percent", 0, 100});
    std::string out_buf, err_buf;
    bool cancelled = false, term_sent = false, reaped = false;
    int exit_code = -1, term_ticks = 0;

    auto parse_pct = [&](const std::string& chunk) {
        out_buf += chunk;
        size_t pos = 0;
        while ((pos = out_buf.find("/100%)")) != std::string::npos) {
            size_t lp = out_buf.rfind('(', pos);
            if (lp != std::string::npos && lp + 1 < pos) {
                try {
                    double pct = std::stod(out_buf.substr(lp + 1, pos - lp - 1));
                    uint64_t val = static_cast<uint64_t>(std::clamp(pct, 0.0, 100.0));
                    control.progress({"convert_disk", "percent", val, 100});
                } catch (...) {}
            }
            out_buf.erase(0, pos + 6);
        }
        if (out_buf.size() > 256) out_buf.erase(0, out_buf.size() - 128);
    };

    while (out_fd.get() >= 0 || err_fd.get() >= 0 || !reaped) {
        if ((control.cancellation_requested() || stopping.load()) && !term_sent) {
            cancelled = true;
            kill(-pid, SIGTERM);
            term_sent = true;
        }
        struct pollfd fds[2]{};
        nfds_t count = 0;
        if (out_fd.get() >= 0) fds[count++] = {out_fd.get(), POLLIN, 0};
        if (err_fd.get() >= 0) fds[count++] = {err_fd.get(), POLLIN, 0};
        if (count > 0) {
            (void)poll(fds, count, 150);
            char buf[2048];
            for (nfds_t i = 0; i < count; ++i) {
                if (!(fds[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
                const bool is_out = fds[i].fd == out_fd.get();
                for (;;) {
                    ssize_t n = read(fds[i].fd, buf, sizeof(buf));
                    if (n > 0) {
                        if (is_out) parse_pct(std::string(buf, static_cast<size_t>(n)));
                        else if (err_buf.size() < 4096) err_buf.append(buf, static_cast<size_t>(n));
                    } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                        if (is_out) out_fd = Fd{};
                        else err_fd = Fd{};
                        break;
                    } else {
                        break;
                    }
                }
            }
        } else if (!reaped) {
            usleep(50000);
        }
        if (!reaped) {
            int code = -1;
            if (droidvm_process_wait(pid, 0, &code) == 1) {
                exit_code = code;
                reaped = true;
            } else if (term_sent && ++term_ticks >= 30) {
                kill(-pid, SIGKILL);
            }
        }
    }
    if (cancelled) {
        unlink(dst_path.c_str());
        return TaskCompletion::cancelled();
    }
    if (exit_code != 0) {
        unlink(dst_path.c_str());
        while (!err_buf.empty() && (err_buf.back() == '\n' || err_buf.back() == '\r')) err_buf.pop_back();
        return TaskCompletion::failure(ErrorCode::internal,
            err_buf.empty() ? ("qemu-img convert to " + dst_fmt + " failed") : err_buf.substr(0, 512));
    }
    control.progress({"convert_disk", "percent", 100, 100});
    return std::nullopt;
}

bool parse_json_object(const std::string& text, Json::Value& out) {
    try {
        out = wire::parse(text);
        if (out.isObject()) return true;
    } catch (...) {
    }
    // Fall back to NDJSON: scan lines from the end for the final non-progress JSON object.
    std::vector<std::string> lines;
    std::size_t pos = 0;
    while (pos < text.size()) {
        std::size_t nl = text.find('\n', pos);
        std::string line = (nl == std::string::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!line.empty() && line.front() == '{') lines.push_back(std::move(line));
        if (nl == std::string::npos) break;
        pos = nl + 1;
    }
    for (auto it = lines.rbegin(); it != lines.rend(); ++it) {
        try {
            Json::Value cand = wire::parse(*it);
            if (!cand.isObject()) continue;
            if (cand["phase"].isString() && !cand.isMember("architecture") && !cand.isMember("steps") && !cand.isMember("result")) {
                continue;
            }
            out = std::move(cand);
            return true;
        } catch (...) {
        }
    }
    return false;
}

struct WintoolProgressState {
    bool has_cache_summary = false;
    uint64_t cached_files = 0;
    uint64_t cached_bytes = 0;
    uint64_t download_files = 0;
    uint64_t download_bytes = 0;
    uint64_t total_files = 0;
    uint64_t total_bytes = 0;
    std::string last_phase;
    std::string last_unit;
    uint64_t last_completed = 0;
};

void process_stdout_line(
    const std::string& line,
    bool stream_progress,
    TaskControl& control,
    ProcessOutcome& outcome,
    WintoolProgressState& state) {
    if (line.empty() || line.front() != '{') return;
    Json::Value obj;
    if (!parse_json_object(line, obj)) return;
    if (!obj["phase"].isString()) return;
    const auto phase = obj["phase"].asString();
    if (phase == "complete") {
        if (obj.isMember("result")) outcome.last_result = obj["result"];
        return;
    }
    if (phase == "error") {
        if (obj["error"].isString()) outcome.worker_error = obj["error"].asString();
        if (obj["error_code"].isString()) outcome.worker_error_code = obj["error_code"].asString();
        if (obj["failed_phase"].isString()) outcome.worker_failed_phase = obj["failed_phase"].asString();
        return;
    }
    if (obj["cached_files"].isUInt64()) {
        state.has_cache_summary = true;
        state.cached_files = obj["cached_files"].asUInt64();
        if (obj["cached_bytes"].isUInt64()) state.cached_bytes = obj["cached_bytes"].asUInt64();
        if (obj["download_files"].isUInt64()) state.download_files = obj["download_files"].asUInt64();
        if (obj["download_bytes"].isUInt64()) state.download_bytes = obj["download_bytes"].asUInt64();
        if (obj["total_files"].isUInt64()) state.total_files = obj["total_files"].asUInt64();
        if (obj["total_bytes"].isUInt64()) state.total_bytes = obj["total_bytes"].asUInt64();
    }
    if (stream_progress) {
        TaskProgress progress;
        progress.phase = phase;
        progress.unit = (phase == "resolve" && obj["file"].isString())
            ? std::string("bytes")
            : progress_unit_for(phase);
        if (obj["done"].isUInt64()) progress.completed = obj["done"].asUInt64();
        if (obj["total"].isUInt64() && obj["total"].asUInt64() > 0) progress.total = obj["total"].asUInt64();
        if (progress.total && progress.completed > *progress.total) {
            progress.completed = *progress.total;
        }
        if (state.last_phase == progress.phase && state.last_unit == progress.unit &&
            progress.completed < state.last_completed) {
            progress.completed = state.last_completed;
            if (progress.total && *progress.total < progress.completed) {
                progress.total = progress.completed;
            }
        }
        Json::Value details(Json::objectValue);
        if (obj["file"].isString() && !obj["file"].asString().empty()) {
            details["file"] = obj["file"].asString().substr(0, 256);
        }
        if (obj["file_done"].isUInt64()) details["file_done"] = std::to_string(obj["file_done"].asUInt64());
        if (obj["file_total"].isUInt64()) details["file_total"] = std::to_string(obj["file_total"].asUInt64());
        if (obj["file_index"].isUInt64()) details["file_index"] = std::to_string(obj["file_index"].asUInt64());
        if (obj["file_count"].isUInt64()) details["file_count"] = std::to_string(obj["file_count"].asUInt64());
        if (obj["speed_bps"].isUInt64()) details["speed_bps"] = std::to_string(obj["speed_bps"].asUInt64());
        if (state.has_cache_summary) {
            details["cached_files"] = std::to_string(state.cached_files);
            details["cached_bytes"] = std::to_string(state.cached_bytes);
            details["download_files"] = std::to_string(state.download_files);
            details["download_bytes"] = std::to_string(state.download_bytes);
            details["total_files"] = std::to_string(state.total_files);
            details["total_bytes"] = std::to_string(state.total_bytes);
        }
        if (!details.empty()) {
            progress.details = std::move(details);
        }
        state.last_phase = progress.phase;
        state.last_unit = progress.unit;
        state.last_completed = progress.completed;
        control.progress(std::move(progress));
    }
}

ProcessOutcome run_wintool(
    const std::string& tool,
    const std::vector<std::string>& args,
    bool stream_progress,
    TaskControl& control,
    const std::atomic<bool>& stopping) {
    std::vector<char*> argv;
    argv.reserve(args.size() + 2);
    std::string tool_copy = tool;
    std::vector<std::string> arg_copies = args;
    argv.push_back(tool_copy.data());
    for (auto& a : arg_copies) argv.push_back(a.data());
    argv.push_back(nullptr);

    Fd devnull(open("/dev/null", O_RDONLY | O_CLOEXEC));
    droidvm_process_options opts{};
    opts.argv = argv.data();
    opts.stdio[0] = devnull.get();
    opts.stdio[1] = -1;
    opts.stdio[2] = -1;
    opts.new_process_group = 1;

    droidvm_process_result spawned{};
    if (droidvm_process_spawn(&opts, &spawned) != 0) {
        throw ServiceError(ErrorCode::unavailable,
            "Failed to launch wintool (errno=" + std::to_string(spawned.exec_errno) + ")");
    }
    Fd out_fd(spawned.pipes[1]);
    Fd err_fd(spawned.pipes[2]);
    const pid_t pid = spawned.pid;

    if (out_fd.get() >= 0) fcntl(out_fd.get(), F_SETFL, O_NONBLOCK);
    if (err_fd.get() >= 0) fcntl(err_fd.get(), F_SETFL, O_NONBLOCK);

    ProcessOutcome outcome;
    WintoolProgressState progress_state;
    std::string line_buf;
    bool term_sent = false;
    int term_ticks = 0;
    constexpr size_t max_stdout = 4u << 20;
    constexpr size_t max_stderr = 64u << 10;

    auto drain_fd = [&](int fd, bool is_out) -> bool {
        char buf[4096];
        for (;;) {
            const ssize_t n = read(fd, buf, sizeof(buf));
            if (n > 0) {
                if (is_out) {
                    if (outcome.stdout_text.size() < max_stdout) {
                        const size_t keep = std::min<size_t>(static_cast<size_t>(n), max_stdout - outcome.stdout_text.size());
                        outcome.stdout_text.append(buf, keep);
                    }
                    line_buf.append(buf, static_cast<size_t>(n));
                    for (;;) {
                        const auto nl = line_buf.find('\n');
                        if (nl == std::string::npos) break;
                        auto line = line_buf.substr(0, nl);
                        if (!line.empty() && line.back() == '\r') line.pop_back();
                        line_buf.erase(0, nl + 1);
                        process_stdout_line(line, stream_progress, control, outcome, progress_state);
                    }
                } else if (outcome.stderr_text.size() < max_stderr) {
                    const size_t keep = std::min<size_t>(static_cast<size_t>(n), max_stderr - outcome.stderr_text.size());
                    outcome.stderr_text.append(buf, keep);
                }
            } else if (n == 0) {
                return false;
            } else if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                return true;
            } else {
                return false;
            }
        }
    };

    bool reaped = false;
    while (out_fd.get() >= 0 || err_fd.get() >= 0 || !reaped) {
        if ((control.cancellation_requested() || stopping.load()) && !term_sent) {
            outcome.cancelled = true;
            kill(-pid, SIGTERM);
            term_sent = true;
        }
        struct pollfd fds[2]{};
        nfds_t count = 0;
        if (out_fd.get() >= 0) fds[count++] = {out_fd.get(), POLLIN, 0};
        if (err_fd.get() >= 0) fds[count++] = {err_fd.get(), POLLIN, 0};

        if (count > 0) {
            (void)poll(fds, count, 150);
            for (nfds_t i = 0; i < count; ++i) {
                if (fds[i].revents & (POLLIN | POLLHUP | POLLERR)) {
                    const bool is_out = fds[i].fd == out_fd.get();
                    if (!drain_fd(fds[i].fd, is_out)) {
                        if (is_out) out_fd = Fd{};
                        else err_fd = Fd{};
                    }
                }
            }
        } else if (!reaped) {
            usleep(50000);
        }

        if (!reaped) {
            int code = -1;
            const int w = droidvm_process_wait(pid, 0, &code);
            if (w == 1) {
                outcome.exit_code = code;
                reaped = true;
            } else if (term_sent && ++term_ticks >= 30) {
                kill(-pid, SIGKILL);
            }
        }
    }

    if (!line_buf.empty()) {
        if (line_buf.back() == '\r') line_buf.pop_back();
        process_stdout_line(line_buf, stream_progress, control, outcome, progress_state);
    }
    return outcome;
}

std::string trim_error(const ProcessOutcome& outcome, const std::string& fallback) {
    if (!outcome.worker_error.empty()) {
        std::string msg = outcome.worker_error;
        if (!outcome.worker_failed_phase.empty()) {
            msg = "[" + outcome.worker_failed_phase + "] " + msg;
        }
        return msg.substr(0, 512);
    }
    auto err = outcome.stderr_text;
    while (!err.empty() && (err.back() == '\n' || err.back() == '\r')) err.pop_back();
    const auto pos = err.rfind('\n');
    if (pos != std::string::npos) err = err.substr(pos + 1);
    if (!err.empty()) return err.substr(0, 512);
    if (outcome.exit_code > 0) {
        return fallback + " (exit=" + std::to_string(outcome.exit_code) + ")";
    }
    return fallback;
}

ErrorCode map_error_code(const ProcessOutcome& outcome) {
    if (outcome.worker_error_code == "disk_full") return ErrorCode::resource_exhausted;
    if (outcome.worker_error_code == "output_exists") return ErrorCode::conflict;
    if (outcome.worker_error_code == "cancelled") return ErrorCode::conflict;
    return ErrorCode::internal;
}

std::string detect_ntfs_refused_code(const ProcessOutcome& outcome) {
    if (outcome.worker_error_code == "ntfs_hibernated" ||
        outcome.worker_error_code == "ntfs_journal_open") {
        return outcome.worker_error_code;
    }
    const std::string& err = outcome.stderr_text;
    if (err.find("ntfs_hibernated:") != std::string::npos ||
        err.find("hiberfil.sys is active") != std::string::npos) {
        return "ntfs_hibernated";
    }
    if (err.find("ntfs_journal_open:") != std::string::npos ||
        err.find("its NTFS journal ($LogFile) is unclean") != std::string::npos) {
        return "ntfs_journal_open";
    }
    return {};
}

TaskCompletion wintool_failure(
    const ProcessOutcome& outcome,
    const std::string& fallback,
    const std::string& action,
    const std::string& disk_id
) {
    const auto msg = trim_error(outcome, fallback);
    const auto ntfs_code = detect_ntfs_refused_code(outcome);
    if (!ntfs_code.empty()) {
        Json::Value result(Json::objectValue);
        result["action"] = action;
        if (!disk_id.empty()) result["diskId"] = disk_id;
        result["message"] = msg;
        Json::Value payload(Json::objectValue);
        payload["errorCode"] = ntfs_code;
        result["payload"] = std::move(payload);
        return TaskCompletion::failure(map_error_code(outcome), msg, std::move(result));
    }
    return TaskCompletion::failure(map_error_code(outcome), msg);
}

std::string optimized_sdcard_path(const std::string& path, bool optimize) {
    if (!optimize) return path;
    constexpr std::string_view emulated = "/storage/emulated/";
    if (path.starts_with(emulated)) return "/data/media/" + path.substr(emulated.size());
    constexpr std::string_view sdcard = "/sdcard/";
    if (path.starts_with(sdcard)) return "/data/media/0/" + path.substr(sdcard.size());
    return path;
}

// wintool never creates the output folder, and the App's default one is missing on a new phone.
// Go through the logical path so that shared storage assigns the owner and label.
// An output that exists is refused before anything starts: it can be the disk of another VM, as the
// App proposes the same name every time.
std::optional<TaskCompletion> prepare_output(const std::string& output_path) {
    std::error_code ec;
    if (std::filesystem::symlink_status(output_path, ec).type() != std::filesystem::file_type::not_found)
        return TaskCompletion::failure(ErrorCode::conflict, "Output already exists: " + output_path);
    ec.clear();
    const auto folder = std::filesystem::path(output_path).parent_path();
    if (folder.empty()) return std::nullopt;
    std::filesystem::create_directories(folder, ec);
    if (!ec) return std::nullopt;
    return TaskCompletion::failure(ErrorCode::unavailable,
        "Failed to create output folder " + folder.string() + ": " + ec.message());
}

// Images written straight to /data/media are root-owned 0600. The media provider serves the same
// file as /storage/emulated and is not root, so nobody could open it there, not even the daemon.
void publish_output(const std::string& io_path, const std::function<void(const char*, const std::string&)>& log) {
    if (!io_path.starts_with("/data/media/")) return;
    const auto folder = std::filesystem::path(io_path).parent_path();
    struct stat owner{}, identity{};
    Fd file(open(io_path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    if (file.get() < 0 || fstat(file.get(), &identity) != 0 || !S_ISREG(identity.st_mode)
            || stat(folder.c_str(), &owner) != 0
            || fchown(file.get(), owner.st_uid, owner.st_gid) != 0 || fchmod(file.get(), 0660) != 0) {
        const std::string reason = std::strerror(errno);
        if (log) log("WARN", "WindowsOperation: cannot share " + io_path + " with the media provider: " + reason);
    }
}

struct DiskBinding {
    std::string path;
    ConfigurationService::DiskReservation reservation;
    std::shared_ptr<const void> lease;
};

DiskBinding bind_registered_disk(
    ConfigurationService* configuration,
    const CallContext& caller,
    const std::string& disk_id,
    bool writable,
    bool optimize_sdcard) {
    if (!configuration || !configuration->disks()) {
        throw ServiceError(ErrorCode::unavailable, "Disk registry unavailable");
    }
    const auto snap = configuration->disks()->snapshot(caller);
    std::string resolved;
    for (const auto& row : snap->document["disks"]) {
        if (row.isObject() && row["id"].isString() && row["id"].asString() == disk_id) {
            resolved = config::disk_path(row);
            break;
        }
    }
    if (resolved.empty()) {
        throw ServiceError(ErrorCode::not_found, "Disk not found");
    }
    DiskBinding binding;
    binding.path = optimized_sdcard_path(resolved, optimize_sdcard);
    if (writable) {
        binding.reservation = configuration->reserve_disks(snap->revision, {disk_id}, {});
    } else {
        binding.reservation = configuration->reserve_disks(snap->revision, {}, {disk_id});
    }
    if (auto files = configuration->disk_files()) {
        binding.lease = files->acquire({{resolved, writable}});
    }
    return binding;
}

std::optional<std::string> register_built_disk(
    ConfigurationService* configuration,
    const CallContext& caller,
    const std::string& output_path,
    const std::function<void(const char*, const std::string&)>& log) {
    if (!configuration || !configuration->disks() || output_path.empty()) {
        return std::nullopt;
    }

    // Resolve symlink aliases (e.g. /sdcard -> /storage/emulated/0) when present.
    std::string canonical = output_path;
    if (char* resolved = realpath(output_path.c_str(), nullptr)) {
        canonical = resolved;
        std::free(resolved);
    }

    std::filesystem::path p = std::filesystem::path(canonical).lexically_normal();
    const std::string folder = p.parent_path().string();
    const std::string name = p.filename().string();
    if (folder.empty() || folder.front() != '/' || name.empty() || name == "." || name == "..") {
        if (log) log("WARN", "WindowsOperation: cannot auto-register invalid disk path: " + canonical);
        return std::nullopt;
    }

    struct stat target_stat{};
    const bool have_target_stat =
        (stat(canonical.c_str(), &target_stat) == 0 && S_ISREG(target_stat.st_mode));
    const CallContext effective_caller =
        (caller.authenticated && caller.administrator && !caller.principal.empty())
            ? caller
            : CallContext{"windows-operation", true, true, true};

    constexpr int max_attempts = 5;
    for (int attempt = 0; attempt < max_attempts; ++attempt) {
        try {
            const auto snapshot = configuration->snapshot(effective_caller);
            if (!snapshot.vms || !snapshot.disks) return std::nullopt;

            const auto& existing = snapshot.disks->document["disks"];
            if (existing.isArray()) {
                for (const auto& row : existing) {
                    if (!row.isObject()) continue;
                    const auto existing_path = config::disk_path(row);
                    bool same = (existing_path == canonical || existing_path == output_path);
                    if (!same && have_target_stat && !existing_path.empty() && existing_path.front() == '/') {
                        struct stat st{};
                        if (stat(existing_path.c_str(), &st) == 0 && S_ISREG(st.st_mode) &&
                            st.st_dev == target_stat.st_dev && st.st_ino == target_stat.st_ino) {
                            same = true;
                        }
                    }
                    if (same && row["id"].isString() && !row["id"].asString().empty()) {
                        return row["id"].asString();
                    }
                }
            }

            Json::Value next_disks = snapshot.disks->document;
            if (!next_disks.isObject()) next_disks = Json::Value(Json::objectValue);
            if (!next_disks["disks"].isArray()) next_disks["disks"] = Json::Value(Json::arrayValue);

            const std::string disk_id = random_id(true);
            Json::Value row(Json::objectValue);
            row["id"] = disk_id;
            row["folder"] = folder;
            row["name"] = name;
            next_disks["disks"].append(std::move(row));

            configuration->replace_vm_disks(
                effective_caller,
                snapshot.vms->revision,
                snapshot.disks->revision,
                snapshot.vms->document,
                std::move(next_disks));
            return disk_id;
        } catch (const ServiceError& e) {
            if (e.code() == ErrorCode::conflict && attempt + 1 < max_attempts) continue;
            if (log) log("WARN", "WindowsOperation: failed to auto-register disk " + canonical + ": " + e.what());
            return std::nullopt;
        } catch (const std::exception& e) {
            if (log) log("WARN", "WindowsOperation: failed to auto-register disk " + canonical + ": " + e.what());
            return std::nullopt;
        }
    }
    if (log) log("WARN", "WindowsOperation: gave up auto-registering disk after conflicts: " + canonical);
    return std::nullopt;
}

std::string as_string(const Json::Value& v) {
    if (v.isString()) return v.asString();
    if (v.isUInt64()) return std::to_string(v.asUInt64());
    if (v.isInt64()) return std::to_string(v.asInt64());
    return {};
}

Json::Value build_source_info(const Json::Value& raw) {
    Json::Value out(Json::objectValue);
    out["source"] = as_string(raw["source"]).substr(0, 64);
    out["member"] = as_string(raw["member"]).substr(0, 256);
    out["compression"] = as_string(raw["compression"]).substr(0, 64);
    const auto bytes = as_string(raw["bytes"]);
    out["bytes"] = bytes.empty() ? "0" : bytes.substr(0, 20);
    Json::Value images(Json::arrayValue);
    if (raw["images"].isArray()) {
        for (const auto& img : raw["images"]) {
            if (!img.isObject() || images.size() >= 64) continue;
            Json::Value item(Json::objectValue);
            item["index"] = img["index"].isUInt() ? img["index"].asUInt() : 1u;
            item["name"] = as_string(img["name"]).substr(0, 256);
            item["edition"] = as_string(img["edition"]).substr(0, 128);
            item["arch"] = as_string(img["arch"]).substr(0, 32);
            item["language"] = as_string(img["language"]).substr(0, 64);
            item["build"] = as_string(img["build"]).substr(0, 64);
            item["expandedBytes"] = as_string(img["expanded_bytes"]).substr(0, 32);
            images.append(std::move(item));
        }
    }
    out["images"] = std::move(images);
    return out;
}

Json::Value build_uup_catalog(const Json::Value& raw) {
    Json::Value out(Json::objectValue);
    out["total"] = raw["total"].isUInt() ? raw["total"].asUInt() : 0u;
    Json::Value items(Json::arrayValue);
    if (raw["items"].isArray()) {
        for (const auto& entry : raw["items"]) {
            if (!entry.isObject() || items.size() >= 50) continue;
            Json::Value row(Json::objectValue);
            row["id"] = as_string(entry["id"]).substr(0, 128);
            row["revision"] = entry["revision"].isUInt() ? entry["revision"].asUInt() : 0u;
            row["architecture"] = as_string(entry["architecture"]).substr(0, 32);
            row["build"] = as_string(entry["build"]).substr(0, 64);
            row["title"] = as_string(entry["title"]).substr(0, 256);
            if (!row["id"].asString().empty()) items.append(std::move(row));
        }
    }
    out["items"] = std::move(items);
    return out;
}

Json::Value build_catalog_search(const Json::Value& raw) {
    Json::Value out(Json::objectValue);
    out["query"] = as_string(raw["query"]).substr(0, 512);
    out["total"] = raw["total"].isUInt() ? raw["total"].asUInt() : 0U;
    out["page"] = raw["page"].isUInt() ? raw["page"].asUInt() : 0U;
    out["pages"] = raw["pages"].isUInt() ? raw["pages"].asUInt() : 0U;
    out["truncated"] = raw.get("truncated", false).asBool();
    Json::Value updates(Json::arrayValue);
    if (raw["updates"].isArray()) {
        for (const auto& u : raw["updates"]) {
            if (!u.isObject() || updates.size() >= 64) continue;
            Json::Value item(Json::objectValue);
            item["updateId"] = as_string(u["update_id"]).substr(0, 64);
            item["title"] = as_string(u["title"]).substr(0, 512);
            if (u["products"].isString()) item["products"] = u["products"].asString().substr(0, 256);
            if (u["classification"].isString()) item["classification"] = u["classification"].asString().substr(0, 128);
            if (u["last_updated"].isString()) item["lastUpdated"] = u["last_updated"].asString().substr(0, 64);
            if (u["version"].isString()) item["version"] = u["version"].asString().substr(0, 64);
            if (u["size"].isUInt64() || u["size"].isUInt()) item["size"] = std::to_string(u["size"].asUInt64());
            if (u["size_text"].isString()) item["sizeText"] = u["size_text"].asString().substr(0, 64);
            if (!item["updateId"].asString().empty()) updates.append(std::move(item));
        }
    }
    out["updates"] = std::move(updates);
    return out;
}

Json::Value build_catalog_files(const Json::Value& raw) {
    Json::Value out(Json::objectValue);
    out["updateId"] = as_string(raw["update_id"]).substr(0, 64);
    out["title"] = as_string(raw["title"]).substr(0, 512);
    Json::Value files(Json::arrayValue);
    if (raw["files"].isArray()) {
        for (const auto& f : raw["files"]) {
            if (!f.isObject() || files.size() >= 128) continue;
            Json::Value item(Json::objectValue);
            item["name"] = as_string(f["name"]).substr(0, 256);
            item["url"] = as_string(f["url"]).substr(0, 2048);
            if (f["sha256"].isString()) item["sha256"] = f["sha256"].asString().substr(0, 64);
            if (f["sha1"].isString()) item["sha1"] = f["sha1"].asString().substr(0, 40);
            if (f["status"].isString()) item["status"] = f["status"].asString().substr(0, 64);
            if (f["size"].isUInt64() || f["size"].isUInt()) item["size"] = std::to_string(f["size"].asUInt64());
            if (f["path"].isString()) item["path"] = f["path"].asString().substr(0, 4096);
            if (f["extracted"].isObject() && f["extracted"]["dir"].isString()) {
                item["extractedDir"] = f["extracted"]["dir"].asString().substr(0, 4096);
            }
            if (!item["name"].asString().empty()) files.append(std::move(item));
        }
    }
    out["files"] = std::move(files);
    return out;
}

Json::Value build_uup_variants(const Json::Value& raw) {
    Json::Value out(Json::objectValue);
    Json::Value items(Json::arrayValue);
    if (raw["items"].isArray()) {
        for (const auto& entry : raw["items"]) {
            if (!entry.isObject() || items.size() >= 128) continue;
            Json::Value row(Json::objectValue);
            const auto& lang = entry["language"];
            row["languageId"] = (lang.isObject() ? as_string(lang["id"]) : as_string(entry["language"])).substr(0, 32);
            const auto lname = lang.isObject() ? as_string(lang["name"]) : row["languageId"].asString();
            row["languageName"] = (lname.empty() ? row["languageId"].asString() : lname).substr(0, 128);
            Json::Value editions(Json::arrayValue);
            if (entry["editions"].isArray()) {
                for (const auto& ed : entry["editions"]) {
                    if (editions.size() >= 64) continue;
                    Json::Value e(Json::objectValue);
                    if (ed.isObject()) {
                        e["id"] = as_string(ed["id"]).substr(0, 64);
                        const auto ename = as_string(ed["name"]);
                        e["name"] = (ename.empty() ? e["id"].asString() : ename).substr(0, 128);
                    } else if (ed.isString()) {
                        e["id"] = ed.asString().substr(0, 64);
                        e["name"] = e["id"];
                    } else {
                        continue;
                    }
                    if (!e["id"].asString().empty()) editions.append(std::move(e));
                }
            }
            if (!row["languageId"].asString().empty()) {
                row["editions"] = std::move(editions);
                items.append(std::move(row));
            }
        }
    }
    out["items"] = std::move(items);
    return out;
}

std::string format_bcd_value(const Json::Value& v) {
    if (v.isString()) return v.asString().substr(0, 512);
    if (v.isBool()) return v.asBool() ? "Yes" : "No";
    if (v.isUInt64()) return std::to_string(v.asUInt64());
    if (v.isInt64()) return std::to_string(v.asInt64());
    if (v.isArray()) {
        std::string joined;
        for (const auto& el : v) {
            if (!joined.empty()) joined += ", ";
            joined += format_bcd_value(el);
            if (joined.size() >= 512) break;
        }
        return joined.substr(0, 512);
    }
    if (v.isObject()) {
        return wire::stringify_bounded(v, 512);
    }
    return {};
}

Json::Value build_bcd_objects(const Json::Value& bcd_raw) {
    Json::Value bcd(Json::arrayValue);
    if (bcd_raw.isObject() && bcd_raw["objects"].isArray()) {
        for (const auto& obj : bcd_raw["objects"]) {
            if (!obj.isObject() || bcd.size() >= 64) continue;
            Json::Value item(Json::objectValue);
            item["id"] = as_string(obj["id"]).substr(0, 64);
            item["alias"] = obj["alias"].isString() ? Json::Value(obj["alias"].asString().substr(0, 64)) : Json::Value();
            item["type"] = as_string(obj["type"]).substr(0, 64);
            const auto& elems = obj["elements"];
            item["description"] = (elems.isObject() && elems["description"].isString())
                ? elems["description"].asString().substr(0, 256) : std::string();
            item["testsigning"] = (elems.isObject() && elems["testsigning"].isBool())
                ? Json::Value(elems["testsigning"].asBool()) : Json::Value();
            Json::Value mapped(Json::objectValue);
            if (elems.isObject()) {
                for (const auto& key : elems.getMemberNames()) {
                    if (mapped.size() >= 64) break;
                    mapped[key.substr(0, 64)] = format_bcd_value(elems[key]);
                }
            }
            item["elements"] = std::move(mapped);
            bcd.append(std::move(item));
        }
    }
    return bcd;
}

Json::Value build_driver_detail(const Json::Value& raw) {
    Json::Value out(Json::objectValue);
    out["publishedName"] = as_string(raw["published_name"]).substr(0, 128);
    out["driverStorePath"] = as_string(raw["driver_store_path"]).substr(0, 512);
    out["className"] = as_string(raw["class_name"]).substr(0, 128);
    out["classGuid"] = as_string(raw["class_guid"]).substr(0, 64);
    out["date"] = as_string(raw["date"]).substr(0, 64);
    out["version"] = as_string(raw["version"]).substr(0, 64);
    out["bootCritical"] = raw["boot_critical"].isBool() ? raw["boot_critical"].asBool() : false;
    out["count"] = raw["count"].isUInt() ? raw["count"].asUInt() : 0u;
    Json::Value archs(Json::arrayValue);
    Json::Value devices(Json::arrayValue);
    if (raw["architectures"].isArray()) {
        for (const auto& a : raw["architectures"]) {
            if (!a.isObject()) continue;
            const auto arch_name = as_string(a["architecture"]).substr(0, 32);
            if (!arch_name.empty() && archs.size() < 8) archs.append(arch_name);
            if (a["drivers"].isArray()) {
                for (const auto& d : a["drivers"]) {
                    if (!d.isObject() || devices.size() >= 128) continue;
                    Json::Value dev(Json::objectValue);
                    const auto d_arch = as_string(d["architecture"]).substr(0, 32);
                    dev["architecture"] = d_arch.empty() ? arch_name : d_arch;
                    dev["description"] = as_string(d["description"]).substr(0, 256);
                    dev["hardwareId"] = as_string(d["hardware_id"]).substr(0, 256);
                    dev["manufacturer"] = as_string(d["manufacturer"]).substr(0, 256);
                    dev["serviceName"] = as_string(d["service_name"]).substr(0, 128);
                    Json::Value comp(Json::arrayValue);
                    if (d["compatible_ids"].isArray()) {
                        for (const auto& cid : d["compatible_ids"]) {
                            if (comp.size() >= 32) break;
                            const auto s = as_string(cid).substr(0, 256);
                            if (!s.empty()) comp.append(s);
                        }
                    }
                    dev["compatibleIds"] = std::move(comp);
                    devices.append(std::move(dev));
                }
            }
        }
    }
    out["architectures"] = std::move(archs);
    out["devices"] = std::move(devices);
    return out;
}

Json::Value build_partition_table_json(const DiskPartitionTable& pt) {
    Json::Value out(Json::objectValue);
    out["scheme"] = pt.scheme;
    if (!pt.disk_guid.empty()) {
        out["diskGuid"] = pt.disk_guid.substr(0, 64);
    }
    out["sectorSize"] = pt.sector_size;
    out["diskSize"] = std::to_string(pt.disk_size);
    Json::Value parts(Json::arrayValue);
    for (const auto& p : pt.partitions) {
        if (parts.size() >= 64) break;
        Json::Value row(Json::objectValue);
        row["index"] = p.index;
        row["name"] = p.name.substr(0, 128);
        row["typeGuid"] = p.type_guid.substr(0, 64);
        row["typeName"] = p.type_name.substr(0, 64);
        row["uniqueGuid"] = p.unique_guid.substr(0, 64);
        row["filesystem"] = p.filesystem.substr(0, 32);
        row["startBytes"] = std::to_string(p.start_bytes);
        row["sizeBytes"] = std::to_string(p.size_bytes);
        row["bootable"] = p.bootable;
        parts.append(std::move(row));
    }
    out["partitions"] = std::move(parts);
    return out;
}

std::string to_lower_ascii(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::vector<uint64_t> parse_build_parts(const std::string& b) {
    std::vector<uint64_t> out;
    size_t pos = 0;
    while (pos <= b.size()) {
        size_t dot = b.find('.', pos);
        const auto seg = b.substr(pos, dot == std::string::npos ? dot : dot - pos);
        uint64_t v = 0;
        for (char c : seg) {
            if (c >= '0' && c <= '9') v = v * 10 + static_cast<uint64_t>(c - '0');
            else break;
        }
        out.push_back(v);
        if (dot == std::string::npos) break;
        pos = dot + 1;
    }
    return out;
}

bool build_newer(const std::string& a, const std::string& b) {
    const auto x = parse_build_parts(a);
    const auto y = parse_build_parts(b);
    const size_t n = std::min(x.size(), y.size());
    for (size_t i = 0; i < n; ++i) {
        if (x[i] != y[i]) return x[i] > y[i];
    }
    return x.size() > y.size();
}

std::string build_major_part(const std::string& b) {
    const auto dot = b.find('.');
    return dot == std::string::npos ? b : b.substr(0, dot);
}

std::string find_version_code_in_title(const std::string& title) {
    const auto low = to_lower_ascii(title);
    const auto pos = low.find("version ");
    if (pos == std::string::npos) return {};
    size_t i = pos + 8;
    while (i < title.size() && title[i] == ' ') ++i;
    if (i + 4 <= title.size() &&
        std::isdigit(static_cast<unsigned char>(title[i])) &&
        std::isdigit(static_cast<unsigned char>(title[i + 1])) &&
        (title[i + 2] == 'H' || title[i + 2] == 'h') &&
        (title[i + 3] == '1' || title[i + 3] == '2')) {
        std::string code = title.substr(i, 4);
        code[2] = 'H';
        return code;
    }
    return {};
}

std::string find_server_year_in_title(const std::string& title) {
    const auto low = to_lower_ascii(title);
    const auto pos = low.find("windows server ");
    if (pos == std::string::npos) return {};
    size_t i = pos + 15;
    while (i < title.size() && title[i] == ' ') ++i;
    if (i + 4 <= title.size() && title[i] == '2' && title[i + 1] == '0' &&
        std::isdigit(static_cast<unsigned char>(title[i + 2])) &&
        std::isdigit(static_cast<unsigned char>(title[i + 3]))) {
        return title.substr(i, 4);
    }
    return {};
}

int arch_rank(const std::string& a) {
    if (a == "arm64") return 0;
    if (a == "amd64") return 1;
    if (a == "x86") return 2;
    if (a == "arm") return 3;
    return 9;
}

int family_rank(const std::string& id) {
    if (id == "windows11") return 0;
    if (id == "windows-server") return 1;
    if (id == "windows10") return 2;
    return 9;
}

int channel_rank(const std::string& id) {
    if (id == "retail") return 0;
    if (id == "release-preview") return 1;
    if (id == "beta") return 2;
    if (id == "dev") return 3;
    if (id == "canary") return 4;
    return 9;
}

Json::Value sort_arches_json(const std::set<std::string>& s) {
    std::vector<std::string> v(s.begin(), s.end());
    std::sort(v.begin(), v.end(), [](const std::string& a, const std::string& b) {
        if (arch_rank(a) != arch_rank(b)) return arch_rank(a) < arch_rank(b);
        return a < b;
    });
    Json::Value arr(Json::arrayValue);
    for (const auto& a : v) arr.append(a);
    return arr;
}

Json::Value normalize_uup_options(const Json::Value& raw) {
    Json::Value out(Json::objectValue);
    out["families"] = raw["families"].isArray() ? raw["families"] : Json::Value(Json::arrayValue);
    out["channels"] = raw["channels"].isArray() ? raw["channels"] : Json::Value(Json::arrayValue);
    out["architectures"] = raw["architectures"].isArray() ? raw["architectures"] : Json::Value(Json::arrayValue);
    return out;
}

Json::Value build_uup_options_from_updates(const std::vector<Json::Value>& items) {
    struct VerAcc {
        std::string id;
        std::string name;
        std::string query;
        uint32_t count = 0;
        std::set<std::string> arches;
        std::string latest_build;
        std::map<std::string, std::string> latest_builds;
        bool all_match = true;
    };
    struct FamAcc {
        std::string id;
        std::string name;
        std::map<std::string, VerAcc> versions;
    };
    struct ChanAcc {
        std::string id;
        std::string name;
        std::string ring;
        uint32_t count = 0;
        std::set<std::string> arches;
        std::string latest_build;
        std::map<std::string, std::string> latest_builds;
    };

    std::map<std::string, FamAcc> families;
    std::map<std::string, ChanAcc> channels;
    std::set<std::string> all_arches;
    std::set<std::string> seen_ids;

    for (const auto& item : items) {
        const auto uid = as_string(item["id"]);
        const auto rev = item["revision"].isUInt() ? std::to_string(item["revision"].asUInt()) : std::string("1");
        const auto arch = as_string(item["architecture"]);
        const auto build = as_string(item["build"]);
        const auto title = as_string(item["title"]);
        const auto dedup_key = uid + ":" + rev + ":" + arch;
        if (!uid.empty() && !seen_ids.insert(dedup_key).second) continue;

        if (!arch.empty()) all_arches.insert(arch);
        const auto low = to_lower_ascii(title);
        const auto major = build_major_part(build);

        std::string fid = "windows";
        std::string fname = "Windows";
        if (low.find("windows server") != std::string::npos) {
            fid = "windows-server";
            fname = "Windows Server";
        } else if (low.find("windows 11") != std::string::npos) {
            fid = "windows11";
            fname = "Windows 11";
        } else if (low.find("windows 10") != std::string::npos) {
            fid = "windows10";
            fname = "Windows 10";
        } else {
            const auto bp = parse_build_parts(build);
            if (!bp.empty() && bp[0] >= 22000) {
                fid = "windows11";
                fname = "Windows 11";
            } else if (!bp.empty() && bp[0] >= 10240) {
                fid = "windows10";
                fname = "Windows 10";
            }
        }

        std::string vid;
        std::string vname;
        std::string vquery;
        if (fid == "windows-server") {
            const auto yr = find_server_year_in_title(title);
            if (!yr.empty()) {
                vid = yr;
                vname = major.empty() ? yr : (yr + " (" + major + ")");
                vquery = "Windows Server " + yr;
            }
        }
        if (vid.empty()) {
            const auto code = find_version_code_in_title(title);
            if (!code.empty()) {
                vid = to_lower_ascii(code);
                vname = major.empty() ? code : (code + " (" + major + ")");
                vquery = code;
            } else if (!major.empty()) {
                vid = "build-" + major;
                vname = "Build " + major;
                vquery = major;
            } else {
                vid = "other";
                vname = "Other";
            }
        }

        auto& fa = families[fid];
        if (fa.id.empty()) {
            fa.id = fid;
            fa.name = fname;
        }
        auto& va = fa.versions[vid];
        if (va.id.empty()) {
            va.id = vid;
            va.name = vname;
            va.query = vquery;
        }
        ++va.count;
        if (!arch.empty()) va.arches.insert(arch);
        if (va.latest_build.empty() || build_newer(build, va.latest_build)) va.latest_build = build;
        if (!arch.empty()) {
            auto& ab = va.latest_builds[arch];
            if (ab.empty() || build_newer(build, ab)) ab = build;
        }
        const auto hay = to_lower_ascii(title + " " + build + " " + uid);
        if (!va.query.empty() && hay.find(to_lower_ascii(va.query)) == std::string::npos) {
            va.all_match = false;
        }

        std::string cid = "retail";
        std::string cname = "Public Release";
        std::string cring = "RETAIL";
        if (low.find("canary") != std::string::npos) {
            cid = "canary";
            cname = "Canary Channel";
            cring = "CANARY";
        } else if (low.find("release preview") != std::string::npos) {
            cid = "release-preview";
            cname = "Release Preview";
            cring = "RP";
        } else if (low.find("beta") != std::string::npos) {
            cid = "beta";
            cname = "Beta Channel";
            cring = "WIS";
        } else if (low.find("insider preview") != std::string::npos) {
            cid = "dev";
            cname = "Dev Channel";
            cring = "WIF";
        }
        auto& ca = channels[cid];
        if (ca.id.empty()) {
            ca.id = cid;
            ca.name = cname;
            ca.ring = cring;
        }
        ++ca.count;
        if (!arch.empty()) ca.arches.insert(arch);
        if (ca.latest_build.empty() || build_newer(build, ca.latest_build)) ca.latest_build = build;
        if (!arch.empty()) {
            auto& ab = ca.latest_builds[arch];
            if (ab.empty() || build_newer(build, ab)) ab = build;
        }
    }

    std::vector<FamAcc*> fam_list;
    for (auto& [k, v] : families) fam_list.push_back(&v);
    std::sort(fam_list.begin(), fam_list.end(), [](const FamAcc* a, const FamAcc* b) {
        if (family_rank(a->id) != family_rank(b->id)) return family_rank(a->id) < family_rank(b->id);
        return a->name < b->name;
    });

    Json::Value fam_json(Json::arrayValue);
    for (const auto* fa : fam_list) {
        std::vector<const VerAcc*> ver_list;
        for (const auto& [vk, vv] : fa->versions) ver_list.push_back(&vv);
        std::sort(ver_list.begin(), ver_list.end(), [](const VerAcc* a, const VerAcc* b) {
            if (a->latest_build != b->latest_build) return build_newer(a->latest_build, b->latest_build);
            return a->id > b->id;
        });
        Json::Value vers_json(Json::arrayValue);
        for (const auto* va : ver_list) {
            Json::Value vj(Json::objectValue);
            vj["id"] = va->id;
            vj["name"] = va->name;
            vj["query"] = (va->all_match && !va->query.empty()) ? va->query : build_major_part(va->latest_build);
            vj["count"] = va->count;
            vj["architectures"] = sort_arches_json(va->arches);
            vj["latestBuild"] = va->latest_build;
            Json::Value lb(Json::objectValue);
            for (const auto& [ak, ab] : va->latest_builds) lb[ak] = ab;
            vj["latestBuilds"] = std::move(lb);
            vers_json.append(std::move(vj));
        }
        Json::Value fj(Json::objectValue);
        fj["id"] = fa->id;
        fj["name"] = fa->name;
        fj["versions"] = std::move(vers_json);
        fam_json.append(std::move(fj));
    }

    std::vector<const ChanAcc*> chan_list;
    for (const auto& [k, v] : channels) chan_list.push_back(&v);
    std::sort(chan_list.begin(), chan_list.end(), [](const ChanAcc* a, const ChanAcc* b) {
        if (channel_rank(a->id) != channel_rank(b->id)) return channel_rank(a->id) < channel_rank(b->id);
        return a->name < b->name;
    });
    Json::Value chan_json(Json::arrayValue);
    for (const auto* ca : chan_list) {
        Json::Value cj(Json::objectValue);
        cj["id"] = ca->id;
        cj["name"] = ca->name;
        cj["ring"] = ca->ring;
        cj["query"] = ca->latest_build;
        cj["count"] = ca->count;
        cj["architectures"] = sort_arches_json(ca->arches);
        cj["latestBuild"] = ca->latest_build;
        Json::Value lb(Json::objectValue);
        for (const auto& [ak, ab] : ca->latest_builds) lb[ak] = ab;
        cj["latestBuilds"] = std::move(lb);
        chan_json.append(std::move(cj));
    }

    Json::Value out(Json::objectValue);
    out["families"] = std::move(fam_json);
    out["channels"] = std::move(chan_json);
    out["architectures"] = sort_arches_json(all_arches);
    return out;
}

Json::Value build_disk_inspection(
    const Json::Value& info_raw,
    const Json::Value& drivers_raw,
    const Json::Value& bcd_raw,
    const std::optional<DiskPartitionTable>& partition_table) {
    Json::Value out(Json::objectValue);
    out["version"] = as_string(info_raw["version"]).substr(0, 64);
    out["editionId"] = as_string(info_raw["EditionID"]).substr(0, 64);
    out["displayVersion"] = as_string(info_raw["DisplayVersion"]).substr(0, 64);
    out["productName"] = as_string(info_raw["ProductName"]).substr(0, 128);
    out["architecture"] = as_string(info_raw["architecture"]).substr(0, 32);

    Json::Value drivers(Json::arrayValue);
    if (drivers_raw.isObject() && drivers_raw["drivers"].isArray()) {
        for (const auto& drv : drivers_raw["drivers"]) {
            if (!drv.isObject() || drivers.size() >= 512) continue;
            Json::Value item(Json::objectValue);
            item["publishedName"] = as_string(drv["published_name"]).substr(0, 128);
            item["originalFileName"] = as_string(drv["original_file_name"]).substr(0, 256);
            item["driverStoreName"] = as_string(drv["driver_store_name"]).substr(0, 256);
            item["provider"] = as_string(drv["provider"]).substr(0, 256);
            item["version"] = as_string(drv["version"]).substr(0, 64);
            item["classGuid"] = as_string(drv["class_guid"]).substr(0, 64);
            item["dateUnix"] = as_string(drv["date_unix"]).substr(0, 32);
            item["inbox"] = drv["inbox"].isBool() ? drv["inbox"].asBool() : false;
            drivers.append(std::move(item));
        }
    }
    out["drivers"] = std::move(drivers);
    out["bcdObjects"] = build_bcd_objects(bcd_raw);
    if (partition_table.has_value()) {
        out["partitionTable"] = build_partition_table_json(*partition_table);
    }
    return out;
}

struct BuiltinDriverEntry {
    std::string id;
    std::string path;
    std::string inf;
    std::string name;
    std::string root_device;
    std::string cert_path;
    bool essential = true;
};

struct BuiltinDriverPack {
    bool available = false;
    std::string root_dir;
    std::string drivers_dir;
    std::vector<std::string> cert_paths;
    std::string arch = "arm64";
    std::string source;
    std::string commit;
    bool test_signing = true;
    bool real_time_is_universal = true;
    std::vector<BuiltinDriverEntry> drivers;
};

std::string resolve_builtin_drivers_dir(const std::string& data_dir) {
    if (const char* env = std::getenv("WINTOOL_BUILTIN_DRIVERS_DIR"); env && *env) {
        return std::string(env);
    }
    if (!data_dir.empty()) {
        return path_join(data_dir, "usr/share/droidvm/windows-drivers");
    }
    return {};
}

bool is_safe_driver_id(const std::string& id) {
    if (id.empty() || id.size() > 64 || id == "." || id == ".." || id.find("..") != std::string::npos) {
        return false;
    }
    return id.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") == std::string::npos;
}

bool is_safe_relative_subpath(const std::string& rel) {
    if (rel.empty() || rel.front() == '/' || rel.find('\\') != std::string::npos || rel.find("..") != std::string::npos) {
        return false;
    }
    return true;
}

BuiltinDriverPack load_builtin_driver_pack(const std::string& data_dir) {
    BuiltinDriverPack pack;
    pack.root_dir = resolve_builtin_drivers_dir(data_dir);
    if (pack.root_dir.empty()) return pack;
    std::error_code ec;
    if (!std::filesystem::is_directory(pack.root_dir, ec)) return pack;

    const auto manifest_path = path_join(pack.root_dir, "manifest.json");
    Json::Value manifest;
    bool has_manifest = false;
    if (std::filesystem::is_regular_file(manifest_path, ec)) {
        std::ifstream in(manifest_path, std::ios::binary);
        std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        has_manifest = parse_json_object(content, manifest);
    }

    if (has_manifest) {
        if (manifest["arch"].isString() && !manifest["arch"].asString().empty()) {
            pack.arch = manifest["arch"].asString();
        }
        if (manifest["source"].isString()) pack.source = manifest["source"].asString();
        if (manifest["commit"].isString()) pack.commit = manifest["commit"].asString();
        if (manifest["testSigning"].isBool()) pack.test_signing = manifest["testSigning"].asBool();
        if (manifest["realTimeIsUniversal"].isBool()) pack.real_time_is_universal = manifest["realTimeIsUniversal"].asBool();

        auto append_cert_rel = [&](const std::string& rel) -> std::string {
            if (!is_safe_relative_subpath(rel)) return {};
            const auto candidate = path_join(pack.root_dir, rel);
            if (!std::filesystem::is_regular_file(candidate, ec)) return {};
            if (std::find(pack.cert_paths.begin(), pack.cert_paths.end(), candidate) == pack.cert_paths.end()) {
                pack.cert_paths.push_back(candidate);
            }
            return candidate;
        };
        if (manifest["cert"].isString()) {
            append_cert_rel(manifest["cert"].asString());
        }
        if (manifest["certs"].isArray()) {
            for (const auto& c : manifest["certs"]) {
                if (c.isString()) append_cert_rel(c.asString());
            }
        }
        if (manifest["driversDir"].isString() && is_safe_relative_subpath(manifest["driversDir"].asString())) {
            const auto candidate = path_join(pack.root_dir, manifest["driversDir"].asString());
            if (std::filesystem::is_directory(candidate, ec)) {
                pack.drivers_dir = candidate;
            }
        }
        if (manifest["drivers"].isArray()) {
            for (const auto& item : manifest["drivers"]) {
                if (!item.isObject() || !item["id"].isString()) continue;
                const auto id = item["id"].asString();
                if (!is_safe_driver_id(id)) continue;
                const auto rel_path = item["path"].isString() && !item["path"].asString().empty()
                    ? item["path"].asString()
                    : ("drivers/" + id);
                if (!is_safe_relative_subpath(rel_path)) continue;
                const auto full_path = path_join(pack.root_dir, rel_path);
                if (!std::filesystem::is_directory(full_path, ec)) continue;
                BuiltinDriverEntry entry;
                entry.id = id;
                entry.path = full_path;
                entry.inf = item["inf"].isString() ? item["inf"].asString() : "";
                entry.name = item["name"].isString() && !item["name"].asString().empty()
                    ? item["name"].asString()
                    : id;
                entry.root_device = item["rootDevice"].isString() ? item["rootDevice"].asString() : "";
                if (item["cert"].isString()) {
                    entry.cert_path = append_cert_rel(item["cert"].asString());
                }
                entry.essential = !item["essential"].isBool() || item["essential"].asBool();
                pack.drivers.push_back(std::move(entry));
            }
        }
    }

    if (pack.cert_paths.empty()) {
        const auto default_cert = path_join(pack.root_dir, "DroidVM_Test.cer");
        if (std::filesystem::is_regular_file(default_cert, ec)) {
            pack.cert_paths.push_back(default_cert);
        }
    }
    if (pack.drivers_dir.empty()) {
        const auto sub = path_join(pack.root_dir, "drivers");
        if (std::filesystem::is_directory(sub, ec)) {
            pack.drivers_dir = sub;
        } else {
            pack.drivers_dir = pack.root_dir;
        }
    }
    if (pack.drivers.empty() && std::filesystem::is_directory(pack.drivers_dir, ec)) {
        std::vector<std::filesystem::path> dirs;
        for (const auto& dirent : std::filesystem::directory_iterator(pack.drivers_dir, ec)) {
            if (dirent.is_directory(ec)) dirs.push_back(dirent.path());
        }
        std::sort(dirs.begin(), dirs.end());
        for (const auto& d : dirs) {
            const auto id = d.filename().string();
            if (!is_safe_driver_id(id)) continue;
            std::string inf_name;
            for (const auto& f : std::filesystem::directory_iterator(d, ec)) {
                if (!f.is_regular_file(ec)) continue;
                auto ext = f.path().extension().string();
                std::transform(ext.begin(), ext.end(), ext.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                if (ext == ".inf") {
                    inf_name = f.path().filename().string();
                    break;
                }
            }
            if (inf_name.empty()) continue;
            BuiltinDriverEntry entry;
            entry.id = id;
            entry.path = d.string();
            entry.inf = inf_name;
            entry.name = id;
            pack.drivers.push_back(std::move(entry));
        }
    }

    pack.available = !pack.drivers.empty();
    return pack;
}

Json::Value build_builtin_drivers_json(const BuiltinDriverPack& pack) {
    Json::Value out(Json::objectValue);
    out["available"] = pack.available;
    out["dir"] = pack.root_dir;
    out["arch"] = pack.arch;
    out["source"] = pack.source;
    out["commit"] = pack.commit;
    out["hasCert"] = !pack.cert_paths.empty();
    out["certCount"] = static_cast<Json::UInt64>(pack.cert_paths.size());
    out["testSigning"] = pack.test_signing;
    out["realTimeIsUniversal"] = pack.real_time_is_universal;
    out["count"] = static_cast<Json::UInt64>(pack.drivers.size());
    Json::Value list(Json::arrayValue);
    for (const auto& d : pack.drivers) {
        Json::Value item(Json::objectValue);
        item["id"] = d.id;
        item["inf"] = d.inf;
        item["name"] = d.name;
        item["rootDevice"] = d.root_device;
        item["essential"] = d.essential;
        list.append(std::move(item));
    }
    out["drivers"] = std::move(list);
    return out;
}

bool contains_ci(const std::string& haystack, const std::string& needle) {
    auto it = std::search(
        haystack.begin(), haystack.end(),
        needle.begin(), needle.end(),
        [](unsigned char a, unsigned char b) { return std::tolower(a) == std::tolower(b); });
    return it != haystack.end();
}

} // namespace

WindowsOperationService::WindowsOperationService(WindowsOperationContext context)
    : context_(std::move(context)) {}

WindowsOperationService::~WindowsOperationService() { shutdown(); }

void WindowsOperationService::shutdown() { stopping_->store(true); }

std::string WindowsOperationService::resolved_tool() const {
    if (!context_.tool_path.empty()) return context_.tool_path;
    if (const char* env = std::getenv("WINTOOL_BIN"); env && *env) return env;
    if (!context_.data_dir.empty()) {
        const auto prebuilt = path_join(context_.data_dir, "usr/bin/wintool");
        if (access(prebuilt.c_str(), X_OK) == 0) return prebuilt;
        const auto bundled = path_join(context_.data_dir, "bin/wintool");
        if (access(bundled.c_str(), X_OK) == 0) return bundled;
        return prebuilt;
    }
    return {};
}

bool WindowsOperationService::available() const {
    const auto path = resolved_tool();
    return !path.empty() && access(path.c_str(), X_OK) == 0;
}

TaskCompletion WindowsOperationService::execute(
    const CallContext& caller,
    const Json::Value& request,
    TaskControl& control) {
    const auto action = request["action"].asString();
    if (action == "list-builtin-drivers") {
        control.progress({"list_builtin_drivers", "items", 0, std::nullopt});
        const auto pack = load_builtin_driver_pack(context_.data_dir);
        Json::Value result(Json::objectValue);
        result["action"] = action;
        result["builtinDrivers"] = build_builtin_drivers_json(pack);
        return TaskCompletion::success(std::move(result));
    }
    if (action != "list-disk-files" && !available()) {
        return TaskCompletion::failure(ErrorCode::unavailable, "wintool binary is not installed");
    }
    const auto tool = resolved_tool();
    const bool optimize_sdcard = context_.optimize_sdcard && context_.optimize_sdcard();
    const auto opt_path = [&](const std::string& p) { return optimized_sdcard_path(p, optimize_sdcard); };

    if (action == "inspect-source") {
        control.progress({"inspect_source", "items", 0, std::nullopt});
        const auto outcome = run_wintool(tool, {"inspect", opt_path(request["sourcePath"].asString())}, false, control, *stopping_);
        if (outcome.cancelled) return TaskCompletion::cancelled();
        if (outcome.exit_code != 0) {
            return TaskCompletion::failure(map_error_code(outcome), trim_error(outcome, "Failed to inspect Windows source"));
        }
        Json::Value raw;
        if (!parse_json_object(outcome.stdout_text, raw)) {
            return TaskCompletion::failure(ErrorCode::internal, "Invalid JSON from wintool inspect");
        }
        Json::Value result(Json::objectValue);
        result["action"] = action;
        result["sourceInfo"] = build_source_info(raw);
        return TaskCompletion::success(std::move(result));
    }

    if (action == "uup-options") {
        control.progress({"query_uup_options", "items", 0, std::nullopt});
        const auto direct = run_wintool(tool, {"uup", "options"}, false, control, *stopping_);
        if (direct.cancelled) return TaskCompletion::cancelled();
        if (direct.exit_code == 0) {
            Json::Value raw;
            if (parse_json_object(direct.stdout_text, raw) && raw["families"].isArray() && raw["channels"].isArray()) {
                Json::Value result(Json::objectValue);
                result["action"] = action;
                result["uupOptions"] = normalize_uup_options(raw);
                return TaskCompletion::success(std::move(result));
            }
        }
        std::vector<Json::Value> collected;
        std::string last_error;
        bool any_ok = false;
        for (const char* arch : {"arm64", "amd64"}) {
            const auto out = run_wintool(tool, {"uup", "updates", "--architecture", arch, "--limit", "50"}, false, control, *stopping_);
            if (out.cancelled) return TaskCompletion::cancelled();
            if (out.exit_code != 0) {
                last_error = trim_error(out, "Failed to query UUP updates");
                continue;
            }
            Json::Value raw;
            if (parse_json_object(out.stdout_text, raw)) {
                any_ok = true;
                const auto cat = build_uup_catalog(raw);
                if (cat["items"].isArray()) {
                    for (const auto& item : cat["items"]) collected.push_back(item);
                }
            }
        }
        if (!any_ok) {
            return TaskCompletion::failure(ErrorCode::unavailable, last_error.empty() ? "Failed to query UUP options" : last_error);
        }
        Json::Value result(Json::objectValue);
        result["action"] = action;
        result["uupOptions"] = build_uup_options_from_updates(collected);
        return TaskCompletion::success(std::move(result));
    }

    if (action == "uup-updates") {
        control.progress({"query_uup", "items", 0, std::nullopt});
        std::vector<std::string> args{"uup", "updates", "--architecture", request["architecture"].asString()};
        if (request["query"].isString() && !request["query"].asString().empty()) {
            args.push_back("--q");
            args.push_back(request["query"].asString());
        }
        if (request["limit"].isUInt()) {
            args.push_back("--limit");
            args.push_back(std::to_string(request["limit"].asUInt()));
        }
        const auto outcome = run_wintool(tool, args, false, control, *stopping_);
        if (outcome.cancelled) return TaskCompletion::cancelled();
        if (outcome.exit_code != 0) {
            return TaskCompletion::failure(map_error_code(outcome), trim_error(outcome, "Failed to query UUP updates"));
        }
        Json::Value raw;
        if (!parse_json_object(outcome.stdout_text, raw)) {
            return TaskCompletion::failure(ErrorCode::internal, "Invalid JSON from wintool uup updates");
        }
        Json::Value result(Json::objectValue);
        result["action"] = action;
        result["uupCatalog"] = build_uup_catalog(raw);
        return TaskCompletion::success(std::move(result));
    }

    if (action == "uup-variants") {
        control.progress({"query_uup_variants", "items", 0, std::nullopt});
        const std::vector<std::string> args{
            "uup", "variants",
            request["updateId"].asString(),
            std::to_string(request["revision"].asUInt()),
        };
        const auto outcome = run_wintool(tool, args, false, control, *stopping_);
        if (outcome.cancelled) return TaskCompletion::cancelled();
        if (outcome.exit_code != 0) {
            return TaskCompletion::failure(map_error_code(outcome), trim_error(outcome, "Failed to query UUP variants"));
        }
        Json::Value raw;
        if (!parse_json_object(outcome.stdout_text, raw)) {
            return TaskCompletion::failure(ErrorCode::internal, "Invalid JSON from wintool uup variants");
        }
        Json::Value result(Json::objectValue);
        result["action"] = action;
        result["uupVariants"] = build_uup_variants(raw);
        return TaskCompletion::success(std::move(result));
    }

    const auto resolve_cache_root = [&]() -> std::string {
        if (!context_.cache_dir.empty()) return context_.cache_dir;
        if (!context_.data_dir.empty()) return path_join(context_.data_dir, "cache");
        return "/data/local/tmp/droidvm-win-cache";
    };

    struct BuiltinInstallSummary {
        size_t installed_drivers = 0;
        bool cert_installed = false;
        bool test_signing_enabled = false;
        size_t root_devices_registered = 0;
    };

    const auto apply_builtin_drivers = [&](
        const std::string& disk_path,
        const Json::Value& requested_ids,
        bool install_cert,
        bool enable_test_signing,
        bool register_root_devices,
        bool set_rtc_universal,
        bool skip_bcd,
        BuiltinInstallSummary* summary
    ) -> std::optional<TaskCompletion> {
        const auto pack = load_builtin_driver_pack(context_.data_dir);
        if (!pack.available) {
            return TaskCompletion::failure(ErrorCode::unavailable, "Built-in Windows driver pack is not available");
        }
        std::vector<BuiltinDriverEntry> selected;
        bool select_all = true;
        if (requested_ids.isArray() && !requested_ids.empty()) {
            select_all = false;
            std::set<std::string> seen;
            for (const auto& item : requested_ids) {
                const auto want = item.asString();
                if (!seen.insert(want).second) continue;
                auto it = std::find_if(pack.drivers.begin(), pack.drivers.end(),
                    [&](const BuiltinDriverEntry& d) { return d.id == want; });
                if (it == pack.drivers.end()) {
                    return TaskCompletion::failure(ErrorCode::invalid_argument, "Unknown built-in driver id: " + want);
                }
                selected.push_back(*it);
            }
            if (selected.size() == pack.drivers.size()) {
                select_all = true;
            }
        } else {
            selected = pack.drivers;
        }
        if (selected.empty()) {
            return TaskCompletion::failure(ErrorCode::invalid_argument, "No built-in drivers selected");
        }

        if (install_cert && !pack.cert_paths.empty()) {
            std::vector<std::string> certs_to_install;
            if (select_all) {
                certs_to_install = pack.cert_paths;
            } else {
                for (const auto& d : selected) {
                    const std::string& c = !d.cert_path.empty() ? d.cert_path : pack.cert_paths.front();
                    if (!c.empty() && std::find(certs_to_install.begin(), certs_to_install.end(), c) == certs_to_install.end()) {
                        certs_to_install.push_back(c);
                    }
                }
            }
            for (size_t i = 0; i < certs_to_install.size(); ++i) {
                control.progress({"add_certificate", "items", static_cast<uint64_t>(i), static_cast<uint64_t>(certs_to_install.size())});
                const auto out = run_wintool(
                    tool, {"image", "add-certificate", disk_path, certs_to_install[i], "ROOT", "TrustedPublisher"},
                    false, control, *stopping_);
                if (out.cancelled) return TaskCompletion::cancelled();
                if (out.exit_code != 0) {
                    return TaskCompletion::failure(map_error_code(out), trim_error(out, "Failed to import built-in driver certificate"));
                }
            }
            if (!certs_to_install.empty()) {
                control.progress({"add_certificate", "items", static_cast<uint64_t>(certs_to_install.size()), static_cast<uint64_t>(certs_to_install.size())});
                if (summary) summary->cert_installed = true;
            }
        }

        if (select_all && !pack.drivers_dir.empty()) {
            control.progress({"add_builtin_drivers", "items", 0, static_cast<uint64_t>(selected.size())});
            const auto out = run_wintool(
                tool, {"image", "add-driver", disk_path, pack.drivers_dir, "--recurse"},
                false, control, *stopping_);
            if (out.cancelled) return TaskCompletion::cancelled();
            if (out.exit_code != 0) {
                return TaskCompletion::failure(map_error_code(out), trim_error(out, "Failed to inject built-in Windows drivers"));
            }
            control.progress({"add_builtin_drivers", "items", static_cast<uint64_t>(selected.size()), static_cast<uint64_t>(selected.size())});
        } else {
            for (size_t i = 0; i < selected.size(); ++i) {
                control.progress({"add_builtin_drivers", "items", static_cast<uint64_t>(i), static_cast<uint64_t>(selected.size())});
                const auto out = run_wintool(
                    tool, {"image", "add-driver", disk_path, selected[i].path, "--recurse"},
                    false, control, *stopping_);
                if (out.cancelled) return TaskCompletion::cancelled();
                if (out.exit_code != 0) {
                    return TaskCompletion::failure(map_error_code(out), trim_error(out, "Failed to inject built-in driver " + selected[i].id));
                }
            }
            control.progress({"add_builtin_drivers", "items", static_cast<uint64_t>(selected.size()), static_cast<uint64_t>(selected.size())});
        }
        if (summary) summary->installed_drivers = selected.size();

        if (register_root_devices) {
            std::vector<std::string> hwids;
            std::set<std::string> seen_hwid;
            for (const auto& d : selected) {
                if (!d.root_device.empty() && seen_hwid.insert(d.root_device).second) {
                    hwids.push_back(d.root_device);
                }
            }
            for (size_t i = 0; i < hwids.size(); ++i) {
                control.progress({"add_root_device", "items", static_cast<uint64_t>(i), static_cast<uint64_t>(hwids.size())});
                const auto out = run_wintool(
                    tool, {"image", "add-root-device", disk_path, hwids[i]},
                    false, control, *stopping_);
                if (out.cancelled) return TaskCompletion::cancelled();
                if (out.exit_code != 0) {
                    const std::string combined = out.stderr_text + "\n" + out.stdout_text;
                    if (!contains_ci(combined, "already has root\\")) {
                        return TaskCompletion::failure(map_error_code(out), trim_error(out, "Failed to register root device " + hwids[i]));
                    }
                } else if (summary) {
                    summary->root_devices_registered++;
                }
            }
        }

        if (set_rtc_universal && pack.real_time_is_universal) {
            const auto out = run_wintool(
                tool,
                {"image", "set-registry", disk_path,
                 "HKLM\\SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation",
                 "RealTimeIsUniversal", "REG_DWORD", "1"},
                false, control, *stopping_);
            if (out.cancelled) return TaskCompletion::cancelled();
            if (out.exit_code != 0) {
                return TaskCompletion::failure(map_error_code(out), trim_error(out, "Failed to configure RealTimeIsUniversal"));
            }
        }

        // The VM firmware advertises S0 low power idle, which makes Windows a Modern Standby
        // system. NDIS then powers an idle NetKVM adapter down even with the screen on, and
        // nothing can wake it: the driver has no wake patterns and the VM has no PCIe PME on
        // ARM. Turn off only that state; hibernation and fast startup stay available.
        const bool has_netkvm = std::any_of(selected.begin(), selected.end(), [](const BuiltinDriverEntry& d) {
            return contains_ci(d.id, "netkvm") || contains_ci(d.inf, "netkvm");
        });
        if (has_netkvm) {
            const auto out = run_wintool(
                tool,
                {"image", "set-registry", disk_path,
                 "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Power",
                 "PlatformAoAcOverride", "REG_DWORD", "0"},
                false, control, *stopping_);
            if (out.cancelled) return TaskCompletion::cancelled();
            if (out.exit_code != 0) {
                return TaskCompletion::failure(map_error_code(out), trim_error(out, "Failed to configure PlatformAoAcOverride"));
            }
        }

        if (enable_test_signing && pack.test_signing && !skip_bcd) {
            const auto out = run_wintool(
                tool, {"bcd", "set", disk_path, "{default}", "testsigning", "on"},
                false, control, *stopping_);
            if (out.cancelled) return TaskCompletion::cancelled();
            if (out.exit_code != 0) {
                return TaskCompletion::failure(map_error_code(out), trim_error(out, "Failed to enable BCD testsigning"));
            }
            if (summary) summary->test_signing_enabled = true;
        }
        return std::nullopt;
    };

    const auto apply_post_build_personalization = [&](const std::string& disk_path) -> std::optional<TaskCompletion> {
        TempDirGuard tmp;
        std::string unattend_file;
        if (request["unattendPath"].isString() && !request["unattendPath"].asString().empty()) {
            unattend_file = opt_path(request["unattendPath"].asString());
        } else if (request["unattendXml"].isString() && !request["unattendXml"].asString().empty()) {
            try {
                tmp.path = make_temp_dir(resolve_cache_root(), "unattend");
                unattend_file = path_join(tmp.path, "unattend.xml");
                std::ofstream out(unattend_file, std::ios::binary | std::ios::trunc);
                const auto xml = request["unattendXml"].asString();
                out.write(xml.data(), static_cast<std::streamsize>(xml.size()));
                if (!out) {
                    return TaskCompletion::failure(ErrorCode::unavailable, "Failed to write temporary unattend.xml");
                }
            } catch (const std::exception& e) {
                return TaskCompletion::failure(ErrorCode::unavailable, e.what());
            }
        }
        if (!unattend_file.empty()) {
            control.progress({"set_unattend", "items", 0, std::nullopt});
            const auto out = run_wintool(tool, {"image", "set-unattend", disk_path, unattend_file}, false, control, *stopping_);
            if (out.cancelled) return TaskCompletion::cancelled();
            if (out.exit_code != 0) {
                return TaskCompletion::failure(map_error_code(out), trim_error(out, "Failed to apply unattend.xml"));
            }
        }
        bool builtin_enabled_testsigning = false;
        if (request.get("installBuiltinDrivers", false).asBool()) {
            BuiltinInstallSummary builtin_summary;
            if (auto err = apply_builtin_drivers(
                    disk_path,
                    request["builtinDriverIds"],
                    true,
                    true,
                    true,
                    true,
                    request.get("dataOnly", false).asBool(),
                    &builtin_summary);
                err.has_value()) {
                return err;
            }
            builtin_enabled_testsigning = builtin_summary.test_signing_enabled;
        }
        std::vector<std::string> all_drivers;
        if (request["driverPath"].isString() && !request["driverPath"].asString().empty()) {
            all_drivers.push_back(opt_path(request["driverPath"].asString()));
        }
        if (request["driverPaths"].isArray()) {
            for (const auto& dp : request["driverPaths"]) {
                if (dp.isString() && !dp.asString().empty()) {
                    all_drivers.push_back(opt_path(dp.asString()));
                }
            }
        }
        for (size_t i = 0; i < all_drivers.size(); ++i) {
            TempDirGuard drv_tmp;
            std::string effective_drv = all_drivers[i];
            if (is_driver_archive_path(effective_drv)) {
                try {
                    drv_tmp.path = make_temp_dir(resolve_cache_root(), "drv");
                    extract_driver_archive(effective_drv, drv_tmp.path);
                    effective_drv = drv_tmp.path;
                } catch (const std::exception& e) {
                    return TaskCompletion::failure(ErrorCode::invalid_argument, e.what());
                }
            }
            control.progress({"add_driver", "items", static_cast<uint64_t>(i), static_cast<uint64_t>(all_drivers.size())});
            const auto out = run_wintool(tool, {"image", "add-driver", disk_path, effective_drv, "--recurse"}, false, control, *stopping_);
            if (out.cancelled) return TaskCompletion::cancelled();
            if (out.exit_code != 0) {
                return TaskCompletion::failure(map_error_code(out), trim_error(out, "Failed to inject pre-installed drivers"));
            }
        }
        const auto apply_bcd_elem = [&](const std::string& obj, const std::string& elem, const std::string& val) -> std::optional<TaskCompletion> {
            const auto out = run_wintool(tool, {"bcd", "set", disk_path, obj, elem, val}, false, control, *stopping_);
            if (out.cancelled) return TaskCompletion::cancelled();
            if (out.exit_code != 0) {
                return TaskCompletion::failure(map_error_code(out), trim_error(out, "Failed to apply BCD option " + elem));
            }
            return std::nullopt;
        };
        if (request.get("bcdTestSigning", false).asBool() && !request.get("dataOnly", false).asBool() && !builtin_enabled_testsigning) {
            if (auto err = apply_bcd_elem("{default}", "testsigning", "on"); err.has_value()) return err;
        }
        if (request.get("bcdNoIntegrityChecks", false).asBool() && !request.get("dataOnly", false).asBool()) {
            if (auto err = apply_bcd_elem("{default}", "nointegritychecks", "on"); err.has_value()) return err;
        }
        if (request["bcdDebug"].isObject() && !request.get("dataOnly", false).asBool()) {
            const auto& dbg = request["bcdDebug"];
            if (dbg.get("enabled", false).asBool()) {
                if (auto err = apply_bcd_elem("{default}", "debug", "on"); err.has_value()) return err;
            }
            if (dbg.get("bootDebug", false).asBool()) {
                if (auto err = apply_bcd_elem("{default}", "bootdebug", "on"); err.has_value()) return err;
            }
            if (dbg.get("enabled", false).asBool() || dbg.get("bootDebug", false).asBool()) {
                if (dbg["type"].isString() && !dbg["type"].asString().empty()) {
                    if (auto err = apply_bcd_elem("{dbgsettings}", "debugtype", dbg["type"].asString()); err.has_value()) return err;
                }
                if (dbg["hostIp"].isString() && !dbg["hostIp"].asString().empty()) {
                    if (auto err = apply_bcd_elem("{dbgsettings}", "hostip", dbg["hostIp"].asString()); err.has_value()) return err;
                }
                if (dbg["port"].isUInt()) {
                    if (auto err = apply_bcd_elem("{dbgsettings}", "port", std::to_string(dbg["port"].asUInt())); err.has_value()) return err;
                }
                if (dbg["key"].isString() && !dbg["key"].asString().empty()) {
                    if (auto err = apply_bcd_elem("{dbgsettings}", "key", dbg["key"].asString()); err.has_value()) return err;
                }
                if (dbg["busParams"].isString() && !dbg["busParams"].asString().empty()) {
                    if (auto err = apply_bcd_elem("{dbgsettings}", "busparams", dbg["busParams"].asString()); err.has_value()) return err;
                }
                if (dbg.isMember("dhcp") && dbg["dhcp"].isBool()) {
                    if (auto err = apply_bcd_elem("{dbgsettings}", "dhcp", dbg["dhcp"].asBool() ? "on" : "off"); err.has_value()) return err;
                }
                if (dbg["debugPort"].isUInt()) {
                    if (auto err = apply_bcd_elem("{dbgsettings}", "debugport", std::to_string(dbg["debugPort"].asUInt())); err.has_value()) return err;
                }
                if (dbg["baudRate"].isUInt()) {
                    if (auto err = apply_bcd_elem("{dbgsettings}", "baudrate", std::to_string(dbg["baudRate"].asUInt())); err.has_value()) return err;
                }
                if (dbg["targetName"].isString() && !dbg["targetName"].asString().empty()) {
                    if (auto err = apply_bcd_elem("{dbgsettings}", "targetname", dbg["targetName"].asString()); err.has_value()) return err;
                }
                if (dbg["channel"].isUInt()) {
                    if (auto err = apply_bcd_elem("{dbgsettings}", "channel", std::to_string(dbg["channel"].asUInt())); err.has_value()) return err;
                }
                if (dbg.isMember("noumex") && dbg["noumex"].isBool() && dbg["noumex"].asBool()) {
                    if (auto err = apply_bcd_elem("{dbgsettings}", "noumex", "on"); err.has_value()) return err;
                }
            }
        }
        return std::nullopt;
    };

    if (action == "catalog-search") {
        control.progress({"catalog_search", "items", 0, std::nullopt});
        std::vector<std::string> args{"catalog", "search", request["query"].asString()};
        if (request["page"].isUInt()) {
            args.push_back("--page");
            args.push_back(std::to_string(request["page"].asUInt()));
        }
        const auto outcome = run_wintool(tool, args, false, control, *stopping_);
        if (outcome.cancelled) return TaskCompletion::cancelled();
        if (outcome.exit_code != 0) {
            return TaskCompletion::failure(map_error_code(outcome), trim_error(outcome, "Failed to search Microsoft Update Catalog"));
        }
        Json::Value raw;
        if (!parse_json_object(outcome.stdout_text, raw)) {
            return TaskCompletion::failure(ErrorCode::internal, "Invalid JSON from wintool catalog search");
        }
        Json::Value result(Json::objectValue);
        result["action"] = action;
        result["catalogSearch"] = build_catalog_search(raw);
        return TaskCompletion::success(std::move(result));
    }

    if (action == "catalog-files") {
        control.progress({"catalog_files", "items", 0, std::nullopt});
        const auto outcome = run_wintool(tool, {"catalog", "files", request["updateId"].asString()}, false, control, *stopping_);
        if (outcome.cancelled) return TaskCompletion::cancelled();
        if (outcome.exit_code != 0) {
            return TaskCompletion::failure(map_error_code(outcome), trim_error(outcome, "Failed to list Update Catalog files"));
        }
        Json::Value raw;
        if (!parse_json_object(outcome.stdout_text, raw)) {
            return TaskCompletion::failure(ErrorCode::internal, "Invalid JSON from wintool catalog files");
        }
        Json::Value result(Json::objectValue);
        result["action"] = action;
        result["catalogFiles"] = build_catalog_files(raw);
        return TaskCompletion::success(std::move(result));
    }

    if (action == "catalog-download") {
        const auto out_dir = request["outputDir"].asString();
        const auto io_out_dir = opt_path(out_dir);
        std::error_code ec;
        std::filesystem::create_directories(io_out_dir, ec);
        if (ec) {
            return TaskCompletion::failure(ErrorCode::unavailable, "Failed to create output directory: " + ec.message());
        }
        std::vector<std::string> args{"catalog", "download", request["updateId"].asString(), io_out_dir};
        if (request.get("extract", false).asBool()) args.push_back("--extract");
        control.progress({"catalog_download", "bytes", 0, std::nullopt});
        const auto outcome = run_wintool(tool, args, false, control, *stopping_);
        if (outcome.cancelled) return TaskCompletion::cancelled();
        if (outcome.exit_code != 0) {
            return TaskCompletion::failure(map_error_code(outcome), trim_error(outcome, "Failed to download Update Catalog package"));
        }
        Json::Value raw;
        if (!parse_json_object(outcome.stdout_text, raw)) {
            return TaskCompletion::failure(ErrorCode::internal, "Invalid JSON from wintool catalog download");
        }
        Json::Value result(Json::objectValue);
        result["action"] = action;
        result["outputPath"] = out_dir;
        result["catalogFiles"] = build_catalog_files(raw);
        result["message"] = "Downloaded Update Catalog package";
        return TaskCompletion::success(std::move(result));
    }

    if (action == "plan-disk") {
        control.progress({"plan_disk", "items", 0, std::nullopt});
        std::vector<std::string> args{"plan", opt_path(request["sourcePath"].asString())};
        if (request["index"].isUInt()) {
            args.push_back("--index");
            args.push_back(std::to_string(request["index"].asUInt()));
        }
        if (request["sizeMib"].isUInt()) {
            args.push_back("--size-mib");
            args.push_back(std::to_string(request["sizeMib"].asUInt()));
        }
        if (request["format"].isString()) {
            args.push_back("--format");
            args.push_back(request["format"].asString());
        }
        if (request["sectorSize"].isUInt()) {
            args.push_back("--sector-size");
            args.push_back(std::to_string(request["sectorSize"].asUInt()));
        }
        if (request.get("dataOnly", false).asBool()) {
            args.push_back("--data-only");
        }
        const auto outcome = run_wintool(tool, args, false, control, *stopping_);
        if (outcome.cancelled) return TaskCompletion::cancelled();
        if (outcome.exit_code != 0) {
            return TaskCompletion::failure(map_error_code(outcome), trim_error(outcome, "Failed to plan Windows build"));
        }
        Json::Value raw;
        if (!parse_json_object(outcome.stdout_text, raw)) {
            return TaskCompletion::failure(ErrorCode::internal, "Invalid JSON from wintool plan");
        }
        Json::Value result(Json::objectValue);
        result["action"] = action;
        result["payload"] = std::move(raw);
        result["message"] = "Build plan verified";
        return TaskCompletion::success(std::move(result));
    }

    if (action == "uup-servicing-plan") {
        const std::string cache_dir = !context_.cache_dir.empty()
            ? context_.cache_dir
            : (!context_.data_dir.empty() ? path_join(context_.data_dir, "cache/uup") : std::string("/data/local/tmp/droidvm-uup-cache"));
        std::error_code ec;
        std::filesystem::create_directories(cache_dir, ec);
        if (ec) {
            return TaskCompletion::failure(ErrorCode::unavailable, "Failed to create UUP cache directory: " + ec.message());
        }
        std::optional<DiskBinding> plan_binding;
        std::vector<std::string> args{"uup", "servicing-plan"};
        if (request["diskId"].isString() && !request["diskId"].asString().empty()) {
            plan_binding.emplace(bind_registered_disk(context_.configuration, caller, request["diskId"].asString(), false, optimize_sdcard));
            args.push_back("--disk");
            args.push_back(plan_binding->path);
        }
        args.push_back("--cache-dir");
        args.push_back(cache_dir);
        args.push_back("--architecture");
        args.push_back(request["architecture"].asString());
        args.push_back("--language");
        args.push_back(request["language"].asString());
        args.push_back("--edition");
        args.push_back(request["edition"].asString());
        if (request["catalogBuild"].isString() && !request["catalogBuild"].asString().empty()) {
            args.push_back("--catalog-build");
            args.push_back(request["catalogBuild"].asString());
        }
        if (request.get("offline", false).asBool()) {
            args.push_back("--offline");
        } else {
            args.push_back("--allow-http");
        }
        control.progress({"uup_servicing_plan", "items", 0, std::nullopt});
        const auto outcome = run_wintool(tool, args, true, control, *stopping_);
        if (outcome.cancelled) return TaskCompletion::cancelled();
        if (outcome.exit_code != 0) {
            return TaskCompletion::failure(map_error_code(outcome), trim_error(outcome, "Failed to compute UUP servicing plan"));
        }
        Json::Value raw;
        if (!parse_json_object(outcome.stdout_text, raw)) {
            return TaskCompletion::failure(ErrorCode::internal, "Invalid JSON from wintool uup servicing-plan");
        }
        Json::Value result(Json::objectValue);
        result["action"] = action;
        if (request["diskId"].isString()) result["diskId"] = request["diskId"].asString();
        result["payload"] = std::move(raw);
        return TaskCompletion::success(std::move(result));
    }

    if (action == "uup-build") {
        const auto output_kind = request["outputKind"].asString();
        const auto output_path = request["outputPath"].asString();
        const auto io_output_path = opt_path(output_path);
        const std::string cache_dir = !context_.cache_dir.empty()
            ? context_.cache_dir
            : (!context_.data_dir.empty() ? path_join(context_.data_dir, "cache/uup") : std::string("/data/local/tmp/droidvm-uup-cache"));
        std::error_code ec;
        std::filesystem::create_directories(cache_dir, ec);
        if (ec) {
            return TaskCompletion::failure(ErrorCode::unavailable, "Failed to create UUP cache directory: " + ec.message());
        }
        if (auto refused = prepare_output(output_path)) return std::move(*refused);

        // wintool writes to a temporary name and never replaces a file, so nothing of ours is at the
        // output after it was cancelled.
        if (output_kind == "iso" || output_kind == "wim" || output_kind == "esd") {
            std::vector<std::string> args{
                "uup", "build",
                "--cache-dir", cache_dir,
                "--architecture", request["architecture"].asString(),
                "--language", request["language"].asString(),
                "--edition", request["edition"].asString(),
                "--output", io_output_path,
                "--format", output_kind,
                "--allow-http",
            };
            if (request["catalogBuild"].isString() && !request["catalogBuild"].asString().empty()) {
                args.push_back("--catalog-build");
                args.push_back(request["catalogBuild"].asString());
            }
            if (request.isMember("integrateUpdates") && !request["integrateUpdates"].asBool()) {
                args.push_back("--base-only");
            }
            if (request.get("offline", false).asBool()) {
                args.push_back("--offline");
            }
            control.progress({"uup_" + output_kind, "bytes", 0, std::nullopt});
            const auto outcome = run_wintool(tool, args, true, control, *stopping_);
            if (outcome.cancelled) return TaskCompletion::cancelled();
            if (outcome.exit_code != 0) {
                const auto err = trim_error(outcome, "Failed to export Windows " + output_kind + " from UUP");
                if (err.find("unknown") != std::string::npos || err.find("usage") != std::string::npos) {
                    return TaskCompletion::failure(
                        ErrorCode::unavailable,
                        "Current wintool binary does not support UUP-to-" + output_kind + " export yet (use QCOW2/RAW/VHD/VHDX or upgrade wintool)");
                }
                return TaskCompletion::failure(map_error_code(outcome), err);
            }
            publish_output(io_output_path, context_.log);
            Json::Value result(Json::objectValue);
            result["action"] = action;
            result["outputPath"] = output_path;
            if (output_kind == "iso") {
                if (auto disk_id = register_built_disk(context_.configuration, caller, output_path, context_.log)) {
                    result["diskId"] = *disk_id;
                }
            }
            result["message"] = "Windows " + output_kind + " image created from UUP";
            return TaskCompletion::success(std::move(result));
        }

        const bool needs_convert = (output_kind == "vhd" || output_kind == "vhdx");
        const std::string build_target = needs_convert ? (io_output_path + ".tmp.qcow2") : io_output_path;
        const std::string wintool_fmt = (output_kind == "raw") ? "raw" : "qcow2";
        if (needs_convert) unlink(build_target.c_str());

        std::vector<std::string> args{
            "uup", "build",
            "--cache-dir", cache_dir,
            "--architecture", request["architecture"].asString(),
            "--language", request["language"].asString(),
            "--edition", request["edition"].asString(),
            "--output", build_target,
            "--format", wintool_fmt,
            "--allow-http",
        };
        if (request["catalogBuild"].isString() && !request["catalogBuild"].asString().empty()) {
            args.push_back("--catalog-build");
            args.push_back(request["catalogBuild"].asString());
        }
        if (request["sizeMib"].isUInt()) {
            args.push_back("--size-mib");
            args.push_back(std::to_string(request["sizeMib"].asUInt()));
        }
        if (request["sectorSize"].isUInt()) {
            args.push_back("--sector-size");
            args.push_back(std::to_string(request["sectorSize"].asUInt()));
        }
        if (request.get("dataOnly", false).asBool()) {
            args.push_back("--data-only");
        }
        if (request.isMember("integrateUpdates") && !request["integrateUpdates"].asBool()) {
            args.push_back("--base-only");
        }
        if (request.get("offline", false).asBool()) {
            args.push_back("--offline");
        }
        control.progress({"uup_build", "bytes", 0, std::nullopt});
        const auto outcome = run_wintool(tool, args, true, control, *stopping_);
        if (outcome.cancelled) {
            if (needs_convert) unlink(build_target.c_str());
            return TaskCompletion::cancelled();
        }
        if (outcome.exit_code != 0) {
            if (needs_convert) unlink(build_target.c_str());
            return TaskCompletion::failure(map_error_code(outcome), trim_error(outcome, "Failed to build Windows disk from UUP"));
        }
        if (auto post_err = apply_post_build_personalization(build_target); post_err.has_value()) {
            if (needs_convert) unlink(build_target.c_str());
            return std::move(*post_err);
        }
        if (needs_convert) {
            auto conv_err = convert_disk_with_qemu_img(
                context_.data_dir, "qcow2", build_target, output_kind, io_output_path, control, *stopping_);
            unlink(build_target.c_str());
            if (conv_err.has_value()) return std::move(*conv_err);
        }
        publish_output(io_output_path, context_.log);
        Json::Value result(Json::objectValue);
        result["action"] = action;
        result["outputPath"] = output_path;
        if (auto disk_id = register_built_disk(context_.configuration, caller, output_path, context_.log)) {
            result["diskId"] = *disk_id;
        }
        result["message"] = "Windows disk image created from UUP";
        return TaskCompletion::success(std::move(result));
    }

    if (action == "build-disk") {
        const auto output_path = request["outputPath"].asString();
        const auto io_output_path = opt_path(output_path);
        const auto io_source_path = opt_path(request["sourcePath"].asString());
        const auto fmt = request["format"].asString();
        if (auto refused = prepare_output(output_path)) return std::move(*refused);
        if (fmt == "wim" || fmt == "esd" || fmt == "iso") {
            std::vector<std::string> args{
                "build",
                io_source_path,
                "--index", std::to_string(request["index"].asUInt()),
                "--output", io_output_path,
                "--format", fmt,
            };
            control.progress({"export_" + fmt, "bytes", 0, std::nullopt});
            const auto outcome = run_wintool(tool, args, true, control, *stopping_);
            if (outcome.cancelled) return TaskCompletion::cancelled();
            if (outcome.exit_code != 0) {
                const auto err = trim_error(outcome, "Failed to export " + fmt + " image");
                if (err.find("unknown") != std::string::npos || err.find("usage") != std::string::npos) {
                    return TaskCompletion::failure(
                        ErrorCode::unavailable,
                        "Current wintool binary does not support " + fmt + " export yet (use QCOW2/RAW/VHD/VHDX or upgrade wintool)");
                }
                return TaskCompletion::failure(map_error_code(outcome), err);
            }
            publish_output(io_output_path, context_.log);
            Json::Value result(Json::objectValue);
            result["action"] = action;
            result["outputPath"] = output_path;
            if (fmt == "iso") {
                if (auto disk_id = register_built_disk(context_.configuration, caller, output_path, context_.log)) {
                    result["diskId"] = *disk_id;
                }
            }
            result["message"] = "Windows " + fmt + " image exported";
            return TaskCompletion::success(std::move(result));
        }

        const bool needs_convert = (fmt == "vhd" || fmt == "vhdx");
        const std::string build_target = needs_convert ? (io_output_path + ".tmp.qcow2") : io_output_path;
        const std::string wintool_fmt = needs_convert ? "qcow2" : fmt;
        if (needs_convert) unlink(build_target.c_str());

        std::vector<std::string> args{
            "build",
            io_source_path,
            "--output", build_target,
            "--index", std::to_string(request["index"].asUInt()),
            "--size-mib", std::to_string(request["sizeMib"].asUInt()),
            "--format", wintool_fmt,
        };
        if (request["sectorSize"].isUInt()) {
            args.push_back("--sector-size");
            args.push_back(std::to_string(request["sectorSize"].asUInt()));
        }
        if (request.get("dataOnly", false).asBool()) {
            args.push_back("--data-only");
        }
        control.progress({"build_disk", "bytes", 0, std::nullopt});
        const auto outcome = run_wintool(tool, args, true, control, *stopping_);
        if (outcome.cancelled) {
            if (needs_convert) unlink(build_target.c_str());
            return TaskCompletion::cancelled();
        }
        if (outcome.exit_code != 0) {
            if (needs_convert) unlink(build_target.c_str());
            return TaskCompletion::failure(map_error_code(outcome), trim_error(outcome, "Failed to build Windows disk"));
        }
        if (auto post_err = apply_post_build_personalization(build_target); post_err.has_value()) {
            if (needs_convert) unlink(build_target.c_str());
            return std::move(*post_err);
        }
        if (needs_convert) {
            auto conv_err = convert_disk_with_qemu_img(
                context_.data_dir, "qcow2", build_target, fmt, io_output_path, control, *stopping_);
            unlink(build_target.c_str());
            if (conv_err.has_value()) return std::move(*conv_err);
        }
        publish_output(io_output_path, context_.log);
        Json::Value result(Json::objectValue);
        result["action"] = action;
        result["outputPath"] = output_path;
        if (auto disk_id = register_built_disk(context_.configuration, caller, output_path, context_.log)) {
            result["diskId"] = *disk_id;
        }
        result["message"] = "Windows disk image created";
        return TaskCompletion::success(std::move(result));
    }

    // BCD operations support either a registered diskId or a standalone BCD hive file bcdPath.
    const bool is_bcd_action =
        action == "inspect-bcd" || action == "bcd-set" || action == "bcd-deletevalue" ||
        action == "bcd-default" || action == "bcd-timeout" || action == "bcd-copy" ||
        action == "bcd-delete" || action == "bcd-add-entry" ||
        action == "bcd-displayorder" || action == "bcd-export" || action == "bcd-import";
    if (is_bcd_action) {
        const bool has_disk = request["diskId"].isString() && !request["diskId"].asString().empty();
        std::optional<DiskBinding> bcd_binding;
        std::string target_path;
        std::string logical_bcd_path;
        if (has_disk) {
            bcd_binding.emplace(bind_registered_disk(
                context_.configuration, caller, request["diskId"].asString(),
                action != "inspect-bcd" && action != "bcd-export", optimize_sdcard));
            target_path = bcd_binding->path;
        } else {
            logical_bcd_path = request["bcdPath"].asString();
            target_path = opt_path(logical_bcd_path);
        }
        if (action == "inspect-bcd") {
            control.progress({"inspect_bcd", "items", 0, 1});
            const auto bcd_out = run_wintool(tool, {"bcd", "enum", target_path}, false, control, *stopping_);
            if (bcd_out.cancelled) return TaskCompletion::cancelled();
            if (bcd_out.exit_code != 0) {
                return TaskCompletion::failure(map_error_code(bcd_out), trim_error(bcd_out, "Failed to read BCD store"));
            }
            Json::Value bcd_json;
            if (!parse_json_object(bcd_out.stdout_text, bcd_json)) {
                return TaskCompletion::failure(ErrorCode::internal, "Invalid JSON from wintool bcd enum");
            }
            control.progress({"inspect_bcd", "items", 1, 1});
            Json::Value result(Json::objectValue);
            result["action"] = action;
            if (has_disk) result["diskId"] = request["diskId"].asString();
            else result["bcdPath"] = logical_bcd_path;
            result["bcdObjects"] = build_bcd_objects(bcd_json);
            return TaskCompletion::success(std::move(result));
        }
        if (action == "bcd-add-entry") {
            control.progress({"bcd_add_entry", "items", 0, 3});
            const auto tpl = request["template"].asString();
            const auto desc = request["description"].asString();
            std::string source_obj = request["sourceObject"].isString() ? request["sourceObject"].asString() : std::string();
            std::string ramdisk_opts_guid;

            const auto enum_out = run_wintool(tool, {"bcd", "enum", target_path}, false, control, *stopping_);
            if (enum_out.cancelled) return TaskCompletion::cancelled();
            if (enum_out.exit_code != 0) {
                return TaskCompletion::failure(map_error_code(enum_out), trim_error(enum_out, "Failed to inspect BCD store before adding entry"));
            }
            Json::Value enum_json;
            if (!parse_json_object(enum_out.stdout_text, enum_json)) {
                return TaskCompletion::failure(ErrorCode::internal, "Invalid JSON from wintool bcd enum");
            }
            std::string default_guid;
            std::string first_loader;
            if (enum_json["objects"].isArray()) {
                for (const auto& obj : enum_json["objects"]) {
                    if (!obj.isObject()) continue;
                    const auto obj_id = as_string(obj["id"]);
                    const auto obj_alias = as_string(obj["alias"]);
                    const auto obj_type = as_string(obj["type"]);
                    if ((obj_alias == "{bootmgr}" || obj_type == "bootmgr") &&
                        obj["elements"].isObject() && obj["elements"]["default"].isString()) {
                        default_guid = obj["elements"]["default"].asString();
                    }
                    if (obj_type == "osloader" && first_loader.empty()) {
                        first_loader = obj_id;
                    }
                    if (obj_type == "device" && ramdisk_opts_guid.empty()) {
                        ramdisk_opts_guid = !obj_alias.empty() ? obj_alias : obj_id;
                    }
                }
            }
            if (source_obj.empty()) {
                source_obj = !default_guid.empty() ? default_guid : first_loader;
            }
            if (source_obj.empty()) {
                return TaskCompletion::failure(ErrorCode::invalid_argument, "No existing OS loader entry found to clone in this BCD store");
            }

            const auto copy_out = run_wintool(tool, {"bcd", "copy", target_path, source_obj, desc}, false, control, *stopping_);
            if (copy_out.cancelled) return TaskCompletion::cancelled();
            if (copy_out.exit_code != 0) {
                return TaskCompletion::failure(map_error_code(copy_out), trim_error(copy_out, "Failed to create BCD entry"));
            }
            Json::Value copy_json;
            std::string created_guid;
            if (parse_json_object(copy_out.stdout_text, copy_json) && copy_json["created"].isString()) {
                created_guid = copy_json["created"].asString();
            }
            if (created_guid.empty()) {
                return TaskCompletion::failure(ErrorCode::internal, "wintool bcd copy did not return created GUID");
            }
            control.progress({"bcd_add_entry", "items", 1, 3});

            auto rollback_and_fail = [&](const ProcessOutcome& failed, const std::string& fallback_msg) -> TaskCompletion {
                (void)run_wintool(tool, {"bcd", "delete", target_path, created_guid}, false, control, *stopping_);
                return TaskCompletion::failure(map_error_code(failed), trim_error(failed, fallback_msg));
            };

            auto set_elem = [&](const std::string& target_obj, const std::string& elem, const std::string& val) -> std::optional<TaskCompletion> {
                const auto out = run_wintool(tool, {"bcd", "set", target_path, target_obj, elem, val}, false, control, *stopping_);
                if (out.cancelled) return TaskCompletion::cancelled();
                if (out.exit_code != 0) {
                    return rollback_and_fail(out, "Failed to set BCD element " + elem);
                }
                return std::nullopt;
            };

            const std::string boot_path = request["path"].isString()
                ? request["path"].asString()
                : (tpl == "wim" ? "\\Windows\\system32\\boot\\winload.efi" : "\\Windows\\system32\\winload.efi");
            const std::string sys_root = request["systemRoot"].isString()
                ? request["systemRoot"].asString()
                : "\\Windows";

            if (tpl != "blank" || request["path"].isString()) {
                if (auto err = set_elem(created_guid, "path", boot_path)) return *err;
            }
            if (tpl != "blank" || request["systemRoot"].isString()) {
                if (auto err = set_elem(created_guid, "systemroot", sys_root)) return *err;
            }

            if (tpl == "partition") {
                const std::string dev_spec = request["deviceSpec"].isString()
                    ? request["deviceSpec"].asString()
                    : (has_disk ? "partition=windows" : "");
                if (!dev_spec.empty()) {
                    if (auto err = set_elem(created_guid, "device", dev_spec)) return *err;
                    if (auto err = set_elem(created_guid, "osdevice", dev_spec)) return *err;
                }
                const bool winpe = request.get("winpe", false).asBool();
                if (auto err = set_elem(created_guid, "winpe", winpe ? "on" : "off")) return *err;
            } else if (tpl == "vhd") {
                const std::string parent = request["parentDevice"].isString()
                    ? request["parentDevice"].asString()
                    : (has_disk ? "partition=windows" : "locate=custom:12000002");
                const std::string vhd_path = request["devicePath"].asString();
                const std::string dev_val = "vhd=[" + parent + "]" + vhd_path + ",locate=custom:12000002";
                const std::string osdev_val = "vhd=[" + parent + "]" + vhd_path + ",locate=custom:22000002";
                if (auto err = set_elem(created_guid, "device", dev_val)) return *err;
                if (auto err = set_elem(created_guid, "osdevice", osdev_val)) return *err;
                const bool detect_hal = request.get("detectHal", true).asBool();
                if (auto err = set_elem(created_guid, "detecthal", detect_hal ? "on" : "off")) return *err;
                const bool winpe = request.get("winpe", false).asBool();
                if (auto err = set_elem(created_guid, "winpe", winpe ? "on" : "off")) return *err;
            } else if (tpl == "wim") {
                const std::string parent = request["parentDevice"].isString()
                    ? request["parentDevice"].asString()
                    : (has_disk ? "partition=windows" : "boot");
                const std::string wim_path = request["devicePath"].asString();
                const std::string opts_ref = ramdisk_opts_guid.empty() ? "{ramdiskoptions}" : ramdisk_opts_guid;
                const std::string ramdisk_val = "ramdisk=[" + parent + "]" + wim_path + "," + opts_ref;
                if (auto err = set_elem(created_guid, "device", ramdisk_val)) return *err;
                if (auto err = set_elem(created_guid, "osdevice", ramdisk_val)) return *err;
                if (!ramdisk_opts_guid.empty() && request["sdiPath"].isString()) {
                    (void)run_wintool(tool, {"bcd", "set", target_path, ramdisk_opts_guid, "ramdisksdipath", request["sdiPath"].asString()}, false, control, *stopping_);
                }
                const bool winpe = request.get("winpe", true).asBool();
                if (auto err = set_elem(created_guid, "winpe", winpe ? "on" : "off")) return *err;
                const bool detect_hal = request.get("detectHal", true).asBool();
                if (auto err = set_elem(created_guid, "detecthal", detect_hal ? "on" : "off")) return *err;
            }
            control.progress({"bcd_add_entry", "items", 2, 3});

            if (request.get("addToDisplayOrder", true).asBool()) {
                const auto disp_out = run_wintool(tool, {"bcd", "displayorder", target_path, created_guid, "--addlast"}, false, control, *stopping_);
                if (disp_out.cancelled) return TaskCompletion::cancelled();
                if (disp_out.exit_code != 0) {
                    return rollback_and_fail(disp_out, "Failed to add BCD entry to display order");
                }
            }
            control.progress({"bcd_add_entry", "items", 3, 3});

            Json::Value result(Json::objectValue);
            result["action"] = action;
            if (has_disk) result["diskId"] = request["diskId"].asString();
            else result["bcdPath"] = logical_bcd_path;
            result["createdGuid"] = created_guid;
            result["message"] = "Created BCD entry " + created_guid;
            return TaskCompletion::success(std::move(result));
        }
        std::vector<std::string> bcd_args;
        if (action == "bcd-set") {
            bcd_args = {"bcd", "set", target_path, request["object"].asString(),
                        request["element"].asString(), request["value"].asString()};
        } else if (action == "bcd-deletevalue") {
            bcd_args = {"bcd", "deletevalue", target_path, request["object"].asString(), request["element"].asString()};
        } else if (action == "bcd-default") {
            bcd_args = {"bcd", "default", target_path, request["object"].asString()};
        } else if (action == "bcd-timeout") {
            bcd_args = {"bcd", "timeout", target_path, std::to_string(request["seconds"].asUInt())};
        } else if (action == "bcd-copy") {
            bcd_args = {"bcd", "copy", target_path, request["object"].asString(), request["description"].asString()};
        } else if (action == "bcd-displayorder") {
            std::string joined;
            for (const auto& obj : request["objects"]) {
                if (!joined.empty()) joined += ",";
                joined += obj.asString();
            }
            bcd_args = {"bcd", "displayorder", target_path, joined};
            const auto mode = request.get("mode", "set").asString();
            if (mode == "addfirst") bcd_args.push_back("--addfirst");
            else if (mode == "addlast") bcd_args.push_back("--addlast");
            else if (mode == "remove") bcd_args.push_back("--remove");
        } else if (action == "bcd-export") {
            const auto out_path = opt_path(request["outputPath"].asString());
            std::filesystem::path parent = std::filesystem::path(out_path).parent_path();
            if (!parent.empty()) {
                std::error_code ec;
                std::filesystem::create_directories(parent, ec);
            }
            bcd_args = {"bcd", "export", target_path, out_path};
        } else if (action == "bcd-import") {
            bcd_args = {"bcd", "import", target_path, opt_path(request["inputPath"].asString())};
        } else {
            bcd_args = {"bcd", "delete", target_path, request["object"].asString()};
        }
        control.progress({action, "items", 0, std::nullopt});
        const auto outcome = run_wintool(tool, bcd_args, false, control, *stopping_);
        if (outcome.cancelled) return TaskCompletion::cancelled();
        if (outcome.exit_code != 0) {
            return TaskCompletion::failure(map_error_code(outcome), trim_error(outcome, "wintool " + action + " failed"));
        }
        Json::Value result(Json::objectValue);
        result["action"] = action;
        if (has_disk) result["diskId"] = request["diskId"].asString();
        else result["bcdPath"] = logical_bcd_path;
        if (action == "bcd-export") result["outputPath"] = request["outputPath"].asString();
        Json::Value parsed;
        if (parse_json_object(outcome.stdout_text, parsed)) {
            result["payload"] = std::move(parsed);
        }
        result["message"] = "Completed " + action;
        return TaskCompletion::success(std::move(result));
    }

    // Registered disk operations below acquire configuration reservation + file lease.
    const auto disk_id = request["diskId"].asString();
    const bool is_readonly_component = action == "component-maintenance" && (
        request["mode"].asString() == "analyze" ||
        request["mode"].asString() == "check-health" ||
        request["mode"].asString() == "scan-health-readonly");
    const bool is_readonly_remove_pkg = action == "remove-package" && request.get("planOnly", false).asBool();
    const bool writable = action != "inspect-disk" && action != "list-capabilities" &&
                          action != "list-disk-files" && action != "disk-fs-read" &&
                          action != "disk-fs-extract" && action != "driver-info" &&
                          action != "verify-disk" && action != "list-features" &&
                          action != "feature-info" && action != "list-packages" &&
                          action != "package-info" && action != "capability-info" &&
                          action != "list-appx" && action != "export-driver" &&
                          action != "get-system-state" && action != "get-default-associations" &&
                          action != "reg-list" &&
                          !is_readonly_component && !is_readonly_remove_pkg;
    const auto binding = bind_registered_disk(context_.configuration, caller, disk_id, writable, optimize_sdcard);

    if (action == "driver-info") {
        control.progress({"driver_info", "items", 0, std::nullopt});
        const auto drv_out = run_wintool(
            tool, {"image", "driver-info", binding.path, request["driverName"].asString()},
            false, control, *stopping_);
        if (drv_out.cancelled) return TaskCompletion::cancelled();
        if (drv_out.exit_code != 0) {
            return TaskCompletion::failure(map_error_code(drv_out), trim_error(drv_out, "Failed to inspect driver details"));
        }
        Json::Value raw;
        if (!parse_json_object(drv_out.stdout_text, raw)) {
            return TaskCompletion::failure(ErrorCode::internal, "Invalid JSON from wintool image driver-info");
        }
        Json::Value result(Json::objectValue);
        result["action"] = action;
        result["diskId"] = disk_id;
        result["driverDetail"] = build_driver_detail(raw);
        return TaskCompletion::success(std::move(result));
    }

    if (action == "catalog-install-package") {
        TempDirGuard dl_tmp;
        try {
            dl_tmp.path = make_temp_dir(resolve_cache_root(), "wucpkg");
        } catch (const std::exception& e) {
            return TaskCompletion::failure(ErrorCode::internal, e.what());
        }
        control.progress({"catalog_download", "items", 0, 2});
        const auto dl_out = run_wintool(
            tool, {"catalog", "download", request["updateId"].asString(), dl_tmp.path},
            false, control, *stopping_);
        if (dl_out.cancelled) return TaskCompletion::cancelled();
        if (dl_out.exit_code != 0) {
            return TaskCompletion::failure(map_error_code(dl_out), trim_error(dl_out, "Failed to download update package"));
        }
        std::vector<std::string> pkg_files;
        std::error_code ec;
        for (const auto& entry : std::filesystem::directory_iterator(dl_tmp.path, ec)) {
            if (!entry.is_regular_file()) continue;
            std::string ext = entry.path().extension().string();
            for (char& c : ext) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            if (ext == ".msu" || ext == ".cab" || ext == ".esd") {
                pkg_files.push_back(entry.path().string());
            }
        }
        if (pkg_files.empty()) {
            return TaskCompletion::failure(ErrorCode::invalid_argument, "No installable .msu/.cab/.esd package files in update");
        }
        std::sort(pkg_files.begin(), pkg_files.end());
        Json::Value installed(Json::arrayValue);
        for (size_t i = 0; i < pkg_files.size(); ++i) {
            control.progress({"add_package", "items", static_cast<uint64_t>(i + 1), static_cast<uint64_t>(pkg_files.size() + 1)});
            const auto add_out = run_wintool(
                tool, {"image", "add-package", binding.path, pkg_files[i]},
                true, control, *stopping_);
            if (add_out.cancelled) return TaskCompletion::cancelled();
            if (add_out.exit_code != 0) {
                return TaskCompletion::failure(map_error_code(add_out), trim_error(add_out, "Failed to install update package"));
            }
            Json::Value item;
            if (parse_json_object(add_out.stdout_text, item)) {
                installed.append(std::move(item));
            }
        }
        Json::Value payload(Json::objectValue);
        payload["update_id"] = request["updateId"].asString();
        payload["installed"] = std::move(installed);
        payload["count"] = static_cast<Json::UInt64>(pkg_files.size());
        Json::Value result(Json::objectValue);
        result["action"] = action;
        result["diskId"] = disk_id;
        result["payload"] = std::move(payload);
        return TaskCompletion::success(std::move(result));
    }

    if (action == "list-disk-files") {
        control.progress({"list_disk_files", "items", 0, std::nullopt});
        const std::string partition = request.get("partition", "windows").asString();
        const std::string dir_path = request.get("path", "\\").asString();
        const std::string query = request["query"].isString() ? request["query"].asString() : std::string();
        try {
            const auto listing = list_windows_disk_directory(binding.path, partition, dir_path, query);
            Json::Value disk_files(Json::objectValue);
            disk_files["partition"] = listing.partition;
            disk_files["path"] = listing.path;
            disk_files["totalCount"] = listing.total_count;
            disk_files["truncated"] = listing.truncated;
            Json::Value entries(Json::arrayValue);
            for (const auto& entry : listing.entries) {
                Json::Value row(Json::objectValue);
                row["name"] = entry.name;
                row["path"] = entry.path;
                row["isDir"] = entry.is_dir;
                row["size"] = std::to_string(entry.size);
                entries.append(std::move(row));
            }
            disk_files["entries"] = std::move(entries);
            Json::Value result(Json::objectValue);
            result["action"] = action;
            result["diskId"] = disk_id;
            result["diskFiles"] = std::move(disk_files);
            return TaskCompletion::success(std::move(result));
        } catch (const std::exception& e) {
            return TaskCompletion::failure(ErrorCode::invalid_argument, e.what());
        }
    }

    if (action == "disk-fs-read") {
        control.progress({"disk_fs_read", "bytes", 0, std::nullopt});
        const std::string partition = request.get("partition", "windows").asString();
        const std::string file_path = request["path"].asString();
        const size_t max_bytes = request["maxBytes"].isUInt() ? request["maxBytes"].asUInt() : 65536u;
        try {
            const auto preview = read_windows_disk_file_preview(binding.path, partition, file_path, max_bytes);
            Json::Value payload(Json::objectValue);
            payload["partition"] = preview.partition;
            payload["path"] = preview.path;
            payload["size"] = std::to_string(preview.size);
            payload["truncated"] = preview.truncated;
            payload["isBinary"] = preview.is_binary;
            payload["content"] = preview.content;
            Json::Value result(Json::objectValue);
            result["action"] = action;
            result["diskId"] = disk_id;
            result["payload"] = std::move(payload);
            return TaskCompletion::success(std::move(result));
        } catch (const std::exception& e) {
            return TaskCompletion::failure(ErrorCode::invalid_argument, e.what());
        }
    }

    if (action == "disk-fs-extract") {
        control.progress({"disk_fs_extract", "bytes", 0, std::nullopt});
        const std::string partition = request.get("partition", "windows").asString();
        const std::string file_path = request["path"].asString();
        const std::string out_path = request["outputPath"].asString();
        const std::string io_out_path = opt_path(out_path);
        try {
            const uint64_t written = extract_windows_disk_file(binding.path, partition, file_path, io_out_path);
            Json::Value payload(Json::objectValue);
            payload["partition"] = partition;
            payload["path"] = file_path;
            payload["outputPath"] = out_path;
            payload["bytes"] = std::to_string(written);
            Json::Value result(Json::objectValue);
            result["action"] = action;
            result["diskId"] = disk_id;
            result["outputPath"] = out_path;
            result["payload"] = std::move(payload);
            result["message"] = "Extracted file to " + out_path;
            return TaskCompletion::success(std::move(result));
        } catch (const std::exception& e) {
            return TaskCompletion::failure(ErrorCode::invalid_argument, e.what());
        }
    }

    if (action == "inspect-disk") {
        control.progress({"inspect_disk", "items", 0, 3});
        const auto info_out = run_wintool(tool, {"image", "info", binding.path}, false, control, *stopping_);
        if (info_out.cancelled) return TaskCompletion::cancelled();
        if (info_out.exit_code != 0) {
            return TaskCompletion::failure(map_error_code(info_out), trim_error(info_out, "Failed to inspect Windows image"));
        }
        Json::Value info_json;
        if (!parse_json_object(info_out.stdout_text, info_json)) {
            return TaskCompletion::failure(ErrorCode::internal, "Invalid JSON from wintool image info");
        }
        control.progress({"inspect_disk", "items", 1, 3});

        std::vector<std::string> drv_args{"image", "drivers", binding.path};
        if (request.get("includeInboxDrivers", false).asBool()) drv_args.push_back("--all");
        const auto drv_out = run_wintool(tool, drv_args, false, control, *stopping_);
        if (drv_out.cancelled) return TaskCompletion::cancelled();
        Json::Value drv_json(Json::objectValue);
        if (drv_out.exit_code == 0) (void)parse_json_object(drv_out.stdout_text, drv_json);
        control.progress({"inspect_disk", "items", 2, 3});

        const auto bcd_out = run_wintool(tool, {"bcd", "enum", binding.path}, false, control, *stopping_);
        if (bcd_out.cancelled) return TaskCompletion::cancelled();
        Json::Value bcd_json(Json::objectValue);
        if (bcd_out.exit_code == 0) (void)parse_json_object(bcd_out.stdout_text, bcd_json);
        std::optional<DiskPartitionTable> part_table;
        try {
            part_table = list_disk_partitions(binding.path);
        } catch (...) {
        }
        control.progress({"inspect_disk", "items", 3, 3});

        Json::Value result(Json::objectValue);
        result["action"] = action;
        result["diskId"] = disk_id;
        result["diskInspection"] = build_disk_inspection(info_json, drv_json, bcd_json, part_table);
        return TaskCompletion::success(std::move(result));
    }

    if (action == "list-capabilities") {
        control.progress({"list_capabilities", "items", 0, std::nullopt});
        const auto cap_out = run_wintool(tool, {"image", "capabilities", binding.path}, false, control, *stopping_);
        if (cap_out.cancelled) return TaskCompletion::cancelled();
        if (cap_out.exit_code != 0) {
            return TaskCompletion::failure(map_error_code(cap_out), trim_error(cap_out, "Failed to list Windows capabilities"));
        }
        Json::Value raw;
        if (!parse_json_object(cap_out.stdout_text, raw)) {
            return TaskCompletion::failure(ErrorCode::internal, "Invalid JSON from wintool image capabilities");
        }
        Json::Value caps(Json::arrayValue);
        if (raw["capabilities"].isArray()) {
            for (const auto& entry : raw["capabilities"]) {
                if (!entry.isObject() || caps.size() >= 256) continue;
                Json::Value row(Json::objectValue);
                row["name"] = as_string(entry["capability"]).substr(0, 256);
                row["state"] = as_string(entry["state"]).substr(0, 64);
                if (!row["name"].asString().empty()) caps.append(std::move(row));
            }
        }
        Json::Value result(Json::objectValue);
        result["action"] = action;
        result["diskId"] = disk_id;
        result["capabilities"] = std::move(caps);
        return TaskCompletion::success(std::move(result));
    }

    if (action == "catalog-install-driver") {
        const auto update_id = request["updateId"].asString();
        const bool stage_only = request.get("stageOnly", false).asBool();
        const std::string dl_dir = path_join(path_join(resolve_cache_root(), "wuc"), update_id);
        std::error_code ec;
        std::filesystem::create_directories(dl_dir, ec);
        if (ec) {
            return TaskCompletion::failure(ErrorCode::unavailable, "Failed to create WUC cache directory: " + ec.message());
        }
        control.progress({"catalog_download", "items", 0, 2});
        const auto dl_out = run_wintool(tool, {"catalog", "download", update_id, dl_dir, "--extract"}, false, control, *stopping_);
        if (dl_out.cancelled) return TaskCompletion::cancelled();
        if (dl_out.exit_code != 0) {
            return TaskCompletion::failure(map_error_code(dl_out), trim_error(dl_out, "Failed to download Update Catalog driver"));
        }
        Json::Value raw;
        if (!parse_json_object(dl_out.stdout_text, raw)) {
            return TaskCompletion::failure(ErrorCode::internal, "Invalid JSON from wintool catalog download");
        }
        control.progress({"add_driver", "items", 1, 2});
        std::vector<std::string> drv_args = stage_only
            ? std::vector<std::string>{"image", "stage-driver", binding.path, dl_dir}
            : std::vector<std::string>{"image", "add-driver", binding.path, dl_dir, "--recurse"};
        const auto drv_out = run_wintool(tool, drv_args, false, control, *stopping_);
        if (drv_out.cancelled) return TaskCompletion::cancelled();
        if (drv_out.exit_code != 0) {
            return TaskCompletion::failure(map_error_code(drv_out), trim_error(drv_out, "Failed to install downloaded catalog driver"));
        }
        control.progress({"add_driver", "items", 2, 2});
        Json::Value result(Json::objectValue);
        result["action"] = action;
        result["diskId"] = disk_id;
        result["outputPath"] = dl_dir;
        result["catalogFiles"] = build_catalog_files(raw);
        result["message"] = "Installed Update Catalog driver";
        return TaskCompletion::success(std::move(result));
    }

    if (action == "list-appx") {
        control.progress({"list_appx", "items", 0, 2});
        const auto appx_out = run_wintool(tool, {"image", "appx", binding.path}, false, control, *stopping_);
        if (appx_out.cancelled) return TaskCompletion::cancelled();
        if (appx_out.exit_code != 0) {
            return TaskCompletion::failure(map_error_code(appx_out), trim_error(appx_out, "Failed to list provisioned AppX packages"));
        }
        Json::Value payload(Json::objectValue);
        if (!parse_json_object(appx_out.stdout_text, payload)) {
            return TaskCompletion::failure(ErrorCode::internal, "Invalid JSON from wintool image appx");
        }
        control.progress({"list_appx", "items", 1, 2});
        const auto nr_out = run_wintool(tool, {"image", "nonremovable-apps", binding.path}, false, control, *stopping_);
        if (nr_out.cancelled) return TaskCompletion::cancelled();
        Json::Value nr_json;
        if (nr_out.exit_code == 0 && parse_json_object(nr_out.stdout_text, nr_json) && nr_json["package_families"].isArray()) {
            payload["nonremovable"] = nr_json["package_families"];
        } else {
            payload["nonremovable"] = Json::Value(Json::arrayValue);
        }
        control.progress({"list_appx", "items", 2, 2});
        Json::Value result(Json::objectValue);
        result["action"] = action;
        result["diskId"] = disk_id;
        result["payload"] = std::move(payload);
        return TaskCompletion::success(std::move(result));
    }

    if (action == "get-system-state") {
        control.progress({"get_system_state", "items", 0, 4});
        Json::Value payload(Json::objectValue);
        auto run_sub = [&](const std::vector<std::string>& sub_args, const char* key, uint64_t step) -> std::optional<TaskCompletion> {
            const auto out = run_wintool(tool, sub_args, false, control, *stopping_);
            if (out.cancelled) return TaskCompletion::cancelled();
            Json::Value raw;
            if (out.exit_code == 0 && parse_json_object(out.stdout_text, raw)) {
                payload[key] = std::move(raw);
            } else {
                Json::Value err(Json::objectValue);
                err["error"] = trim_error(out, "Unavailable");
                payload[key] = std::move(err);
            }
            control.progress({"get_system_state", "items", step, 4});
            return std::nullopt;
        };
        if (auto c = run_sub({"image", "intl", binding.path}, "intl", 1)) return *c;
        if (auto c = run_sub({"image", "target-editions", binding.path}, "targetEditions", 2)) return *c;
        if (auto c = run_sub({"image", "reserved-storage", binding.path}, "reservedStorage", 3)) return *c;
        if (auto c = run_sub({"image", "check-health", binding.path}, "health", 4)) return *c;
        Json::Value result(Json::objectValue);
        result["action"] = action;
        result["diskId"] = disk_id;
        result["payload"] = std::move(payload);
        return TaskCompletion::success(std::move(result));
    }

    if (action == "install-builtin-drivers") {
        BuiltinInstallSummary summary;
        const bool install_cert = request.get("installCert", true).asBool();
        const bool enable_ts = request.get("enableTestSigning", true).asBool();
        const bool reg_root = request.get("registerRootDevices", true).asBool();
        const bool set_rtc = request.get("setRtcUniversal", true).asBool();
        if (auto err = apply_builtin_drivers(
                binding.path, request["driverIds"],
                install_cert, enable_ts, reg_root, set_rtc, false, &summary);
            err.has_value()) {
            return *err;
        }
        Json::Value result(Json::objectValue);
        result["action"] = action;
        result["diskId"] = disk_id;
        result["message"] = "Installed built-in Windows drivers (" + std::to_string(summary.installed_drivers) + ")";
        Json::Value payload(Json::objectValue);
        payload["installedCount"] = static_cast<Json::UInt64>(summary.installed_drivers);
        payload["certInstalled"] = summary.cert_installed;
        payload["testSigningEnabled"] = summary.test_signing_enabled;
        payload["rootDevicesRegistered"] = static_cast<Json::UInt64>(summary.root_devices_registered);
        result["payload"] = std::move(payload);
        return TaskCompletion::success(std::move(result));
    }

    TempDirGuard driver_extract_guard;
    std::vector<std::string> args;
    if (action == "add-driver") {
        const bool stage_only = request.get("stageOnly", false).asBool();
        std::string driver_path = opt_path(request["driverPath"].asString());
        bool recurse = request.get("recurse", false).asBool();
        if (is_driver_archive_path(driver_path)) {
            control.progress({"extract_driver", "items", 0, std::nullopt});
            try {
                driver_extract_guard.path = make_temp_dir(resolve_cache_root(), "drv");
                extract_driver_archive(driver_path, driver_extract_guard.path);
                driver_path = driver_extract_guard.path;
                recurse = true;
            } catch (const std::exception& e) {
                return TaskCompletion::failure(ErrorCode::invalid_argument, e.what());
            }
        }
        if (stage_only) {
            args = {"image", "stage-driver", binding.path, driver_path};
        } else {
            args = {"image", "add-driver", binding.path, driver_path};
            if (recurse) args.push_back("--recurse");
        }
    } else if (action == "remove-driver") {
        args = {"image", "remove-driver", binding.path};
        for (const auto& name : request["publishedNames"]) args.push_back(name.asString());
    } else if (action == "export-driver") {
        const auto out_dir = opt_path(request["outputDir"].asString());
        std::error_code ec;
        std::filesystem::create_directories(out_dir, ec);
        if (ec) {
            return TaskCompletion::failure(ErrorCode::unavailable, "Failed to create export directory: " + ec.message());
        }
        args = {"image", "export-driver", binding.path, out_dir};
        if (request["publishedNames"].isArray()) {
            for (const auto& name : request["publishedNames"]) args.push_back(name.asString());
        }
    } else if (action == "add-root-device") {
        args = {"image", "add-root-device", binding.path, request["hardwareId"].asString()};
    } else if (action == "remove-capability") {
        args = {"image", "remove-capability", binding.path, request["name"].asString()};
    } else if (action == "capability-info") {
        args = {"image", "capability-info", binding.path, request["name"].asString()};
        if (request["language"].isString() && !request["language"].asString().empty()) {
            args.push_back("--language");
            args.push_back(request["language"].asString());
        }
    } else if (action == "add-capability") {
        args = {"image", "add-capability", binding.path, request["name"].asString(), opt_path(request["sourceDir"].asString())};
    } else if (action == "list-features") {
        args = {"image", "features", binding.path};
    } else if (action == "feature-info") {
        args = {"image", "feature-info", binding.path, request["name"].asString()};
    } else if (action == "enable-feature") {
        args = {"image", "enable-feature", binding.path, request["name"].asString()};
    } else if (action == "disable-feature") {
        args = {"image", "disable-feature", binding.path, request["name"].asString()};
    } else if (action == "list-packages") {
        args = {"image", "packages", binding.path};
    } else if (action == "package-info") {
        args = {"image", "package-info", binding.path, request["name"].asString()};
    } else if (action == "add-package") {
        args = {"image", "add-package", binding.path, opt_path(request["packagePath"].asString())};
    } else if (action == "remove-package") {
        args = {"image", "remove-package", binding.path, request["name"].asString()};
        if (request.get("planOnly", false).asBool()) args.push_back("--plan");
    } else if (action == "add-appx") {
        args = {"image", "add-appx", binding.path, opt_path(request["bundlePath"].asString())};
        if (request["licensePath"].isString() && !request["licensePath"].asString().empty()) {
            args.push_back("--license");
            args.push_back(opt_path(request["licensePath"].asString()));
        } else {
            args.push_back("--skip-license");
        }
    } else if (action == "remove-appx") {
        args = {"image", "remove-appx", binding.path};
        for (const auto& pkg : request["packages"]) args.push_back(pkg.asString());
    } else if (action == "optimize-appx") {
        args = {"image", "optimize-appx", binding.path};
    } else if (action == "set-appx-data-file") {
        args = {"image", "set-appx-data-file", binding.path,
                request["packageName"].asString(), opt_path(request["dataPath"].asString())};
    } else if (action == "set-nonremovable-app") {
        args = {"image", "set-nonremovable-app", binding.path,
                request["packageFamily"].asString(), request["nonremovable"].asBool() ? "1" : "0"};
    } else if (action == "verify-disk") {
        args = {"verify", binding.path};
        if (request.get("dataOnly", false).asBool()) args.push_back("--data-only");
    } else if (action == "set-intl") {
        const auto field = request["field"].asString();
        std::string sub;
        if (field == "all") sub = "set-all-intl";
        else if (field == "ui-lang") sub = "set-ui-lang";
        else if (field == "sys-ui-lang") sub = "set-sys-ui-lang";
        else if (field == "user-locale") sub = "set-user-locale";
        else if (field == "sys-locale") sub = "set-sys-locale";
        else if (field == "input-locale") sub = "set-input-locale";
        else if (field == "timezone") sub = "set-timezone";
        else sub = "set-layered-driver";
        args = {"image", sub, binding.path, request["value"].asString()};
    } else if (action == "set-edition") {
        args = {"image", "set-edition", binding.path,
                request["edition"].asString(), request["productKey"].asString()};
    } else if (action == "set-reserved-storage") {
        args = {"image", "set-reserved-storage", binding.path,
                request["enabled"].asBool() ? "enabled" : "disabled"};
    } else if (action == "component-maintenance") {
        const auto mode = request["mode"].asString();
        if (mode == "analyze") args = {"image", "analyze-components", binding.path};
        else if (mode == "cleanup") args = {"image", "cleanup-components", binding.path};
        else if (mode == "cleanup-reset-base") args = {"image", "cleanup-components", binding.path, "--reset-base"};
        else if (mode == "check-health") args = {"image", "check-health", binding.path};
        else if (mode == "scan-health") args = {"image", "scan-health", binding.path};
        else if (mode == "scan-health-readonly") args = {"image", "scan-health", binding.path, "--no-write"};
        else args = {"image", "revert-pending", binding.path};
    } else if (action == "reg-list") {
        args = {"image", "reg-list", binding.path, request["key"].asString()};
    } else if (action == "reg-create-key") {
        args = {"image", "reg-create-key", binding.path, request["key"].asString()};
    } else if (action == "reg-delete-key") {
        args = {"image", "reg-delete-key", binding.path, request["key"].asString()};
    } else if (action == "reg-delete-value") {
        args = {"image", "reg-delete-value", binding.path,
                request["key"].asString(), request["name"].asString()};
    } else if (action == "set-registry") {
        args = {"image", "set-registry", binding.path,
                request["key"].asString(), request["name"].asString(),
                request["valueType"].asString(), request["data"].asString()};
    } else if (action == "add-certificate") {
        args = {"image", "add-certificate", binding.path, opt_path(request["certPath"].asString())};
        for (const auto& store : request["stores"]) args.push_back(store.asString());
    } else if (action == "set-unattend") {
        args = {"image", "set-unattend", binding.path, opt_path(request["unattendPath"].asString())};
    } else if (action == "apply-unattend") {
        args = {"image", "apply-unattend", binding.path, opt_path(request["unattendPath"].asString())};
    } else if (action == "reset-specialize") {
        args = {"image", "reset-specialize", binding.path};
    } else if (action == "get-default-associations") {
        args = {"image", "default-app-associations", binding.path};
    } else if (action == "import-default-associations") {
        args = {"image", "import-default-app-associations", binding.path, opt_path(request["filePath"].asString())};
    } else if (action == "remove-default-associations") {
        args = {"image", "remove-default-app-associations", binding.path};
    } else if (action == "disk-fs-write") {
        args = {"fs", "put", binding.path, request["partition"].asString(),
                opt_path(request["sourcePath"].asString()), request["path"].asString(), "--overwrite"};
    } else if (action == "disk-fs-mkdir") {
        args = {"fs", "mkdir", binding.path, request["partition"].asString(),
                request["path"].asString(), "--parents"};
    } else if (action == "disk-fs-delete") {
        args = {"fs", "rm", binding.path, request["partition"].asString(),
                request["path"].asString(), "--recursive"};
    } else if (action == "disk-fs-rename") {
        args = {"fs", "mv", binding.path, request["partition"].asString(),
                request["path"].asString(), request["newPath"].asString()};
    } else if (action == "disk-fs-clear-dirty") {
        args = {"fs", "clear-dirty", binding.path, request["partition"].asString()};
    } else {
        return TaskCompletion::failure(ErrorCode::invalid_argument, "Unsupported Windows operation");
    }

    control.progress({action, "items", 0, std::nullopt});
    const auto outcome = run_wintool(tool, args, false, control, *stopping_);
    if (outcome.cancelled) return TaskCompletion::cancelled();
    if (outcome.exit_code != 0) {
        return wintool_failure(outcome, "wintool " + action + " failed", action, disk_id);
    }

    Json::Value result(Json::objectValue);
    result["action"] = action;
    result["diskId"] = disk_id;
    if (action == "export-driver") result["outputPath"] = request["outputDir"].asString();
    Json::Value parsed;
    if (parse_json_object(outcome.stdout_text, parsed)) {
        // Bound large arrays/strings so task result always fits inside the 256 KiB IPC budget.
        if (parsed["corrupt"].isArray() && parsed["corrupt"].size() > 100) {
            Json::Value trimmed(Json::arrayValue);
            for (Json::ArrayIndex i = 0; i < 100; ++i) trimmed.append(parsed["corrupt"][i]);
            parsed["corrupt"] = std::move(trimmed);
            parsed["corrupt_truncated"] = true;
        }
        if (parsed["content"].isString() && parsed["content"].asString().size() > 32768) {
            parsed["content"] = parsed["content"].asString().substr(0, 32768);
            parsed["content_truncated"] = true;
        }
        if (parsed["packages"].isArray() && parsed["packages"].size() > 1200) {
            Json::Value trimmed(Json::arrayValue);
            for (Json::ArrayIndex i = 0; i < 1200; ++i) trimmed.append(parsed["packages"][i]);
            parsed["packages"] = std::move(trimmed);
            parsed["packages_truncated"] = true;
        }
        if (parsed["features"].isArray() && parsed["features"].size() > 1200) {
            Json::Value trimmed(Json::arrayValue);
            for (Json::ArrayIndex i = 0; i < 1200; ++i) trimmed.append(parsed["features"][i]);
            parsed["features"] = std::move(trimmed);
            parsed["features_truncated"] = true;
        }
        result["payload"] = std::move(parsed);
    }
    result["message"] = "Completed " + action;
    return TaskCompletion::success(std::move(result));
}

} // namespace droidvm::pkg
