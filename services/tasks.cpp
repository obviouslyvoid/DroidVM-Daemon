// SPDX-License-Identifier: GPL-3.0-or-later
#include "tasks.h"
#include "config_snapshot.h"
#include "common/identity.h"
#include "common/wire.h"
#include <algorithm>
#include <condition_variable>
#include <deque>
#include <limits>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>

namespace droidvm {
bool task_terminal(TaskState state) {
    return state == TaskState::succeeded || state == TaskState::failed || state == TaskState::cancelled;
}
const char* task_state_name(TaskState state) {
    switch (state) {
        case TaskState::queued: return "queued";
        case TaskState::running: return "running";
        case TaskState::cancelling: return "cancelling";
        case TaskState::succeeded: return "succeeded";
        case TaskState::failed: return "failed";
        case TaskState::cancelled: return "cancelled";
    }
    return "failed";
}
Json::Value task_summary(const TaskView& task) {
    Json::Value value;
    value["epoch"] = task.ref.epoch;
    value["task_id"] = task.ref.id;
    value["revision"] = std::to_string(task.revision);
    value["kind"] = task.kind;
    value["owner"] = task.owner;
    value["resource"] = task.resource;
    if (!task.request_id.empty()) value["request_id"] = task.request_id;
    value["state"] = task_state_name(task.state);
    value["cancellable"] = task.cancellable;
    value["phase"] = task.progress.phase;
    value["unit"] = task.progress.unit;
    value["completed"] = std::to_string(task.progress.completed);
    if (task.progress.total) value["total"] = std::to_string(*task.progress.total);
    if (task.progress.details.isObject() && !task.progress.details.empty()) value["details"] = task.progress.details;
    value["created_monotonic_ms"] = std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(task.created.time_since_epoch()).count());
    if (task.finished) value["finished_monotonic_ms"] = std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(task.finished->time_since_epoch()).count());
    const auto wall = [](std::chrono::system_clock::time_point time) {
        return std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(time.time_since_epoch()).count());
    };
    value["created_ms"] = wall(task.created_at);
    if (task.finished_at) value["finished_ms"] = wall(*task.finished_at);
    value["result_available"] = task.result_available || task.state == TaskState::succeeded;
    if (task.error) {
        value["error"]["code"] = error_code_name(*task.error);
        value["error"]["message"] = task.message;
    }
    return value;
}
TaskCompletion TaskCompletion::success(Json::Value value) {
    return {TaskState::succeeded, std::move(value), ErrorCode::internal, {}};
}
TaskCompletion TaskCompletion::failure(ErrorCode code, std::string message, Json::Value value) {
    return {TaskState::failed, std::move(value), code, std::move(message)};
}
TaskCompletion TaskCompletion::cancelled(Json::Value value) { return {TaskState::cancelled, std::move(value), ErrorCode::internal, {}}; }

namespace task_detail {
// A quota for bounded metadata + encoded result storage, not an RSS promise.
// Domain services separately bound their callback captures and working memory.
constexpr size_t metadata_reservation = 4096;
struct Record {
    TaskView view;
    std::string encoded;
    size_t result_limit = 0, reservation = 0;
    bool operation_cancellable = true;
    std::string request_signature;
};
struct Job { std::shared_ptr<Record> record; TaskService::Work work; std::function<void(bool)> direct; TaskService::Discarded discarded; };
struct Shared {
    std::mutex mutex;
    std::condition_variable ready;
    EventJournal events;
    const std::string epoch;
    TaskLimits limits;
    TaskService::Now now;
    std::unordered_map<std::string, std::shared_ptr<Record>> records;
    std::shared_ptr<const Json::Value> network_config;
    std::shared_ptr<const VmConfigSnapshot> vm_config;
    std::shared_ptr<const DiskConfigSnapshot> disk_config;
    std::deque<Job> queue;
    std::deque<Job> background_queue;
    size_t reserved = 0;
    bool stopping = false;
    TaskService::ReceiptObserver receipt_observer;
    std::string receipt_host;
    std::function<Json::Value(const CallContext&, const std::string&)> receipt_lookup;
    Shared(TaskLimits limits, TaskService::Now now, EventLimits event_limits)
        : events(event_limits, now), epoch(events.epoch()), limits(limits), now(std::move(now)) {}
    void changed(Record& record) noexcept {
        record.view.revision = events.sequence() == std::numeric_limits<uint64_t>::max() ? events.sequence() : events.sequence() + 1;
        try { events.publish("task.changed", record.view.ref.id, record.view.owner, task_summary(record.view)); }
        catch (...) { events.missed(); }
    }
    void reap() {
        const auto time = now();
        for (auto it = records.begin(); it != records.end();) {
            const auto& record = *it->second;
            if (record.view.finished && time - *record.view.finished >= limits.retention) {
                try {
                    Json::Value removed;
                    removed["task_id"] = record.view.ref.id;
                    events.publish("task.removed", record.view.ref.id, record.view.owner, removed);
                } catch (...) { events.missed(); }
                reserved -= record.reservation;
                it = records.erase(it);
            } else ++it;
        }
    }
    void finish(Record& record, TaskState state) {
        record.view.state = state;
        record.view.cancellable = false;
        record.view.finished = now();
        record.view.finished_at = std::max(std::chrono::system_clock::now(), record.view.created_at);
        // Only the result itself is kept, not the space set aside for the largest one.
        if (!record.view.result_available) record.encoded.clear();
        record.encoded.shrink_to_fit();
        const auto kept = std::min(record.reservation,
            metadata_reservation + record.encoded.size() + record.request_signature.size());
        reserved -= record.reservation - kept;
        record.reservation = kept;
        changed(record);
    }
};
}
namespace {
void require_access(const CallContext& caller) {
    if (!caller.authenticated) throw ServiceError(ErrorCode::unauthenticated, "Authentication required");
    if (!caller.manage_tasks) throw ServiceError(ErrorCode::permission_denied, "Task permission required");
    if (caller.principal.empty() || caller.principal.size() > 128)
        throw ServiceError(ErrorCode::invalid_argument, "Invalid principal");
}
task_detail::Record& find(task_detail::Shared& shared, const CallContext& caller, const TaskRef& ref) {
    if (ref.epoch != shared.epoch) throw ServiceError(ErrorCode::task_epoch_mismatch, "Task belongs to another daemon epoch");
    shared.reap();
    auto found = shared.records.find(ref.id);
    if (found == shared.records.end()) throw ServiceError(ErrorCode::task_not_found, "Task not found");
    auto& record = *found->second;
    if (!caller.administrator && record.view.owner != caller.principal)
        throw ServiceError(ErrorCode::permission_denied, "Task belongs to another principal");
    return record;
}
TaskView view(const task_detail::Record& record) {
    auto result = record.view;
    if (!record.encoded.empty()) result.result = wire::parse(record.encoded);
    return result;
}
}
TaskControl::TaskControl(std::shared_ptr<task_detail::Shared> shared, std::shared_ptr<task_detail::Record> record)
    : shared_(std::move(shared)), record_(std::move(record)) {}
TaskRef TaskControl::ref() const { return record_->view.ref; } // Immutable after admission.
bool TaskControl::cancellation_requested() const {
    std::lock_guard lock(shared_->mutex);
    return record_->view.state == TaskState::cancelling;
}
bool TaskControl::enter_commit() {
    std::lock_guard lock(shared_->mutex);
    if (record_->view.state != TaskState::running) return false;
    if (record_->view.cancellable) {
        record_->view.cancellable = false;
        shared_->changed(*record_);
    }
    return true;
}
void TaskControl::progress(TaskProgress value) {
    if (value.phase.size() > 128 || value.unit.size() > 32 || (value.total && value.completed > *value.total))
        throw ServiceError(ErrorCode::invalid_argument, "Invalid task progress");
    std::lock_guard lock(shared_->mutex);
    if (task_terminal(record_->view.state)) throw ServiceError(ErrorCode::internal, "Task already finished");
    const auto& previous = record_->view.progress;
    if (previous.phase == value.phase && previous.unit == value.unit && value.completed < previous.completed)
        throw ServiceError(ErrorCode::invalid_argument, "Task progress moved backwards");
    record_->view.progress = std::move(value);
    shared_->changed(*record_);
}

struct TaskService::Impl {
    std::shared_ptr<task_detail::Shared> shared;
    std::vector<std::thread> workers;
    std::mutex join_mutex;
    Impl(TaskLimits limits, Now now, EventLimits event_limits) : shared(std::make_shared<task_detail::Shared>(limits, std::move(now), event_limits)) {
        if (!limits.workers || limits.workers > 64 || limits.background_workers > 64 - limits.workers || !limits.queued || !limits.records ||
            limits.max_result_bytes < 4 || limits.max_result_bytes > wire::max_payload ||
            limits.retained_bytes < task_detail::metadata_reservation + 4 ||
            limits.retention < std::chrono::milliseconds::zero() || !shared->now || event_limits.max_event_bytes < (16u << 10))
            throw ServiceError(ErrorCode::invalid_argument, "Invalid task limits");
        workers.reserve(limits.workers + limits.background_workers);
        try {
            for (size_t i = 0; i < limits.workers; ++i) workers.emplace_back([this] { run(false); });
            for (size_t i = 0; i < limits.background_workers; ++i) workers.emplace_back([this] { run(true); });
        } catch (...) {
            shutdown();
            throw;
        }
    }
    void run(bool background) {
        auto& queue = background ? shared->background_queue : shared->queue;
        for (;;) {
            task_detail::Job job;
            ReceiptObserver observer;
            TaskView starting;
            {
                std::unique_lock lock(shared->mutex);
                shared->ready.wait(lock, [&] { return shared->stopping || !queue.empty(); });
                if (queue.empty()) return;
                job = std::move(queue.front());
                queue.pop_front();
                if (job.record) {
                    job.record->view.state = TaskState::running;
                    job.record->view.cancellable = job.record->operation_cancellable;
                    shared->changed(*job.record);
                    observer = shared->receipt_observer;
                    if (observer) starting = job.record->view;
                }
            }
            if (job.direct) { try { job.direct(false); } catch (...) {} continue; }
            TaskControl control(shared, job.record);
            TaskCompletion completion = TaskCompletion::failure(ErrorCode::internal, "Task failed");
            std::string encoded;
            try {
                if (observer) observer(starting);
                completion = job.work(control);
                if (task_terminal(completion.state) && (completion.state == TaskState::succeeded || !completion.result.isNull())) {
                    try { encoded = wire::stringify_bounded(completion.result, job.record->result_limit); }
                    catch (const std::length_error&) {
                        completion = TaskCompletion::failure(ErrorCode::resource_exhausted, "Task result exceeds its reserved size");
                    }
                }
            } catch (const ServiceError& error) {
                completion = TaskCompletion::failure(error.code(), error.what());
            } catch (...) {
                // Never expose arbitrary exception text, paths or credentials.
                completion = TaskCompletion::failure(ErrorCode::internal, "Task failed");
            }
            // Destroy domain captures before making their completed record eligible
            // for expiry. A callback destructor never runs under the service lock.
            job.work = {};
            TaskView completed;
            {
                std::lock_guard lock(shared->mutex);
                auto& record = *job.record;
                const bool cancelling = record.view.state == TaskState::cancelling;
                if ((completion.state == TaskState::succeeded && cancelling) ||
                    (completion.state == TaskState::cancelled && !cancelling) || !task_terminal(completion.state)) {
                    completion = TaskCompletion::failure(ErrorCode::internal, "Task did not acknowledge its cancellation state");
                    encoded.clear();
                }
                record.encoded.assign(encoded);
                record.view.result_available = !encoded.empty();
                if (completion.state == TaskState::failed) {
                    record.view.error = completion.error;
                    record.view.message = completion.message.substr(0, 512);
                }
                shared->finish(record, completion.state);
                if (observer) completed = view(record);
            }
            if (observer) { try { observer(completed); } catch (...) {} }
        }
    }
    void shutdown() {
        std::lock_guard join_lock(join_mutex);
        std::deque<task_detail::Job> discarded;
        std::deque<task_detail::Job> background_discarded;
        {
            std::lock_guard lock(shared->mutex);
            shared->stopping = true;
            discarded.swap(shared->queue);
            background_discarded.swap(shared->background_queue);
            for (auto& job : discarded) if (job.record) shared->finish(*job.record, TaskState::cancelled);
            for (auto& job : background_discarded) shared->finish(*job.record, TaskState::cancelled);
            for (auto& [id, record] : shared->records) {
                if (record->view.state == TaskState::running && record->view.cancellable) {
                    record->view.state = TaskState::cancelling;
                    record->view.cancellable = false;
                    shared->changed(*record);
                }
            }
        }
        shared->ready.notify_all();
        for (auto& job : discarded) if (job.direct) { try { job.direct(true); } catch (...) {} }
        for (auto* queue : {&discarded, &background_discarded})
            for (auto& job : *queue) if (job.discarded) { try { job.discarded(job.record->view.ref); } catch (...) {} }
        discarded.clear();
        background_discarded.clear();
        for (auto& worker : workers) if (worker.joinable()) worker.join();
    }
};
TaskService::TaskService(TaskLimits limits, Now now, EventLimits event_limits, std::shared_ptr<ConfigurationGate> config_gate)
    : impl_(std::make_unique<Impl>(limits, std::move(now), event_limits)), config_gate_(std::move(config_gate)) {}
TaskService::~TaskService() { impl_->shutdown(); }
void TaskService::shutdown() { impl_->shutdown(); }
const std::string& TaskService::epoch() const { return impl_->shared->epoch; }
TaskRef TaskService::submit(const CallContext& caller, TaskSpec spec, Work work, Discarded discarded) {
    require_access(caller);
    auto& shared = *impl_->shared;
    if (spec.kind.empty() || spec.kind.size() > 64 || spec.resource.size() > 256 || !work ||
        spec.result_bytes < 4 || spec.result_bytes > shared.limits.max_result_bytes ||
        (spec.background && !shared.limits.background_workers) || spec.request_id.size() > 128 ||
        spec.request_signature.size() > TaskSpec::max_signature_bytes || (spec.request_id.empty() != spec.request_signature.empty()))
        throw ServiceError(ErrorCode::invalid_argument, "Invalid task specification");
    std::unique_lock lock(shared.mutex);
    if (shared.stopping) throw ServiceError(ErrorCode::unavailable, "Task service is stopping");
    shared.reap();
    if (!spec.request_id.empty()) for (const auto& [id, existing] : shared.records) {
        if (existing->view.owner != caller.principal || existing->view.request_id != spec.request_id) continue;
        if (existing->view.kind != spec.kind || existing->view.resource != spec.resource || existing->request_signature != spec.request_signature)
            throw ServiceError(ErrorCode::conflict, "Request ID already belongs to another operation");
        return existing->view.ref;
    }
    const size_t reservation = task_detail::metadata_reservation + spec.result_bytes + spec.request_signature.size();
    if (shared.queue.size() + shared.background_queue.size() >= shared.limits.queued || shared.records.size() >= shared.limits.records ||
        reservation > shared.limits.retained_bytes - shared.reserved)
        throw ServiceError(ErrorCode::resource_exhausted, "Task capacity exhausted");
    auto record = std::make_shared<task_detail::Record>();
    record->view.ref = {shared.epoch, random_id(true)};
    record->view.kind = std::move(spec.kind);
    record->view.resource = std::move(spec.resource);
    record->view.owner = caller.principal;
    record->view.request_id = std::move(spec.request_id);
    record->request_signature = std::move(spec.request_signature);
    record->view.created = shared.now();
    record->view.created_at = std::chrono::system_clock::now();
    record->operation_cancellable = spec.cancellable;
    record->result_limit = spec.result_bytes;
    record->reservation = reservation;
    record->encoded.reserve(spec.result_bytes);
    const auto ref = record->view.ref;
    const auto [entry, inserted] = shared.records.emplace(ref.id, record);
    if (!inserted) throw ServiceError(ErrorCode::internal, "Task ID collision");
    auto& queue = spec.background ? shared.background_queue : shared.queue;
    try { queue.push_back({record, std::move(work), {}, std::move(discarded)}); }
    catch (...) { shared.records.erase(entry); throw; }
    shared.reserved += reservation;
    shared.changed(*record);
    lock.unlock();
    shared.ready.notify_all();
    return ref;
}
void TaskService::post(const CallContext& caller, std::function<void(bool)> work) {
    require_access(caller);
    if (!work) throw ServiceError(ErrorCode::invalid_argument, "Missing work callback");
    auto& shared = *impl_->shared;
    {
        std::lock_guard lock(shared.mutex);
        if (shared.stopping) throw ServiceError(ErrorCode::unavailable, "Task service is stopping");
        if (shared.queue.size() + shared.background_queue.size() >= shared.limits.queued) throw ServiceError(ErrorCode::resource_exhausted, "Worker queue is full");
        shared.queue.push_back({{}, {}, std::move(work), {}});
    }
    shared.ready.notify_all();
}
TaskView TaskService::get(const CallContext& caller, const TaskRef& ref) {
    require_access(caller);
    auto& shared = *impl_->shared;
    std::lock_guard lock(shared.mutex);
    return view(find(shared, caller, ref));
}
std::optional<TaskView> TaskService::find_request(const CallContext& caller, const std::string& request_id) {
    require_access(caller);
    if (request_id.empty() || request_id.size() > 128) throw ServiceError(ErrorCode::invalid_argument, "Invalid request ID");
    auto& shared = *impl_->shared;
    std::lock_guard lock(shared.mutex);
    shared.reap();
    for (const auto& [id, record] : shared.records)
        if (record->view.owner == caller.principal && record->view.request_id == request_id) return view(*record);
    return {}; // Missing/expired does not prove that an operation never ran.
}
std::optional<TaskView> TaskService::find_request_for_recovery(const CallContext& caller, const std::string& request_id) {
    require_access(caller);
    if (!caller.administrator) throw ServiceError(ErrorCode::permission_denied, "Recovery permission required");
    if (request_id.empty() || request_id.size() > 128) throw ServiceError(ErrorCode::invalid_argument, "Invalid request ID");
    auto& shared = *impl_->shared;
    std::lock_guard lock(shared.mutex);
    shared.reap();
    std::optional<TaskView> result;
    for (const auto& [id, record] : shared.records) if (record->view.request_id == request_id) {
        if (result) throw ServiceError(ErrorCode::conflict, "Ambiguous recovery request");
        result = view(*record);
    }
    return result;
}
void TaskService::observe_receipts(ReceiptObserver observer, std::string host_id,
        std::function<Json::Value(const CallContext&, const std::string&)> lookup) {
    auto& shared = *impl_->shared;
    std::lock_guard lock(shared.mutex);
    shared.receipt_observer = std::move(observer);
    shared.receipt_host = std::move(host_id);
    shared.receipt_lookup = std::move(lookup);
}
std::string TaskService::receipt_host_id() const {
    std::lock_guard lock(impl_->shared->mutex);
    return impl_->shared->receipt_host;
}
Json::Value TaskService::receipt(const CallContext& caller, const std::string& request_id) {
    require_access(caller);
    if (!caller.administrator) throw ServiceError(ErrorCode::permission_denied, "Recovery permission required");
    std::function<Json::Value(const CallContext&, const std::string&)> lookup;
    { std::lock_guard lock(impl_->shared->mutex); lookup = impl_->shared->receipt_lookup; }
    if (!lookup) throw ServiceError(ErrorCode::unavailable, "Recovery receipts unavailable");
    return lookup(caller, request_id);
}
TaskView TaskService::cancel(const CallContext& caller, const TaskRef& ref) {
    require_access(caller);
    auto& shared = *impl_->shared;
    Work discarded;
    Discarded notify_discarded;
    std::unique_lock lock(shared.mutex);
    auto& record = find(shared, caller, ref);
    if (task_terminal(record.view.state) || record.view.state == TaskState::cancelling) return view(record);
    // Queued work has no side effects and is always cancellable.
    if (record.view.state == TaskState::queued) {
        auto* queue = &shared.queue;
        auto found = std::find_if(queue->begin(), queue->end(), [&](const auto& job) { return job.record.get() == &record; });
        if (found == queue->end()) {
            queue = &shared.background_queue;
            found = std::find_if(queue->begin(), queue->end(), [&](const auto& job) { return job.record.get() == &record; });
        }
        if (found == queue->end()) throw ServiceError(ErrorCode::internal, "Queued task has no work");
        discarded = std::move(found->work);
        notify_discarded = std::move(found->discarded);
        queue->erase(found);
        shared.finish(record, TaskState::cancelled);
    } else {
        if (!record.view.cancellable) throw ServiceError(ErrorCode::not_cancellable, "Task has entered a non-cancellable operation");
        record.view.state = TaskState::cancelling;
        record.view.cancellable = false;
        shared.changed(record);
    }
    auto result = view(record);
    lock.unlock();
    if (notify_discarded) { try { notify_discarded(ref); } catch (...) {} }
    return result;
}
void TaskService::publish_vm_config(std::shared_ptr<const VmConfigSnapshot> snapshot) noexcept {
    auto& shared = *impl_->shared;
    std::lock_guard lock(shared.mutex);
    shared.vm_config = std::move(snapshot);
    shared.events.publish("vm.config.invalidated", "vms", "system", Json::Value(), true);
}
namespace {
template<class View>
SnapshotPage configuration_document(EventJournal& events, const View& view, const CallContext& caller, size_t max_bytes) {
    Json::Value metadata;
    metadata["type"] = "metadata"; metadata["encoding"] = "base64-json";
    metadata["revision"] = view.revision; metadata["bytes"] = Json::UInt64(view.encoded->size());
    metadata["persisted"] = view.persisted; metadata["recovered"] = view.recovered;
    metadata["durability_uncertain"] = view.durability_uncertain;
    const EventScope scope{caller.principal, caller.administrator};
    auto id = events.snapshot_document(scope, view.encoded, wire::stringify(metadata));
    try { return events.page(scope, id, 0, max_bytes); }
    catch (...) { events.release_snapshot(scope, id); throw; }
}
}
SnapshotPage TaskService::vm_config_snapshot(const CallContext& caller, size_t max_bytes) {
    require_access(caller);
    if (!caller.administrator) throw ServiceError(ErrorCode::permission_denied, "Administrator permission required");
    auto admission = ConfigurationGate::enter(config_gate_);
    auto& shared = *impl_->shared;
    std::lock_guard lock(shared.mutex);
    if (!shared.vm_config) throw ServiceError(ErrorCode::unavailable, "VM configuration view unavailable");
    const auto& view = *shared.vm_config;
    return configuration_document(shared.events, view, caller, max_bytes);
}
void TaskService::publish_disk_config(std::shared_ptr<const DiskConfigSnapshot> snapshot) noexcept {
    auto& shared = *impl_->shared;
    std::lock_guard lock(shared.mutex);
    shared.disk_config = std::move(snapshot);
    shared.events.publish("disk.config.invalidated", "disks", "system", Json::Value(), true);
}
SnapshotPage TaskService::disk_config_snapshot(const CallContext& caller, size_t max_bytes) {
    require_access(caller);
    if (!caller.administrator) throw ServiceError(ErrorCode::permission_denied, "Administrator permission required");
    auto admission = ConfigurationGate::enter(config_gate_);
    auto& shared = *impl_->shared;
    std::lock_guard lock(shared.mutex);
    if (!shared.disk_config) throw ServiceError(ErrorCode::unavailable, "Disk configuration view unavailable");
    const auto& view = *shared.disk_config;
    return configuration_document(shared.events, view, caller, max_bytes);
}
void TaskService::publish_network_config(std::shared_ptr<const Json::Value> rows) noexcept {
    auto& shared = *impl_->shared;
    std::lock_guard lock(shared.mutex);
    shared.network_config = std::move(rows);
    // Invalidation rather than inline configuration: large configs must never
    // overflow the bounded event history. Subscribers fetch a fresh fixed view.
    shared.events.publish("network.config.invalidated", "networks", "system", Json::Value(), true);
}
SnapshotPage TaskService::network_config_document(const CallContext& caller, size_t max_bytes) {
    require_access(caller);
    if (!caller.administrator) throw ServiceError(ErrorCode::permission_denied, "Administrator permission required");
    auto admission = ConfigurationGate::enter(config_gate_);
    auto& shared = *impl_->shared;
    std::lock_guard lock(shared.mutex);
    if (!shared.network_config) throw ServiceError(ErrorCode::unavailable, "Network configuration view unavailable");
    Json::Value document;
    document["networks"] = *shared.network_config;
    std::shared_ptr<const std::string> encoded;
    try { encoded = std::make_shared<const std::string>(wire::stringify_bounded(document, 8u << 20)); }
    catch (const std::length_error&) { throw ServiceError(ErrorCode::resource_exhausted, "Network configuration exceeds document limit"); }
    Json::Value metadata;
    metadata["type"] = "metadata"; metadata["encoding"] = "base64-json";
    metadata["resource"] = "networks";
    metadata["bytes"] = Json::UInt64(encoded->size());
    const EventScope scope{caller.principal, caller.administrator};
    auto id = shared.events.snapshot_document(scope, std::move(encoded), wire::stringify(metadata));
    try { return shared.events.page(scope, id, 0, max_bytes); }
    catch (...) { shared.events.release_snapshot(scope, id); throw; }
}
SnapshotPage TaskService::network_config_snapshot(const CallContext& caller, size_t max_bytes) {
    require_access(caller);
    if (!caller.administrator) throw ServiceError(ErrorCode::permission_denied, "Administrator permission required");
    auto admission = ConfigurationGate::enter(config_gate_);
    auto& shared = *impl_->shared;
    std::lock_guard lock(shared.mutex);
    if (!shared.network_config) throw ServiceError(ErrorCode::unavailable, "Network configuration view unavailable");
    std::vector<std::string> items;
    size_t bytes = 256 + caller.principal.size();
    for (const auto& row : *shared.network_config) {
        std::string item;
        try { item = wire::stringify_bounded(row, shared.events.limits().max_snapshot_item_bytes); }
        catch (const std::length_error&) { throw ServiceError(ErrorCode::resource_exhausted, "Network configuration exceeds snapshot row limit"); }
        item = std::string(item.data(), item.size());
        if (bytes > shared.events.limits().max_snapshot_bytes ||
            item.capacity() + 64 > shared.events.limits().max_snapshot_bytes - bytes)
            throw ServiceError(ErrorCode::resource_exhausted, "Network snapshot capacity exhausted");
        bytes += item.capacity() + 64;
        items.push_back(std::move(item));
    }
    const EventScope scope{caller.principal, caller.administrator};
    auto id = shared.events.snapshot(scope, std::move(items));
    try { return shared.events.page(scope, id, 0, max_bytes); }
    catch (...) { shared.events.release_snapshot(scope, id); throw; }
}
SnapshotPage TaskService::snapshot(const CallContext& caller, size_t max_bytes) {
    require_access(caller);
    auto& shared = *impl_->shared;
    std::lock_guard lock(shared.mutex);
    shared.reap();
    std::vector<std::string> items;
    size_t bytes = 256 + caller.principal.size();
    for (const auto& [id, record] : shared.records) {
        if (!caller.administrator && record->view.owner != caller.principal) continue;
        auto item = wire::stringify_bounded(task_summary(record->view), shared.events.limits().max_event_bytes);
        if (item.capacity() + 64 > shared.events.limits().max_snapshot_bytes - bytes)
            throw ServiceError(ErrorCode::resource_exhausted, "Task snapshot capacity exhausted");
        bytes += item.capacity() + 64;
        items.push_back(std::move(item));
    }
    std::sort(items.begin(), items.end());
    const EventScope scope{caller.principal, caller.administrator};
    auto id = shared.events.snapshot(scope, std::move(items));
    try { return shared.events.page(scope, id, 0, max_bytes); }
    catch (...) { shared.events.release_snapshot(scope, id); throw; }
}
SnapshotPage TaskService::snapshot_page(const CallContext& caller, const std::string& id, size_t offset, size_t max_bytes) {
    require_access(caller);
    auto& shared = *impl_->shared;
    std::lock_guard lock(shared.mutex);
    return shared.events.page({caller.principal, caller.administrator}, id, offset, max_bytes);
}
void TaskService::release_snapshot(const CallContext& caller, const std::string& id) {
    require_access(caller);
    auto& shared = *impl_->shared;
    std::lock_guard lock(shared.mutex);
    shared.events.release_snapshot({caller.principal, caller.administrator}, id);
}
EventCursor TaskService::event_cursor(const CallContext& caller) {
    require_access(caller);
    auto& shared = *impl_->shared;
    std::lock_guard lock(shared.mutex);
    shared.reap();
    return {shared.events.epoch(), shared.events.sequence()};
}
void TaskService::publish_vm_runtime(const std::string& id) noexcept {
    auto& shared = *impl_->shared;
    std::lock_guard lock(shared.mutex);
    shared.events.publish("vm.runtime.invalidated", id, "local-admin", Json::Value(), true);
}
std::string TaskService::subscribe(const CallContext& caller, const EventCursor& cursor) {
    require_access(caller);
    auto& shared = *impl_->shared;
    std::lock_guard lock(shared.mutex);
    shared.reap();
    return shared.events.subscribe({caller.principal, caller.administrator}, cursor);
}
EventBatch TaskService::poll(const CallContext& caller, const std::string& id, size_t max_events, size_t max_bytes) {
    require_access(caller);
    auto& shared = *impl_->shared;
    std::lock_guard lock(shared.mutex);
    shared.reap();
    return shared.events.poll({caller.principal, caller.administrator}, id, max_events, max_bytes);
}
void TaskService::unsubscribe(const CallContext& caller, const std::string& id) {
    require_access(caller);
    auto& shared = *impl_->shared;
    std::lock_guard lock(shared.mutex);
    shared.events.unsubscribe({caller.principal, caller.administrator}, id);
}
}
