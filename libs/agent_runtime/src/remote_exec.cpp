#include "agent_runtime.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <thread>
#include <nlohmann/json.hpp>

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#else
#include <pwd.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
#endif

namespace crossdesk::agent_detail {
namespace {
using Clock = std::chrono::steady_clock;
using Millis = std::chrono::milliseconds;
constexpr size_t kOutputLimit = 2 * 1024 * 1024;

bool Allowed(const std::string& command) {
  return command == "hostname" || command == "uname" ||
         command == "whoami" || command == "uptime";
}

// Match the complete request and use native APIs. There is no shell, expansion,
// PATH lookup, profile execution or user-specified working directory.
std::string Diagnostic(const std::string& command) {
#ifdef _WIN32
  if (command == "uname") return "Windows_NT\n";
  if (command == "uptime") return std::to_string(GetTickCount64() / 1000) + " seconds\n";
  wchar_t text[512]{};
  DWORD size = 512;
  if (command == "hostname") {
    if (!GetComputerNameW(text, &size)) throw Error{"DIAGNOSTIC_FAILED"};
  } else {
    size = GetEnvironmentVariableW(L"USERNAME", text, 512);
    if (!size || size >= 512) throw Error{"DIAGNOSTIC_FAILED"};
  }
  char result[2048];
  int count = WideCharToMultiByte(CP_UTF8, 0, text, static_cast<int>(size),
                                  result, sizeof(result), nullptr, nullptr);
  if (count > 0) return std::string(result, count) + "\n";
#else
  if (command == "hostname" || command == "uname") {
    struct utsname names{};
    if (uname(&names) == 0)
      return std::string(command == "hostname" ? names.nodename : names.sysname) + "\n";
  } else if (command == "whoami") {
    struct passwd entry{}, *found = nullptr;
    std::array<char, 16384> buffer{};
    if (!getpwuid_r(geteuid(), &entry, buffer.data(), buffer.size(), &found) && found)
      return std::string(found->pw_name) + "\n";
  } else if (command == "uptime") {
    timespec ts{};
    if (!clock_gettime(CLOCK_MONOTONIC, &ts))
      return std::to_string(ts.tv_sec) + " seconds\n";
  }
#endif
  throw Error{"DIAGNOSTIC_FAILED"};
}

struct Job {
  std::string peer, id, operation, command, out, err;
  Clock::time_point started = Clock::now(), ended;
  bool done = false, truncated = false;

  Json Snapshot(bool drain) {
    const auto elapsed = std::chrono::duration_cast<Millis>((done ? ended : Clock::now()) - started);
    Json result{{"job_id", id}, {"status", !done ? "running" : err.empty() ? "completed" : "failed"},
                {"exit_code", !done ? -1 : err.empty() ? 0 : 1}, {"stdout", out},
                {"stderr", err}, {"truncated", truncated}, {"duration_ms", elapsed.count()}};
    if (drain) out.clear();
    return result;
  }
};
}  // namespace

struct DiagnosticJobs::State {
  std::mutex mutex;
  std::condition_variable ready, finished;
  std::deque<std::shared_ptr<Job>> jobs;
  std::deque<std::shared_ptr<Job>> queue;
  bool stopping = false;
  uint64_t sequence = 0;
  std::thread worker{[this] { Run(); }};

  ~State() {
    {
      std::lock_guard lock(mutex);
      stopping = true;
    }
    ready.notify_all();
    worker.join();
  }

  void Run() {
    std::unique_lock lock(mutex);
    for (;;) {
      ready.wait(lock, [&] { return stopping || !queue.empty(); });
      if (stopping) return;
      auto job = queue.front();
      queue.pop_front();
      if (job->done) continue;
      lock.unlock();
      std::string output, error;
      try {
        output = Diagnostic(job->command);
      } catch (...) {
        error = "DIAGNOSTIC_FAILED";
      }
      lock.lock();
      if (!job->done) {
        job->truncated = output.size() > kOutputLimit;
        job->out = output.substr(0, kOutputLimit);
        job->err = std::move(error);
        job->done = true;
        job->ended = Clock::now();
      }
      finished.notify_all();
    }
  }
};

DiagnosticJobs::DiagnosticJobs() : state_(std::make_unique<State>()) {}
DiagnosticJobs::~DiagnosticJobs() = default;

Json DiagnosticJobs::Request(const std::string& peer, const std::string& method,
                             const Json& params) {
  auto& state = *state_;
  const bool run = method == "exec_run";
  const auto operation = params.value("operation_id", "");
  const auto id = params.value("job_id", "");
  const auto command = params.value("command", "");
  if (operation.size() > 128 || (run && !id.empty()) ||
      (!run && operation.empty() && id.empty())) throw Error{"INVALID_ARGUMENT"};
  if (run && (params.value("mode", "diagnostic") != "diagnostic" ||
              !Allowed(command) || !params.value("cwd", "").empty()))
    throw Error{"COMMAND_NOT_ALLOWLISTED"};
  const auto timeout = params.value("timeout_ms", int64_t{5000});
  if (timeout < 0 || timeout > 60000) throw Error{"INVALID_ARGUMENT"};
  std::unique_lock lock(state.mutex);
  std::shared_ptr<Job> job;
  for (auto& item : state.jobs) {
    if (item->peer == peer && (!id.empty() ? id == item->id :
                               !operation.empty() && operation == item->operation)) {
      job = item;
      break;
    }
  }
  if (job && ((!operation.empty() && operation != job->operation) ||
              (run && command != job->command))) throw Error{"OPERATION_CONFLICT"};
  if (run) {
    if (!job) {
      if (state.jobs.size() >= 128) {
        auto evict = std::find_if(state.jobs.begin(), state.jobs.end(),
                                  [](const auto& item) { return item->done; });
        if (evict == state.jobs.end()) throw Error{"BUSY"};
        state.jobs.erase(evict);
      }
      job = std::make_shared<Job>();
      job->peer = peer;
      job->id = std::to_string(++state.sequence);
      job->command = command;
      job->operation = operation;
      state.jobs.push_back(job);
      state.queue.push_back(job);
      state.ready.notify_one();
    }
    if (timeout) state.finished.wait_for(lock, Millis(timeout), [&] { return job->done; });
  } else if (!job) {
    throw Error{"JOB_NOT_FOUND"};
  } else if (method == "exec_cancel" && !job->done) {
    job->done = true;
    job->ended = Clock::now();
    job->err = "CANCELLED";
    state.finished.notify_all();
  }
  return job->Snapshot(method == "exec_output");
}
}  // namespace crossdesk::agent_detail
