#include "agent_runtime.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <thread>
#include <utility>

#include <nlohmann/json.hpp>
#include <openssl/rand.h>

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#else
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <poll.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace crossdesk::agent_detail {
namespace {
using Clock = std::chrono::steady_clock;
using Millis = std::chrono::milliseconds;
using namespace std::chrono_literals;
constexpr size_t kOutputLimit = 2 * 1024 * 1024;

std::string JobId() {
  std::array<unsigned char, 16> bytes{};
  if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1)
    throw Error{"INTERNAL_ERROR"};
  constexpr char hex[] = "0123456789abcdef";
  std::string id = "job_";
  for (auto byte : bytes) {
    id += hex[byte >> 4];
    id += hex[byte & 15];
  }
  return id;
}

using Arguments = std::vector<std::string>;

// Match whole invocations. In particular, hostname, date, ip and route also
// have mutating forms. Never pass arbitrary flags or operands to these tools.
Arguments Diagnostic(const std::string& command) {
  if (command.compare(0, 6, "sleep ") == 0) {
    const auto* begin = command.data() + 6;
    const auto* end = command.data() + command.size();
    int seconds = 0;
    auto parsed = std::from_chars(begin, end, seconds);
    if (parsed.ec == std::errc{} && parsed.ptr == end && seconds >= 1 && seconds <= 30)
      return {"sleep", std::to_string(seconds)};
  }
  for (const auto* name : {"hostname", "uname", "whoami", "uptime", "df", "ps", "ip",
                           "ss", "route", "date"}) {
    if (command == name) return {name};
  }
  throw Error{"COMMAND_NOT_ALLOWLISTED"};
}

struct Job {
  std::string id = JobId();
  std::string operation, mode, command, cwd;
  Arguments args;
  Clock::time_point started = Clock::now(), ended = (Clock::time_point::max)();
  std::atomic<bool> cancel{false};
  std::thread worker;
  int exit_code = -1;
  std::string out, err;
  size_t captured = 0;
  bool truncated = false;

  bool Done() const { return ended != (Clock::time_point::max)(); }

  // The limit is cumulative across both streams and all output drains.
  void Capture(bool error, const char* bytes, size_t count) {
    const auto keep = (std::min)(count, kOutputLimit - captured);
    (error ? err : out).append(bytes, keep);
    captured += keep;
    truncated |= keep < count;
  }

  Json Snapshot(bool drain) {
    const auto elapsed = std::chrono::duration_cast<Millis>((Done() ? ended : Clock::now()) - started);
    const char* status = !Done() ? "running" : cancel ? "cancelled" :
                         exit_code == 0 ? "completed" : "failed";
    Json result{{"job_id", id}, {"status", status}, {"exit_code", exit_code}, {"stdout", out},
                {"stderr", err}, {"truncated", truncated}, {"duration_ms", elapsed.count()}};
    if (drain) {
      out.clear();
      err.clear();
    }
    return result;
  }
};

#ifndef _WIN32
struct Pipe {
  int fd[2]{-1, -1};

  void Open() {
    if (pipe(fd) != 0) throw Error{"SPAWN_FAILED"};
    // A service may start with one or more standard descriptors closed.
    for (int& n : fd) {
      if (n > STDERR_FILENO) continue;
      const int copy = fcntl(n, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
      if (copy < 0) throw Error{"SPAWN_FAILED"};
      close(std::exchange(n, copy));
    }
    if (fcntl(fd[0], F_SETFD, FD_CLOEXEC) < 0 || fcntl(fd[1], F_SETFD, FD_CLOEXEC) < 0 ||
        fcntl(fd[0], F_SETFL, O_NONBLOCK) < 0)
      throw Error{"SPAWN_FAILED"};
  }
  void CloseWriter() { close(std::exchange(fd[1], -1)); }
  ~Pipe() {
    for (int n : fd) if (n >= 0) close(n);
  }
};

Arguments Invocation(const Job& job) {
  if (job.mode == "exec") return {"/bin/bash", "-lc", job.command};
  auto args = job.args;
  if (args[0] == "ps") args = {"ps", "-A", "-o", "pid,ppid,comm"};  // Omit command arguments.
#ifdef __APPLE__
  if (args[0] == "ip") return {"/sbin/ifconfig", "-a"};
  if (args[0] == "ss") return {"/usr/sbin/netstat", "-an"};
  if (args[0] == "route") return {"/usr/sbin/netstat", "-rn"};
#else
  if (args[0] == "ip") args.emplace_back("addr");
  if (args[0] == "route" && access("/sbin/route", X_OK) && access("/usr/sbin/route", X_OK))
    args = {"ip", "route"};
#endif
  for (const auto* dir : {"/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/"}) {
    auto path = dir + args[0];
    if (access(path.c_str(), X_OK) == 0) {
      args[0] = std::move(path);
      return args;
    }
  }
  throw Error{"DIAGNOSTIC_FAILED"};
}

pid_t Spawn(const Job& job, Pipe& out, Pipe& err) {
  auto args = Invocation(job);
  std::vector<char*> argv;
  for (auto& arg : args) argv.push_back(arg.data());
  argv.push_back(nullptr);
  auto* const command = argv.data();
  const char* cwd = job.cwd.empty() ? nullptr : job.cwd.c_str();
  // Serialize pipe creation and fork on platforms without pipe2(O_CLOEXEC).
  static std::mutex spawning;
  std::lock_guard lock(spawning);
  out.Open();
  err.Open();
  const pid_t pid = fork();
  if (pid < 0) throw Error{"SPAWN_FAILED"};
  if (pid == 0) {
    // Only async-signal-safe operations between fork and exec.
    const int input = open("/dev/null", O_RDONLY);
    if (setpgid(0, 0) || input < 0 || dup2(input, STDIN_FILENO) < 0 ||
        dup2(out.fd[1], STDOUT_FILENO) < 0 || dup2(err.fd[1], STDERR_FILENO) < 0 ||
        (cwd && chdir(cwd))) _exit(126);
    if (input > STDERR_FILENO) close(input);
    signal(SIGTERM, SIG_DFL);
    signal(SIGPIPE, SIG_DFL);
    execvp(command[0], command);
    _exit(127);
  }
  setpgid(pid, pid);  // Also establish the group before an immediate cancel.
  out.CloseWriter();
  err.CloseWriter();
  return pid;
}

int Execute(Job& job, std::mutex& mutex) {
  Pipe out, err;
  const auto pid = Spawn(job, out, err);
  pollfd streams[] = {{out.fd[0], POLLIN, 0}, {err.fd[0], POLLIN, 0}};
  int status = 0;
  bool reaped = false;
  auto drain = [&](int index) {
    auto& fd = streams[index].fd;
    // Bound each pass so a busy writer cannot starve cancellation or stderr.
    char buffer[16384];
    for (int i = 0; fd >= 0 && i < 16; ++i) {
      auto n = read(fd, buffer, sizeof(buffer));
      if (n <= 0) {
        if (!n || (errno != EAGAIN && errno != EINTR)) fd = -1;
        break;
      }
      std::lock_guard lock(mutex);
      job.Capture(index == 1, buffer, static_cast<size_t>(n));
    }
  };
  try {
    while (!reaped) {
      if (streams[0].fd < 0 && streams[1].fd < 0) {
        std::this_thread::sleep_for(10ms);
      } else if (poll(streams, 2, 20) > 0) {
        for (int i = 0; i < 2; ++i) if (streams[i].revents) drain(i);
      }
      const bool cancel = job.cancel;
      if (cancel) {
        // Keep the leader unreaped until escalation so its PGID cannot be reused.
        kill(-pid, SIGTERM);
        std::this_thread::sleep_for(100ms);
        kill(-pid, SIGKILL);
      }
      pid_t rc;
      do {
        rc = waitpid(pid, &status, cancel ? 0 : WNOHANG);
      } while (rc < 0 && errno == EINTR);
      if (rc < 0) return -1;
      reaped = rc == pid;
    }
    // Do not wait indefinitely for pipe EOF from a background descendant.
    drain(0);
    drain(1);
  } catch (...) {
    if (!reaped) {
      kill(-pid, SIGKILL);
      while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    }
    throw;
  }
  return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}
#else
struct Handle {
  HANDLE value = nullptr;
  Handle() = default;
  Handle(const Handle&) = delete;
  Handle& operator=(const Handle&) = delete;
  void Close() {
    if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value);
    value = nullptr;
  }
  ~Handle() { Close(); }
};

struct Pipe {
  Handle reader, writer;
  void Open(SECURITY_ATTRIBUTES& security) {
    if (!CreatePipe(&reader.value, &writer.value, &security, 0) ||
        !SetHandleInformation(reader.value, HANDLE_FLAG_INHERIT, 0))
      throw Error{"SPAWN_FAILED"};
  }
};

// Quote one Windows command-line argument, including embedded quotes and
// backslashes at the end of the script.
std::wstring Quote(const std::wstring& text) {
  std::wstring result = L"\"";
  size_t slashes = 0;
  for (wchar_t c : text) {
    if (c == L'\\') {
      ++slashes;
      continue;
    }
    result.append(c == L'"' ? 2 * slashes + 1 : slashes, L'\\');
    result += c;
    slashes = 0;
  }
  result.append(2 * slashes, L'\\');
  return result + L"\"";
}

std::wstring Invocation(const Job& job) {
  if (job.mode == "exec") {
    std::wstring script = L"[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); "
                          L"$OutputEncoding=[System.Text.UTF8Encoding]::new($false); "
                          L"$ProgressPreference='SilentlyContinue'; ";
    script += Utf8Path(job.command).native();
    return L"WindowsPowerShell\\v1.0\\powershell.exe -NoProfile -NonInteractive -Command " +
           Quote(script);
  }
  const auto& name = job.args[0];
  if (name == "ps") return L"tasklist.exe";
  if (name == "ip") return L"ipconfig.exe";
  if (name == "ss") return L"netstat.exe -an";
  if (name == "route") return L"route.exe print";
  if (name == "hostname") return L"hostname.exe";
  if (name == "whoami") return L"whoami.exe";
  return {};
}

// Windows has no standalone equivalents for these diagnostics. Use native
// calls instead of passing a diagnostic through cmd.exe or PowerShell.
std::string NativeDiagnostic(const Job& job) {
  const auto& name = job.args[0];
  if (name == "uname") return "Windows_NT\n";
  if (name == "uptime") return std::to_string(GetTickCount64() / 1000) + " seconds\n";
  if (name == "sleep") {
    const auto end = Clock::now() + std::chrono::seconds(std::stoi(job.args[1]));
    while (!job.cancel && Clock::now() < end) std::this_thread::sleep_for(10ms);
    return {};
  }
  if (name == "date") {
    SYSTEMTIME now{};
    GetLocalTime(&now);
    return std::to_string(now.wYear) + "-" + std::to_string(now.wMonth) + "-" +
           std::to_string(now.wDay) + "\n";
  }
  if (name == "df") {
    std::string result;
    wchar_t root[] = L"A:\\";
    for (; root[0] <= L'Z'; ++root[0]) {
      ULARGE_INTEGER free{}, total{};
      if (GetDriveTypeW(root) == DRIVE_FIXED && GetDiskFreeSpaceExW(root, &free, &total, nullptr))
        result += std::string(1, static_cast<char>(root[0])) + ": " +
                  std::to_string(free.QuadPart) + " free / " + std::to_string(total.QuadPart) + "\n";
    }
    return result;
  }
  throw Error{"DIAGNOSTIC_FAILED"};
}

struct Attributes {
  std::vector<unsigned char> bytes;
  LPPROC_THREAD_ATTRIBUTE_LIST list = nullptr;
  ~Attributes() { if (list) DeleteProcThreadAttributeList(list); }

  void Inherit(HANDLE (&handles)[3]) {
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
    bytes.resize(size);
    auto* ptr = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(bytes.data());
    if (!InitializeProcThreadAttributeList(ptr, 1, 0, &size)) throw Error{"SPAWN_FAILED"};
    list = ptr;
    if (!UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                   handles, sizeof(handles), nullptr, nullptr))
      throw Error{"SPAWN_FAILED"};
  }
};

int Execute(Job& job, std::mutex& mutex) {
  auto invocation = Invocation(job);
  if (invocation.empty()) {
    auto output = NativeDiagnostic(job);
    std::lock_guard lock(mutex);
    job.Capture(false, output.data(), output.size());
    return 0;
  }
  wchar_t system[MAX_PATH];
  auto length = GetSystemDirectoryW(system, MAX_PATH);
  if (!length || length >= MAX_PATH) throw Error{"SPAWN_FAILED"};
  const auto split = invocation.find(L' ');
  const auto exe = std::wstring(system) + L"\\" + invocation.substr(0, split);
  auto line = Quote(exe);
  if (split != std::wstring::npos) line += invocation.substr(split);
  auto cwd = Utf8Path(job.cwd);
  SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
  Pipe out, err;
  out.Open(security);
  err.Open(security);
  Handle input, group, process, thread;
  input.value = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            &security, OPEN_EXISTING, 0, nullptr);
  group.value = CreateJobObjectW(nullptr, nullptr);
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
  limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
  if (input.value == INVALID_HANDLE_VALUE || !group.value ||
      !SetInformationJobObject(group.value, JobObjectExtendedLimitInformation, &limits, sizeof(limits)))
    throw Error{"SPAWN_FAILED"};

  STARTUPINFOEXW startup{};
  startup.StartupInfo.cb = sizeof(startup);
  startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
  startup.StartupInfo.hStdInput = input.value;
  startup.StartupInfo.hStdOutput = out.writer.value;
  startup.StartupInfo.hStdError = err.writer.value;
  HANDLE handles[] = {input.value, out.writer.value, err.writer.value};
  Attributes attributes;
  attributes.Inherit(handles);
  startup.lpAttributeList = attributes.list;
  PROCESS_INFORMATION info{};
  if (!CreateProcessW(exe.c_str(), line.data(), nullptr, nullptr, TRUE,
                      EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | CREATE_SUSPENDED,
                      nullptr, cwd.empty() ? nullptr : cwd.c_str(), &startup.StartupInfo, &info))
    throw Error{"SPAWN_FAILED"};
  process.value = info.hProcess;
  thread.value = info.hThread;
  out.writer.Close();
  err.writer.Close();
  if (!AssignProcessToJobObject(group.value, process.value) || ResumeThread(thread.value) == DWORD(-1)) {
    TerminateProcess(process.value, 1);
    throw Error{"SPAWN_FAILED"};
  }
  auto drain = [&](Pipe& pipe, bool error) {
    DWORD available = 0;
    if (!PeekNamedPipe(pipe.reader.value, nullptr, 0, nullptr, &available, nullptr)) return false;
    char buffer[16384];
    const bool busy = available != 0;
    while (available) {
      DWORD n = 0;
      if (!ReadFile(pipe.reader.value, buffer, (std::min<DWORD>)(available, sizeof(buffer)), &n,
                    nullptr) || !n) break;
      std::lock_guard lock(mutex);
      job.Capture(error, buffer, n);
      available -= n;
    }
    return busy;
  };
  for (;;) {
    if (job.cancel) {
      TerminateProcess(process.value, 1);
      TerminateJobObject(group.value, 1);
    }
    const bool output = drain(out, false);
    const bool error = drain(err, true);
    const auto rc = WaitForSingleObject(process.value, output || error ? 0 : 10);
    if (rc == WAIT_OBJECT_0) break;
    if (rc != WAIT_TIMEOUT) throw Error{"SPAWN_FAILED"};
  }
  drain(out, false);
  drain(err, true);
  DWORD code = 0;
  return GetExitCodeProcess(process.value, &code) ? static_cast<int>(code) : -1;
}
#endif
}  // namespace

struct JobManager::State {
  const bool allow_diag, allow_exec;
  std::mutex mutex;
  std::condition_variable finished;
  std::deque<std::shared_ptr<Job>> jobs;
  bool stopping = false;

  explicit State(const AgentRuntimeConfig& config)
      : allow_diag(config.allow_diag), allow_exec(config.allow_exec) {}

  void Run(Job& job) {
    int code = -1;
    const char* failure = nullptr;
    try {
      if (!job.cancel) code = Execute(job, mutex);
    } catch (const Error& e) {
      failure = e.code;
    } catch (...) {
      failure = "INTERNAL_ERROR";
    }
    std::lock_guard lock(mutex);
    if (failure) job.err = failure;
    job.exit_code = job.cancel ? -1 : code;
    job.ended = Clock::now();
    finished.notify_all();
  }

  // Under mutex, publish the operation and launch its worker atomically.
  void Start(const std::shared_ptr<Job>& job) {
    // Run publishes the terminal state as its last action under this mutex.
    // Reclaim finished workers without dropping their cached results.
    for (auto& item : jobs)
      if (item->Done() && item->worker.joinable()) item->worker.join();
    if (jobs.size() == 128) {
      auto oldest = std::min_element(jobs.begin(), jobs.end(), [](const auto& a, const auto& b) {
        return a->ended < b->ended;
      });
      if (!(*oldest)->Done()) throw Error{"BUSY"};
      jobs.erase(oldest);
    }
    jobs.push_back(job);
    try {
      job->worker = std::thread([this, ptr = job.get()] { Run(*ptr); });
    } catch (...) {
      jobs.pop_back();
      throw Error{"BUSY"};
    }
  }
};

JobManager::JobManager(const AgentRuntimeConfig& config) : state_(std::make_unique<State>(config)) {}
JobManager::~JobManager() { Stop(); }

void JobManager::Stop() {
  auto& state = *state_;
  {
    std::lock_guard lock(state.mutex);
    if (state.stopping) return;
    state.stopping = true;
    for (auto& job : state.jobs) if (!job->Done()) job->cancel = true;
  }
  // No new admissions or evictions after stopping. Signal all before joining.
  for (auto& job : state.jobs) if (job->worker.joinable()) job->worker.join();
}

Json JobManager::Request(const std::string& method, const Json& params,
                         const std::atomic<bool>& disconnected) {
  auto& state = *state_;
  const bool run = method == "exec_run";
  const auto mode = params.value("mode", "diagnostic");
  if (run) {
    if (mode == "exec") {
      if (!state.allow_exec) throw Error{"EXEC_DISABLED"};
    } else if (mode == "diagnostic") {
      if (!state.allow_diag) throw Error{"DIAG_DISABLED"};
    } else {
      throw Error{"INVALID_ARGUMENT"};
    }
  } else if (!state.allow_diag && !state.allow_exec) {
    throw Error{"DIAG_DISABLED"};
  }
  const auto operation = params.value("operation_id", "");
  const auto id = params.value("job_id", "");
  const auto command = params.value("command", "");
  const auto cwd = params.value("cwd", "");
  if (operation.size() > 128 || (run && !id.empty()) ||
      (!run && operation.empty() && id.empty())) throw Error{"INVALID_ARGUMENT"};
  const auto timeout = params.value("timeout_ms", int64_t{5000});
  if (timeout < 0 || timeout > 60000 ||
      (params.contains("timeout_ms") && !params.at("timeout_ms").is_number_integer()))
    throw Error{"INVALID_ARGUMENT"};

  std::unique_lock lock(state.mutex);
  if (state.stopping || disconnected) throw Error{"CANCELLED"};
  std::shared_ptr<Job> job;
  for (const auto& item : state.jobs) {
    if (!id.empty() ? id == item->id : !operation.empty() && operation == item->operation) {
      job = item;
      break;
    }
  }
  if (job && ((!operation.empty() && operation != job->operation) ||
              ((run || params.contains("command")) && command != job->command) ||
              (run && (mode != job->mode || cwd != job->cwd))))
    throw Error{"OPERATION_CONFLICT"};
  if (run) {
    if (!job) {
      job = std::make_shared<Job>();
      job->operation = operation;
      job->mode = mode;
      job->command = command;
      job->cwd = cwd;
      if (mode == "diagnostic") {
        if (!cwd.empty()) throw Error{"COMMAND_NOT_ALLOWLISTED"};
        job->args = Diagnostic(command);
      } else {
        std::error_code ec;
        if (command.find_first_not_of(" \t\r\n") == std::string::npos ||
            command.find('\0') != std::string::npos || cwd.find('\0') != std::string::npos ||
            (params.contains("cwd") && !std::filesystem::is_directory(Utf8Path(cwd), ec)))
          throw Error{"INVALID_ARGUMENT"};
      }
      state.Start(job);
    }
    // Disconnect releases only this RPC worker, never the process or cache.
    const auto deadline = Clock::now() + Millis(timeout);
    while (!job->Done() && !disconnected && Clock::now() < deadline)
      state.finished.wait_until(lock, (std::min)(deadline, Clock::now() + 50ms));
  } else if (!job) {
    throw Error{"JOB_NOT_FOUND"};
  } else if (method == "exec_cancel" && !job->Done()) {
    job->cancel = true;
    state.finished.wait(lock, [&] { return job->Done(); });
  }
  return job->Snapshot(method == "exec_output");
}
}  // namespace crossdesk::agent_detail
