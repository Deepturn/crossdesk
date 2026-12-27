#include "agent_runtime.h"
#include "agent_mux.h"

#include <chrono>
#include <condition_variable>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <nlohmann/json.hpp>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace {
using namespace crossdesk;
using namespace crossdesk::mux;
using namespace std::chrono_literals;
namespace fs = std::filesystem;
using Json = nlohmann::json;
using Clock = std::chrono::steady_clock;

void Check(bool ok, const char* text) {
  if (!ok) throw std::runtime_error(text);
}

struct Scratch {
  fs::path dir = fs::current_path() / "build" /
      ("agent-test-" + std::to_string(Clock::now().time_since_epoch().count()));
  Scratch() { Check(fs::create_directories(dir), "temporary directory"); }
  ~Scratch() {
    std::error_code ignored;
    fs::remove_all(dir, ignored);
  }
};

struct Transport {
  std::atomic<int> backlog{0}, attempts{0}, reject{0};
  std::atomic<uint64_t> epoch{1};
  std::atomic<bool> failed{false};
  std::mutex mutex;
  std::condition_variable ready;
  std::deque<std::pair<std::string, Frame>> output;
  const std::thread::id caller = std::this_thread::get_id();
  std::string rejected;
  AgentRuntime runtime;

  explicit Transport(AgentRuntimeConfig config)
      : runtime(std::move(config),
                [this](const auto& id, const auto& data) {
                  if (std::this_thread::get_id() == caller) failed = true;
                  std::lock_guard lock(mutex);
                  ++attempts;
                  if (!rejected.empty() && rejected != data) failed = true;
                  if (reject > 0) {
                    --reject;
                    rejected = data;
                    return -2;
                  }
                  rejected.clear();
                  Frame frame;
                  if (!Decode(data, frame) || frame.payload.size() > kMaxPayload) failed = true;
                  output.emplace_back(id, std::move(frame));
                  ready.notify_all();
                  return 0;
                },
                [this](const auto& id) { return id == "alice" ? backlog.load() : 0; },
                [this](const auto&) { return epoch.load(); }) {}

  void Submit(FrameType type, uint32_t stream, const std::string& data,
              const std::string& peer = "alice", uint16_t flags = 0) {
    auto raw = Encode({type, flags, stream, {data.begin(), data.end()}});
    runtime.OnReceiveMuxData(peer, raw.data(), raw.size());
    raw.assign(raw.size(), 'x');
  }

  Frame Next(const std::string& peer = "alice") {
    std::unique_lock lock(mutex);
    Check(ready.wait_for(lock, 3s, [&] { return !output.empty(); }), "response timeout");
    auto reply = std::move(output.front());
    output.pop_front();
    Check(!failed && reply.first == peer, "bad transport or crossed peer");
    return std::move(reply.second);
  }

  Json Response(const std::string& peer = "alice") {
    std::string result;
    for (;;) {
      auto frame = Next(peer);
      Check(frame.type == FrameType::RpcResp && !frame.stream_id && frame.flags <= 1, "RPC frame");
      result.append(frame.payload.begin(), frame.payload.end());
      if (!frame.flags) return Json::parse(result);
      Check(frame.payload.size() == kMaxPayload, "short intermediate fragment");
    }
  }

  Json Call(const std::string& method, Json params, const std::string& peer = "alice") {
    auto text = Json{{"id", 23}, {"method", method}, {"params", std::move(params)}}.dump();
    for (size_t i = 0; i < text.size(); i += kMaxPayload)
      Submit(FrameType::RpcReq, 0, text.substr(i, kMaxPayload), peer, i + kMaxPayload < text.size());
    auto response = Response(peer);
    Check(response.at("id") == 23, "wrong RPC id");
    return response;
  }

  Json Result(const std::string& method, Json params) {
    const auto response = Call(method, std::move(params));
    Check(response.at("ok") == true, "unexpected RPC rejection");
    return response.at("result");
  }
};

void Denied(const Json& response, const char* code) {
  Check(response.at("ok") == false && response.at("error").at("code") == code, "wrong denial");
}

void TestTransport() {
  Transport t({});
  auto caps = t.runtime.Capabilities();
  Check(caps.at("agent_mux") && !caps.at("diag") && !caps.at("exec") &&
        !caps.at("browser") && !caps.at("tunnel"), "default permissions");
  Denied(t.Call("fs", {{"operation", "stat"}}), "DIAG_DISABLED");
  Denied(t.Call("exec_run", {{"mode", "exec"}}), "EXEC_DISABLED");
  Denied(t.Call("browser", {{"operation", "tabs"}}), "BROWSER_DISABLED");
  Denied(t.Call("unknown", Json::object()), "METHOD_NOT_FOUND");
  t.runtime.OnReceiveMuxData("alice", "bad", 3);
  t.Submit(FrameType::RpcReq, 0, "{");
  Denied(t.Response(), "INVALID_ARGUMENT");
  t.Submit(FrameType::RpcReq, 0, "foo", "alice", 2);
  Denied(t.Response(), "INVALID_FRAGMENTS");
  for (int i = 0; i < 33; ++i) t.Submit(FrameType::RpcReq, 0, std::string(kMaxPayload, 'a'), "alice", 1);
  t.Submit(FrameType::RpcReq, 0, "{}");
  Denied(t.Response(), "INVALID_FRAGMENTS");
  t.Submit(FrameType::RpcReq, 0, "{\"id\":", "alice", 1);
  Denied(t.Call("vpn_health", Json::object(), "bob"), "DIAG_DISABLED");
  t.Submit(FrameType::RpcReq, 0, "3,\"method\":\"vpn_health\"}");
  Check(t.Response().at("id") == 3, "per-peer fragments");
  t.Submit(FrameType::RpcReq, 0, "{\"id\":", "alice", 1);
  ++t.epoch;
  Denied(t.Call("vpn_health", Json::object()), "DIAG_DISABLED");
  const int prior = t.attempts;
  t.backlog = 204801;
  t.reject = 3;
  t.Submit(FrameType::Ping, 33, std::string("a\0b", 3));
  std::this_thread::sleep_for(25ms);
  Check(t.attempts == prior, "queue watermark");
  t.backlog = 0;
  const Frame pong = t.Next();
  Check(pong.type == FrameType::Pong && pong.stream_id == 33 &&
        pong.payload == std::vector<uint8_t>{'a', 0, 'b'} && t.attempts == prior + 4, "retry");
  t.backlog = 300000;
  t.Submit(FrameType::Ping, 12, "stop");
  std::this_thread::sleep_for(10ms);
  auto start = Clock::now();
  t.runtime.Stop();
  t.runtime.Stop();
  Check(Clock::now() - start < 1s, "shutdown under backpressure");
}

void TestDiagnostics(const fs::path& audit) {
  AgentRuntimeConfig config;
  config.allow_diag = true;
  config.audit_log_path = audit.string();
  Transport t(config);
  t.backlog = 300000;
  t.Submit(FrameType::Ping, 1, "paused");
  t.Submit(FrameType::Ping, 2, "ready", "bob");
  Check(t.Next("bob").stream_id == 2, "other peer stalled");
  t.backlog = 0;
  Check(t.Next().stream_id == 1, "paused peer stalled");
  const Json run{{"command", "hostname"}, {"mode", "diagnostic"}, {"operation_id", "retry"}};
  auto first = t.Result("exec_run", run);
  Check(first.at("status") == "completed" && !first.at("stdout").empty(), "diagnostic");
  t.runtime.DisconnectPeer("alice");
  Check(t.Result("exec_run", run).at("job_id") == first.at("job_id"), "duplicate operation");
  Denied(t.Call("exec_status", {{"job_id", first.at("job_id")}}, "bob"), "JOB_NOT_FOUND");
  Denied(t.Call("exec_run", {{"command", "uname"}, {"operation_id", "retry"}}), "OPERATION_CONFLICT");
  Json query{{"operation_id", "retry"}};
  Check(t.Result("exec_output", query).at("stdout") == first.at("stdout"), "read output");
  Check(t.Result("exec_output", query).at("stdout") == "", "drain");
  Check(t.Result("exec_cancel", query).at("status") == "completed", "terminal state");
  auto async = t.Result("exec_run", {{"command", "uname"}, {"timeout_ms", 0}});
  Check(async.at("status") == "running", "async job");
  for (auto text : {"hostname;foo", "whoami && bar", "uname | x", "$(foo)", "hostname\nfoo",
                    "hostname>test", "hostname<&1", "hostname || foo", "hostname \x60 foo"})
    Denied(t.Call("exec_run", {{"command", text}}), "COMMAND_NOT_ALLOWLISTED");
  t.Submit(FrameType::Open, 81, R"({"host":"private-test-host","port":42})");
  auto reset = t.Next();
  Check(reset.type == FrameType::Rst && reset.stream_id == 81 &&
        Json::parse(reset.payload).at("code") == "TUNNEL_DISABLED", "closed tunnel");
  Check(t.Result("tunnel_list", Json::object()).at("audit").size() == 1, "audit history");
  Check(t.Call("tunnel_list", Json::object(), "bob").at("result").at("audit").empty(), "audit isolation");
  std::ifstream input(audit);
  int entries = 0;
  for (std::string line; std::getline(input, line);) {
    Check(Json::parse(line).contains("outcome") && line.find("hostname") == std::string::npos &&
          line.find("private-test-host") == std::string::npos, "redacted JSONL");
    ++entries;
  }
  Check(entries > 5, "audit missing");
  Check(t.Result("vpn_health", Json::object()).at("reason") == "OK", "optional VPN profile");
  Denied(t.Call("vpn_health", {{"probe_host", "localhost"}}), "PROFILE_NOT_ALLOWLISTED");
  config.vpn_profile.process_name = "crossdesk-nonexistent-process-for-unit-test";
  Transport check(config);
  Check(check.Result("vpn_health", Json::object()).at("reason") == "VPN_PROCESS_DOWN", "VPN process");
}

void TestLocalProbe() {
#ifdef _WIN32
  WSADATA startup{};
  Check(WSAStartup(MAKEWORD(2, 2), &startup) == 0, "Winsock");
  int size = sizeof(sockaddr_in);
#else
  socklen_t size = sizeof(sockaddr_in);
#endif
  sockaddr_in local{};
  local.sin_family = AF_INET;
  local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  const auto fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  auto* address = reinterpret_cast<sockaddr*>(&local);
  Check(bind(fd, address, size) == 0 && getsockname(fd, address, &size) == 0, "loopback bind");
  AgentRuntimeConfig config;
  config.allow_diag = true;
  config.vpn_profile.probe_host = "127.0.0.1";
  config.vpn_profile.probe_port = ntohs(local.sin_port);
  Transport t(config);
  Check(t.Result("vpn_health", Json::object()).at("reason") == "TARGET_UNREACHABLE", "refused probe");
  Check(listen(fd, 1) == 0, "loopback listen");
  auto health = t.Result("vpn_health", {{"probe_host", "127.0.0.1"}});
  Check(health.at("healthy") && health.at("probe_ms") < 1500, "local probe");
#ifdef _WIN32
  closesocket(fd);
  WSACleanup();
#else
  close(fd);
#endif
}

void TestFiles(const fs::path& dir) {
  const auto small = dir / "small";
  const auto big = dir / "big";
  const auto lines = dir / "lines";
  std::ofstream(small, std::ios::binary) << "abc";
  {
    std::ofstream file(big, std::ios::binary);
    file.seekp(500 * 1024 * 1024);
    file << "\nfirst\nlast line\n";
    Check(bool(file), "sparse fixture");
  }
  const std::string line = "ERROR 42 " + std::string(312, 'x') + "\r\n";
  {
    std::ofstream file(lines, std::ios::binary);
    file << "info\n";
    for (int i = 0; i < 700; ++i) file << line;
    file << "last";
  }
  AgentRuntimeConfig config;
  config.allow_diag = true;
  config.diagnostic_files = {{"small", small.string()}, {"big", big.string()},
                             {"lines", lines.string()}, {"missing", (dir / "missing").string()}};
  Transport t(config);
  Denied(t.Call("fs", {{"operation", "stat"}, {"path", "../small"}}), "PATH_NOT_ALLOWLISTED");
  Denied(t.Call("fs", {{"operation", "patch"}, {"path", "small"}}), "WRITE_DISABLED");
  Check(t.Result("fs", {{"operation", "stat"}, {"path", "small"}}).at("size") == 3, "stat");
  Check(!t.Result("fs", {{"operation", "stat"}, {"path", "missing"}}).at("exists"), "missing");
  Check(t.Result("fs", {{"operation", "sha256"}, {"path", "small"}}).at("sha256") ==
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "EVP SHA256");
  const auto start = Clock::now();
  auto tail = t.Result("fs", {{"operation", "tail"}, {"path", "big"}, {"lines", 2}});
  auto us = std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - start).count();
  Check(tail.at("text") == "first\nlast line\n" && us < 100000, "500 MiB tail");
  std::cout << "500 MiB sparse tail: " << us << " us\n";
  AgentRuntimeConfig large_config;
  large_config.fs_write_roots = {dir.string()};
  Denied(Transport(large_config).Call("fs", {{"operation", "patch"}, {"path", big.string()},
      {"target", "first"}, {"replacement", "second"}}), "FILE_TOO_LARGE");
  Check(t.Result("fs", {{"operation", "tail"}, {"path", "lines"}, {"lines", 1}}).at("text") ==
        "last", "unterminated tail");
  Check(t.Result("fs", {{"operation", "read_lines"}, {"path", "lines"}, {"start_line", 2},
                         {"end_line", 2}}).at("text") == line, "one-based read");
  t.reject = 2;
  auto large = t.Result("fs", {{"operation", "read_lines"}, {"path", "lines"},
      {"padding", std::string(48000, 'x')}, {"end_line", 1000}});
  Check(large.at("truncated") && large.at("text").get_ref<const std::string&>().size() == 128 * 1024,
        "fragmentation and cap");
  auto grep = t.Result("fs", {{"operation", "grep"}, {"path", "lines"},
      {"pattern", "^error\\s\\d+"}, {"regex", true}, {"case_sensitive", false}, {"max_matches", 500}});
  Check(grep.at("matches_found") == 200 && grep.at("matches").size() == 200 &&
        grep.at("matches").at(0).at("line_no") == 2 && grep.at("truncated"), "regex result");
  auto last = t.Result("fs", {{"operation", "grep"}, {"path", "lines"}, {"pattern", "last"}});
  Check(last.at("matches_found") == 1 && last.at("bytes_scanned") == fs::file_size(lines), "full scan");
  Denied(t.Call("fs", {{"operation", "grep"}, {"path", "lines"}, {"pattern", "(a+)+"},
                        {"regex", true}}), "INVALID_PATTERN");
  config.browser_cdp_host = "0.0.0.0";
  bool rejected = false;
  try { Transport unsafe(config); } catch (const std::invalid_argument&) { rejected = true; }
  Check(rejected, "non-loopback CDP");
}

std::string Contents(const fs::path& path) {
  std::ifstream in(path, std::ios::binary);
  Check(bool(in), "open test file");
  return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

void TestRootValidation(const fs::path& dir) {
  for (auto member : {&AgentRuntimeConfig::fs_roots, &AgentRuntimeConfig::fs_write_roots}) {
    AgentRuntimeConfig config;
    for (const auto& bad : {std::string{}, std::string("relative"), dir.root_path().string(),
                            (dir.root_path() / "child" / "..").string(), dir.string() + '\0'}) {
      config.*member = {bad};
      bool rejected = false;
      try { agent_detail::ValidateConfig(config); }
      catch (const std::invalid_argument&) { rejected = true; }
      Check(rejected, "unsafe filesystem root");
    }
    config.*member = {(dir.root_path() / "tmp").string()};
    agent_detail::ValidateConfig(config);
  }
}

void TestRootFiles(const fs::path& dir) {
  const auto root = dir / "root";
  const auto other = dir / "root_other";
  fs::create_directories(root / "nested");
  fs::create_directories(other);
  const auto file = root / "nested" / "config";
  const auto outside = other / "config";
  const std::string before = "flag=old\r\nsame\nsame\nlast";
  const std::string after = "flag=new\r\nsame\nsame\nlast";
  const std::string original_hash = "533e0c123b146b11cdf391d435b0f78aba6ff23517dd390653bcb9a7afb4ad6c";
  const std::string edited_hash = "7f452e1109696144df3f5f481cafd0b4216ba410d46b096b69bf229ed4fd0cbd";
  std::ofstream(file, std::ios::binary) << before;
  std::ofstream(outside, std::ios::binary) << before;
  const auto path = file.string();
  AgentRuntimeConfig config;
  config.fs_roots = {(root / "").string()};
  config.diagnostic_files = {{"published", outside.string()}, {"settings", path}};
  Json patch{{"operation", "patch"}, {"path", path}, {"target", "old"}, {"replacement", "new"}};
  Json stat{{"operation", "stat"}, {"path", path}};
  {
    Transport off(config);
    Denied(off.Call("fs", stat), "DIAG_DISABLED");
    Denied(off.Call("fs", patch), "WRITE_DISABLED");
  }
  config.allow_diag = true;
  Transport read(config);
  Check(read.Result("fs", stat).at("size") == before.size(), "root stat");
  Check(read.Result("fs", {{"operation", "stat"}, {"path", root.string()}}).at("is_dir"), "root directory");
  Check(read.Result("fs", {{"operation", "read_lines"}, {"path", path}, {"end_line", 1}})
        .at("text") == "flag=old\r\n", "root read");
  Check(read.Result("fs", {{"operation", "tail"}, {"path", path}, {"lines", 1}})
        .at("text") == "last", "root tail");
  Check(read.Result("fs", {{"operation", "grep"}, {"path", path}, {"pattern", "same"}})
        .at("matches_found") == 2, "root grep");
  const Json hash{{"operation", "sha256"}, {"path", path}};
  Check(read.Result("fs", hash).at("sha256") == original_hash, "root sha256");
  Check(read.Result("fs", {{"operation", "stat"}, {"path", "published"}}).at("exists"),
        "alias outside read roots");
  Denied(read.Call("fs", patch), "WRITE_DISABLED");
  Denied(read.Call("fs", {{"operation", "rollback"}, {"path", path}}), "WRITE_DISABLED");

  config.fs_write_roots = {root.string()};
  Transport edit(config);
  for (const auto& bad : {outside.string(), (root / ".." / "root" / "nested" / "config").string(),
                          (root / ".." / "root_other" / "config").string(), path + '\0', std::string("config")}) {
    Denied(edit.Call("fs", {{"operation", "stat"}, {"path", bad}}), "PATH_NOT_ALLOWLISTED");
    Denied(edit.Call("fs", {{"operation", "patch"}, {"path", bad}}), "PATH_NOT_ALLOWLISTED");
  }
  Denied(edit.Call("fs", {{"operation", "patch"}, {"path", "published"}}), "PATH_NOT_ALLOWLISTED");
  std::error_code ec;
  fs::create_symlink(outside, root / "escape", ec);
#ifdef _WIN32
  // Windows may require Developer Mode or a privilege to create links.
  if (!ec)
#endif
  {
    Check(!ec, "file symlink");
    fs::create_directory_symlink(other, root / "redirect");
    fs::create_directory_symlink(root, other / "back");
    fs::create_symlink(file, root / "local-link");
    fs::create_symlink(file, path + ".bak.link");
    for (auto link : {root / "escape", root / "redirect" / "config",
                      root / "redirect" / "back" / "nested" / "config"}) {
      Denied(edit.Call("fs", {{"operation", "stat"}, {"path", link.string()}}), "PATH_NOT_ALLOWLISTED");
      Denied(edit.Call("fs", {{"operation", "patch"}, {"path", link.string()}}), "PATH_NOT_ALLOWLISTED");
    }
    Denied(edit.Call("fs", {{"operation", "patch"}, {"path", (root / "local-link").string()}}),
           "PATH_NOT_ALLOWLISTED");
    Denied(edit.Call("fs", {{"operation", "rollback"}, {"path", path},
                             {"backup_path", path + ".bak.link"}}), "PATH_NOT_ALLOWLISTED");

    const auto grant = dir / "grant";
    fs::create_directory_symlink(root, grant);
    AgentRuntimeConfig pinned;
    pinned.allow_diag = true;
    pinned.fs_roots = pinned.fs_write_roots = {grant.string()};
    Transport fixed(pinned);
    Check(fixed.Result("fs", {{"operation", "stat"}, {"path", (grant / "nested" / "config").string()}})
          .at("exists"), "canonical root alias");
    fs::rename(grant, dir / "previous-grant");
    fs::create_directory_symlink(other, grant);
    for (auto op : {"stat", "patch"})
      Denied(fixed.Call("fs", {{"operation", op}, {"path", (grant / "config").string()}}),
             "PATH_NOT_ALLOWLISTED");
  }
  auto invalid = patch;
  invalid["target"] = "";
  Denied(edit.Call("fs", invalid), "INVALID_ARGUMENT");
  invalid["target"] = "same";
  Denied(edit.Call("fs", invalid), "TARGET_NOT_UNIQUE");
  invalid["target"] = "absent";
  Denied(edit.Call("fs", invalid), "TARGET_NOT_FOUND");
  invalid = patch;
  invalid["dry_run"] = "false";
  Denied(edit.Call("fs", invalid), "INVALID_ARGUMENT");

  auto count = [&] {
    return std::distance(fs::directory_iterator(file.parent_path()), fs::directory_iterator{});
  };
  const auto initial = count();
  auto preview = patch;
  preview["dry_run"] = true;
  auto dry = edit.Result("fs", preview);
  auto diff = dry.at("diff").get<std::string>();
  Check(dry.at("dry_run") && !dry.at("applied") && dry.at("matches") == 1 &&
        dry.at("sha256_before") == original_hash && diff.find("-flag=old") != std::string::npos &&
        diff.find("+flag=new") != std::string::npos && Contents(file) == before && count() == initial,
        "dry run changed files or returned wrong preview");

  // A hard link continues to see the previous inode only for a replacement.
  const auto old = root / "old";
  fs::create_hard_link(file, old);
  patch["path"] = "settings";
  auto applied = edit.Result("fs", patch);
  const auto backup = applied.at("backup_path").get<std::string>();
  Check(!applied.at("dry_run") && applied.at("applied") && applied.at("diff") == diff &&
        applied.at("sha256_before") == original_hash && applied.at("sha256_after") == edited_hash &&
        edit.Result("fs", hash).at("sha256") == edited_hash && Contents(file) == after &&
        Contents(old) == before && backup.rfind(path + ".bak.", 0) == 0 &&
        Contents(backup) == before && count() == initial + 1, "atomic patch and backup");

  config.fs_write_roots.push_back(other.string());
  config.allow_diag = false;
  config.fs_roots.clear();
  Transport write_only(config);
  Denied(write_only.Call("fs", stat), "DIAG_DISABLED");
  Json rollback{{"operation", "rollback"}, {"path", path}, {"backup_path", backup}};
  for (const auto& bad : {outside.string() + ".bak.1", old.string(), path + ".bak.link/../config"}) {
    auto wrong = rollback;
    wrong["backup_path"] = bad;
    Denied(write_only.Call("fs", wrong), "PATH_NOT_ALLOWLISTED");
  }
  Check(Contents(file) == after && Contents(outside) == before, "rejected write changed contents");
  auto restored = write_only.Result("fs", rollback);
  Check(restored.at("rolled_back") && restored.at("path") == path &&
        restored.at("sha256") == original_hash && read.Result("fs", hash).at("sha256") == original_hash &&
        Contents(file) == before && Contents(backup) == before && count() == initial + 1, "rollback");
  Check(write_only.Result("fs", preview).at("dry_run"), "write roots independent of diagnostics");
}
}  // namespace

int main() {
  try {
    Scratch tmp;
    TestTransport();
    TestDiagnostics(tmp.dir / "audit.jsonl");
    TestLocalProbe();
    TestFiles(tmp.dir);
    TestRootValidation(tmp.dir);
    TestRootFiles(tmp.dir);
    std::cout << "agent runtime tests passed\n";
  } catch (const std::exception& error) {
    std::cerr << "test failure: " << error.what() << '\n';
    return 1;
  }
}
