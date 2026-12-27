#ifndef CROSSDESK_AGENT_RUNTIME_H
#define CROSSDESK_AGENT_RUNTIME_H

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include <nlohmann/json_fwd.hpp>

struct sockaddr;

namespace crossdesk {

namespace mux {
struct Frame;
}

struct AgentRuntimeConfig {
  bool allow_diag = false;
  bool allow_exec = false;
  bool allow_tunnel = false;
  bool allow_browser = false;
  std::vector<std::string> tunnel_allowlist;
  std::map<std::string, std::string> virtual_hosts;
  struct VpnProfile {
    std::string process_name;
    std::string check_route_cidr;
    std::string probe_host;
    int probe_port = 0;
  } vpn_profile;
  std::string audit_log_path;
  std::string browser_cdp_host = "127.0.0.1";
  int browser_cdp_port = 9222;
  // Public diagnostic name -> administrator-selected local file.
  std::map<std::string, std::string> diagnostic_files;
  // Absolute directory grants. Writing is opt-in and independent of execution.
  std::vector<std::string> fs_roots;
  std::vector<std::string> fs_write_roots;
  // In-process loopback fixtures only. Never read this from user configuration.
  bool allow_loopback_egress = false;
};

using SendMuxFrameFn = std::function<int(const std::string&, const std::string&)>;
using QueuedBytesFn = std::function<int(const std::string&)>;

class AgentRuntime {
 public:
  using SendMuxFrameFn = crossdesk::SendMuxFrameFn;
  using QueuedBytesFn = crossdesk::QueuedBytesFn;
  using SessionEpochFn = std::function<uint64_t(const std::string&)>;

  // Send and queue callbacks run on workers. An optional epoch callback must
  // also be safe on the receive thread. Stop before destroying the transport.
  AgentRuntime(AgentRuntimeConfig config, SendMuxFrameFn send, QueuedBytesFn queued,
               SessionEpochFn epoch = {});
  ~AgentRuntime();
  AgentRuntime(const AgentRuntime&) = delete;
  AgentRuntime& operator=(const AgentRuntime&) = delete;

  nlohmann::json Capabilities() const;
  // The host admits authenticated controllers only. No borrowed data escapes.
  void OnReceiveMuxData(const std::string& peer_id, const char* data, size_t size) noexcept;
  void DisconnectPeer(const std::string& peer_id);
  void Stop();

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

namespace agent_detail {
struct Error {
  const char* code;
};
using Json = nlohmann::json;
inline std::filesystem::path Utf8Path(const std::string& value) {
#ifdef __cpp_char8_t
  return std::filesystem::path(std::u8string(value.begin(), value.end()));
#else
  return std::filesystem::u8path(value);
#endif
}
inline std::string Utf8String(const std::filesystem::path& path) {
  const auto bytes = path.u8string();
  return {bytes.begin(), bytes.end()};
}
std::string Environment(const char* name);
AgentRuntimeConfig DesktopConfig(const std::function<std::string(const char*)>& env);
std::vector<std::string> ParseRoots(const std::string& text);
AgentRuntimeConfig::VpnProfile ParseProfile(const Json& value);
void ParseTunnelOptions(AgentRuntimeConfig& config, const Json& rules, const Json& hosts);
AgentRuntimeConfig ValidateConfig(AgentRuntimeConfig config);

class BrowserCdp {
 public:
  explicit BrowserCdp(int port);
  ~BrowserCdp();
  Json Request(const Json& params, const std::atomic<bool>& cancelled);

 private:
  struct State;
  std::unique_ptr<State> state_;
};

class TunnelPolicy {
 public:
  explicit TunnelPolicy(const AgentRuntimeConfig& config);
  // Empty on denial. Only a matched name may be translated to a local IP.
  std::string Target(const std::string& host, int port) const;
  bool AllowsAddress(const sockaddr& address) const;

 private:
  struct Rule {
    std::string name;
    uint32_t network = 0, mask = 0;
    int port = 0;
  };
  std::vector<Rule> rules_;
  std::map<std::string, std::string> hosts_;
  bool loopback_;
};

struct TunnelPeer {
  TunnelPeer(std::string id, uint64_t generation);
  const std::string peer;
  const uint64_t epoch;
  std::atomic<bool> cancelled{false};
};

class TunnelEgress {
 public:
  using Peer = std::shared_ptr<TunnelPeer>;
  using AuditFn = std::function<void(const std::string&, Json)>;
  TunnelEgress(const AgentRuntimeConfig& config, SendMuxFrameFn send, QueuedBytesFn queued,
               AgentRuntime::SessionEpochFn epoch, AuditFn audit);
  ~TunnelEgress();
  void Submit(const Peer& peer, mux::Frame frame);
  Json List(const Peer& peer);

 private:
  struct State;
  std::unique_ptr<State> state_;
};

Json DiagnosticFiles(const AgentRuntimeConfig& config, const Json& params,
                     const std::atomic<bool>& cancelled);
Json VpnHealth(const AgentRuntimeConfig::VpnProfile& profile, const Json& params);

// Jobs belong to the runtime. A controller's transport ID can change on reconnect.
class JobManager {
 public:
  explicit JobManager(const AgentRuntimeConfig& config);
  ~JobManager();
  void Stop();
  Json Request(const std::string& method, const Json& params,
               const std::atomic<bool>& disconnected);

 private:
  struct State;
  std::unique_ptr<State> state_;
};
}  // namespace agent_detail
}  // namespace crossdesk
#endif
