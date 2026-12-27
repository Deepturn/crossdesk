#include "agent_runtime.h"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <ctime>
#include <deque>
#include <fstream>
#include <filesystem>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <utility>

#include <nlohmann/json.hpp>

#include "agent_mux.h"

namespace crossdesk {
namespace {
using agent_detail::Error;
using Json = nlohmann::json;
using mux::Frame;
using mux::FrameType;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;
constexpr size_t kMaxRequest = 512 * 1024;
constexpr size_t kMaxQueued = 8 * 1024 * 1024;
constexpr unsigned kMore = 1;

std::string Dump(const Json& value) {
  return value.dump(-1, ' ', false, Json::error_handler_t::replace);
}

Json Parse(const std::string& input) {
  return Json::parse(input, [](int depth, Json::parse_event_t, Json&) {
    if (depth > 24) throw Error{"INVALID_ARGUMENT"};
    return true;
  });
}

struct Session : agent_detail::TunnelPeer, std::enable_shared_from_this<Session> {
  using TunnelPeer::TunnelPeer;
  // The scheduler leases a session to just one worker at a time. Replies,
  // including all fragments, are therefore ordered on each reliable stream.
  std::deque<Frame> inbox;
  bool busy = false;
  Clock::time_point touched = Clock::now();
  std::string fragments;
  Clock::time_point deadline{};
  bool discard = false;
};
}  // namespace

agent_detail::TunnelPeer::TunnelPeer(std::string id, uint64_t generation)
    : peer(std::move(id)), epoch(generation) {}

struct AgentRuntime::Impl {
  const AgentRuntimeConfig config;
  const SendMuxFrameFn send;
  const QueuedBytesFn queued;
  const SessionEpochFn epoch;
  agent_detail::JobManager jobs{config};
  std::unique_ptr<agent_detail::BrowserCdp> browser;
  std::mutex audit_mutex;
  std::deque<std::pair<std::string, Json>> recent;
  std::unique_ptr<agent_detail::TunnelEgress> tunnels;
  std::mutex mutex;
  // A worker waiting for send credit must not consume a notification intended
  // for an idle worker serving a different controller.
  std::condition_variable wake, retry;
  std::map<std::string, std::shared_ptr<Session>> peers;
  std::deque<std::shared_ptr<Session>> ready;
  std::vector<std::thread> workers;
  std::once_flag stopped;
  bool closing = false;
  size_t bytes = 0;

  Impl(AgentRuntimeConfig options, SendMuxFrameFn transmit, QueuedBytesFn backlog,
       SessionEpochFn generation)
      : config(agent_detail::ValidateConfig(std::move(options))), send(std::move(transmit)),
        queued(std::move(backlog)), epoch(std::move(generation)) {
    if (!send || !queued) throw std::invalid_argument("Missing agent transport");
    try {
      if (config.allow_browser)
        browser = std::make_unique<agent_detail::BrowserCdp>(config.browser_cdp_port);
      if (config.allow_tunnel)
        tunnels = std::make_unique<agent_detail::TunnelEgress>(config, send, queued, epoch,
            [this](const std::string& peer, Json row) { Audit(peer, std::move(row)); });
      const int count = config.allow_diag || config.allow_exec ? 4 : 1;
      for (int i = 0; i < count; ++i) workers.emplace_back([this] { Run(); });
    } catch (...) {
      Stop();
      throw;
    }
  }

  void Stop() {
    std::call_once(stopped, [this] {
      {
        std::lock_guard lock(mutex);
        closing = true;
        for (auto& entry : peers) entry.second->cancelled = true;
        peers.clear();
        ready.clear();
      }
      wake.notify_all();
      retry.notify_all();
      jobs.Stop();
      for (auto& worker : workers) worker.join();
      browser.reset();
      tunnels.reset();
    });
  }

  void Remove(const std::shared_ptr<Session>& session) {
    session->cancelled = true;
    for (const auto& frame : session->inbox) bytes -= frame.payload.size() + mux::kHeaderSize;
    session->inbox.clear();
    ready.erase(std::remove(ready.begin(), ready.end(), session), ready.end());
    peers.erase(session->peer);
    retry.notify_all();
  }

  void Push(const std::string& peer, Frame frame) {
    const auto generation = epoch ? epoch(peer) : 1;
    if (!generation) return;
    std::lock_guard lock(mutex);
    if (closing) return;
    auto it = peers.find(peer);
    if (it != peers.end() && it->second->epoch != generation) {
      auto old = it->second;
      Remove(old);
      it = peers.end();
    }
    if (it == peers.end()) {
      if (peers.size() == 64) {
        auto expired = std::find_if(peers.begin(), peers.end(), [](const auto& entry) {
          return !entry.second->busy && Clock::now() - entry.second->touched > 30s;
        });
        if (expired == peers.end()) return;
        auto old = expired->second;
        Remove(old);
      }
      it = peers.emplace(peer, std::make_shared<Session>(peer, generation)).first;
    }
    const auto session = it->second;
    session->touched = Clock::now();
    // TCP credit and shutdown must progress even while a diagnostic RPC waits.
    if (tunnels && frame.type >= FrameType::Open && frame.type <= FrameType::Rst) {
      tunnels->Submit(session, std::move(frame));
      return;
    }
    size_t size = frame.payload.size() + mux::kHeaderSize;
    if (bytes + size > kMaxQueued || session->inbox.size() >= 128) {
      Remove(session);  // Never join fragments across a dropped frame.
      return;
    }
    session->inbox.emplace_back(std::move(frame));
    bytes += size;
    if (!session->busy) {
      ready.push_back(session);
      session->busy = true;
      wake.notify_one();
    }
  }

  void Run() {
    for (;;) {
      std::unique_lock lock(mutex);
      wake.wait(lock, [&] { return closing || !ready.empty(); });
      if (closing) return;
      auto session = ready.front();
      ready.pop_front();
      Frame frame = std::move(session->inbox.front());
      session->inbox.pop_front();
      bytes -= frame.payload.size() + mux::kHeaderSize;
      lock.unlock();
      try {
        if (epoch && epoch(session->peer) != session->epoch) session->cancelled = true;
        if (!session->cancelled) Handle(*session, std::move(frame));
      } catch (...) {
        session->cancelled = true;
      }
      lock.lock();
      if (session->cancelled) {
        auto it = peers.find(session->peer);
        if (it != peers.end() && it->second == session) Remove(session);
      } else if (session->inbox.empty()) {
        session->busy = false;
      } else {
        ready.push_back(session);
        wake.notify_one();
      }
    }
  }

  bool Send(Session& session, const Frame& frame) {
    const auto raw = mux::Encode(frame);
    const auto end = Clock::now() + 15s;
    while (!session.cancelled && Clock::now() < end) {
      if (epoch && epoch(session.peer) != session.epoch) break;
      const auto backlog = queued(session.peer);
      if (backlog < 0) break;
      if (backlog <= 200 * 1024) {
        const int result = send(session.peer, raw);
        if (result == 0) return true;
        if (result != -2) break;
      }
      std::unique_lock lock(mutex);
      retry.wait_for(lock, 5ms, [&] { return session.cancelled.load(); });
    }
    session.cancelled = true;
    return false;
  }

  void Audit(const std::string& peer, Json row) {
    // Never log command text, paths, passwords, RPC payloads or response data.
    row["time"] = std::time(nullptr);
    row["peer_id"] = peer.substr(0, peer.find('@'));
    std::lock_guard lock(audit_mutex);
    if (!config.audit_log_path.empty()) {
      std::ofstream output(agent_detail::Utf8Path(config.audit_log_path), std::ios::app);
      if (!(output << Dump(row) << '\n' << std::flush)) throw Error{"AUDIT_UNAVAILABLE"};
    }
    if (row["action"] == "open" || row["action"] == "reject" || row["action"] == "close") {
      recent.emplace_back(peer, std::move(row));
      if (recent.size() > 128) recent.pop_front();
    }
  }

  Json Request(Session& session, const std::string& method, const Json& params) {
    if (method == "browser") {
      if (!browser) throw Error{"BROWSER_DISABLED"};
      return browser->Request(params, session.cancelled);
    }
    if (method == "fs") return agent_detail::DiagnosticFiles(config, params, session.cancelled);
    if (method == "tunnel_list" && (tunnels || config.allow_diag)) {
      Json streams = tunnels ? tunnels->List(session.shared_from_this()) : Json::array();
      Json entries = Json::array();
      std::lock_guard lock(audit_mutex);
      for (const auto& [peer, row] : recent)
        if (peer == session.peer) entries.push_back(row);
      return {{"streams", std::move(streams)}, {"audit", std::move(entries)}};
    }
    if (method == "vpn_health") {
      if (!config.allow_diag) throw Error{"DIAG_DISABLED"};
      return agent_detail::VpnHealth(config.vpn_profile, params);
    }
    return jobs.Request(method, params, session.cancelled);
  }

  void Respond(Session& session, const Json& reply) {
    const auto text = Dump(reply);
    for (size_t offset = 0; offset < text.size(); offset += mux::kMaxPayload) {
      const auto n = (std::min)(text.size() - offset, mux::kMaxPayload);
      const uint16_t flags = offset + n < text.size() ? kMore : 0;
      if (!Send(session, {FrameType::RpcResp, flags, 0,
                          {text.data() + offset, text.data() + offset + n}})) return;
    }
  }

  void Rpc(Session& session, const std::string& input) {
    Json id = nullptr, result;
    std::string action = "unknown";
    const char* error = nullptr;
    try {
      auto request = Parse(input);
      const auto& key = request.at("id");
      if (!key.is_number_integer() && !(key.is_string() && key.get_ref<const std::string&>().size() <= 128))
        throw Error{"INVALID_REQUEST"};
      id = key;
      const auto method = request.at("method").get<std::string>();
      if (method != "exec_run" && method != "exec_output" && method != "exec_status" &&
          method != "exec_cancel" && method != "fs" && method != "tunnel_list" &&
          method != "vpn_health" && method != "browser")
        throw Error{"METHOD_NOT_FOUND"};
      action = method;
      const auto params = request.value("params", Json::object());
      if (!params.is_object()) throw Error{"INVALID_ARGUMENT"};
      result = Request(session, action, params);
    } catch (const Error& e) {
      error = e.code;
    } catch (const Json::exception&) {
      error = "INVALID_ARGUMENT";
    } catch (...) {
      error = "INTERNAL_ERROR";
    }
    try {
      Audit(session.peer, {{"action", action}, {"outcome", error ? error : "OK"}, {"stream_id", 0}});
    } catch (const Error& e) {
      error = e.code;
    }
    if (error) {
      Respond(session, {{"id", id}, {"ok", false}, {"error", {{"code", error}, {"message", error}}}});
    } else {
      Respond(session, {{"id", id}, {"ok", true}, {"result", std::move(result)}});
    }
  }

  void Handle(Session& session, Frame frame) {
    if (frame.type == FrameType::Ping) {
      frame.type = FrameType::Pong;
      Send(session, frame);
    } else if (frame.type == FrameType::Open) {
      const char* error = "TUNNEL_DISABLED";
      try {
        Audit(session.peer, {{"action", "reject"}, {"outcome", error}, {"stream_id", frame.stream_id},
                             {"bytes_tx", 0}, {"bytes_rx", 0}, {"duration_ms", 0}});
      } catch (const Error& e) {
        error = e.code;
      }
      const auto reason = Dump({{"code", error}, {"reason", error}});
      Send(session, {FrameType::Rst, 0, frame.stream_id, {reason.begin(), reason.end()}});
    } else if (frame.type == FrameType::RpcReq && !frame.stream_id) {
      const bool more = frame.flags & kMore;
      if ((frame.flags & ~kMore) || frame.payload.empty() ||
          (!session.fragments.empty() && Clock::now() >= session.deadline) ||
          session.fragments.size() + frame.payload.size() > kMaxRequest) {
        session.discard = true;
        session.fragments.clear();
      }
      if (session.discard) {
        if (!more) {
          session.discard = false;
          Respond(session, {{"id", nullptr}, {"ok", false}, {"error", {{"code", "INVALID_FRAGMENTS"}}}});
        }
        return;
      }
      if (session.fragments.empty()) session.deadline = Clock::now() + 15s;
      session.fragments.append(frame.payload.begin(), frame.payload.end());
      if (!more) Rpc(session, std::exchange(session.fragments, {}));
    }
  }
};

AgentRuntime::AgentRuntime(AgentRuntimeConfig config, SendMuxFrameFn send, QueuedBytesFn queued,
                           SessionEpochFn epoch)
    : impl_(std::make_unique<Impl>(std::move(config), std::move(send), std::move(queued),
                                   std::move(epoch))) {}
AgentRuntime::~AgentRuntime() { Stop(); }
void AgentRuntime::Stop() { impl_->Stop(); }
void AgentRuntime::DisconnectPeer(const std::string& peer) {
  std::lock_guard lock(impl_->mutex);
  auto it = impl_->peers.find(peer);
  if (it != impl_->peers.end()) {
    auto session = it->second;
    impl_->Remove(session);
  }
}
Json AgentRuntime::Capabilities() const {
  const auto& config = impl_->config;
  const bool read_files = config.allow_diag &&
      (!config.fs_roots.empty() || !config.diagnostic_files.empty());
  return {{"agent_mux", true}, {"diag", config.allow_diag}, {"exec", config.allow_exec},
          {"fs", read_files || !config.fs_write_roots.empty()}, {"vpn_health", config.allow_diag},
          {"tunnel", config.allow_tunnel}, {"browser", config.allow_browser}};
}
void AgentRuntime::OnReceiveMuxData(const std::string& peer, const char* data, size_t size) noexcept {
  if (!data || peer.empty() || peer.size() > 256 || size > mux::kHeaderSize + mux::kMaxPayload) return;
  try {
    Frame frame;
    if (mux::Decode({data, size}, frame)) impl_->Push(peer, std::move(frame));
  } catch (...) {
    // Exceptions must never cross the MiniRTC callback boundary.
  }
}
}  // namespace crossdesk
