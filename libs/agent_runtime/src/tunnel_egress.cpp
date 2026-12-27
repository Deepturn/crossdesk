#include "agent_runtime.h"
#include "agent_mux.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <future>
#include <mutex>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <utility>
#include <nlohmann/json.hpp>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace crossdesk::agent_detail {
namespace {
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
using mux::Frame;
using mux::FrameType;
constexpr size_t kStreams = 64;
constexpr int kHighWater = 200 * 1024;
constexpr auto kPollInterval = 5ms;
constexpr auto kConnectTimeout = 4s;

#ifdef _WIN32
struct Network {
  Network() {
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data)) throw std::runtime_error("Winsock unavailable");
  }
  ~Network() { WSACleanup(); }
};
using Socket = SOCKET;
using PollFd = WSAPOLLFD;
using Length = int;
constexpr Socket kInvalid = INVALID_SOCKET;
int LastError() { return WSAGetLastError(); }
bool Again(int e) { return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS || e == WSAEINTR; }
bool Nonblocking(Socket fd) {
  u_long enabled = 1;
  return ioctlsocket(fd, FIONBIO, &enabled) == 0;
}
void Release(Socket fd) { closesocket(fd); }
const char* ConnectError(int e) {
  if (e == WSAECONNREFUSED) return "CONNECT_REFUSED";
  return e == WSAETIMEDOUT ? "CONNECT_TIMEOUT" : "VPN_ROUTE_DOWN";
}
#else
using Socket = int;
using PollFd = pollfd;
using Length = socklen_t;
constexpr Socket kInvalid = -1;
int LastError() { return errno; }
bool Again(int e) { return e == EAGAIN || e == EWOULDBLOCK || e == EINPROGRESS || e == EINTR; }
bool Nonblocking(Socket fd) {
#ifdef SO_NOSIGPIPE
  int on = 1;
  if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on))) return false;
#endif
  return fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 && fcntl(fd, F_SETFL, O_NONBLOCK) == 0;
}
void Release(Socket fd) { close(fd); }
const char* ConnectError(int e) {
  if (e == ECONNREFUSED) return "CONNECT_REFUSED";
  return e == ETIMEDOUT ? "CONNECT_TIMEOUT" : "VPN_ROUTE_DOWN";
}
#endif

using Addresses = std::unique_ptr<addrinfo, decltype(&freeaddrinfo)>;
Addresses Lookup(const std::string& host, int port) {
  addrinfo hints{}, *raw = nullptr;
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_protocol = IPPROTO_TCP;
  hints.ai_flags = AI_NUMERICSERV;
  if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &raw)) raw = nullptr;
  return Addresses(raw, freeaddrinfo);
}

struct Stream {
  enum Phase { Resolving, Connecting, Acknowledging, Ready } phase = Resolving;
  Socket fd = kInvalid;
  const Clock::time_point start = Clock::now();
  std::future<Addresses> lookup;
  Addresses addresses{nullptr, freeaddrinfo};
  const addrinfo* next = nullptr;
  mux::StreamCreditTracker credit;
  uint32_t remaining = mux::kDefaultInitialWindow;
  std::string input;
  bool closing = false;
  uint64_t tx = 0, rx = 0;  // Measured at the TCP socket.
  ~Stream() { if (fd != kInvalid) Release(fd); }

  Json Stats(uint32_t id, const char* outcome) const {
    return {{"stream_id", id}, {"bytes_tx", tx}, {"bytes_rx", rx}, {"outcome", outcome},
            {"duration_ms", std::chrono::duration_cast<std::chrono::milliseconds>(
                                 Clock::now() - start).count()}};
  }
};

struct Packet {
  FrameType type;
  uint32_t id, delta;
  std::string bytes;
};

struct Channel {
  TunnelEgress::Peer peer;
  std::map<uint32_t, Stream> streams;
  std::deque<Packet> output;
  explicit Channel(TunnelEgress::Peer owner) : peer(std::move(owner)) {}

  void Queue(const Frame& frame, uint32_t delta = 0) {
    if (output.size() >= 256) {
      peer->cancelled = true;
      return;
    }
    output.push_back({frame.type, frame.stream_id, delta, mux::Encode(frame)});
  }
  void Reset(uint32_t id, const char* code) {
    auto message = Json{{"code", code}, {"reason", code}}.dump();
    Queue({FrameType::Rst, 0, id, {message.begin(), message.end()}});
  }
  Json List() const {
    Json rows = Json::array();
    for (const auto& [id, s] : streams) {
      auto row = s.Stats(id, s.phase == Stream::Ready ? "OPEN" : "CONNECTING");
      row["peer_id"] = peer->peer.substr(0, peer->peer.find('@'));
      rows.push_back(std::move(row));
    }
    return rows;
  }
};

struct Event {
  TunnelEgress::Peer peer;
  Frame frame;
  std::shared_ptr<std::promise<Json>> list;
};
}  // namespace

// Only the poll thread owns sockets, credit and output queues. A bounded DNS
// worker returns the actual addrinfo chain, never a name for a second lookup.
struct TunnelEgress::State {
#ifdef _WIN32
  Network network;
#endif
  const TunnelPolicy policy;
  const SendMuxFrameFn send_frame;
  const QueuedBytesFn queued;
  const AgentRuntime::SessionEpochFn epoch;
  const AuditFn audit;
  std::map<Peer, Channel> channels;
  size_t count = 0;
  std::mutex mutex;
  std::condition_variable wake, resolve;
  std::deque<Event> events;
  size_t bytes = 0;
  std::deque<std::packaged_task<Addresses()>> lookups;
  std::atomic<bool> stopping{false};
  std::thread resolver, io;

  State(const AgentRuntimeConfig& config, SendMuxFrameFn send, QueuedBytesFn backlog,
        AgentRuntime::SessionEpochFn generation, AuditFn log)
      : policy(config), send_frame(std::move(send)),
        queued(std::move(backlog)), epoch(std::move(generation)), audit(std::move(log)),
        resolver([this] { Resolve(); }) {
    try {
      io = std::thread([this] { Run(); });
    } catch (...) {
      Stop();
      throw;
    }
  }
  ~State() { Stop(); }

  void Stop() {
    {
      std::lock_guard lock(mutex);
      stopping = true;
    }
    wake.notify_one();
    resolve.notify_one();
    if (io.joinable()) io.join();
    resolver.join();
  }

  void Push(Event event) {
    std::lock_guard lock(mutex);
    const auto n = mux::kHeaderSize + event.frame.payload.size();
    if (stopping || events.size() >= 4096 || bytes + n > 16 * 1024 * 1024) {
      event.peer->cancelled = true;
      return;
    }
    bytes += n;
    events.push_back(std::move(event));
    wake.notify_one();
  }

  void Resolve() {
    for (;;) {
      std::unique_lock lock(mutex);
      resolve.wait(lock, [&] { return stopping || !lookups.empty(); });
      if (stopping) return;
      auto task = std::move(lookups.front());
      lookups.pop_front();
      lock.unlock();
      task();
      wake.notify_one();
    }
  }

  bool Current(const Peer& p) const {
    return !stopping && !p->cancelled && (!epoch || epoch(p->peer) == p->epoch);
  }

  bool Record(Channel& c, uint32_t id, const Stream& s, const char* action, const char* outcome) {
    auto row = s.Stats(id, outcome);
    row["action"] = action;
    try {
      audit(c.peer->peer, std::move(row));
      return true;
    } catch (const Error&) {
      return false;
    }
  }

  void Reject(Channel& c, uint32_t id, const char* code) {
    if (!Record(c, id, Stream{}, "reject", code)) code = "AUDIT_UNAVAILABLE";
    c.Reset(id, code);
  }

  void Finish(Channel& c, uint32_t id, const char* outcome, bool reply = true) {
    auto& s = c.streams.at(id);
    const bool clean = std::string_view(outcome) == "OK";
    if (!clean) {
      auto& packets = c.output;
      packets.erase(std::remove_if(packets.begin(), packets.end(),
          [id](const Packet& p) { return p.id == id; }), packets.end());
    }
    const bool logged = Record(c, id, s, s.phase < Stream::Acknowledging ? "reject" : "close", outcome);
    c.streams.erase(id);
    --count;
    if (!reply) return;
    if (!logged) c.Reset(id, "AUDIT_UNAVAILABLE");
    else if (clean) c.Queue({FrameType::Close, 0, id, {}});
    else c.Reset(id, outcome);
  }

  void Open(Channel& c, const Frame& frame) {
    const auto id = frame.stream_id;
    if (c.streams.count(id)) return Finish(c, id, "MUX_PROTOCOL_ERROR");
    // Don't apply a queued acknowledgement or credit to a reused stream ID.
    if (!id || frame.flags || std::any_of(c.output.begin(), c.output.end(),
          [id](const Packet& p) { return p.id == id; }))
      return Reject(c, id, "MUX_PROTOCOL_ERROR");
    int port = 0;
    std::string target;
    try {
      const auto request = Json::parse(frame.payload, [](int depth, Json::parse_event_t, Json&) {
        if (depth > 24) throw Error{"INVALID_ARGUMENT"};
        return true;
      });
      const auto& service = request.at("port");
      if (service.is_number_unsigned() && service.get<uint64_t>() <= 65535) {
        port = service.get<int>();
        target = policy.Target(request.at("host").get<std::string>(), port);
      }
    } catch (const Json::exception&) {
    } catch (const Error&) {
    }
    if (target.empty()) return Reject(c, id, "TARGET_NOT_ALLOWLISTED");
    if (count >= kStreams) return Reject(c, id, "BUSY");
    auto& s = c.streams.try_emplace(id).first->second;
    ++count;
    std::packaged_task<Addresses()> task([target, port, p = c.peer, start = s.start] {
      if (p->cancelled || Clock::now() - start >= kConnectTimeout)
        return Addresses(nullptr, freeaddrinfo);
      return Lookup(target, port);
    });
    s.lookup = task.get_future();
    {
      std::lock_guard lock(mutex);
      if (lookups.size() < kStreams) {
        lookups.push_back(std::move(task));
        resolve.notify_one();
        return;
      }
    }
    Finish(c, id, "BUSY");
  }

  void Dispatch(Channel& c, const Frame& frame) {
    const auto id = frame.stream_id;
    if (frame.type == FrameType::Open) return Open(c, frame);
    auto it = c.streams.find(id);
    if (it == c.streams.end()) return;  // Late packets after close.
    auto& s = it->second;
    if (frame.type == FrameType::Rst) return Finish(c, id, "PEER_RESET", false);
    if (frame.type == FrameType::Close && !frame.flags && frame.payload.empty()) {
      s.closing = true;
      if (s.input.empty()) Finish(c, id, "OK");
      return;
    }
    if (s.phase == Stream::Ready && !frame.flags && !s.closing) {
      if (frame.type == FrameType::Data && !frame.payload.empty() &&
          frame.payload.size() <= s.remaining) {
        s.remaining -= static_cast<uint32_t>(frame.payload.size());
        s.input.append(frame.payload.begin(), frame.payload.end());
        return;
      }
      uint32_t delta;
      if (mux::DecodeWindowUpdate(frame, delta) &&
          delta <= mux::kDefaultInitialWindow - s.credit.send_window() &&
          s.credit.AddSendCredit(delta)) return;
    }
    Finish(c, id, "MUX_PROTOCOL_ERROR");
  }

  void Connected(Channel& c, uint32_t id, Stream& s) {
    if (!Record(c, id, s, "open", "OK")) return Finish(c, id, "AUDIT_UNAVAILABLE");
    s.phase = Stream::Acknowledging;
    s.addresses.reset();
    s.next = nullptr;
    c.Queue({FrameType::OpenAck, 0, id, {}});
  }

  void Connect(Channel& c, uint32_t id, Stream& s, int error = 0) {
    while (s.next && Clock::now() - s.start < kConnectTimeout) {
      const auto* addr = s.next;
      s.next = addr->ai_next;
      if (!Current(c.peer) || queued(c.peer->peer) < 0) {
        c.peer->cancelled = true;
        return;
      }
      if (s.fd != kInvalid) Release(s.fd);
      s.fd = socket(addr->ai_family, SOCK_STREAM, IPPROTO_TCP);
      if (s.fd == kInvalid || !Nonblocking(s.fd)) {
        error = LastError();
        continue;
      }
      if (!connect(s.fd, addr->ai_addr, static_cast<Length>(addr->ai_addrlen)))
        return Connected(c, id, s);
      error = LastError();
      if (Again(error)) {
        s.phase = Stream::Connecting;
        return;
      }
    }
    Finish(c, id, Clock::now() - s.start >= kConnectTimeout ? "CONNECT_TIMEOUT" : ConnectError(error));
  }

  void Advance(Channel& c, uint32_t id, Stream& s) {
    if (s.phase >= Stream::Acknowledging) return;
    if (Clock::now() - s.start >= kConnectTimeout) return Finish(c, id, "CONNECT_TIMEOUT");
    if (s.phase != Stream::Resolving || s.lookup.wait_for(0ms) != std::future_status::ready) return;
    s.addresses = s.lookup.get();
    s.next = s.addresses.get();
    if (!s.next) return Finish(c, id, "VPN_ROUTE_DOWN");
    // Reject mixed safe/unsafe answers. Connect only to these vetted sockaddrs.
    for (auto* a = s.next; a; a = a->ai_next) {
      if (!a->ai_addr || !policy.AllowsAddress(*a->ai_addr))
        return Finish(c, id, "TARGET_NOT_ALLOWLISTED");
    }
    Connect(c, id, s);
  }

  void Flush(Channel& c) {
    while (!c.output.empty() && !c.peer->cancelled) {
      const int backlog = queued(c.peer->peer);
      if (backlog < 0) c.peer->cancelled = true;
      if (backlog < 0 || backlog > kHighWater || !Current(c.peer)) return;
      const auto& packet = c.output.front();
      const int status = send_frame(c.peer->peer, packet.bytes);
      if (status == -2) return;  // Preserve the exact head until accepted.
      if (status != 0) {
        c.peer->cancelled = true;
        return;
      }
      auto it = c.streams.find(packet.id);
      if (it != c.streams.end()) {
        if (packet.type == FrameType::OpenAck) it->second.phase = Stream::Ready;
        if (packet.type == FrameType::WindowUpdate) it->second.remaining += packet.delta;
        if (packet.type == FrameType::Data)
          it->second.credit.ConsumeSend(packet.bytes.size() - mux::kHeaderSize);
      }
      c.output.pop_front();
    }
  }

  void Transfer(Channel& c, uint32_t id, short events, short requested) {
    auto& s = c.streams.at(id);
    if (s.phase == Stream::Connecting) {
      int error = 0;
      Length length = sizeof(error);
      if (getsockopt(s.fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &length))
        error = LastError();
      if (Clock::now() - s.start >= kConnectTimeout) return Finish(c, id, "CONNECT_TIMEOUT");
      if (error || !(events & POLLOUT)) return Connect(c, id, s, error);
      return Connected(c, id, s);
    }
    if (events & (POLLERR | POLLNVAL)) return Finish(c, id, "VPN_ROUTE_DOWN");
    if ((events & POLLOUT) && !s.input.empty()) {
#ifdef MSG_NOSIGNAL
      constexpr int flags = MSG_NOSIGNAL;
#else
      constexpr int flags = 0;
#endif
      const auto n = send(s.fd, s.input.data(), static_cast<int>(s.input.size()), flags);
      if (n > 0) {
        s.tx += n;
        s.input.erase(0, n);
        if (auto delta = s.credit.OnRecvConsumed(n)) c.Queue(mux::EncodeWindowUpdate(id, delta), delta);
        if (s.closing && s.input.empty()) return Finish(c, id, "OK");
      } else if (!n || !Again(LastError())) {
        return Finish(c, id, "VPN_ROUTE_DOWN");
      }
    }
    if ((events & (POLLIN | POLLHUP)) && (requested & POLLIN) && !s.closing) {
      const int backlog = queued(c.peer->peer);
      if (backlog < 0) c.peer->cancelled = true;
      if (backlog > kHighWater || !Current(c.peer)) return;
      const auto limit = (std::min<size_t>)(mux::kMaxPayload, s.credit.send_window());
      Frame frame{FrameType::Data, 0, id, std::vector<uint8_t>(limit)};
      const auto n = recv(s.fd, reinterpret_cast<char*>(frame.payload.data()), static_cast<int>(limit), 0);
      if (n > 0) {
        s.rx += n;
        frame.payload.resize(n);
        c.Queue(frame);
      } else if (n == 0) {
        s.closing = true;
        if (s.input.empty()) return Finish(c, id, "OK");
      } else if (!Again(LastError())) {
        return Finish(c, id, "VPN_ROUTE_DOWN");
      }
    } else if ((events & POLLHUP) && !s.input.empty()) {
      Finish(c, id, "VPN_ROUTE_DOWN");
    }
  }

  void Drain() {
    std::deque<Event> pending;
    {
      std::lock_guard lock(mutex);
      events.swap(pending);
      bytes = 0;
    }
    for (auto& event : pending) {
      const auto& p = event.peer;
      if (!Current(p)) continue;
      auto& c = channels.try_emplace(p, p).first->second;
      if (event.list) event.list->set_value(c.List());
      else Dispatch(c, event.frame);
    }
  }

  void Poll() {
    std::vector<PollFd> fds;
    std::vector<std::pair<Channel*, uint32_t>> owners;
    for (auto it = channels.begin(); it != channels.end();) {
      auto& c = it->second;
      if (Current(c.peer)) {
        for (auto pos = c.streams.begin(); pos != c.streams.end();) {
          auto& [id, s] = *pos++;
          Advance(c, id, s);
        }
        Flush(c);
      }
      const int backlog = Current(c.peer) ? queued(c.peer->peer) : -1;
      if (backlog < 0) {
        c.peer->cancelled = true;
        while (!c.streams.empty()) Finish(c, c.streams.begin()->first, "DISCONNECTED", false);
        c.output.clear();
      }
      if (c.streams.empty() && c.output.empty()) {
        it = channels.erase(it);
        continue;
      }
      for (auto& [id, s] : c.streams) {
        short flags = 0;
        if (s.phase == Stream::Connecting || !s.input.empty()) flags |= POLLOUT;
        if (s.phase == Stream::Ready && !s.closing && s.credit.send_window() &&
            c.output.empty() && backlog <= kHighWater) flags |= POLLIN;
        if (!flags) continue;
        fds.push_back({s.fd, flags, 0});
        owners.emplace_back(&c, id);
      }
      ++it;
    }
    if (fds.empty()) {
      std::unique_lock lock(mutex);
      if (events.empty() && !stopping) {
        if (channels.empty()) wake.wait(lock);
        else wake.wait_for(lock, kPollInterval);
      }
      return;
    }
#ifdef _WIN32
    const int n = WSAPoll(fds.data(), static_cast<ULONG>(fds.size()), static_cast<int>(kPollInterval.count()));
#else
    const int n = poll(fds.data(), static_cast<nfds_t>(fds.size()), static_cast<int>(kPollInterval.count()));
#endif
    if (n < 0 && Again(LastError())) return;
    for (size_t i = 0; i < fds.size(); ++i) {
      auto [c, id] = owners[i];
      if (n < 0) Finish(*c, id, "VPN_ROUTE_DOWN");
      else if (fds[i].revents && Current(c->peer)) Transfer(*c, id, fds[i].revents, fds[i].events);
    }
  }

  void Run() {
    try {
      while (!stopping) {
        Drain();
        Poll();
      }
      for (auto& [p, c] : channels)
        while (!c.streams.empty()) Finish(c, c.streams.begin()->first, "STOPPED", false);
    } catch (...) {
      // A throwing host callback cannot leave live sockets or list waiters.
      std::lock_guard lock(mutex);
      stopping = true;
      events.clear();
      for (auto& [p, c] : channels) p->cancelled = true;
    }
    channels.clear();
  }
};

TunnelEgress::TunnelEgress(const AgentRuntimeConfig& config, SendMuxFrameFn send, QueuedBytesFn queued,
                           AgentRuntime::SessionEpochFn epoch, AuditFn audit)
    : state_(std::make_unique<State>(config, std::move(send), std::move(queued),
                                      std::move(epoch), std::move(audit))) {}
TunnelEgress::~TunnelEgress() = default;

void TunnelEgress::Submit(const Peer& peer, Frame frame) {
  state_->Push({peer, std::move(frame), {}});
}

Json TunnelEgress::List(const Peer& peer) {
  auto request = std::make_shared<std::promise<Json>>();
  auto result = request->get_future();
  state_->Push({peer, {}, std::move(request)});
  return result.get();
}
}  // namespace crossdesk::agent_detail
