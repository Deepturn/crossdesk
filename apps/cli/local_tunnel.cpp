#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "local_tunnel.h"
#include "automation_protocol.h"

#include <algorithm>
#include <cerrno>
#include <cctype>
#include <stdexcept>

namespace crossdesk::cli {
namespace {
using nlohmann::json;
using Clock = std::chrono::steady_clock;
using mux::FrameType;
#ifdef _WIN32
using Socket = SOCKET;
using PollFd = WSAPOLLFD;
constexpr Socket invalid = INVALID_SOCKET;
bool Nonblock(Socket fd) {
  u_long enabled = 1;
  return ioctlsocket(fd, FIONBIO, &enabled) == 0;
}
bool Again() {
  int error = WSAGetLastError();
  return error == WSAEWOULDBLOCK || error == WSAEINTR;
}
void Release(Socket fd) { closesocket(fd); }
#else
using Socket = int;
using PollFd = pollfd;
constexpr Socket invalid = -1;
bool Nonblock(Socket fd) {
  return fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 && fcntl(fd, F_SETFL, O_NONBLOCK) == 0;
}
bool Again() { return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR; }
void Release(Socket fd) { close(fd); }
#endif

std::string Lower(std::string name) {
  for (auto& c : name) c = char(std::tolower(static_cast<unsigned char>(c)));
  return name;
}
bool HostValid(const std::string& host) {
  return !host.empty() && host.size() <= 255 &&
      host.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-:") == std::string::npos;
}
bool Matches(const std::string& rule, const std::string& host, int port) {
  auto colon = rule.rfind(':');
  if (colon == std::string::npos) return false;
  auto service = rule.substr(colon + 1);
  if (service != "*" && service != std::to_string(port)) return false;
  auto name = Lower(rule.substr(0, colon));
  if (name == host) return true;
  if (name.rfind("*.", 0) == 0)
    return host.size() >= name.size() && host.compare(host.size() - name.size() + 1,
                                                     name.size() - 1, name, 1) == 0;
  auto slash = name.find('/');
  if (slash == std::string::npos) return false;
  auto prefix = name.substr(slash + 1);
  if (prefix.empty() || prefix.size() > 2 || prefix.find_first_not_of("0123456789") != std::string::npos)
    return false;
  int bits = std::stoi(prefix);
  in_addr ip{}, network{};
  return bits <= 32 && inet_pton(AF_INET, host.c_str(), &ip) == 1 &&
      inet_pton(AF_INET, name.substr(0, slash).c_str(), &network) == 1 &&
      (!bits || (ntohl(ip.s_addr ^ network.s_addr) >> (32 - bits)) == 0);
}
std::string Reason(std::string_view bytes) {
  auto value = json::parse(bytes, nullptr, false);
  if (value.is_object()) {
    for (const char* key : {"reason", "code", "error"})
      if (value.contains(key) && value[key].is_string()) return value[key].get<std::string>();
  }
  return value.is_string() ? value.get<std::string>() : std::string(bytes);
}
} // namespace

struct LocalTunnels::Listener {
  Socket fd = invalid;
  json status;
  std::map<std::string, std::string> hosts;
  std::optional<std::vector<std::string>> rules;
  std::map<Socket, std::shared_ptr<Client>> clients;

  ~Listener() { if (fd != invalid) Release(fd); }
  std::string Target(const std::string& host, int port) const {
    auto name = Lower(host);
    if (!HostValid(name) || !port) return {};
    if (rules && std::none_of(rules->begin(), rules->end(),
        [&](const auto& rule) { return Matches(rule, name, port); })) return {};
    auto found = hosts.find(name);
    // No local DNS lookups. The peer still applies its own egress policy.
    return found == hosts.end() ? host : found->second;
  }
};

struct LocalTunnels::Client : std::enable_shared_from_this<Client> {
  enum class Stage { Greeting, Connect, Opening, Ready, Drain };
  ControllerMux& mux;
  Listener& listener;
  Socket fd;
  uint32_t stream = 0;
  Stage stage = Stage::Greeting;
  bool socks;
  std::string input, output;
  size_t protocol_bytes = 0;
  Clock::time_point deadline = Clock::now() + std::chrono::seconds(10);

  Client(ControllerMux& m, Listener& l, Socket socket)
      : mux(m), listener(l), fd(socket), socks(l.status["mode"] == "socks5") {}
  ~Client() {
    if (stream) mux.CloseStream(stream);
    Release(fd);
  }
  void Respond(int code) {
    if (socks) {
      const char reply[10] = {5, char(code), 0, 1};
      output.append(reply, sizeof(reply));
      protocol_bytes += sizeof(reply);
    }
    stage = code ? Stage::Drain : Stage::Ready;
  }
  void Start(const std::string& name, int port) {
    auto target = listener.Target(name, port);
    if (target.empty()) return Respond(2);
    stage = Stage::Opening;
    deadline = Clock::now() + std::chrono::seconds(8);
    auto weak = weak_from_this();
    stream = mux.OpenStream(target, port,
        [weak](std::string_view bytes) {
          if (auto client = weak.lock()) client->output.append(bytes);
        },
        [weak](FrameType type, std::string_view bytes) {
          auto client = weak.lock();
          if (!client) return;
          if (type == FrameType::OpenAck) return client->Respond(0);
          client->stream = 0;
          if (client->stage == Stage::Opening) {
            auto reason = Reason(bytes);
            int code = reason == "CONNECT_REFUSED" ? 5 :
                reason == "TARGET_NOT_ALLOWLISTED" || reason == "TUNNEL_DISABLED" ? 2 : 4;
            client->Respond(code);
          }
          client->stage = Stage::Drain;
          client->deadline = Clock::now() + std::chrono::seconds(10);
        });
    if (!stream) Respond(1);
  }
  void Handshake() {
    const auto* p = reinterpret_cast<const unsigned char*>(input.data());
    auto n = input.size();
    if (stage == Stage::Greeting) {
      if (n < 2 || n < 2u + p[1]) return;
      bool accepted = p[0] == 5 && input.find('\0', 2) < 2u + p[1];
      output.append(accepted ? "\x05\x00" : "\x05\xff", 2);
      protocol_bytes += 2;
      stage = accepted ? Stage::Connect : Stage::Drain;
      input.erase(0, 2u + p[1]);
      if (accepted) Handshake();
      return;
    }
    if (n < 4) return;
    if (p[0] != 5 || p[2] != 0) return Respond(1);
    if (p[1] != 1) return Respond(7);
    size_t end;
    std::string name;
    if (p[3] == 1) {
      if (n < 10) return;
      char address[INET_ADDRSTRLEN]{};
      if (!inet_ntop(AF_INET, p + 4, address, sizeof(address))) return Respond(4);
      name = address;
      end = 8;
    } else if (p[3] == 3) {
      if (n < 5 || n < 7u + p[4]) return;
      name = input.substr(5, p[4]);
      end = 5u + p[4];
    } else return Respond(8);
    int port = p[end] * 256 + p[end + 1];
    input.erase(0, end + 2);
    Start(name, port);
  }
  short Events() const {
    short events = output.empty() ? 0 : POLLOUT;
    if (stage == Stage::Greeting || stage == Stage::Connect ||
        (stage == Stage::Ready && input.empty() && mux.Writable(stream)))
      events |= POLLIN;
    return events;
  }
  bool Pump(short events) {
    if (events & (POLLERR | POLLNVAL)) return false;
    if (stage != Stage::Ready && Clock::now() >= deadline) {
      if (stage != Stage::Opening) return false;
      mux.CloseStream(stream);
      stream = 0;
      Respond(4);
      deadline = Clock::now() + std::chrono::seconds(2);
    }
    if ((events & POLLOUT) && !output.empty()) {
      auto n = send(fd, output.data(), int(output.size()), 0);
      if (!n || (n < 0 && !Again())) return false;
      if (n > 0) {
        auto header = std::min(protocol_bytes, size_t(n));
        protocol_bytes -= header;
        if (stream && size_t(n) > header) mux.Consumed(stream, size_t(n) - header);
        output.erase(0, size_t(n));
      }
    }
    if (stage == Stage::Drain) return !output.empty();
    if ((events & POLLIN) && input.size() < mux::kMaxPayload) {
      char buffer[mux::kMaxPayload];
      auto limit = stage == Stage::Ready ? mux.Writable(stream) : sizeof(buffer);
      if (limit) {
        auto n = recv(fd, buffer, int(limit), 0);
        if (!n || (n < 0 && !Again())) return false;
        if (n > 0) {
          input.append(buffer, size_t(n));
          if (stage != Stage::Ready) Handshake();
        }
      }
    } else if ((events & POLLHUP) && input.empty()) return false;
    if (stage == Stage::Ready && !input.empty()) {
      auto size = std::min(input.size(), mux.Writable(stream));
      if (size && mux.SendStreamData(stream, std::string_view(input).substr(0, size)))
        input.erase(0, size);
    }
    return true;
  }
};

LocalTunnels::LocalTunnels(ControllerMux& mux) : mux_(mux) {
#ifdef _WIN32
  WSADATA data{};
  if (WSAStartup(MAKEWORD(2, 2), &data)) throw std::runtime_error("SOCKET_INIT_FAILED");
#endif
}
LocalTunnels::~LocalTunnels() {
  Clear();
#ifdef _WIN32
  WSACleanup();
#endif
}
void LocalTunnels::Clear() { listeners_.clear(); }

json LocalTunnels::Open(const json& options) {
  using namespace automation;
  Fields(options, {"tunnel_id", "mode", "listen_port", "target_host", "target_port",
                   "virtual_hosts", "tunnel_allowlist"});
  if (listeners_.size() >= 64) throw std::invalid_argument("BUSY");
  auto mode = String(options, "mode");
  int port = Number(options, "listen_port", 0, 65535, 0);
  std::string id;
  if (options.contains("tunnel_id")) id = String(options, "tunnel_id");
  else do { id = "tunnel_" + std::to_string(++sequence_); } while (listeners_.count(id));
  if (listeners_.count(id)) throw std::invalid_argument("TUNNEL_EXISTS");
  auto listener = std::make_unique<Listener>();
  auto& l = *listener;
  if (options.contains("virtual_hosts")) {
    for (const auto& [host, address] : options.at("virtual_hosts").get<std::map<std::string, std::string>>()) {
      if (!HostValid(host) || !HostValid(address)) throw std::invalid_argument("INVALID_ARGUMENT");
      l.hosts.emplace(Lower(host), address);
    }
  }
  if (options.contains("tunnel_allowlist"))
    l.rules = options.at("tunnel_allowlist").get<std::vector<std::string>>();
  l.status = {{"mode", mode}, {"tunnel_id", id}, {"listen_host", "127.0.0.1"}};
  if (mode == "forward") {
    auto host = String(options, "target_host", 255);
    auto target = Number(options, "target_port", 1, 65535, 0);
    if (!target || !HostValid(host)) throw std::invalid_argument("INVALID_ARGUMENT");
    if (l.Target(host, target).empty()) throw std::invalid_argument("TARGET_NOT_ALLOWLISTED");
    l.status["target_host"] = host;
    l.status["target_port"] = target;
  } else if (mode != "socks5" || options.contains("target_host") || options.contains("target_port"))
    throw std::invalid_argument("INVALID_ARGUMENT");

  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  address.sin_port = htons(uint16_t(port));
  l.fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
#ifdef _WIN32
  int length = sizeof(address);
#else
  socklen_t length = sizeof(address);
#endif
  auto addr = reinterpret_cast<sockaddr*>(&address);
  if (l.fd == invalid || !Nonblock(l.fd) || bind(l.fd, addr, sizeof(address)) ||
      listen(l.fd, 64) || getsockname(l.fd, addr, &length))
    throw std::invalid_argument("TUNNEL_BIND_FAILED");
  l.status["listen_port"] = ntohs(address.sin_port);
  listeners_.emplace(id, std::move(listener));
  return l.status;
}
json LocalTunnels::Close(const std::string& id) {
  if (!listeners_.erase(id)) throw std::invalid_argument("TUNNEL_NOT_FOUND");
  return {{"tunnel_id", id}, {"closed", true}};
}
json LocalTunnels::List() const {
  json entries = json::array();
  for (const auto& [id, listener] : listeners_) {
    auto status = listener->status;
    status["clients"] = listener->clients.size();
    entries.push_back(std::move(status));
  }
  return {{"tunnels", std::move(entries)}};
}

void LocalTunnels::Poll() {
  if (listeners_.empty()) return;
  std::vector<PollFd> fds;
  size_t clients = 0;
  for (auto& [id, listener] : listeners_) {
    fds.push_back({listener->fd, POLLIN, 0});
    clients += listener->clients.size();
    for (auto& [fd, client] : listener->clients)
      fds.push_back({fd, client->Events(), 0});
  }
#ifdef _WIN32
  if (WSAPoll(fds.data(), ULONG(fds.size()), 0) < 0) return;
#else
  if (poll(fds.data(), fds.size(), 0) < 0) return;
#endif
  size_t index = 0;
  for (auto& [id, listener] : listeners_) {
    auto& l = *listener;
    const auto accept_ready = fds[index++].revents & POLLIN;
    for (auto it = l.clients.begin(); it != l.clients.end();) {
      if (it->second->Pump(fds[index++].revents)) ++it;
      else { it = l.clients.erase(it); --clients; }
    }
    if (!accept_ready) continue;
    auto fd = accept(l.fd, nullptr, nullptr);
    if (fd == invalid) continue;
    if (clients >= 64 || !Nonblock(fd)) { Release(fd); continue; }
    ++clients;
    auto client = std::make_shared<Client>(mux_, l, fd);
    l.clients.emplace(fd, client);
    if (!client->socks)
      client->Start(l.status.at("target_host").get<std::string>(), l.status.at("target_port").get<int>());
  }
}
} // namespace crossdesk::cli
