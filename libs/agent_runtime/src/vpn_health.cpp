#include "agent_runtime.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <nlohmann/json.hpp>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <tlhelp32.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#ifdef __APPLE__
#include <libproc.h>
#endif
#endif

namespace crossdesk::agent_detail {
namespace {
using Clock = std::chrono::steady_clock;
using Millis = std::chrono::milliseconds;

#ifdef _WIN32
struct Winsock {
  WSADATA data{};
  bool ok = WSAStartup(MAKEWORD(2, 2), &data) == 0;
  ~Winsock() { if (ok) WSACleanup(); }
};
#endif

bool ProcessRunning(const std::string& name) {
#ifdef _WIN32
  auto expected = Utf8Path(name).wstring();
  HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (snapshot == INVALID_HANDLE_VALUE) return false;
  PROCESSENTRY32W entry{};
  entry.dwSize = sizeof(entry);
  bool found = false;
  for (BOOL more = Process32FirstW(snapshot, &entry); more; more = Process32NextW(snapshot, &entry)) {
    if (!_wcsicmp(expected.c_str(), entry.szExeFile)) { found = true; break; }
  }
  CloseHandle(snapshot);
  return found;
#elif defined(__APPLE__)
  const int count = proc_listallpids(nullptr, 0);
  if (count <= 0) return false;
  std::vector<pid_t> ids(count + 64);
  const int read = proc_listallpids(ids.data(), static_cast<int>(ids.size() * sizeof(pid_t)));
  for (int i = 0; i < read; ++i) {
    char buffer[PROC_PIDPATHINFO_MAXSIZE]{};
    if (proc_name(ids[i], buffer, sizeof(buffer)) > 0 && name == buffer) return true;
  }
#else
  for (const auto& entry : std::filesystem::directory_iterator("/proc")) {
    auto pid = entry.path().filename().string();
    if (pid.find_first_not_of("0123456789") != std::string::npos) continue;
    std::ifstream comm(entry.path() / "comm");
    std::string process;
    if (std::getline(comm, process) && name == process) return true;
  }
#endif
  return false;
}

std::string Address(in_addr address) {
  char value[INET_ADDRSTRLEN]{};
  if (!inet_ntop(AF_INET, &address, value, sizeof(value))) throw Error{"INVALID_ROUTE"};
  return value;
}

bool Route(const std::string& cidr, std::string& iface, std::string& gateway) {
  const auto slash = cidr.find('/');
  const auto host = cidr.substr(0, slash);
  in_addr address{};
  if (host.find('\0') != std::string::npos || inet_pton(AF_INET, host.c_str(), &address) != 1)
    throw Error{"INVALID_ROUTE"};
  if (slash != std::string::npos) {
    int prefix = 0;
    const auto* end = cidr.data() + cidr.size();
    const auto parsed = std::from_chars(cidr.data() + slash + 1, end, prefix);
    if (parsed.ec != std::errc() || parsed.ptr != end || prefix < 1 || prefix > 32)
      throw Error{"INVALID_ROUTE"};
  }
  // Require a specific route. Falling back to the public default route is a
  // failed VPN check even when that route has a working internet gateway.
#ifdef _WIN32
  SOCKADDR_INET target{}, source{};
  target.Ipv4.sin_family = AF_INET;
  target.Ipv4.sin_addr = address;
  MIB_IPFORWARD_ROW2 route{};
  if (GetBestRoute2(nullptr, 0, nullptr, &target, 0, &route, &source) != NO_ERROR ||
      route.DestinationPrefix.PrefixLength == 0) return false;
  iface = std::to_string(route.InterfaceIndex);
  gateway = Address(route.NextHop.Ipv4.sin_addr);
#elif defined(__APPLE__)
  // Address() emits a canonical decimal IPv4 literal, never request text.
  const auto cmd = "/sbin/route -n get " + Address(address) + " 2>/dev/null";
  std::unique_ptr<FILE, decltype(&pclose)> output(popen(cmd.c_str(), "r"), pclose);
  if (!output) return false;
  char line[1024];
  while (std::fgets(line, sizeof(line), output.get())) {
    std::string key, value;
    std::istringstream(line) >> key >> value;
    if (key == "destination:" && (value == "default" || value == "0.0.0.0")) return false;
    if (key == "interface:") iface = value;
    if (key == "gateway:") gateway = value;
  }
#else
  std::ifstream input("/proc/net/route");
  std::string line;
  std::getline(input, line);
  uint32_t best = 0;
  while (std::getline(input, line)) {
    std::istringstream row(line);
    std::string device;
    uint32_t network, next, flags, ref, use, metric, mask;
    if (!(row >> device >> std::hex >> network >> next >> flags >> std::dec
              >> ref >> use >> metric >> std::hex >> mask)) continue;
    if (!(flags & 1) || (flags & 0x200) || ntohl(mask) <= best ||
        (address.s_addr & mask) != network) continue;
    best = ntohl(mask);
    iface = device;
    gateway = Address(in_addr{next});
  }
#endif
  return !iface.empty();
}

// One connection to the administrator's configured service, without payload.
bool Probe(const std::string& host, int port) {
  const auto deadline = Clock::now() + Millis(1500);
  addrinfo hints{}, *raw = nullptr;
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_protocol = IPPROTO_TCP;
  if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &raw)) return false;
  std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> addresses(raw, freeaddrinfo);
  for (auto* node = raw; node; node = node->ai_next) {
    const int timeout = static_cast<int>(std::chrono::duration_cast<Millis>(
        deadline - Clock::now()).count());
    if (timeout <= 0) break;
    auto fd = socket(node->ai_family, SOCK_STREAM, IPPROTO_TCP);
    int error = -1;
#ifdef _WIN32
    if (fd == INVALID_SOCKET) continue;
    u_long nonblocking = 1;
    if (!ioctlsocket(fd, FIONBIO, &nonblocking)) {
      WSAPOLLFD event{fd, POLLWRNORM, 0};
      int length = sizeof(error);
      if (!connect(fd, node->ai_addr, static_cast<int>(node->ai_addrlen))) error = 0;
      else if (WSAGetLastError() == WSAEWOULDBLOCK && WSAPoll(&event, 1, timeout) > 0) {
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &length))
          error = -1;
      }
    }
    closesocket(fd);
#else
    if (fd == -1) continue;
    if (fcntl(fd, F_SETFL, O_NONBLOCK) == 0) {
      pollfd event{fd, POLLOUT, 0};
      socklen_t length = sizeof(error);
      if (!connect(fd, node->ai_addr, node->ai_addrlen)) error = 0;
      else if (errno == EINPROGRESS && poll(&event, 1, timeout) > 0) {
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length)) error = -1;
      }
    }
    close(fd);
#endif
    if (error == 0) return true;
  }
  return false;
}
}  // namespace

Json VpnHealth(const AgentRuntimeConfig::VpnProfile& profile, const Json& params) {
  const Json allowed{{"process_name", profile.process_name}, {"check_route_cidr", profile.check_route_cidr},
                     {"probe_host", profile.probe_host}, {"probe_port", profile.probe_port}};
  for (auto it = params.begin(); it != params.end(); ++it)
    if (!allowed.contains(it.key()) || allowed.at(it.key()) != it.value())
      throw Error{"PROFILE_NOT_ALLOWLISTED"};
#ifdef _WIN32
  static Winsock network;
  if (!network.ok) throw Error{"NETWORK_UNAVAILABLE"};
#endif
  std::string iface, gateway, reason = "OK";
  int64_t elapsed = 0;
  if (!profile.process_name.empty() && !ProcessRunning(profile.process_name))
    reason = "VPN_PROCESS_DOWN";
  else if (!profile.check_route_cidr.empty() && !Route(profile.check_route_cidr, iface, gateway))
    reason = "VPN_ROUTE_DOWN";
  else if (profile.probe_port) {
    const auto start = Clock::now();
    if (!Probe(profile.probe_host, profile.probe_port)) reason = "TARGET_UNREACHABLE";
    elapsed = std::chrono::duration_cast<Millis>(Clock::now() - start).count();
  }
  return {{"healthy", reason == "OK"}, {"reason", reason}, {"route_iface", iface},
          {"gateway", gateway}, {"probe_ms", elapsed}, {"configured", !profile.process_name.empty() ||
           !profile.check_route_cidr.empty() || profile.probe_port != 0}};
}
}  // namespace crossdesk::agent_detail
