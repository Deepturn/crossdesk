#include "agent_runtime.h"

#include <algorithm>
#include <charconv>
#include <cstdlib>
#include <filesystem>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <nlohmann/json.hpp>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#endif

namespace crossdesk::agent_detail {
namespace {
bool SafeV4(uint32_t ip, bool loopback) {
  return (ip >> 24) != 0 && (loopback || (ip >> 24) != 127) &&
         (ip >> 16) != 0xa9fe && (ip >> 28) < 14;
}

bool SafeV6(const in6_addr& ip, bool loopback) {
  const auto* b = ip.s6_addr;
  if (IN6_IS_ADDR_LOOPBACK(&ip)) return loopback;
  if (IN6_IS_ADDR_V4MAPPED(&ip)) {
    const uint32_t v4 = (uint32_t(b[12]) << 24) | (uint32_t(b[13]) << 16) |
                        (uint32_t(b[14]) << 8) | b[15];
    return SafeV4(v4, loopback);
  }
  // Also exclude unspecified and deprecated IPv4-compatible addresses.
  return !std::all_of(b, b + 12, [](unsigned char v) { return v == 0; }) &&
         b[0] != 0xff && !(b[0] == 0xfe && (b[1] & 0xc0) == 0x80);
}

bool Domain(std::string& name) {
  if (name.empty() || name.size() > 253 || name.back() == '-') return false;
  size_t label = 0;
  bool numeric = true;
  char last = 0;
  for (char& c : name) {
    if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    if (c == '.') {
      if (!label || last == '-') return false;
      label = 0;
    } else {
      const bool digit = c >= '0' && c <= '9';
      if (!digit && !(c >= 'a' && c <= 'z') && !(c == '-' && label)) return false;
      if (++label > 63) return false;
      numeric &= digit;
    }
    last = c;
  }
  return label && !numeric;
}

// Canonicalize literals before matching. Never pass embedded NULs or zone IDs
// through a C string API, or interpret a partial numeric address as a CIDR.
bool Normalize(std::string& name, bool loopback, bool& literal, uint32_t& v4) {
  if (name.empty() || name.size() > 255 || name.find('\0') != std::string::npos) return false;
  in_addr ip{};
  in6_addr ip6{};
  literal = true;
  if (inet_pton(AF_INET, name.c_str(), &ip) == 1) {
    v4 = ntohl(ip.s_addr);
    return SafeV4(v4, loopback);
  }
  if (inet_pton(AF_INET6, name.c_str(), &ip6) == 1) {
    char text[INET6_ADDRSTRLEN]{};
    if (!SafeV6(ip6, loopback) || !inet_ntop(AF_INET6, &ip6, text, sizeof(text))) return false;
    name = text;
    return true;
  }
  literal = false;
  return Domain(name);
}

int Positive(std::string_view text, int limit) {
  int value = 0;
  const auto* end = text.data() + text.size();
  auto result = std::from_chars(text.data(), end, value);
  if (result.ec != std::errc() || result.ptr != end || value < 1 || value > limit)
    throw std::invalid_argument("Invalid tunnel prefix or port");
  return value;
}

Json Entries(const Json& value, bool pairs) {
  if (!value.is_string()) return value;
  const auto& text = value.get_ref<const std::string&>();
  const auto first = text.find_first_not_of(" \t\r\n");
  if (first != std::string::npos && (text[first] == '{' ||
      (text[first] == '[' && text[text.find_last_not_of(" \t\r\n")] == ']'))) return Json::parse(text);
  Json entries = pairs ? Json::object() : Json::array();
  if (text.empty()) return entries;
  size_t start = 0;
  for (;;) {
    const auto end = text.find(',', start);
    auto item = text.substr(start, end - start);
    item.erase(0, item.find_first_not_of(" \t"));
    item.erase(item.find_last_not_of(" \t") + 1);
    if (item.empty()) throw std::invalid_argument("Empty tunnel setting");
    if (pairs) {
      const auto eq = item.find('=');
      if (eq == std::string::npos || entries.contains(item.substr(0, eq)))
        throw std::invalid_argument("Invalid virtual host mapping");
      entries[item.substr(0, eq)] = item.substr(eq + 1);
    } else {
      entries.push_back(item);
    }
    if (end == std::string::npos) break;
    start = end + 1;
  }
  return entries;
}
}  // namespace

void ParseTunnelOptions(AgentRuntimeConfig& config, const Json& rules, const Json& hosts) {
  auto list = Entries(rules, false);
  auto mappings = Entries(hosts, true);
  if (!list.is_array() || !mappings.is_object())
    throw std::invalid_argument("Expected a tunnel allowlist array and virtual hosts object");
  list.get_to(config.tunnel_allowlist);
  mappings.get_to(config.virtual_hosts);
}

bool TunnelPolicy::AllowsAddress(const sockaddr& address) const {
  if (address.sa_family == AF_INET)
    return SafeV4(ntohl(reinterpret_cast<const sockaddr_in&>(address).sin_addr.s_addr), loopback_);
  if (address.sa_family == AF_INET6)
    return SafeV6(reinterpret_cast<const sockaddr_in6&>(address).sin6_addr, loopback_);
  return false;
}

TunnelPolicy::TunnelPolicy(const AgentRuntimeConfig& config) : loopback_(config.allow_loopback_egress) {
  if (config.allow_tunnel && config.tunnel_allowlist.empty())
    throw std::invalid_argument("Tunneling requires a non-empty local allowlist");
  for (const auto& entry : config.tunnel_allowlist) {
    const auto colon = entry.rfind(':');
    if (colon == std::string::npos || entry.find('\0') != std::string::npos)
      throw std::invalid_argument("Expected host:port tunnel rule");
    Rule rule;
    const auto service = std::string_view(entry).substr(colon + 1);
    if (service != "*") rule.port = Positive(service, 65535);
    auto name = entry.substr(0, colon);
    const auto slash = name.find('/');
    if (slash != std::string::npos) {
      const int prefix = Positive(std::string_view(name).substr(slash + 1), 32);
      in_addr ip{};
      if (inet_pton(AF_INET, name.substr(0, slash).c_str(), &ip) != 1)
        throw std::invalid_argument("Invalid tunnel CIDR");
      rule.mask = UINT32_MAX << (32 - prefix);
      rule.network = ntohl(ip.s_addr) & rule.mask;
      if (!SafeV4(rule.network, loopback_) || !SafeV4(rule.network | ~rule.mask, loopback_) ||
          (0xa9fe0000u & rule.mask) == rule.network)
        throw std::invalid_argument("Unsafe tunnel CIDR");
    } else if (name.rfind("*.", 0) == 0) {
      name.erase(0, 2);
      if (!Domain(name)) throw std::invalid_argument("Invalid tunnel domain suffix");
      rule.name = "." + name;
    } else {
      if (name.size() > 2 && name.front() == '[' && name.back() == ']' &&
          name.find(':') != std::string::npos) name = name.substr(1, name.size() - 2);
      bool literal;
      uint32_t ip = 0;
      if (!Normalize(name, loopback_, literal, ip))
        throw std::invalid_argument("Invalid or unsafe tunnel host");
      rule.name = name;
    }
    rules_.push_back(std::move(rule));
  }
  for (const auto& [key, value] : config.virtual_hosts) {
    auto name = key;
    in_addr ip{};
    in6_addr ip6{};
    if (!Domain(name) || value.find('\0') != std::string::npos ||
        (inet_pton(AF_INET, value.c_str(), &ip) != 1 && inet_pton(AF_INET6, value.c_str(), &ip6) != 1) ||
        !hosts_.emplace(name, value).second)
      throw std::invalid_argument("Invalid virtual host mapping");
  }
}

std::string TunnelPolicy::Target(const std::string& host, int port) const {
  std::string name = host;
  bool literal;
  uint32_t ip = 0;
  if (port < 1 || port > 65535 || !Normalize(name, loopback_, literal, ip)) return {};
  for (const auto& rule : rules_) {
    if (rule.port && rule.port != port) continue;
    if (rule.mask) {
      if (!ip || (ip & rule.mask) != rule.network) continue;
    } else if (rule.name.front() == '.') {
      if (literal || name.size() <= rule.name.size() ||
          name.compare(name.size() - rule.name.size(), rule.name.size(), rule.name) != 0) continue;
    } else if (name != rule.name) {
      continue;
    }
    const auto it = hosts_.find(name);
    return it == hosts_.end() ? name : it->second;
  }
  return {};
}

std::string Environment(const char* name) {
#ifdef _MSC_VER
  char* raw = nullptr;
  size_t length = 0;
  if (_dupenv_s(&raw, &length, name) != 0 || !raw) return {};
  std::unique_ptr<char, decltype(&std::free)> value(raw, std::free);
  return value.get();
#else
  const char* value = std::getenv(name);
  return value ? value : "";
#endif
}

std::vector<std::string> ParseRoots(const std::string& text) {
  const auto first = text.find_first_not_of(" \t\r\n");
  if (first != std::string::npos && text[first] == '[')
    return Json::parse(text).get<std::vector<std::string>>();
  std::vector<std::string> roots;
  size_t start = 0;
  for (;;) {
    const auto comma = text.find(',', start);
    roots.push_back(text.substr(start, comma - start));
    if (comma == std::string::npos) return roots;
    start = comma + 1;
  }
}

AgentRuntimeConfig DesktopConfig(const std::function<std::string(const char*)>& env) {
  auto enabled = [&](const char* key) {
    const auto value = env(key);
    return value == "1" || value == "true";
  };
  AgentRuntimeConfig config;
  config.allow_diag = enabled("CROSSDESK_AGENT_ALLOW_DIAG");
  config.allow_exec = enabled("CROSSDESK_AGENT_ALLOW_EXEC");
  config.allow_tunnel = enabled("CROSSDESK_AGENT_ALLOW_TUNNEL");
  config.allow_browser = enabled("CROSSDESK_AGENT_ALLOW_BROWSER");
  const auto port = env("CROSSDESK_AGENT_CDP_PORT");
  if (!port.empty()) {
    const auto* end = port.data() + port.size();
    const auto parsed = std::from_chars(port.data(), end, config.browser_cdp_port);
    if (parsed.ec != std::errc() || parsed.ptr != end)
      throw std::invalid_argument("Invalid CDP port");
  }
  const auto roots = env("CROSSDESK_AGENT_FS_ROOTS");
  const auto writes = env("CROSSDESK_AGENT_FS_WRITE_ROOTS");
  if (!roots.empty()) config.fs_roots = ParseRoots(roots);
  if (!writes.empty()) config.fs_write_roots = ParseRoots(writes);
  ParseTunnelOptions(config, env("CROSSDESK_AGENT_TUNNEL_ALLOWLIST"),
                     env("CROSSDESK_AGENT_VIRTUAL_HOSTS"));
  config.audit_log_path = env("CROSSDESK_AGENT_AUDIT_LOG");
  const auto files = env("CROSSDESK_AGENT_DIAGNOSTIC_FILES");
  if (!files.empty()) Json::parse(files).get_to(config.diagnostic_files);
  const auto profile = env("CROSSDESK_AGENT_VPN_PROFILE");
  if (!profile.empty()) config.vpn_profile = ParseProfile(Json::parse(profile));
  return ValidateConfig(std::move(config));
}

AgentRuntimeConfig::VpnProfile ParseProfile(const Json& value) {
  const auto port = value.value("probe_port", int64_t{0});
  if (port < 0 || port > 65535 ||
      (value.contains("probe_port") && !value.at("probe_port").is_number_integer()))
    throw std::invalid_argument("Invalid VPN probe port");
  return {value.value("process_name", ""), value.value("check_route_cidr", ""),
          value.value("probe_host", ""), static_cast<int>(port)};
}

AgentRuntimeConfig ValidateConfig(AgentRuntimeConfig config) {
  if (config.browser_cdp_host != "127.0.0.1" ||
      config.browser_cdp_port < 1 || config.browser_cdp_port > 65535)
    throw std::invalid_argument("Invalid loopback CDP endpoint");
  (void)TunnelPolicy(config);
  // Pin the administrator's grant at startup. Re-resolving a replaced root
  // symlink on each request could silently grant a different directory.
  for (auto* roots : {&config.fs_roots, &config.fs_write_roots}) {
    for (auto& entry : *roots) {
      if (entry.empty() || entry.find('\0') != std::string::npos || !Utf8Path(entry).is_absolute())
        throw std::invalid_argument("Expected an absolute filesystem directory");
      std::error_code ec;
      auto root = std::filesystem::weakly_canonical(Utf8Path(entry), ec);
      if (ec || !root.is_absolute() || root == root.root_path())
        throw std::invalid_argument("Invalid or overly broad filesystem root");
      if (!root.has_filename()) root = root.parent_path();
      entry = Utf8String(root);
    }
  }
  for (const auto& [alias, path] : config.diagnostic_files) {
    if (alias.empty() || alias.size() > 128 || alias == "." || alias == ".." ||
        alias.find_first_of("/\\:") != std::string::npos ||
        alias.find('\0') != std::string::npos || path.find('\0') != std::string::npos ||
        !Utf8Path(path).is_absolute())
      throw std::invalid_argument("Invalid diagnostic file mapping");
  }
  const auto& profile = config.vpn_profile;
  if (profile.probe_host.empty() != (profile.probe_port == 0) ||
      profile.probe_port < 0 || profile.probe_port > 65535 ||
      profile.probe_host.find('\0') != std::string::npos)
    throw std::invalid_argument("Invalid VPN probe");
  return config;
}
}  // namespace crossdesk::agent_detail
