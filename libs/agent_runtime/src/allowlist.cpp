#include "agent_runtime.h"

#include <cstdlib>
#include <filesystem>
#include <stdexcept>
#include <nlohmann/json.hpp>

namespace crossdesk::agent_detail {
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
  if (config.allow_exec || config.allow_tunnel || config.allow_browser)
    throw std::invalid_argument("Execution, tunnels and browser access are unavailable");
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
