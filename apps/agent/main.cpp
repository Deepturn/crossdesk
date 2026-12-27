#include "agent_runtime.h"
#include "controller_diagnostics.h"
#include "minirtc.h"
#include "remote_action.h"
#include "stream_names.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#ifdef __APPLE__
// MiniRTC's static GIO registers its optional Cocoa notification provider
// from giomodule.c. G_TYPE_INVALID opts out of that provider in this binary
// only, so the linker never pulls NSImage or the AppKit backend from libgio.
extern "C" __attribute__((visibility("hidden"))) size_t g_cocoa_notification_backend_get_type() {
  return 0;
}
#endif

namespace {
using namespace crossdesk;
using Json = nlohmann::json;
namespace fs = std::filesystem;
volatile std::sig_atomic_t interrupted = 0;
void Interrupt(int) { interrupted = 1; }

constexpr char kHelp[] = R"(crossdesk-agent 0.2.0 | diagnostics, background jobs and static TCP forwarding
Usage: crossdesk-agent --server HOST --password-file PATH [options]
  --config JSON_FILE       JSON object with snake_case option names
  --server HOST            Self-hosted WSS signaling endpoint
  --port PORT              Signaling port (default 443)
  --password-file PATH     Read one line from a protected file (preferred)
  --password-env VAR       Read the password from an environment variable
  --password TEXT          Literal password (visible in process arguments)
                           Self-hosted signaling expects a 6-character alphanumeric
                           device password on first registration
  --turn-mode auto|udp|tcp TURN policy (default auto)
  --state-dir PATH         Private identity directory (default .crossdesk-agent)
  --log-dir PATH           MiniRTC warnings and errors in PATH/transport.log
                           (JSON log_dir, default off)
  --allow-diag             Enable fixed read-only diagnostics and published logs
  --allow-exec             Allow authenticated controllers to run arbitrary shell commands
                           as the agent user (JSON allow_exec, default false)
  --allow-browser          Allow CDP page control and JavaScript evaluation (off by default)
  --cdp-port PORT          Local Chrome endpoint at 127.0.0.1 (default 9222)
                           JSON keys allow_browser (boolean) and cdp_port (integer)
  --fs-roots CSV           Absolute read directories (requires --allow-diag)
  --fs-write-roots CSV     Absolute patch/rollback directories (disabled by default)
                           JSON keys fs_roots and fs_write_roots take string arrays
  --allow-tunnel           Enable TCP forwarding (off by default, requires --allowlist)
  --allowlist CSV          host:port,IPv4/prefix:port,*.domain:port (port may be *)
  --virtual-hosts CSV      Local host=ip mappings, applied after allowlist matching
                           JSON config accepts an allowlist array and virtual_hosts object
  --audit-log PATH         JSONL audit path (default STATE_DIR/audit.jsonl)
  --vpn-profile JSON       Local fixed VPN health checks
  --help                   Show this help
)";

void Require(bool ok, const char* reason) {
  if (!ok) throw std::runtime_error(reason);
}

std::string Read(const fs::path& path) {
  std::ifstream input(path, std::ios::binary);
  Require(input.good(), "Cannot open configuration, credential or state file");
  std::string text(1024 * 1024, '\0');
  input.read(text.data(), static_cast<std::streamsize>(text.size()));
  Require(input.eof() && !input.bad(), "Invalid or oversized input file");
  text.resize(static_cast<size_t>(input.gcount()));
  return text;
}

struct Options {
  std::string server, password;
  int port = 443;
  MiniRtcTurnMode turn = MiniRtcTurnAutoUdpTcp;
  fs::path dir, log_dir;
  AgentRuntimeConfig runtime;
};

Options ParseOptions(int argc, char** argv) {
  Json config = Json::object(), overrides = Json::object();
  bool loaded = false;
  for (int i = 1; i < argc; ++i) {
    std::string name = argv[i];
    Require(name.rfind("--", 0) == 0, "Expected a long option");
    name.erase(0, 2);
    std::replace(name.begin(), name.end(), '-', '_');
    if (name == "allow_diag" || name == "allow_exec" ||
        name == "allow_tunnel" || name == "allow_browser") {
      overrides[name] = true;
      continue;
    }
    Require(++i < argc, "Missing option value");
    std::string value = argv[i];
    if (name == "config") {
      Require(!loaded, "Only one configuration file is allowed");
      config = Json::parse(Read(agent_detail::Utf8Path(value)));
      Require(config.is_object(), "Expected a JSON object");
      loaded = true;
    } else if (name == "port" || name == "cdp_port") {
      int number = 0;
      const auto* end = value.data() + value.size();
      const auto parsed = std::from_chars(value.data(), end, number);
      Require(parsed.ec == std::errc() && parsed.ptr == end, "Invalid port");
      overrides[name] = number;
    } else if (name == "vpn_profile") {
      overrides[name] = Json::parse(value);
    } else if (name == "fs_roots" || name == "fs_write_roots") {
      overrides[name] = agent_detail::ParseRoots(value);
    } else {
      overrides[name] = value;
    }
  }
  if (config.contains("tunnel_allowlist")) {
    Require(!config.contains("allowlist"), "Specify only one allowlist");
    config["allowlist"] = config.at("tunnel_allowlist");
    config.erase("tunnel_allowlist");
  }
  if (config.contains("browser_cdp_port")) {
    Require(!config.contains("cdp_port"), "Specify only one CDP port");
    config["cdp_port"] = config.at("browser_cdp_port");
    config.erase("browser_cdp_port");
  }
  config.update(overrides);
  const std::set<std::string> keys{"server", "port", "password", "password_env",
      "password_file", "turn_mode", "state_dir", "log_dir", "allow_diag", "audit_log",
      "vpn_profile", "diagnostic_files", "fs_roots", "fs_write_roots",
      "allow_exec", "allow_browser", "cdp_port", "allow_tunnel", "allowlist", "virtual_hosts"};
  for (auto it = config.begin(); it != config.end(); ++it)
    Require(keys.count(it.key()) != 0, "Unknown option or configuration key");
  Options result;
  result.server = config.value("server", "");
  Require(!result.server.empty() && result.server.size() < 256 &&
          result.server.find_first_of("@\r\n") == std::string::npos &&
          result.server.find('\0') == std::string::npos, "Invalid or missing signaling host");
  const auto port = config.value("port", int64_t{443});
  Require(port > 0 && port <= 65535 && (!config.contains("port") || config["port"].is_number_integer()),
          "Invalid signaling port");
  result.port = static_cast<int>(port);
  const auto turn = config.value("turn_mode", "auto");
  if (turn == "udp") result.turn = MiniRtcTurnForceUdp;
  else if (turn == "tcp") result.turn = MiniRtcTurnForceTcp;
  else Require(turn == "auto", "Invalid TURN mode");
  result.dir = agent_detail::Utf8Path(config.value("state_dir", ".crossdesk-agent"));
  Require(!result.dir.empty(), "Invalid state directory");
  if (config.contains("log_dir")) {
    const auto path = config.at("log_dir").get<std::string>();
    Require(!path.empty() && path.find('\0') == std::string::npos, "Invalid log directory");
    result.log_dir = agent_detail::Utf8Path(path);
  }
  Require(config.contains("password_env") + config.contains("password_file") +
          config.contains("password") == 1, "Specify exactly one password source");
  if (config.contains("password_env")) {
    result.password = agent_detail::Environment(config["password_env"].get<std::string>().c_str());
    Require(!result.password.empty(), "Password environment variable is unset");
  } else if (config.contains("password_file")) {
    result.password = Read(agent_detail::Utf8Path(config["password_file"].get<std::string>()));
    while (!result.password.empty() && (result.password.back() == '\n' || result.password.back() == '\r'))
      result.password.pop_back();
  } else {
    result.password = config["password"].get<std::string>();
  }
  Require(!result.password.empty() && result.password.size() <= 256 &&
          result.password.find('\0') == std::string::npos &&
          result.password.find_first_of("\r\n") == std::string::npos, "Invalid password");
  auto& options = result.runtime;
  options.allow_diag = config.value("allow_diag", false);
  Require(!config.contains("allow_exec") || config.at("allow_exec").is_boolean(),
          "Expected boolean allow_exec");
  options.allow_exec = config.value("allow_exec", false);
  Require(!config.contains("allow_browser") || config.at("allow_browser").is_boolean(),
          "Expected boolean allow_browser");
  options.allow_browser = config.value("allow_browser", false);
  if (config.contains("cdp_port")) {
    const auto& cdp_port = config.at("cdp_port");
    Require(cdp_port.is_number_integer() && cdp_port >= 1 && cdp_port <= 65535,
            "Invalid CDP port");
    options.browser_cdp_port = cdp_port.get<int>();
  }
  Require(!config.contains("allow_tunnel") || config.at("allow_tunnel").is_boolean(),
          "Expected boolean allow_tunnel");
  options.allow_tunnel = config.value("allow_tunnel", false);
  agent_detail::ParseTunnelOptions(options, config.value("allowlist", Json::array()),
                                   config.value("virtual_hosts", Json::object()));
  if (config.contains("diagnostic_files")) config.at("diagnostic_files").get_to(options.diagnostic_files);
  options.fs_roots = config.value("fs_roots", std::vector<std::string>{});
  options.fs_write_roots = config.value("fs_write_roots", std::vector<std::string>{});
  options.audit_log_path = config.value("audit_log", agent_detail::Utf8String(result.dir / "audit.jsonl"));
  if (config.contains("vpn_profile"))
    options.vpn_profile = agent_detail::ParseProfile(config.at("vpn_profile"));
  agent_detail::ValidateConfig(options);
  return result;
}

std::string Hex(const unsigned char* data, size_t size) {
  constexpr char digits[] = "0123456789abcdef";
  std::string text;
  for (size_t i = 0; i < size; ++i) {
    text += digits[data[i] >> 4];
    text += digits[data[i] & 15];
  }
  return text;
}

bool DeviceId(const std::string& value) {
  return value.size() == 9 && value.find_first_not_of("0123456789") == std::string::npos;
}

void Save(const fs::path& file, const Json& value) {
  const auto data = value.dump();
  auto temporary = file;
  std::array<unsigned char, 12> nonce{};
  Require(RAND_bytes(nonce.data(), static_cast<int>(nonce.size())) == 1, "State initialization failed");
  temporary += "." + Hex(nonce.data(), nonce.size());
#ifdef _WIN32
  HANDLE handle = CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
  Require(handle != INVALID_HANDLE_VALUE, "Cannot create identity file");
  DWORD written = 0;
  bool ok = WriteFile(handle, data.data(), static_cast<DWORD>(data.size()), &written, nullptr) &&
            written == data.size() && FlushFileBuffers(handle);
  CloseHandle(handle);
  if (ok) ok = MoveFileExW(temporary.c_str(), file.c_str(),
                           MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
#else
  int fd = open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  Require(fd >= 0, "Cannot create identity file");
  bool ok = write(fd, data.data(), data.size()) == static_cast<ssize_t>(data.size()) &&
            fsync(fd) == 0;
  if (close(fd) != 0) ok = false;
  if (ok) ok = rename(temporary.c_str(), file.c_str()) == 0;
#endif
  if (!ok) {
    std::error_code ignored;
    fs::remove(temporary, ignored);
    throw std::runtime_error("Cannot persist identity");
  }
}

// Mirrors the desktop's device-login v1 exchange. The server allocates the
// initial ID and password. Bootstrap the requested password only on that new
// registration and retain the request ID until the server acknowledges it.
class Identity {
 public:
  explicit Identity(const Options& options)
      : file_(options.dir / "identity.json"), password_(options.password) {
    const Json endpoint = Json::array({options.server, options.port});
    using Bio = std::unique_ptr<BIO, decltype(&BIO_free)>;
    if (fs::symlink_status(file_).type() == fs::file_type::not_found) {
      key_.reset(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"));
      Bio pem(BIO_new(BIO_s_mem()), BIO_free);
      Require(key_ && pem && PEM_write_bio_PKCS8PrivateKey(pem.get(), key_.get(),
              EVP_aes_256_cbc(), password_.data(), static_cast<int>(password_.size()),
              nullptr, nullptr) == 1, "Cannot generate device signing key");
      char* data = nullptr;
      const auto size = BIO_get_mem_data(pem.get(), &data);
      Require(size > 0, "Cannot encode device signing key");
      state_ = {{"server", endpoint}, {"id", ""}, {"pending", ""},
                {"encrypted_key", std::string(data, static_cast<size_t>(size))}};
      Save(file_, state_);
    } else {
      Require(fs::is_regular_file(fs::symlink_status(file_)), "Invalid identity path");
      state_ = Json::parse(Read(file_));
      Require(state_.at("server") == endpoint, "Use a separate state directory for each server");
      const auto encoded = state_.at("encrypted_key").get<std::string>();
      Bio pem(BIO_new_mem_buf(encoded.data(), static_cast<int>(encoded.size())), BIO_free);
      Require(bool(pem), "Cannot read device signing key");
      key_.reset(PEM_read_bio_PrivateKey(pem.get(), nullptr, nullptr, password_.data()));
      Require(key_ && EVP_PKEY_is_a(key_.get(), "ED25519"), "Cannot unlock device identity");
      Require(Id().empty() || DeviceId(Id()), "Invalid cached device ID");
    }
    std::array<unsigned char, 32> raw{};
    size_t n = raw.size();
    Require(EVP_PKEY_get_raw_public_key(key_.get(), raw.data(), &n) == 1 && n == raw.size(),
            "Cannot read device public key");
    public_key_ = Hex(raw.data(), n);
  }

  std::string Id() const { return state_.at("id").get<std::string>(); }
  std::string Login() const { return Id().empty() ? "" : Id() + "@" + password_; }
  std::string Pending() const { return state_.at("pending").get<std::string>(); }
  std::string PasswordRequest() const {
    return Json{{"type", "change_password"}, {"request_id", Pending()},
                {"new_password", password_}}.dump();
  }

  bool Confirm(const Json& message) {
    if (Pending().empty() || message.value("type", "") != "change_password" ||
        message.value("request_id", "") != Pending() || message.value("user_id", Id()) != Id())
      return false;
    Require(message.at("status") == "success", "Device password initialization failed");
    state_["pending"] = "";
    Save(file_, state_);
    return true;
  }

  int Exchange(MiniRtcSignalExchangeStage stage, const Json& message, char* buffer, size_t capacity) {
    auto output = [&](const Json& data) {
      auto text = data.dump();
      if (text.size() > capacity) return -1;
      std::memcpy(buffer, text.data(), text.size());
      return static_cast<int>(text.size());
    };
    if (stage == MiniRtcSignalExchangeStage::PrepareLogin) {
      request_ = message;
      request_["user_id"] = Id();
      request_["device_key"] = {{"version", 1}, {"public_key", public_key_}};
      request_.erase("reconnect_token");
      request_.erase("reconnect_version");
      phase_ = Phase::Challenge;
      return output(request_);
    }
    const auto type = message.value("type", "");
    if (type == "login_challenge") {
      if (phase_ != Phase::Challenge || message.at("device_key_version") != 1 ||
          message.at("user_id") != Id()) return -1;
      const auto nonce = message.at("nonce").get<std::string>();
      if (nonce.size() != 64 || nonce.find_first_not_of("0123456789abcdef") != std::string::npos)
        return -1;
      auto reply = request_;
      if (message.at("password_required").get<bool>()) {
        if (Id().empty()) return -1;
        reply["user_id"] = Login();
      }
      auto transcript = Json::array({"crossdesk.device-login.v1", Id(), public_key_, nonce}).dump();
      std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
      std::array<unsigned char, 64> signature{};
      size_t size = signature.size();
      if (!ctx || EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key_.get()) != 1 ||
          EVP_DigestSign(ctx.get(), signature.data(), &size,
                         reinterpret_cast<const unsigned char*>(transcript.data()), transcript.size()) != 1 ||
          size != signature.size()) return -1;
      reply["device_key"]["nonce"] = nonce;
      reply["device_key"]["signature"] = Hex(signature.data(), size);
      phase_ = Phase::Result;
      return output(reply);
    }
    if (type == "login") {
      if (message.at("status") == "success") {
        if (phase_ != Phase::Result || message.at("device_key_version") != 1) return -1;
        const auto assigned = message.at("user_id").get<std::string>();
        const auto id = assigned.substr(0, assigned.find('@'));
        if (!DeviceId(id) || (!Id().empty() && id != Id())) return -1;
        if (Id().empty()) {
          state_["id"] = id;
          if (assigned != Login()) {
            std::array<unsigned char, 16> token{};
            if (RAND_bytes(token.data(), static_cast<int>(token.size())) != 1) return -1;
            state_["pending"] = Hex(token.data(), token.size());
          }
          Save(file_, state_);
        }
      }
      phase_ = Phase::Idle;
      request_.clear();
    }
    return 0;
  }

 private:
  enum class Phase { Idle, Challenge, Result } phase_ = Phase::Idle;
  fs::path file_;
  std::string password_, public_key_;
  Json state_, request_;
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key_{nullptr, EVP_PKEY_free};
};

std::string HostInformation() {
#ifdef _WIN32
  constexpr auto platform = HostPlatform::Windows;
#elif defined(__APPLE__)
  constexpr auto platform = HostPlatform::MacOS;
#else
  constexpr auto platform = HostPlatform::Linux;
#endif
  auto action = MakeHostInformation("crossdesk-agent", {}, false, "0.2.0", platform);
  auto message = action.to_json();
  FreeRemoteAction(action);
  return message;
}

class Peer {
  using Clock = std::chrono::steady_clock;
  struct EarlyControl {
    Clock::time_point expires;
    std::string data;
  };
  struct ControlRetry {
    std::string id, data;
    uint64_t generation;
  };

 public:
  explicit Peer(const Options& options)
      : identity_(options), login_(identity_.Login()), host_info_(HostInformation()),
        runtime_(options.runtime,
                 [this](const std::string& id, const std::string& data) {
                   return Send(id, data, kAgentMuxStream);
                 },
                 [this](const std::string& id) {
                   if (!Authorized(id)) return -1;
                   return MiniRtcGetReliableDataQueuedBytes(peer_, kAgentMuxStream,
                                                            id.data(), id.size());
                 },
                 [this](const std::string& id) { return Generation(id); }) {
    params_.signal_server_port = options.port;
    std::memcpy(params_.signal_server_ip, options.server.c_str(), options.server.size() + 1);
    params_.turn_mode = options.turn;
    params_.enable_srtp = true;
    params_.user_id = login_.c_str();
    params_.user_data = this;
    params_.on_signal_exchange = Exchange;
    params_.on_signal_message = Message;
    params_.on_signal_status = Signal;
    params_.on_connection_status = Connection;
    params_.on_receive_data_buffer = Receive;
    params_.on_net_status_report = Network;
  }

  ~Peer() {
    {
      std::lock_guard lock(mutex_);
      ready_ = false;
      stopping_ = true;
    }
    runtime_.Stop();
    {
      // Drain control sends admitted before stopping_ was published. Do not
      // hold the send lock while MiniRTC waits for callbacks to return.
      std::lock_guard lock(send_mutex_);
    }
    if (peer_) MiniRtcDestroyPeer(&peer_);
  }

  int Run() {
    peer_ = MiniRtcCreatePeer(&params_);
    Require(peer_ && MiniRtcAddDataStream(peer_, kControlStream, true) == 0 &&
            MiniRtcAddDataStream(peer_, kAgentMuxStream, true) == 0 && MiniRtcInit(peer_) == 0,
            "MiniRTC initialization failed");
    while (!interrupted && !failed_) {
      std::string password_request;
      std::vector<ControlRetry> retries;
      {
        std::lock_guard lock(mutex_);
        retries.swap(control_retries_);
        const auto now = Clock::now();
        for (auto it = early_.begin(); it != early_.end();) {
          auto& queue = it->second;
          while (!queue.empty() && queue.front().expires <= now) queue.pop_front();
          if (queue.empty()) it = early_.erase(it);
          else ++it;
        }
        if (initialize_) {
          initialize_ = false;
          password_request = identity_.PasswordRequest();
          deadline_ = now + std::chrono::seconds(15);
        }
        if (connected_ && !ready_ && now >= deadline_) failed_ = true;
      }
      for (const auto& retry : retries)
        Send(retry.id, retry.data, kControlStream, retry.generation, false);
      if (!password_request.empty() &&
          MiniRtcSendSignalMessage(peer_, password_request.data(), password_request.size()) != 0)
        failed_ = true;
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    if (failed_) std::cerr << "Signal login or device initialization failed\n";
    return failed_ ? 1 : 0;
  }

 private:
  void Ready() {
    ready_ = true;
    if (!printed_) {
      std::cout << "DEVICE_ID=" << identity_.Id() << std::endl;
      printed_ = true;
    }
  }

  uint64_t Generation(const std::string& id) {
    std::lock_guard lock(mutex_);
    const auto it = controllers_.find(id);
    return ready_ && !stopping_ && !failed_ && it != controllers_.end() ? it->second : 0;
  }

  bool Authorized(const std::string& id) { return Generation(id) != 0; }

  int Send(const std::string& id, const std::string& data, const char* label,
           uint64_t generation = 0, bool allow_retry = true) {
    std::lock_guard lock(send_mutex_);
    const auto current = Generation(id);
    if (!current || (generation && generation != current)) return -1;
    const int result = MiniRtcSendReliableDataFrameToPeer(
        peer_, data.data(), data.size(), label, id.data(), id.size());
    // Let the ICE callback return before one retry on the main loop. Mux
    // backpressure is handled separately by AgentRuntime.
    if (result == -2 && allow_retry && std::string_view(label) == kControlStream) {
      std::lock_guard guard(mutex_);
      const auto it = controllers_.find(id);
      if (it != controllers_.end() && it->second == current && control_retries_.size() < 64)
        control_retries_.push_back({id, data, current});
    }
    return result;
  }

  static int Exchange(MiniRtcSignalExchangeStage stage, const char* data, size_t size,
                      char* response, size_t capacity, void* context) noexcept {
    auto& self = *static_cast<Peer*>(context);
    try {
      const auto message = Json::parse(data, data + size);
      std::lock_guard lock(self.mutex_);
      if (self.stopping_) return -1;
      return self.identity_.Exchange(stage, message, response, capacity);
    } catch (...) {
      self.failed_ = true;
      return -1;
    }
  }

  static void Network(const char* login, size_t size, MiniRtcTraversalMode mode,
                      const MiniRtcNetTrafficStats*, const char* id, size_t length,
                      void* context) noexcept {
    if (mode != MiniRtcTraversalUnknown || !login || !id) return;
    auto& self = *static_cast<Peer*>(context);
    try {
      std::string_view value(login, size);
      const auto local = value.substr(0, value.find('@'));
      if (local != std::string_view(id, length)) return;
      std::lock_guard lock(self.mutex_);
      if (local != self.identity_.Id()) self.failed_ = true;
    } catch (...) { self.failed_ = true; }
  }

  static void Signal(MiniRtcSignalStatus status, const char* id, size_t length,
                     void* context) noexcept {
    auto& self = *static_cast<Peer*>(context);
    try {
      std::lock_guard lock(self.mutex_);
      if (self.stopping_) return;
      self.connected_ = status == MiniRtcSignalConnected;
      // A signaling interruption invalidates queued work even if an existing
      // authenticated RTC connection survives without a second Connected event.
      if (!self.connected_) {
        self.early_.clear();
        self.control_retries_.clear();
        for (auto& entry : self.controllers_) entry.second = ++self.generation_;
      }
      self.ready_ = self.initialize_ = false;
      if (self.connected_) {
        if (!id || !DeviceId(self.identity_.Id()) ||
            self.identity_.Id() != std::string_view(id, length)) self.failed_ = true;
        else if (self.identity_.Pending().empty()) self.Ready();
        else self.initialize_ = true;
      } else if (status == MiniRtcSignalFailed || status == MiniRtcSignalTlsCertError) {
        self.failed_ = true;
      }
    } catch (...) { self.failed_ = true; }
  }

  static void Message(const char* data, size_t size, void* context) noexcept {
    auto& self = *static_cast<Peer*>(context);
    try {
      auto message = Json::parse(data, data + size, nullptr, false);
      if (!message.is_object()) return;
      std::lock_guard lock(self.mutex_);
      if (self.connected_ && !self.stopping_ && self.identity_.Confirm(message)) self.Ready();
    } catch (...) { self.failed_ = true; }
  }

  static void Connection(MiniRtcConnectionStatus status, const char* data,
                         size_t size, void* context) noexcept {
    if (!data || !size || size > 256) return;
    if (status != MiniRtcConnectionConnected && status != MiniRtcConnectionDisconnected &&
        status != MiniRtcConnectionFailed && status != MiniRtcConnectionClosed) return;
    auto& self = *static_cast<Peer*>(context);
    try {
      std::string id(data, size);
      std::deque<EarlyControl> pending;
      uint64_t generation = 0;
      {
        std::lock_guard lock(self.mutex_);
        if (self.stopping_) return;
        if (status == MiniRtcConnectionConnected) {
          if (!self.ready_ || self.failed_) return;
          generation = self.controllers_.try_emplace(id, ++self.generation_).first->second;
          if (auto it = self.early_.find(id); it != self.early_.end())
            pending.swap(it->second);
        } else {
          self.controllers_.erase(id);
          auto& retries = self.control_retries_;
          retries.erase(std::remove_if(retries.begin(), retries.end(),
              [&](const ControlRetry& retry) { return retry.id == id; }), retries.end());
        }
        self.early_.erase(id);
      }
      if (status != MiniRtcConnectionConnected) return self.runtime_.DisconnectPeer(id);
      self.Send(id, self.host_info_, kControlStream, generation);
      for (const auto& message : pending)
        if (message.expires > Clock::now())
          self.Control(id, generation, message.data.data(), message.data.size());
    } catch (...) { self.failed_ = true; }
  }

  static void Receive(const char* data, size_t size, const char* remote, size_t remote_size,
                      const char* stream, size_t stream_size, void* context) noexcept {
    if (!data || !remote || !remote_size || remote_size > 256 || !stream) return;
    auto& self = *static_cast<Peer*>(context);
    try {
      const std::string id(remote, remote_size);
      const std::string_view label(stream, stream_size);
      if (label == kAgentMuxStream) {
        if (self.Authorized(id)) self.runtime_.OnReceiveMuxData(id, data, size);
        return;
      }
      if (label != kControlStream || !size || size > 4096) return;
      uint64_t generation;
      {
        // Admission and enqueue must be atomic with Connection's queue drain.
        std::lock_guard lock(self.mutex_);
        if (!self.ready_ || self.stopping_ || self.failed_) return;
        const auto it = self.controllers_.find(id);
        if (it == self.controllers_.end()) {
          if (self.early_.size() >= 64 && !self.early_.count(id)) return;
          auto& queue = self.early_[id];
          if (queue.size() == 8) queue.pop_front();
          queue.push_back({Clock::now() + std::chrono::seconds(10), std::string(data, size)});
          return;
        }
        generation = it->second;
      }
      self.Control(id, generation, data, size);
    } catch (...) {
      // Exceptions cannot cross the C callback boundary.
    }
  }

  void Control(const std::string& id, uint64_t generation, const char* data, size_t size) noexcept {
    try {
      const auto request = Json::parse(data, data + size, nullptr, false);
      if (!request.is_object() || request.at("type") != "automation" || request.at("version") != 1 ||
          !request.at("id").is_number_unsigned() || request.at("id") == 0) return;
      const bool supported = request.at("method") == "capabilities";
      Json reply{{"type", "automation_result"}, {"version", 1}, {"id", request.at("id")},
                 {"ok", supported}};
      if (supported) {
        auto capabilities = runtime_.Capabilities();
        capabilities["headless"] = true;
        capabilities["video"] = false;
        reply["result"] = std::move(capabilities);
      } else {
        reply["error"] = "UNSUPPORTED_OPERATION";
      }
      Send(id, reply.dump(), kControlStream, generation);
    } catch (...) {
      // Malformed control messages cannot cross the C callback boundary.
    }
  }

  Identity identity_;
  std::string login_, host_info_;
  MiniRtcParams params_{};
  MiniRtcPeerPtr* peer_ = nullptr;
  std::mutex mutex_, send_mutex_;
  std::map<std::string, uint64_t> controllers_;
  std::map<std::string, std::deque<EarlyControl>> early_;
  std::vector<ControlRetry> control_retries_;
  uint64_t generation_ = 0;
  bool ready_ = false, stopping_ = false, printed_ = false, connected_ = false, initialize_ = false;
  Clock::time_point deadline_{};
  std::atomic<bool> failed_{false};
  AgentRuntime runtime_;
};
}  // namespace

int main(int argc, char** argv) {
  if (argc == 1 || (argc == 2 && std::string_view(argv[1]) == "--help")) {
    std::cout << kHelp;
    return argc == 1 ? 2 : 0;
  }
  try {
    auto options = ParseOptions(argc, argv);
#ifndef _WIN32
    umask(0077);
    std::signal(SIGPIPE, SIG_IGN);
#endif
    fs::create_directories(options.dir);
    Require(fs::is_directory(fs::symlink_status(options.dir)), "Invalid state directory");
#ifndef _WIN32
    struct stat info{};
    Require(!stat(options.dir.c_str(), &info) && info.st_uid == geteuid() && !(info.st_mode & 0077),
            "State directory must be private (0700)");
#endif
    std::signal(SIGINT, Interrupt);
    std::signal(SIGTERM, Interrupt);
    if (options.log_dir.empty()) {
      Require(MiniRtcConfigureLogging(MiniRtcLogOff, nullptr, nullptr) == 0, "Logging setup failed");
    } else {
      fs::create_directories(options.log_dir);
      InitializeControllerDiagnostics(agent_detail::Utf8String(options.log_dir), MiniRtcLogWarn);
    }
    Peer peer(options);
    return peer.Run();
  } catch (const Json::exception&) {
    std::cerr << "Invalid JSON configuration or identity\n";
  } catch (const fs::filesystem_error&) {
    std::cerr << "Cannot access agent files\n";
  } catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
  }
  return 2;
}
