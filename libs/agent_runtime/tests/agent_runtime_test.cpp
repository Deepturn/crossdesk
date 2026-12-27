#include "agent_runtime.h"
#include "agent_mux.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <mutex>
#include <random>
#include <set>
#include <stdexcept>
#include <thread>
#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <websocketpp/config/asio_no_tls.hpp>
#include <websocketpp/server.hpp>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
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
  std::atomic<int> data_retries{0};
  std::atomic<bool> retry_data{false};
  size_t data_frames = 0;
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
                  Frame frame;
                  if (!Decode(data, frame) || frame.payload.size() > kMaxPayload) failed = true;
                  if (frame.type == FrameType::Data && rejected.empty() && retry_data &&
                      data_frames++ % 37 == 0) {
                    ++data_retries;
                    rejected = data;
                    return -2;
                  }
                  if (reject > 0) {
                    --reject;
                    rejected = data;
                    return -2;
                  }
                  rejected.clear();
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

  void Credit(uint32_t stream, uint32_t delta) {
    auto raw = Encode(EncodeWindowUpdate(stream, delta));
    runtime.OnReceiveMuxData("alice", raw.data(), raw.size());
  }

  Frame Next(const std::string& peer = "alice", std::chrono::seconds timeout = 3s) {
    std::unique_lock lock(mutex);
    Check(ready.wait_for(lock, timeout, [&] { return !output.empty(); }), "response timeout");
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

  Json Result(const std::string& method, Json params, const std::string& peer = "alice") {
    const auto response = Call(method, std::move(params), peer);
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
        !caps.at("fs") && !caps.at("vpn_health") &&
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
  Check(t.Result("exec_status", {{"job_id", first.at("job_id")}}, "bob").at("status") ==
        "completed", "reconnected diagnostic");
  Denied(t.Call("exec_run", {{"command", "uname"}, {"operation_id", "retry"}}), "OPERATION_CONFLICT");
  Json query{{"operation_id", "retry"}};
  Check(t.Result("exec_output", query).at("stdout") == first.at("stdout"), "read output");
  Check(t.Result("exec_output", query).at("stdout") == "", "drain");
  Check(t.Result("exec_cancel", query).at("status") == "completed", "terminal state");
  auto async = t.Result("exec_run", {{"command", "uname"}, {"timeout_ms", 0}});
  Check(async.at("status") == "running", "async job");
  Denied(t.Call("exec_run", {{"mode", "exec"}, {"command", "hostname"}}), "EXEC_DISABLED");
  auto sleep = t.Result("exec_run", {{"mode", "diagnostic"}, {"command", "sleep 1"},
                                     {"operation_id", "nap"}, {"timeout_ms", 10}});
  Check(sleep.at("status") == "running" && sleep.at("exit_code") == -1, "diagnostic sleep");
  for (auto name : {"uname", "whoami", "uptime", "df", "ps", "ip", "ss", "route", "date"}) {
    auto result = t.Result("exec_run", {{"mode", "diagnostic"}, {"command", name}});
    Check(result.at("status") == "completed" && result.at("exit_code") == 0, name);
  }
  auto slept = t.Result("exec_run", {{"command", "sleep 1"}, {"operation_id", "nap"}});
  Check(slept.at("job_id") == sleep.at("job_id") && slept.at("status") == "completed" &&
        slept.at("duration_ms") >= 950, "sleep duration");
  for (auto text : {"hostname;foo", "whoami && bar", "uname | x", "$(foo)", "hostname\nfoo",
                    "; id", "echo ok && id", "cat | grep", "hostname; id", "sleep 1 && id",
                    "sleep", "sleep 0", "sleep 31", "sleep -1", "sleep 1.5", "sleep 1 2",
                    "date -s now", "route add", "ip link set", "hostname newname", "ps (id)",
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

void TestAllowlist() {
  AgentRuntimeConfig config;
  config.allow_tunnel = true;
  auto invalid = [&] {
    try { agent_detail::ValidateConfig(config); } catch (const std::invalid_argument&) { return; }
    Check(false, "unsafe config accepted");
  };
  invalid();
  for (const char* rule : {"*:*", "*:443", "0.0.0.0/0:*", "0.1.2.3:80", "127.0.0.0/8:1",
                           "127.0.0.1:443", "[::1]:80", "[::]:80", "[::ffff:127.0.0.1]:80",
                           "169.254.0.0/16:*", "169.254.169.254:80", "224.1.2.3:*",
                           "[ff02::1]:80", "[fe80::1]:80", "host:0", "host:65536", "host:443x",
                           "10.0.0.0/33:443", "*example.org:*", "*.example..org:*"}) {
    config.tunnel_allowlist = {rule};
    invalid();
  }
  agent_detail::ParseTunnelOptions(config,
      "DB:443, 10.42.9.0/24:80,*.corp.example:8443,anyport:*,[2001:db8::1]:22", "db=192.0.2.1");
  agent_detail::ValidateConfig(config);
  const agent_detail::TunnelPolicy policy(config);
  Check(policy.Target("db", 443) == "192.0.2.1" && policy.Target("db", 80).empty() &&
        policy.Target("192.0.2.1", 443).empty(), "allowlist before virtual host");
  Check(policy.Target("10.42.9.255", 80) == "10.42.9.255" && policy.Target("10.42.10.0", 80).empty() &&
        policy.Target("10.42.9.8", 81).empty(), "CIDR prefix and port");
  Check(policy.Target("a.B.corp.example", 8443) == "a.b.corp.example" &&
        policy.Target("corp.example", 8443).empty() && policy.Target("badcorp.example", 8443).empty() &&
        policy.Target("a.corp.example", 8444).empty() && policy.Target("a..corp.example", 8443).empty(),
        "wildcard boundaries");
  Check(policy.Target("anyport", 65535) == "anyport" && policy.Target("anyport", 0).empty() &&
        !policy.Target("2001:db8::1", 22).empty(), "wildcard port and exact IPv6");
  config.allow_exec = true;
  Check(agent_detail::ValidateConfig(config).allow_exec, "exec opt-in");
  config.allow_exec = false;
  config.allow_browser = true;
  Check(agent_detail::ValidateConfig(config).browser_cdp_port == 9222, "default CDP port");
  for (int port : {1, 65535}) {
    config.browser_cdp_port = port;
    agent_detail::ValidateConfig(config);
  }
  for (int port : {-1, 0, 65536}) {
    config.browser_cdp_port = port;
    invalid();
  }
  config.browser_cdp_port = 9222;
  config.browser_cdp_host = "localhost";
  invalid();
}

struct MockCdp {
  using Server = websocketpp::server<websocketpp::config::asio>;
  using Handle = websocketpp::connection_hdl;
  Server server;
  std::thread worker;
  int port;
  std::atomic<int> discovery{0}, opened{0}, closed{0}, enables{0};
  std::atomic<bool> stalled{false}, failed{false};
  std::map<Handle, std::set<std::string>, std::owner_less<Handle>> domains;

  MockCdp() {
    server.clear_access_channels(websocketpp::log::alevel::all);
    server.clear_error_channels(websocketpp::log::elevel::all);
    server.init_asio();
    server.set_http_handler([this](Handle h) {
      auto c = server.get_con_from_hdl(h);
      ++discovery;
      if (c->get_resource() != "/json/list" || c->get_request().get_method() != "GET") failed = true;
      Json list = Json::array({{{"type", "worker"}, {"id", "worker"}}});
      for (const std::string id : {"one", "two", "bad"}) {
        const auto path = id == "bad" ? "/devtools/browser/bad" : "/devtools/page/" + id;
        list.push_back({{"type", "page"}, {"id", id}, {"title", "FastGPT"},
                        {"url", "https://app.test/?token=SECRET_TOKEN"},
                        {"webSocketDebuggerUrl", "ws://192.0.2.1:1" + path + "?token=SECRET_TOKEN"}});
      }
      c->set_status(websocketpp::http::status_code::ok);
      c->set_body(list.dump());
    });
    server.set_validate_handler([this](Handle h) {
      auto c = server.get_con_from_hdl(h);
      return (c->get_resource() == "/devtools/page/one" || c->get_resource() == "/devtools/page/two") &&
             c->get_request_header("Host") == "127.0.0.1:" + std::to_string(port);
    });
    server.set_open_handler([this](Handle) { ++opened; });
    server.set_close_handler([this](Handle h) { domains.erase(h); ++closed; });
    server.set_message_handler([this](Handle h, Server::message_ptr msg) {
      try {
        Reply(h, Json::parse(msg->get_payload()));
      } catch (...) {
        failed = true;
      }
    });
    server.listen(asio::ip::tcp::endpoint(asio::ip::address_v4::loopback(), 0));
    websocketpp::lib::error_code ec;
    port = server.get_local_endpoint(ec).port();
    Check(!ec && port, "CDP mock bind");
    server.start_accept();
    worker = std::thread([this] { server.run(); });
  }

  ~MockCdp() {
    server.stop();
    worker.join();
  }

  void Send(Handle h, const Json& data) {
    server.send(h, data.dump(), websocketpp::frame::opcode::text);
  }

  void Log(Handle h, const std::string& text) {
    Send(h, {{"method", "Runtime.consoleAPICalled"}, {"params", {{"type", "error"}, {"timestamp", 42},
             {"args", Json::array({{{"type", "string"}, {"value", text}}})}}}});
  }

  void Reply(Handle h, const Json& command) {
    const auto method = command.at("method").get<std::string>();
    Json reply{{"id", command.at("id")}, {"result", Json::object()}};
    if (method != "Runtime.evaluate") {
      if (!domains[h].insert(method).second) failed = true;
      ++enables;
      Send(h, reply);
      if (method == "Network.enable" && server.get_con_from_hdl(h)->get_resource() == "/devtools/page/two") {
        server.set_timer(40, [this, h](websocketpp::lib::error_code ec) {
          if (!ec) Log(h, "replayed");
        });
      }
      return;
    }
    if (domains[h] != std::set<std::string>{"Page.enable", "DOM.enable", "Runtime.enable", "Network.enable"} ||
        command.at("params").at("returnByValue") != true) failed = true;
    const auto js = command.at("params").at("expression").get<std::string>();
    auto contains = [&](const char* part) { return js.find(part) != std::string::npos; };
    Json value;
    if (contains("document.title") && contains("innerText") && contains("querySelectorAll")) {
      value = {{"title", "FastGPT"}, {"url", "https://app.test/#SECRET_TOKEN"},
               {"text", std::string(32767, 'a') + "中"}, {"elements", Json::array({{{"tag", "input"}}})}};
    } else if (contains("scrollIntoView") && contains(".click()") && contains("#submit")) {
      reply["result"]["result"]["value"] = true;
      Send(h, reply);
      // Notifications after the ACK must still be collected on the same socket.
      Log(h, "MOCK_FASTGPT_ERR");
      Json headers{{"Authorization", "Bearer SECRET_TOKEN"}, {"Cookie", "sid=SECRET_TOKEN"},
                   {"X-Api-Key", "SECRET_TOKEN"}, {"x-Trace", "ok"}, {"X-Misc", "bearerId bEaReR SECRET_TOKEN"},
                   {"PROXY-authorization", "SECRET_TOKEN"}, {"X-Password", "SECRET_TOKEN"}};
      Json request{{"url", "https://api.test/upload?access_token=SECRET_TOKEN"}, {"method", "POST"},
                   {"headers", headers}, {"postData", "SECRET_TOKEN"}};
      Send(h, {{"method", "Network.requestWillBeSent"}, {"params", {{"requestId", "r"}, {"request", request}}}});
      Json response{{"status", 413}, {"headers", {{"set-Cookie", "SECRET_TOKEN"}, {"X-SECRET", "SECRET_TOKEN"},
                                                  {"x-auth-tOkEn", "SECRET_TOKEN"}, {"Server", "mock"}}}};
      server.set_timer(40, [this, h, response](websocketpp::lib::error_code ec) {
        if (ec) return;
        Send(h, {{"method", "Network.responseReceivedExtraInfo"}, {"params", {{"requestId", "r"},
                 {"headers", {{"X-Extra-Token", "SECRET_TOKEN"}}}}}});
        Send(h, {{"method", "Network.responseReceived"},
                 {"params", {{"requestId", "r"}, {"response", response}}}});
      });
      return;
    } else if (contains("focus()") && contains("dispatchEvent") && contains("input") && contains("change") &&
               contains("#query") && contains(R"("a\"b\nc")")) {
      value = true;
    } else if (js == "6 * 7") {
      value = 42;
    } else if (js == "large") {
      value = std::string(131073, 'x');
    } else if (js == "burst") {
      for (int i = 0; i < 260; ++i) {
        Log(h, std::to_string(i));
        Send(h, {{"method", "Network.responseReceived"}, {"params", {{"requestId", std::to_string(i)},
                  {"response", {{"status", 200}, {"url", "https://app.test/" + std::to_string(i)}}}}}});
      }
      value = true;
    } else if (js == "stall") {
      stalled = true;
      return;
    } else {
      failed = true;
    }
    reply["result"]["result"]["value"] = value;
    Send(h, reply);
  }
};

void TestBrowser() {
  MockCdp mock;
  AgentRuntimeConfig config;
  config.browser_cdp_port = mock.port;
  Denied(Transport(config).Call("browser", {{"operation", "tabs"}}), "BROWSER_DISABLED");
  config.allow_browser = true;
  Transport t(config);
  Check(t.runtime.Capabilities().at("browser") && !t.runtime.Capabilities().at("diag"), "browser only");
  for (auto port : {1LL, 4294967296LL + mock.port})
    Denied(t.Call("browser", {{"operation", "tabs"}, {"port", port}}), "CDP_PORT_MISMATCH");
  Denied(t.Call("browser", {{"operation", "tabs"}, {"port", std::to_string(mock.port)}}), "CDP_PORT_MISMATCH");
  Denied(t.Call("browser", {{"operation", "console"}, {"limit", -1}}), "INVALID_ARGUMENT");
  Denied(t.Call("browser", {{"operation", "tabs"}, {"host", "example.org"}}), "INVALID_ARGUMENT");
  Check(mock.discovery == 0, "CDP override reached endpoint");
  const auto tabs = t.Result("browser", {{"operation", "tabs"}, {"port", mock.port}}).at("tabs");
  Check(tabs.size() == 4 && tabs.at(1) == Json{{"id", "one"}, {"title", "FastGPT"},
        {"url", "https://app.test/"}, {"type", "page"}} &&
        tabs.dump().find("SECRET_TOKEN") == std::string::npos, "CDP tab metadata");
  Denied(t.Call("browser", {{"operation", "snapshot"}, {"target_id", "bad"}}), "CDP_INVALID_TARGET");
  Denied(t.Call("browser", {{"operation", "snapshot"}, {"target_id", "worker"}}), "CDP_TARGET_NOT_FOUND");
  const auto snapshot = t.Result("browser", {{"operation", "snapshot"}});
  Check(snapshot.at("target_id") == "one" && snapshot.at("title") == "FastGPT" &&
        snapshot.at("text") == std::string(32767, 'a') && snapshot.at("elements").size() == 1 &&
        snapshot.at("url") == "https://app.test/", "bounded first-page snapshot");
  Check(t.Result("browser", {{"operation", "fill"}, {"selector", "#query"}, {"value", "a\"b\nc"}}) ==
        Json{{"filled", true}, {"selector", "#query"}}, "fill");
  Check(t.Result("browser", {{"operation", "click"}, {"selector", "#submit"}, {"target_id", "one"}}) ==
        Json{{"clicked", true}, {"selector", "#submit"}}, "click");
  const auto network = t.Result("browser", {{"operation", "network"}, {"target_id", "one"}}).at("events");
  Check(t.Result("browser", {{"operation", "evaluate"}, {"expression", "6 * 7"}}).at("value") == 42,
        "evaluate");
  const auto logs = t.Result("browser", {{"operation", "console"}, {"limit", 1}}).at("events");
  Check(logs.size() == 1 && logs.front() == Json{{"level", "error"}, {"text", "MOCK_FASTGPT_ERR"},
        {"timestamp", 42}}, "persistent console");
  const auto& row = network.at(0);
  Check(network.size() == 1 && row.at("url") == "https://api.test/upload" && row.at("method") == "POST" &&
        row.at("status") == 413 && row.at("headers").at("x-Trace") == "ok" &&
        row.at("response_headers").at("Server") == "mock" &&
        network.dump().find("SECRET_TOKEN") == std::string::npos, "network status or secret leaked");
  for (auto key : {"Authorization", "Cookie", "X-Api-Key", "PROXY-authorization", "X-Password", "X-Misc"})
    Check(row.at("headers").at(key) == "[REDACTED]", "request header redaction");
  for (auto key : {"set-Cookie", "X-SECRET", "x-auth-tOkEn", "X-Extra-Token"})
    Check(row.at("response_headers").at(key) == "[REDACTED]", "response header redaction");
  Check(mock.opened == 1 && mock.enables == 4, "duplicated CDP session");
  const auto replay = t.Result("browser", {{"operation", "console"}, {"target_id", "two"}}).at("events");
  Check(replay.size() == 1 && replay.front().at("text") == "replayed", "target isolation or replay");
  Denied(t.Call("browser", {{"operation", "evaluate"}, {"expression", "large"}}), "CDP_RESULT_TOO_LARGE");
  t.Result("browser", {{"operation", "evaluate"}, {"expression", "burst"}});
  auto history = t.Result("browser", {{"operation", "console"}}).at("events");
  Check(history.size() == 256 && history.front().at("text") == "4" && history.back().at("text") == "259",
        "console eviction");
  history = t.Result("browser", {{"operation", "network"}}).at("events");
  Check(history.size() == 256 && history.front().at("url") == "https://app.test/4", "network eviction");
  history = t.Result("browser", {{"operation", "network"}, {"limit", 1}}).at("events");
  Check(history.size() == 1 && history.front().at("url") == "https://app.test/259", "network limit");
  t.Submit(FrameType::RpcReq, 0, R"({"id":24,"method":"browser","params":{"operation":"evaluate","expression":"stall"}})");
  const auto end = Clock::now() + 2s;
  while (!mock.stalled && Clock::now() < end) std::this_thread::sleep_for(5ms);
  Check(mock.stalled && !mock.failed && mock.opened == 2 && mock.enables == 8, "mock protocol");
  const auto start = Clock::now();
  t.runtime.Stop();
  while (mock.closed != 2 && Clock::now() - start < 1s) std::this_thread::sleep_for(5ms);
  Check(Clock::now() - start < 1s && mock.closed == 2, "CDP shutdown with pending evaluation");
  std::cout << "Loopback CDP: 7 operations, session reuse, redaction, bounded history and shutdown passed\n";
}

void TestDesktopCapabilities(const fs::path& dir) {
  MockCdp mock;
  const auto file = dir / "combined.txt";
  std::ofstream(file) << "old\n";
  for (unsigned mask = 0; mask < 32; ++mask) {
    const bool diag = mask & 1, write = mask & 2, exec = mask & 4;
    const bool tunnel = mask & 8, browser = mask & 16;
    std::map<std::string, std::string> env;
    if (diag) env["CROSSDESK_AGENT_ALLOW_DIAG"] = "1";
    if (write) env["CROSSDESK_AGENT_FS_WRITE_ROOTS"] = dir.string();
    if (exec) env["CROSSDESK_AGENT_ALLOW_EXEC"] = "true";
    if (tunnel) {
      env["CROSSDESK_AGENT_ALLOW_TUNNEL"] = "1";
      env["CROSSDESK_AGENT_TUNNEL_ALLOWLIST"] = "example.test:443";
      env["CROSSDESK_AGENT_VIRTUAL_HOSTS"] = "example.test=192.0.2.1";
    }
    if (browser) {
      env["CROSSDESK_AGENT_ALLOW_BROWSER"] = "true";
      env["CROSSDESK_AGENT_CDP_PORT"] = std::to_string(mock.port);
    }
    auto load = [&] {
      return agent_detail::DesktopConfig([&](const char* key) {
        return env.count(key) ? env.at(key) : std::string{};
      });
    };
    auto config = load();
    Check(config.browser_cdp_port == (browser ? mock.port : 9222), "desktop CDP port");
    if (tunnel)
      Check(agent_detail::TunnelPolicy(config).Target("example.test", 443) == "192.0.2.1",
            "desktop tunnel mapping");
    Json expected{{"agent_mux", true}, {"diag", diag}, {"exec", exec}, {"fs", write},
                  {"vpn_health", diag}, {"tunnel", tunnel}, {"browser", browser}};
    Check(Transport(config).runtime.Capabilities() == expected, "desktop permissions");
    env["CROSSDESK_AGENT_FS_ROOTS"] = Json::array({dir.string()}).dump();
    Transport t(load());
    expected["fs"] = diag || write;
    Check(t.runtime.Capabilities() == expected, "desktop read grants");
    if (mask != 31) continue;
    Check(t.Result("fs", {{"operation", "stat"}, {"path", file.string()}}).at("exists"),
          "combined read");
    Check(t.Result("fs", {{"operation", "patch"}, {"path", file.string()}, {"target", "old"},
              {"replacement", "new"}, {"dry_run", true}}).at("dry_run"), "combined patch");
    Check(t.Result("vpn_health", Json::object()).at("reason") == "OK", "combined VPN");
    Check(t.Result("tunnel_list", Json::object()).at("streams").empty(), "combined tunnel");
    auto job = t.Result("exec_run", {{"mode", "exec"}, {"command", "echo combined"}, {"timeout_ms", 0}});
    t.runtime.DisconnectPeer("alice");
    Check(t.Result("browser", {{"operation", "evaluate"}, {"expression", "6 * 7"}}, "bob").at("value") == 42,
          "combined CDP");
    Check(t.Result("exec_status", {{"job_id", job.at("job_id")}}, "bob").at("job_id") == job.at("job_id"),
          "combined job recovery");
  }
  std::cout << "Desktop capability matrix and combined RPCs passed\n";
}

void TestTunnelDenials(const fs::path& audit) {
  AgentRuntimeConfig config;
  config.allow_tunnel = true;
  config.audit_log_path = audit.string();
  agent_detail::ParseTunnelOptions(config, Json::array({"*.local.test:443"}),
      {{"meta.local.test", "169.254.169.254"}, {"zero.local.test", "0.1.2.3"},
       {"self.local.test", "127.0.0.1"}, {"mapped.local.test", "::ffff:127.0.0.1"},
       {"v6.local.test", "::1"}, {"group.local.test", "224.0.0.1"}});
  Transport t(config);
  Check(t.runtime.Capabilities().at("tunnel") && !t.runtime.Capabilities().at("diag"), "tunnel only");
  const Json overrides{{"virtual_hosts", {{"meta.local.test", "192.0.2.1"}}},
                       {"tunnel_allowlist", {"denied.test:443"}}};
  Check(t.Result("tunnel_list", overrides).at("streams").empty(), "unexpected active stream");
  uint32_t id = 1;
  auto denied = [&](Json request, const std::string& peer = "alice") {
    t.Submit(FrameType::Open, id, request.dump(), peer);
    auto reply = t.Next(peer);
    Check(reply.type == FrameType::Rst && reply.stream_id == id++ &&
          Json::parse(reply.payload).at("code") == "TARGET_NOT_ALLOWLISTED", "target not rejected");
  };
  for (const auto* name : {"denied.test", "meta.local.test", "self.local.test", "mapped.local.test",
                           "v6.local.test", "group.local.test", "zero.local.test", "169.254.169.254"}) {
    Json request = overrides;
    request.update({{"host", name}, {"port", 443}});
    denied(request);
  }
  denied({{"host", "denied.test"}, {"port", 443}}, "alice@credential");
  denied({{"host", "meta.local.test"}, {"port", 4294967739ULL}});
  denied({{"host", std::string("x\0.local.test", 13)}, {"port", 443}});
  const auto rows = t.Result("tunnel_list", Json::object()).at("audit");
  Check(rows.size() == id - 2 && rows.front().at("outcome") == "TARGET_NOT_ALLOWLISTED" &&
        rows.front().at("action") == "reject", "denial history or peer isolation");
  std::ifstream input(audit);
  size_t rejects = 0;
  for (std::string line; std::getline(input, line);) {
    auto row = Json::parse(line);
    Check(line.find("credential") == std::string::npos && line.find(".test") == std::string::npos,
          "sensitive tunnel audit");
    if (row.at("action") == "reject") {
      Check(row.at("peer_id") == "alice" && row.at("bytes_tx") == 0 && row.at("bytes_rx") == 0 &&
            row.at("duration_ms") >= 0 && row.at("outcome") == "TARGET_NOT_ALLOWLISTED", "reject audit");
      ++rejects;
    }
  }
  Check(rejects == id - 1, "reject audit lost");
}

struct Loopback {
#ifdef _WIN32
  using Socket = SOCKET;
  static constexpr Socket invalid = INVALID_SOCKET;
  static void Release(Socket fd) { closesocket(fd); }
#else
  using Socket = int;
  static constexpr Socket invalid = -1;
  static void Release(Socket fd) { close(fd); }
#endif
  Socket listener = invalid, client = invalid;
  int port = 0;
  std::thread worker;
  bool clean = false;

  Loopback() {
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
    listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    auto* address = reinterpret_cast<sockaddr*>(&local);
    Check(listener != invalid && bind(listener, address, size) == 0 &&
          getsockname(listener, address, &size) == 0, "echo bind");
    port = ntohs(local.sin_port);
  }

  ~Loopback() {
    if (worker.joinable()) worker.join();
    if (client != invalid) Release(client);
    Release(listener);
#ifdef _WIN32
    WSACleanup();
#endif
  }

  AgentRuntimeConfig Config() const {
    AgentRuntimeConfig config;
    config.allow_tunnel = config.allow_loopback_egress = true;
    config.tunnel_allowlist = {"127.0.0.1:" + std::to_string(port)};
    return config;
  }

  std::string Request() const {
    return Json{{"host", "127.0.0.1"}, {"port", port}}.dump();
  }

  void Echo() {
    client = accept(listener, nullptr, nullptr);
    Check(client != invalid, "echo accept");
#ifdef SO_NOSIGPIPE
    int on = 1;
    Check(!setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on)), "echo socket");
#endif
    worker = std::thread([this] {
      char data[16384];
      for (;;) {
        const auto n = recv(client, data, sizeof(data), 0);
        if (n <= 0) {
          clean = n == 0;
          return;
        }
        for (int sent = 0; sent < n;) {
#ifdef MSG_NOSIGNAL
          constexpr int flags = MSG_NOSIGNAL;
#else
          constexpr int flags = 0;
#endif
          const auto written = send(client, data + sent, static_cast<int>(n) - sent, flags);
          if (written <= 0) return;
          sent += static_cast<int>(written);
        }
      }
    });
  }
};

std::array<unsigned char, 32> Digest(const std::string& bytes) {
  std::array<unsigned char, 32> digest{};
  unsigned int size = 0;
  Check(EVP_Digest(bytes.data(), bytes.size(), digest.data(), &size, EVP_sha256(), nullptr) == 1 &&
        size == digest.size(), "SHA-256 digest");
  return digest;
}

void TestTunnelEcho(const fs::path& audit) {
  Loopback server;
  auto config = server.Config();
  config.audit_log_path = audit.string();
  Transport t(config);
  // A bound, non-listening port may silently discard SYNs on macOS.
  const auto start = Clock::now();
  t.Submit(FrameType::Open, 1, server.Request());
  auto refused = t.Next("alice", 6s);
  const auto elapsed = Clock::now() - start;
  const auto code = Json::parse(refused.payload).at("code");
  Check(refused.type == FrameType::Rst && refused.stream_id == 1 &&
        (code == "CONNECT_REFUSED" || (code == "CONNECT_TIMEOUT" && elapsed >= 4s && elapsed < 5s)),
        "TCP refusal or connect deadline");
  Check(listen(server.listener, 8) == 0, "echo listen");
  t.reject = 2;
  constexpr uint32_t id = 2;
  t.Submit(FrameType::Open, id, server.Request());
  auto ack = t.Next();
  Check(ack.type == FrameType::OpenAck && ack.stream_id == id && t.reject == 0, "open retry");
  server.Echo();
  auto list = t.Result("tunnel_list", Json::object());
  Check(list.at("streams").size() == 1 && list.at("streams").front().at("stream_id") == id &&
        list.at("audit").back().at("action") == "open", "active stream");
  Check(t.Call("tunnel_list", Json::object(), "bob").at("result").at("streams").empty(),
        "active stream leaked");

  std::mt19937 random(0x12345678);
  std::string payload(20 * 1024 * 1024, '\0'), echo;
  std::generate(payload.begin(), payload.end(), [&] { return static_cast<char>(random() & 255); });
  echo.reserve(payload.size());
  StreamCreditTracker credit;
  size_t sent = 0;
  auto fill = [&] {
    while (sent < payload.size() && credit.send_window()) {
      const auto n = (std::min<size_t>)({kMaxPayload, credit.send_window(), payload.size() - sent});
      Check(credit.ConsumeSend(n), "client send credit");
      t.Submit(FrameType::Data, id, payload.substr(sent, n));
      sent += n;
    }
  };
  t.retry_data = true;
  t.backlog = 200 * 1024 + 1;
  const int prior = t.attempts;
  fill();
  std::this_thread::sleep_for(30ms);
  Check(t.attempts == prior && sent == kDefaultInitialWindow, "tunnel queue watermark");
  t.backlog = 0;
  bool held = true;
  size_t updates = 0;
  while (echo.size() < payload.size()) {
    auto frame = t.Next();
    Check(frame.stream_id == id, "crossed stream");
    uint32_t delta;
    if (DecodeWindowUpdate(frame, delta)) {
      Check(delta >= kWindowUpdateThreshold && delta <= kDefaultInitialWindow - credit.send_window() &&
            credit.AddSendCredit(delta), "invalid TCP consumption credit");
      ++updates;
      fill();
      continue;
    }
    Check(frame.type == FrameType::Data && !frame.payload.empty(), "echo frame");
    echo.append(frame.payload.begin(), frame.payload.end());
    if (held) {
      Check(echo.size() <= kDefaultInitialWindow, "uncredited data");
      if (echo.size() < kDefaultInitialWindow) continue;
      Check(sent > echo.size(), "expected additional TCP input");
      std::this_thread::sleep_for(30ms);
      {
        std::lock_guard lock(t.mutex);
        for (auto& entry : t.output) Check(entry.second.type != FrameType::Data, "zero window read");
      }
      t.Credit(id, kDefaultInitialWindow);
      held = false;
    } else if (auto amount = credit.OnRecvConsumed(frame.payload.size())) {
      t.Credit(id, amount);
    }
  }
  Check(sent == payload.size() && echo == payload && Digest(echo) == Digest(payload),
        "20 MiB echo integrity");
  Check(!held && updates > 100 && t.data_retries > 10, "missing flow control exercise");
  t.reject = 2;
  t.Submit(FrameType::Close, id, "");
  const auto close = t.Next();
  Check(close.type == FrameType::Close && close.stream_id == id && !t.reject, "clean close retry");
  server.worker.join();
  Check(server.clean, "missing TCP EOF");
  list = t.Result("tunnel_list", Json::object());
  const auto& row = list.at("audit").back();
  Check(list.at("streams").empty() && row.at("action") == "close" && row.at("stream_id") == id &&
        row.at("outcome") == "OK" && row.at("bytes_tx") == payload.size() &&
        row.at("bytes_rx") == payload.size() && row.at("duration_ms") > 0, "tunnel close accounting");
  std::cout << "20 MiB TCP echo: byte-for-byte and SHA-256 passed, " << t.data_retries
            << " data retries, " << updates << " window updates, clean close\n";
}

void TestTunnelSessions() {
  Loopback server;
  Check(!listen(server.listener, 100), "capacity listen");
  Transport t(server.Config());
  t.epoch = 0;
  t.Submit(FrameType::Open, 90, server.Request());
  t.epoch = 1;
  for (uint32_t i = 1; i <= 65; ++i) t.Submit(FrameType::Open, i, server.Request());
  std::set<uint32_t> ids;
  for (int i = 0; i < 65; ++i) {
    auto reply = t.Next();
    if (reply.stream_id == 65) {
      Check(reply.type == FrameType::Rst && Json::parse(reply.payload).at("code") == "BUSY",
            "stream cap");
    } else {
      Check(reply.type == FrameType::OpenAck && reply.stream_id > 0 && reply.stream_id < 65 &&
            ids.insert(reply.stream_id).second, "invalid open or unauthorized peer");
    }
  }
  Check(ids.size() == 64 && t.Result("tunnel_list", Json::object()).at("streams").size() == 64,
        "missing streams");
  t.Credit(5, 1);  // No outbound byte has been acknowledged.
  auto reset = t.Next();
  Check(reset.type == FrameType::Rst && reset.stream_id == 5 &&
        Json::parse(reset.payload).at("code") == "MUX_PROTOCOL_ERROR", "credit overflow");
  t.Submit(FrameType::Rst, 6, "private reason");
  const auto list = t.Result("tunnel_list", Json::object());
  Check(list.at("streams").size() == 62 && list.at("audit").back().at("outcome") == "PEER_RESET" &&
        list.dump().find("private reason") == std::string::npos, "reset cleanup");
  t.backlog = 300000;
  t.Submit(FrameType::Open, 100, server.Request());
  t.Submit(FrameType::Open, 1, server.Request(), "bob");
  auto bob = t.Next("bob");
  Check(bob.type == FrameType::OpenAck && bob.stream_id == 1, "blocked or crossed peer");
  ++t.epoch;
  t.backlog = 0;
  Check(t.Result("tunnel_list", Json::object()).at("streams").empty(), "stale session");
  t.Submit(FrameType::Open, 1, server.Request());
  Check(t.Next().type == FrameType::OpenAck, "reopened stream ID");
  t.runtime.DisconnectPeer("alice");
  Check(t.Result("tunnel_list", Json::object()).at("streams").empty(), "disconnect cleanup");
  t.backlog = 300000;
  t.Submit(FrameType::Open, 2, server.Request());
  std::this_thread::sleep_for(20ms);
  const auto start = Clock::now();
  t.runtime.Stop();
  Check(Clock::now() - start < 1s, "tunnel shutdown under backpressure");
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
  Check(t.runtime.Capabilities().at("fs"), "published diagnostic file grant");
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

void TestExec(const fs::path& dir) {
  AgentRuntimeConfig config;
  config.allow_exec = true;
  const auto audit = dir / "exec.jsonl";
  config.audit_log_path = audit.string();
  Transport t(config);
  Check(t.runtime.Capabilities().at("exec") && !t.runtime.Capabilities().at("diag"), "exec only");
  Denied(t.Call("exec_run", {{"mode", "diagnostic"}, {"command", "hostname"}}), "DIAG_DISABLED");
  Denied(t.Call("vpn_health", Json::object()), "DIAG_DISABLED");
  for (Json timeout : {Json(-1), Json(60001), Json(1.5), Json(true)})
    Denied(t.Call("exec_run", {{"mode", "exec"}, {"command", "date"}, {"timeout_ms", timeout}}),
           "INVALID_ARGUMENT");
  for (const auto& bad : {dir / "absent", audit})
    Denied(t.Call("exec_run", {{"mode", "exec"}, {"command", "date"}, {"cwd", bad.string()}}),
           "INVALID_ARGUMENT");
#ifdef _WIN32
  const auto command = "Start-Sleep 1; Write-Output ASYNC_RESUME_OK";
  const auto once = "[IO.File]::AppendAllText('runs', 'x'); [Console]::Error.Write('warning'); exit 7";
  const auto long_sleep = "Start-Sleep 30";
#else
  const auto command = "sleep 1 && echo ASYNC_RESUME_OK";
  const auto once = "printf x >> runs; printf warning >&2; exit 7";
  const auto long_sleep = "trap '' TERM; echo $$; sleep 30; echo never";
#endif
  const Json run{{"mode", "exec"}, {"command", command}, {"timeout_ms", 50},
                 {"operation_id", "resume"}};
  const auto first = t.Result("exec_run", run, "ctl-1");
  const auto id = first.at("job_id").get<std::string>();
  Check(first.at("status") == "running" && first.at("exit_code") == -1 &&
        first.at("duration_ms") >= 45 && !first.at("truncated") &&
        id.size() == 36 && id.compare(0, 4, "job_") == 0 &&
        id.find_first_not_of("0123456789abcdef", 4) == std::string::npos, "async job ID");
  t.runtime.DisconnectPeer("ctl-1");
  ++t.epoch;
  const Json query{{"job_id", id}};
  Check(t.Result("exec_run", run, "ctl-2").at("job_id") == id, "retry running job");
  auto conflict = run;
  conflict["command"] = "echo changed";
  Denied(t.Call("exec_run", conflict, "ctl-2"), "OPERATION_CONFLICT");
  Denied(t.Call("exec_cancel", {{"operation_id", "resume"}, {"command", "other"}}, "ctl-2"),
         "OPERATION_CONFLICT");
  const auto deadline = Clock::now() + 5s;
  std::string output;
  for (;;) {
    const auto status = t.Result("exec_status", query, "ctl-2");
    const auto chunk = t.Result("exec_output", query, "ctl-2");
    output += chunk.at("stdout").get<std::string>();
    if (status.at("status") != "running") {
      Check(status.at("status") == "completed" && chunk.at("exit_code") == 0, "resumed exit");
      break;
    }
    Check(Clock::now() < deadline, "job did not finish");
    std::this_thread::sleep_for(25ms);
  }
  Check(output.find("ASYNC_RESUME_OK") != std::string::npos &&
        output.find("ASYNC_RESUME_OK") == output.rfind("ASYNC_RESUME_OK"), "resumed output");
  Check(t.Result("exec_output", {{"operation_id", "resume"}}, "ctl-2").at("stdout") == "",
        "stdout drained");
  Check(t.Result("exec_run", run, "ctl-2").at("job_id") == id, "retry completed job");

  Json write{{"mode", "exec"}, {"command", once}, {"operation_id", "once"}, {"cwd", dir.string()}};
  auto failed = t.Result("exec_run", write);
  Check(failed.at("exit_code") == 7 && failed.at("status") == "failed" &&
        failed.at("job_id") != id, "nonzero exit");
  Check(t.Result("exec_run", write, "ctl-2").at("job_id") == failed.at("job_id") &&
        Contents(dir / "runs") == "x", "cwd or duplicate side effects");
  Json by_op{{"operation_id", "once"}};
  Check(t.Result("exec_output", by_op, "ctl-2").at("stderr").get<std::string>().find("warning")
            != std::string::npos && t.Result("exec_output", by_op).at("stderr") == "", "stderr drain");
  write["cwd"] = dir.parent_path().string();
  Denied(t.Call("exec_run", write), "OPERATION_CONFLICT");
#ifndef _WIN32
  auto capped = t.Result("exec_run", {{"mode", "exec"},
      {"command", "printf diagnostic >&2; printf '%*s' 2300000 x"}});
  Check(capped.at("truncated") && capped.at("status") == "completed" &&
        capped.at("stdout").get_ref<const std::string&>().size() +
        capped.at("stderr").get_ref<const std::string&>().size() == 2 * 1024 * 1024,
        "shared output cap or stderr changed exit status");
#endif
  // Lose the original RPC before the caller receives a job ID. A second
  // session can recover by operation ID while the original RPC is waiting.
  Json pending{{"mode", "exec"}, {"command", long_sleep},
               {"operation_id", "slow"}, {"timeout_ms", 60000}};
  t.Submit(FrameType::RpcReq, 0,
           Json{{"id", 41}, {"method", "exec_run"}, {"params", pending}}.dump(), "ctl-1");
  const Json lookup{{"operation_id", "slow"}};
  const auto ready = Clock::now() + 3s;
  Json slow;
  for (;;) {
    auto response = t.Call("exec_status", lookup, "ctl-2");
    if (response.at("ok")) {
      slow = response.at("result");
#ifdef _WIN32
      if (slow.at("duration_ms") >= 100) break;
#else
      if (slow.at("stdout") != "") break;
#endif
    } else {
      Denied(response, "JOB_NOT_FOUND");
    }
    Check(Clock::now() < ready, "missing in-flight job");
    std::this_thread::sleep_for(10ms);
  }
  Check(slow.at("status") == "running", "long job");
  t.runtime.DisconnectPeer("ctl-1");
  const Json slow_id{{"job_id", slow.at("job_id")}};
  pending["timeout_ms"] = 0;
  Check(t.Result("exec_run", pending, "ctl-2").at("job_id") == slow.at("job_id"),
        "lost RPC launched another job");
  auto partial = t.Result("exec_output", slow_id, "ctl-2");
  Check(partial.at("status") == "running" && partial.at("exit_code") == -1, "live output");
  auto start = Clock::now();
  auto cancelled = t.Result("exec_cancel", slow_id, "ctl-2");
  Check(cancelled.at("status") == "cancelled" && Clock::now() - start < 1s, "cancel deadline");
  Check(t.Result("exec_status", {{"operation_id", "slow"}}).at("status") == "cancelled",
        "cancelled state");
#ifndef _WIN32
  const auto pid = std::stoi(partial.at("stdout").get<std::string>());
  Check(pid > 1 && kill(pid, 0) == -1 && errno == ESRCH, "unreaped child");
  while (kill(-pid, 0) == 0 && Clock::now() - start < 1s) std::this_thread::sleep_for(10ms);
  Check(kill(-pid, 0) == -1 && errno == ESRCH, "surviving process group");
#endif
  bool saw_run = false, saw_cancel = false;
  std::ifstream rows(audit);
  for (std::string line; std::getline(rows, line);) {
    auto row = Json::parse(line);
    Check(line.find("ASYNC_RESUME_OK") == std::string::npos && line.find("warning") == std::string::npos &&
          line.find(id) == std::string::npos, "sensitive job audit");
    if (row.at("action") == "exec_run" && row.at("peer_id") == "ctl-1" && row.at("outcome") == "OK")
      saw_run = true;
    if (row.at("action") == "exec_cancel" && row.at("peer_id") == "ctl-2" && row.at("outcome") == "OK")
      saw_cancel = true;
  }
  Check(saw_run && saw_cancel, "missing job audit");
  t.Result("exec_run", {{"mode", "exec"}, {"command", long_sleep}, {"timeout_ms", 50}});
  start = Clock::now();
  t.runtime.Stop();
  Check(Clock::now() - start < 1s, "stop with active process");
  std::cout << "exec reconnect, deduplication, output drains and cancellation passed\n";
}

void TestJobEviction() {
  AgentRuntimeConfig config;
  config.allow_diag = true;
  Transport t(config);
  auto active = t.Result("exec_run", {{"command", "sleep 30"}, {"timeout_ms", 0}});
  auto first = t.Result("exec_run", {{"command", "hostname"}});
  for (int i = 0; i < 127; ++i)
    Check(t.Result("exec_run", {{"command", "uname"}}).at("status") == "completed", "cache fill");
  Denied(t.Call("exec_status", {{"job_id", first.at("job_id")}}), "JOB_NOT_FOUND");
  Check(t.Result("exec_cancel", {{"job_id", active.at("job_id")}}).at("status") == "cancelled",
        "eviction lost running job");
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
    TestExec(tmp.dir);
    TestJobEviction();
    TestLocalProbe();
    TestAllowlist();
    TestBrowser();
    TestDesktopCapabilities(tmp.dir);
    TestTunnelDenials(tmp.dir / "reject.jsonl");
    TestTunnelEcho(tmp.dir / "echo.jsonl");
    TestTunnelSessions();
    TestFiles(tmp.dir);
    TestRootValidation(tmp.dir);
    TestRootFiles(tmp.dir);
    std::cout << "agent runtime tests passed\n";
  } catch (const std::exception& error) {
    std::cerr << "test failure: " << error.what() << '\n';
    return 1;
  }
}
