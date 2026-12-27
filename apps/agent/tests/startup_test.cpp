#include "controller_session.h"
#include "controller_diagnostics.h"
#include "lan_identity.h"
#include "stream_names.h"

#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <future>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <thread>

int RunAgent(int argc, char** argv);

// Only the signaling route is exercised. No network, credentials or live
// device registration are required.
namespace crossdesk {
void InitializeControllerDiagnostics(const std::string&, MiniRtcLogLevel) {}
void WriteControllerDiagnostic(const std::string&) noexcept {}
}
namespace crossdesk::lan {
std::vector<Interface> LocalIpInterfaces(bool) { return {}; }
}
namespace crossdesk::mobile_controller {
struct DirectConnection::Impl {};
DirectConnection::DirectConnection() = default;
DirectConnection::~DirectConnection() = default;
bool DirectConnection::Start(MiniRtcPeerPtr*, const std::string&, const std::string&,
                             const std::string&, bool, Notify) { return false; }
bool DirectConnection::Status(MiniRtcConnectionStatus) { return false; }
void DirectConnection::Stop() {}
}

struct MiniRtcPeer {
  MiniRtcParams params{};
  void Status(MiniRtcConnectionStatus status) {
    params.on_connection_status(status, "cli-123456789", 13, params.user_data);
  }
  void Receive(const std::string& data) {
    params.on_receive_data_buffer(data.data(), data.size(), "cli-123456789", 13,
                                  crossdesk::kControlStream, sizeof(crossdesk::kControlStream) - 1,
                                  params.user_data);
  }
};

namespace {
using namespace crossdesk;
using namespace std::chrono_literals;
using Json = nlohmann::json;
namespace fs = std::filesystem;
MiniRtcPeer host, client;
std::vector<Json> requests, replies;
std::string announcement;
bool drop = false;
std::string backpressured;
int attempts = 0;
int clipboard_hellos = 0;
std::string directory;

void Check(bool ok, const char* what) {
  if (!ok) throw std::runtime_error(what);
}

void Exercise() {
  ControllerSession session;
  SessionOptions options;
  options.log_directory = directory;
  options.route_policy = RoutePolicy::TurnTcp;
  auto connect = [&] {
    requests.clear();
    replies.clear();
    session.Connect(options, "123456789", "Test01");
    session.Tick();
  };
  connect();
  client.Status(MiniRtcConnectionConnected);
  session.Tick();
  Check(requests.size() == 1 && replies.empty(), "early request must wait for admission");
  host.Status(MiniRtcConnectionGathering);
  host.Status(MiniRtcConnectionConnected);
  Check(!announcement.empty() && replies.size() == 1 && replies[0]["id"] == requests[0]["id"],
        "host did not drain early control");
  host.Status(MiniRtcConnectionConnecting);
  client.Status(MiniRtcConnectionConnecting);
  session.Tick();
  Check(requests.size() == 2 && replies.size() == 2, "host info must trigger a fresh request");
  Check(session.CapabilitiesReceived() && session.Status()["capabilities"]["agent_mux"] == true,
        "older in-flight result must still negotiate");
  auto duplicate = replies.back();
  duplicate["result"] = {{"clipboard", true}};
  client.Receive(duplicate.dump());
  session.Tick();
  Check(!clipboard_hellos && session.Status()["capabilities"]["agent_mux"] == true,
        "duplicate overwrote capabilities");

  host.Status(MiniRtcConnectionClosed);
  replies.clear();
  for (unsigned id = 1; id <= 9; ++id) {
    auto request = requests.front();
    request["id"] = id;
    host.Receive(request.dump());
  }
  host.Receive(requests.front().dump() + std::string(4096, ' '));
  host.Status(MiniRtcConnectionConnected);
  Check(replies.size() == 8 && replies.front()["id"] == 2 && replies.back()["id"] == 9,
        "early control must retain at most eight bounded messages in order");

  for (auto terminal : {MiniRtcConnectionClosed, MiniRtcConnectionFailed,
                        MiniRtcConnectionDisconnected}) {
    host.Status(terminal);
    replies.clear();
    host.Receive(requests.back().dump());
    host.Status(terminal);
    host.Status(MiniRtcConnectionConnected);
    Check(replies.empty(), "terminal status retained admission or early data");
  }

  connect();
  client.Receive(announcement);
  session.Tick();
  Check(requests.empty(), "sent before controller admission");
  client.Status(MiniRtcConnectionConnected);
  session.Tick();
  Check(requests.size() == 2, "lost host info before delayed Connected");
  session.Tick();
  Check(session.CapabilitiesReceived(), "delayed controller failed to negotiate");

  connect();
  drop = true;
  client.Status(MiniRtcConnectionConnected);
  session.Tick();
  session.Tick();
  Check(requests.size() == 1 && !session.CapabilitiesReceived(), "unexpected early retry");
  drop = false;
  std::this_thread::sleep_for(1050ms);
  session.Tick();
  session.Tick();
  Check(requests.size() == 2 && session.CapabilitiesReceived(), "lost initial request never recovered");
  Check(requests[0]["id"] != requests[1]["id"], "retry reused request ID");
}

void RegisterHost() {
  char buffer[2048];
  auto exchange = [&](MiniRtcSignalExchangeStage stage, const Json& message) {
    const auto text = message.dump();
    return host.params.on_signal_exchange(stage, text.data(), text.size(), buffer, sizeof(buffer),
                                           host.params.user_data);
  };
  using Stage = MiniRtcSignalExchangeStage;
  Check(exchange(Stage::PrepareLogin, Json::object()) > 0, "prepare");
  Check(exchange(Stage::IncomingMessage, {{"type", "login_challenge"}, {"user_id", ""},
        {"device_key_version", 1}, {"password_required", false}, {"nonce", std::string(64, 'a')}}) > 0,
        "challenge");
  Check(exchange(Stage::IncomingMessage, {{"type", "login"}, {"status", "success"},
        {"device_key_version", 1}, {"user_id", "123456789@Test01"}}) == 0, "registration");
  host.params.on_signal_status(MiniRtcSignalConnected, "123456789", 9, host.params.user_data);
}
}  // namespace

MiniRtcPeerPtr* MiniRtcCreatePeer(const MiniRtcParams* params) {
  auto& peer = params->on_signal_exchange ? host : client;
  peer.params = *params;
  return &peer;
}
int MiniRtcInit(MiniRtcPeerPtr* peer) {
  if (peer == &host) {
    RegisterHost();
    Exercise();
    // Leave a blocked reply for the agent's first polling iteration.
    backpressured = replies.back().dump();
    host.Receive(requests.back().dump());
    Check(attempts == 1, "control retry must wait for the callback to return");
  } else {
    client.params.on_signal_status(MiniRtcSignalConnected, "cli-123456789", 13, client.params.user_data);
  }
  return 0;
}
int MiniRtcSendReliableDataFrame(MiniRtcPeerPtr*, const char* data, size_t n, const char* label) {
  if (std::string_view(label) == kClipboardStream) ++clipboard_hellos;
  if (std::string_view(label) != kControlStream) return 0;
  const auto message = Json::parse(data, data + n);
  if (message.value("method", "") == "capabilities") {
    requests.push_back(message);
    if (drop) return 0;
  }
  host.Receive(std::string(data, n));
  return 0;
}
int MiniRtcSendReliableDataFrameToPeer(MiniRtcPeerPtr*, const char* data, size_t n,
                                       const char*, const char*, size_t) {
  const std::string text(data, n);
  if (!backpressured.empty()) {
    if (text != backpressured) return -1;
    if (++attempts == 1) return -2;
    std::raise(SIGINT);
    return 0;
  }
  const auto message = Json::parse(text);
  if (message["type"] == "automation_result") replies.push_back(message);
  else announcement = text;
  client.Receive(text);
  return 0;
}
int MiniRtcConfigureLogging(MiniRtcLogLevel, MiniRtcOnLog, void*) { return 0; }
int MiniRtcAddAudioStream(MiniRtcPeerPtr*, const char*) { return 0; }
int MiniRtcAddDataStream(MiniRtcPeerPtr*, const char*, bool) { return 0; }
int MiniRtcJoinConnection(MiniRtcPeerPtr*, const char*) { return 0; }
int MiniRtcLeaveConnection(MiniRtcPeerPtr*, const char*) { return 0; }
int MiniRtcGetReliableDataQueuedBytes(MiniRtcPeerPtr*, const char*, const char*, size_t) { return 0; }
int MiniRtcSendSignalMessage(MiniRtcPeerPtr*, const char*, size_t) { return 0; }
void MiniRtcDestroyPeer(MiniRtcPeerPtr** peer) { *peer = nullptr; }

int main() {
  directory = "startup-test-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
  if (!fs::create_directory(directory)) return 1;
  std::vector<std::string> args{"agent", "--state-dir", directory + "/state", "--server", "test.invalid",
                                "--password", "Test01", "--turn-mode", "tcp"};
  std::vector<char*> argv;
  for (auto& arg : args) argv.push_back(arg.data());
  std::ostringstream output;
  auto* original = std::cout.rdbuf(output.rdbuf());
  auto agent = std::async(std::launch::async, [&] {
    return RunAgent(static_cast<int>(argv.size()), argv.data());
  });
  if (agent.wait_for(15s) != std::future_status::ready) {
    std::cerr << "Timed out waiting for deferred control retry\n";
    std::_Exit(1);
  }
  const int rc = agent.get();
  std::cout.rdbuf(original);
  std::error_code ignored;
  fs::remove_all(directory, ignored);
  if (rc != 0 || attempts != 2 || output.str() != "DEVICE_ID=123456789\n") return 1;
  std::cout << "Agent/controller startup tests passed\n";
}
