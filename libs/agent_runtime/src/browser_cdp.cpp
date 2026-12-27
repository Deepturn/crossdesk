#include "agent_runtime.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <thread>
#include <utility>

#include <asio.hpp>
#include <nlohmann/json.hpp>
#include <websocketpp/client.hpp>
#include <websocketpp/config/asio_no_tls_client.hpp>

namespace crossdesk::agent_detail {
namespace {
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
using Client = websocketpp::client<websocketpp::config::asio_client>;
using Handle = websocketpp::connection_hdl;
using Cancel = const std::atomic<bool>&;
constexpr size_t kEvents = 256;
constexpr size_t kMaxTargets = 16;
constexpr size_t kMaxMessage = 2 * 1024 * 1024;

Json Parse(const std::string& text) {
  return Json::parse(text, [](int depth, Json::parse_event_t, Json&) {
    if (depth > 64) throw Error{"CDP_INVALID_RESPONSE"};
    return true;
  });
}

std::string Endpoint(int port) {
  return "127.0.0.1:" + std::to_string(port);
}

// A short-lived HTTP request must not block the thread collecting CDP events.
// Chrome serves /json/list with Content-Length. Never follow redirects.
Json Discover(int port, Cancel cancelled) {
  using Tcp = asio::ip::tcp;
  const auto end = Clock::now() + 2s;
  const auto request = "GET /json/list HTTP/1.1\r\nHost: " + Endpoint(port) +
                       "\r\nConnection: close\r\n\r\n";
  std::array<char, 16384> buffer;
  asio::error_code error;
  size_t count = 0;
  asio::io_context io;
  Tcp::socket socket(io);
  auto wait = [&] {
    while (!io.stopped()) {
      if (cancelled || Clock::now() >= end) throw Error{"CDP_TIMEOUT"};
      io.run_for(20ms);
    }
    if (error) throw Error{"CDP_UNAVAILABLE"};
    io.restart();
  };
  socket.async_connect({asio::ip::address_v4::loopback(), static_cast<uint16_t>(port)},
                       [&](asio::error_code ec) { error = ec; });
  wait();
  auto done = [&](asio::error_code ec, size_t n) { error = ec; count = n; };
  asio::async_write(socket, asio::buffer(request), done);
  wait();
  websocketpp::http::parser::response response;
  do {
    socket.async_read_some(asio::buffer(buffer), done);
    wait();
    try {
      response.consume(buffer.data(), count);
    } catch (const websocketpp::http::exception&) {
      throw Error{"CDP_INVALID_RESPONSE"};
    }
    if (response.headers_ready() && (response.get_status_code() != websocketpp::http::status_code::ok ||
        response.get_header("Content-Length").empty() || response.get_body().size() > kMaxMessage))
      throw Error{"CDP_INVALID_RESPONSE"};
  } while (!response.ready());
  auto list = Parse(response.get_body());
  if (!list.is_array()) throw Error{"CDP_INVALID_RESPONSE"};
  return list;
}

bool ValidId(const std::string& id) {
  return !id.empty() && id.size() <= 256 &&
         id.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")
             == std::string::npos;
}

std::string PagePath(const Json& tab) {
  const auto url = tab.at("webSocketDebuggerUrl").get<std::string>();
  const auto slash = url.find_first_of("/?#", 5);
  const auto path = "/devtools/page/" + tab.at("id").get<std::string>();
  if (url.rfind("ws://", 0) != 0 || slash == std::string::npos || slash == 5 ||
      url.substr(slash, url.find_first_of("?#", slash) - slash) != path)
    throw Error{"CDP_INVALID_TARGET"};
  return path;
}

std::string Clip(std::string s, size_t bytes) {
  if (s.size() > bytes) {
    while (bytes && (static_cast<unsigned char>(s[bytes]) & 0xc0) == 0x80) --bytes;
    s.resize(bytes);
  }
  return s;
}

std::string Lower(std::string s) {
  for (auto& c : s)
    if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
  return s;
}

bool Sensitive(const std::string& key) {
  const auto name = Lower(key);
  for (const auto* part : {"authorization", "cookie", "api-key", "api_key", "apikey",
                          "password", "token", "secret"})
    if (name.find(part) != std::string::npos) return true;
  return false;
}

std::string Clean(std::string value, size_t bytes) {
  value = Clip(std::move(value), bytes);
  const auto lower = Lower(value);
  if (lower.find("bearer ") != std::string::npos || lower.find("bearer\t") != std::string::npos)
    return "[REDACTED]";
  return value;
}

std::string Url(std::string url) {
  url = url.substr(0, url.find_first_of("?#"));
  const auto scheme = url.find("://");
  if (scheme != std::string::npos) {
    const auto start = scheme + 3;
    auto at = url.rfind('@', url.find('/', start));
    if (at != std::string::npos && at >= start) url.erase(start, at - start + 1);
  }
  return Clean(std::move(url), 2048);
}

void Headers(Json& out, const Json& source) {
  if (!source.is_object()) return;
  // ExtraInfo can arrive before or after the main event. Account for both
  // against one budget so 256 rows fit the controller's 4 MiB reply limit.
  size_t used = out.dump().size();
  for (const auto& [key, item] : source.items()) {
    if (out.size() >= 128) break;
    if (key.size() > 256 || !item.is_string()) continue;
    auto value = Sensitive(key) ? "[REDACTED]" : Clean(item.get<std::string>(), 1024);
    if (value.find("://") != std::string::npos || value.find('?') != std::string::npos)
      value = Url(std::move(value));
    const auto size = Json(key).dump().size() + Json(value).dump().size() + 2;
    if (used + size > 4096) continue;
    used += size;
    out[key] = std::move(value);
  }
}

struct RequestLog {
  std::string id;
  Json row = {{"url", ""}, {"method", ""}, {"status", 0},
              {"headers", Json::object()}, {"response_headers", Json::object()}};

  void Response(const Json& response) {
    if (response.contains("url")) row["url"] = Url(response.at("url").get<std::string>());
    row["status"] = response.at("status").get<int>();
    if (response.contains("headers")) Headers(row["response_headers"], response.at("headers"));
    if (response.contains("requestHeaders")) Headers(row["headers"], response.at("requestHeaders"));
  }
};

struct Target {
  Handle handle;
  std::mutex mutex;
  std::condition_variable ready;
  bool open = false, closed = false;
  Clock::time_point collect_until{};
  int64_t serial = 0;
  Json reply;
  std::deque<Json> console;
  std::deque<RequestLog> network;

  void Event(const std::string& method, const Json& p) {
    if (method == "Runtime.consoleAPICalled" || method == "Runtime.exceptionThrown") {
      std::string level = p.value("type", "error"), text;
      if (method == "Runtime.exceptionThrown") {
        const auto& details = p.at("exceptionDetails");
        text = details.value("text", "");
        if (details.contains("exception")) text += " " + details.at("exception").value("description", "");
      } else {
        for (const auto& arg : p.at("args")) {
          if (!text.empty()) text += ' ';
          if (arg.contains("value")) {
            const auto& v = arg.at("value");
            text += v.is_string() ? v.get<std::string>() : v.dump();
          } else {
            text += arg.value("description", arg.value("type", ""));
          }
          if (text.size() >= 4096) break;
        }
      }
      if (console.size() == kEvents) console.pop_front();
      console.push_back({{"level", Clean(level, 32)}, {"text", Clean(std::move(text), 4096)},
                         {"timestamp", p.value("timestamp", 0.0)}});
      return;
    }
    if (method != "Network.requestWillBeSent" && method != "Network.responseReceived" &&
        method != "Network.requestWillBeSentExtraInfo" && method != "Network.responseReceivedExtraInfo")
      return;
    const auto id = p.at("requestId").get<std::string>();
    if (id.size() > 256) return;
    auto it = std::find_if(network.rbegin(), network.rend(), [&](const auto& r) { return r.id == id; });
    if (it != network.rend() && p.contains("redirectResponse")) {
      it->Response(p.at("redirectResponse"));
      it = network.rend();
    }
    if (it == network.rend()) {
      if (network.size() == kEvents) network.pop_front();
      network.push_back({id});
      it = network.rbegin();
    }
    auto& row = it->row;
    if (method == "Network.requestWillBeSent") {
      const auto& request = p.at("request");
      row["url"] = Url(request.at("url").get<std::string>());
      row["method"] = Clean(request.value("method", ""), 32);
      if (request.contains("headers")) Headers(row["headers"], request.at("headers"));
    } else if (method == "Network.responseReceived") {
      it->Response(p.at("response"));
    } else {
      const bool response = method == "Network.responseReceivedExtraInfo";
      Headers(row[response ? "response_headers" : "headers"], p.at("headers"));
      if (response && p.contains("statusCode")) row["status"] = p.at("statusCode").get<int>();
    }
  }

  void Message(const std::string& data) {
    try {
      auto message = Parse(data);
      std::lock_guard lock(mutex);
      if (message.contains("id")) {
        if (message.at("id") == serial) {
          reply = std::move(message);
          ready.notify_one();
        }
      } else {
        Event(message.at("method").get<std::string>(), message.at("params"));
      }
    } catch (const Json::exception&) {
      // A malformed or incomplete notification must not stop the I/O thread.
    } catch (const Error&) {
      // Discard over-nested input, just as for invalid JSON.
    }
  }

  void Wait(std::unique_lock<std::mutex>& lock, Cancel cancelled) {
    const auto deadline = Clock::now() + 5s;
    while (!closed && !cancelled && Clock::now() < deadline) {
      if (serial == 0 ? open : !reply.is_null()) return;
      ready.wait_for(lock, 20ms);
    }
    throw Error{closed ? "CDP_DISCONNECTED" : "CDP_TIMEOUT"};
  }

  Json Call(Client& client, Cancel cancelled, const char* method, Json params = Json::object()) {
    std::unique_lock lock(mutex);
    if (closed || cancelled) throw Error{"CDP_DISCONNECTED"};
    const auto data = Json{{"id", ++serial}, {"method", method}, {"params", std::move(params)}}.dump();
    reply = nullptr;
    websocketpp::lib::error_code ec;
    client.send(handle, data, websocketpp::frame::opcode::text, ec);
    if (ec) throw Error{"CDP_DISCONNECTED"};
    Wait(lock, cancelled);
    if (reply.contains("error") || !reply.contains("result")) throw Error{"CDP_COMMAND_FAILED"};
    return std::move(reply.at("result"));
  }

  Json Events(bool logs, size_t limit) {
    // A click can be acknowledged before the resulting notifications. Give
    // replay and recent actions one shared grace period, not one per poll.
    std::this_thread::sleep_until(collect_until);
    std::lock_guard lock(mutex);
    Json events = Json::array();
    const size_t size = logs ? console.size() : network.size();
    size_t budget = 3 * 1024 * 1024;
    for (size_t i = size; i > size - (std::min)(size, limit); --i) {
      const auto& event = logs ? console[i - 1] : network[i - 1].row;
      const auto bytes = event.dump().size() + 1;
      if (bytes > budget) break;
      events.push_back(event);
      budget -= bytes;
    }
    std::reverse(events.begin(), events.end());
    return {{"events", std::move(events)}};
  }
};

constexpr char kSnapshot[] = R"JS((() => {
  const preview = (s, n) => (s || '').slice(0, n).replace(/[\uD800-\uDBFF]$/, '');
  const elements = [];
  for (const el of document.querySelectorAll(
      'a[href],button,input:not([type=hidden]),textarea,select,[role=button],[contenteditable=true]')) {
    elements.push({tag: el.localName, id: preview(el.id, 128), type: el.type || '',
      name: preview(el.getAttribute('name'), 128),
      text: preview(el.getAttribute('aria-label') || el.placeholder || el.innerText, 160)});
    if (elements.length === 100) break;
  }
  return {title: preview(document.title, 512), url: preview(location.href, 2048),
          text: preview(document.body?.innerText, 32768), elements};
})())JS";

std::string Expression(const std::string& op, const Json& params) {
  auto argument = [&](const char* name) {
    const auto& s = params.at(name).get_ref<const std::string&>();
    if (s.empty() || s.size() > 65536) throw Error{"INVALID_ARGUMENT"};
    return s;
  };
  if (op == "snapshot") return kSnapshot;
  if (op == "evaluate") return argument("expression");
  if (op == "console" || op == "network") return {};
  if (op != "click" && op != "fill") throw Error{"INVALID_ARGUMENT"};
  // Only evaluate accepts code. Encode selector and value as JS string literals.
  std::string js = "(() => {const el = document.querySelector(" +
                   Json(argument("selector")).dump() + "); if (!el) return false;";
  if (op == "click") {
    js += "el.scrollIntoView({block:'center'}); el.click();";
  } else {
    if (!params.at("value").is_string()) throw Error{"INVALID_ARGUMENT"};
    js += "const value = " + params.at("value").dump() + R"JS(;
      el.focus();
      const setter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), 'value')?.set;
      if (setter) setter.call(el, value);
      else if (el.isContentEditable) el.textContent = value;
      else return false;
      for (const type of ['input', 'change']) el.dispatchEvent(new Event(type, {bubbles:true}));
    )JS";
  }
  return js + "return true;})()";
}

Json Evaluation(const std::string& op, const Json& params, const std::string& id, Json result) {
  if (result.contains("exceptionDetails")) throw Error{"CDP_EVALUATION_FAILED"};
  auto& remote = result.at("result");
  auto value = remote.contains("value") ? std::move(remote.at("value")) : Json(nullptr);
  if (op == "evaluate") {
    if (value.dump().size() > 128 * 1024) throw Error{"CDP_RESULT_TOO_LARGE"};
    return {{"value", std::move(value)}};
  }
  if (op == "snapshot") {
    auto& elements = value.at("elements");
    if (!elements.is_array() || elements.size() > 100 || elements.dump().size() > 256 * 1024)
      throw Error{"CDP_INVALID_RESPONSE"};
    return {{"target_id", id}, {"title", Clean(value.value("title", ""), 2048)},
            {"url", Url(value.value("url", ""))}, {"text", Clip(value.value("text", ""), 32768)},
            {"elements", std::move(elements)}};
  }
  if (value != true) throw Error{"ELEMENT_NOT_FOUND"};
  return {{op == "click" ? "clicked" : "filled", true}, {"selector", params.at("selector")}};
}
}  // namespace

struct BrowserCdp::State {
  const int port;
  Client client;
  std::thread thread;
  std::atomic<bool> stopping{false};
  // Serialize RPCs, including initial domain setup. The I/O thread never takes
  // this lock and continues receiving events even while a worker waits.
  std::mutex requests;
  std::map<std::string, std::shared_ptr<Target>> targets;

  explicit State(int port) : port(port) {
    client.clear_access_channels(websocketpp::log::alevel::all);
    client.clear_error_channels(websocketpp::log::elevel::all);
    client.init_asio();
    client.set_max_message_size(kMaxMessage);
    client.set_open_handshake_timeout(2000);
    client.set_close_handshake_timeout(250);
    client.start_perpetual();
    thread = std::thread([this] {
      auto& io = client.get_io_service();
      while (!stopping) io.run_for(50ms);
      client.stop_perpetual();
      io.run_for(350ms);  // Bound shutdown even for a stalled opening handshake.
    });
  }

  void Close(Handle handle) {
    asio::post(client.get_io_service(), [this, handle] {
      websocketpp::lib::error_code ec;
      client.close(handle, websocketpp::close::status::normal, "", ec);
    });
  }

  ~State() {
    for (const auto& entry : targets) Close(entry.second->handle);
    stopping = true;
    thread.join();
  }

  std::shared_ptr<Target> Attach(const std::string& path, Cancel cancelled) {
    websocketpp::lib::error_code ec;
    auto connection = client.get_connection("ws://" + Endpoint(port) + path, ec);
    if (ec) throw Error{"CDP_INVALID_TARGET"};
    auto target = std::make_shared<Target>();
    target->handle = connection->get_handle();
    connection->set_open_handler([this, target](Handle handle) {
      std::lock_guard lock(target->mutex);
      // The peer may have disconnected while the handshake was in flight.
      if (target->closed) return Close(handle);
      target->open = true;
      target->ready.notify_one();
    });
    auto disconnect = [target](Handle) {
      std::lock_guard lock(target->mutex);
      target->closed = true;
      target->ready.notify_one();
    };
    connection->set_fail_handler(disconnect);
    connection->set_close_handler(disconnect);
    connection->set_message_handler([target](Handle, Client::message_ptr message) {
      target->Message(message->get_payload());
    });
    asio::post(client.get_io_service(), [this, connection] { client.connect(connection); });
    try {
      std::unique_lock lock(target->mutex);
      target->Wait(lock, cancelled);
      lock.unlock();
      for (const char* domain : {"Page.enable", "Runtime.enable", "DOM.enable", "Network.enable"})
        target->Call(client, cancelled, domain);
      target->collect_until = Clock::now() + 150ms;
      return target;
    } catch (...) {
      std::lock_guard lock(target->mutex);
      target->closed = true;
      if (target->open) Close(target->handle);
      throw;
    }
  }

  Json Request(const Json& params, Cancel cancelled) {
    if (params.contains("port") &&
        (!params.at("port").is_number_integer() || params.at("port") != port))
      throw Error{"CDP_PORT_MISMATCH"};
    for (const auto& [key, _] : params.items())
      if (key != "operation" && key != "port" && key != "target_id" && key != "limit" &&
          key != "expression" && key != "selector" && key != "value") throw Error{"INVALID_ARGUMENT"};
    const auto op = params.at("operation").get<std::string>();
    std::lock_guard lock(requests);
    if (cancelled) throw Error{"CDP_DISCONNECTED"};
    if (op == "tabs") {
      Json tabs = Json::array();
      for (const auto& tab : Discover(port, cancelled)) {
        tabs.push_back({{"id", tab.at("id").get<std::string>()}, {"title", Clean(tab.value("title", ""), 2048)},
                        {"url", Url(tab.value("url", ""))}, {"type", tab.value("type", "")}});
      }
      return {{"tabs", std::move(tabs)}};
    }

    auto expression = Expression(op, params);
    auto id = params.value("target_id", "");
    if (params.contains("target_id") && !ValidId(id)) throw Error{"INVALID_ARGUMENT"};
    if (params.contains("limit") && (!params.at("limit").is_number_integer() ||
        params.at("limit") < 1 || params.at("limit") > kEvents)) throw Error{"INVALID_ARGUMENT"};
    for (auto it = targets.begin(); it != targets.end();) {
      const auto target = it->second;
      std::lock_guard guard(target->mutex);
      if (target->closed) it = targets.erase(it);
      else ++it;
    }

    if (!targets.count(id)) {
      const auto tabs = Discover(port, cancelled);
      const auto tab = std::find_if(tabs.begin(), tabs.end(), [&](const Json& candidate) {
        return candidate.value("type", "") == "page" && (id.empty() || candidate.at("id") == id);
      });
      if (tab == tabs.end()) throw Error{"CDP_TARGET_NOT_FOUND"};
      id = tab->at("id").get<std::string>();
      if (!ValidId(id)) throw Error{"CDP_INVALID_TARGET"};
      if (!targets.count(id)) {
        if (targets.size() >= kMaxTargets) throw Error{"BUSY"};
        targets.emplace(id, Attach(PagePath(*tab), cancelled));
      }
    }
    auto& target = targets.at(id);
    if (op == "console" || op == "network")
      return target->Events(op == "console", params.value("limit", kEvents));
    auto result = target->Call(client, cancelled, "Runtime.evaluate",
        {{"expression", std::move(expression)}, {"returnByValue", true}, {"awaitPromise", true}});
    if (op != "snapshot") target->collect_until = Clock::now() + 150ms;
    return Evaluation(op, params, id, std::move(result));
  }
};

BrowserCdp::BrowserCdp(int port) : state_(std::make_unique<State>(port)) {}
BrowserCdp::~BrowserCdp() = default;
Json BrowserCdp::Request(const Json& params, Cancel cancelled) {
  return state_->Request(params, cancelled);
}
}  // namespace crossdesk::agent_detail
