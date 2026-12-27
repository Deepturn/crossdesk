#pragma once

#include <agent_mux.h>
#include <chrono>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <nlohmann/json.hpp>
#include <optional>

namespace crossdesk {
// Only OnInboundBytes runs on transport threads. Poll and all user callbacks
// run on the ControllerSession owner thread, including socket flow control.
class ControllerMux {
 public:
  using Json = nlohmann::json;
  using Data = std::function<void(std::string_view)>;
  using State = std::function<void(mux::FrameType, std::string_view)>;
  ControllerMux(std::function<int(const std::string&)> send,
                std::function<int()> queued);
  void OnInboundBytes(const char* data, size_t size);
  void Poll();
  void Reset();
  uint64_t RpcCall(const std::string& method, const Json& params, int timeout_ms);
  std::optional<Json> TakeResult(uint64_t request);
  void Cancel(uint64_t request);

  uint32_t OpenStream(const std::string& host, int port, Data data, State state);
  size_t Writable(uint32_t stream) const;
  bool SendStreamData(uint32_t stream, std::string_view bytes);
  void Consumed(uint32_t stream, size_t bytes);
  void CloseStream(uint32_t stream);

 private:
  using Clock = std::chrono::steady_clock;
  struct Request {
    Clock::time_point deadline;
    std::optional<Json> reply;
  };
  struct Stream {
    Data data;
    State state;
    mux::StreamCreditTracker credit;
    size_t received = 0;
    bool open = false;
  };
  struct Packet {
    std::string bytes;
    uint64_t request;
  };
  void Queue(const mux::Frame& frame, uint64_t request = 0);
  void Dispatch(const mux::Frame& frame);
  void DiscardUnsent(uint64_t id);
  void Flush();
  void Fail(const char* reason);

  std::function<int(const std::string&)> send_;
  std::function<int()> queued_;
  std::mutex mutex_;
  std::deque<std::string> inbound_;
  size_t inbound_bytes_ = 0;
  bool overflow_ = false;
  std::deque<Packet> outbound_;
  size_t outbound_bytes_ = 0;
  bool failed_ = false;
  std::string fragments_;
  uint64_t next_request_ = 0, partial_request_ = 0;
  uint32_t next_stream_ = 0;
  std::map<uint64_t, Request> requests_;
  std::map<uint32_t, Stream> streams_;
};
} // namespace crossdesk
