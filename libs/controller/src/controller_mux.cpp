#include "controller_mux.h"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace crossdesk {
using mux::FrameType;
namespace {
constexpr size_t kMaxFrames = 4096, kMaxBytes = 32 * 1024 * 1024;
constexpr size_t kMaxReply = 4 * 1024 * 1024;
constexpr int kHighWater = 200 * 1024;
mux::Frame MakeFrame(FrameType type, uint32_t stream, const std::string_view bytes) {
  return {type, 0, stream, {bytes.begin(), bytes.end()}};
}
} // namespace

ControllerMux::ControllerMux(std::function<int(const std::string&)> send,
                             std::function<int()> queued)
    : send_(std::move(send)), queued_(std::move(queued)) {}

void ControllerMux::OnInboundBytes(const char* data, size_t size) {
  std::lock_guard lock(mutex_);
  if (overflow_) return;
  if (!data || size < mux::kHeaderSize || size > mux::kHeaderSize + mux::kMaxPayload ||
      inbound_.size() >= kMaxFrames || size > kMaxBytes - inbound_bytes_) {
    overflow_ = true;
    return;
  }
  inbound_.emplace_back(data, size);
  inbound_bytes_ += size;
}

void ControllerMux::Reset() {
  std::lock_guard lock(mutex_);
  inbound_.clear();
  outbound_.clear();
  requests_.clear();
  streams_.clear();
  fragments_.clear();
  inbound_bytes_ = outbound_bytes_ = 0;
  partial_request_ = 0;
  failed_ = overflow_ = false;
}

void ControllerMux::Fail(const char* reason) {
  failed_ = true;
  outbound_.clear();
  outbound_bytes_ = 0;
  fragments_.clear();
  for (auto& [id, request] : requests_)
    if (!request.reply) request.reply = Json{{"error", reason}};
  auto streams = std::exchange(streams_, {});
  for (auto& [id, stream] : streams) stream.state(FrameType::Rst, reason);
}

void ControllerMux::Queue(const mux::Frame& frame, uint64_t request) {
  if (failed_) return;
  auto bytes = mux::Encode(frame);
  if (outbound_.size() >= kMaxFrames || bytes.size() > kMaxBytes - outbound_bytes_)
    return Fail("MUX_OVERFLOW");
  outbound_bytes_ += bytes.size();
  outbound_.push_back({std::move(bytes), request});
}

void ControllerMux::Flush() {
  while (!outbound_.empty()) {
    if (queued_() > kHighWater) return;
    auto& packet = outbound_.front();
    const int status = send_(packet.bytes);
    if (status == -2) return; // Retry exactly this packet before any later frames.
    if (status != 0) return Fail("MUX_SEND_FAILED");
    outbound_bytes_ -= packet.bytes.size();
    partial_request_ = packet.request;
    outbound_.pop_front();
    if (outbound_.empty() || outbound_.front().request != partial_request_) partial_request_ = 0;
  }
}

uint64_t ControllerMux::RpcCall(const std::string& method, const Json& params, int timeout_ms) {
  if (failed_) throw std::invalid_argument("MUX_UNAVAILABLE");
  if (requests_.size() >= 32) throw std::invalid_argument("BUSY");
  auto id = ++next_request_;
  const auto message = Json{{"id", id}, {"method", method}, {"params", params}}.dump();
  if (message.size() > 128 * 1024) throw std::invalid_argument("MESSAGE_TOO_LARGE");
  requests_[id] = {Clock::now() + std::chrono::milliseconds(timeout_ms), {}};
  // Fragments have no independent IDs. Enqueue each entire message atomically.
  for (size_t offset = 0; offset < message.size(); offset += mux::kMaxPayload) {
    auto frame = MakeFrame(FrameType::RpcReq, 0,
                           std::string_view(message).substr(offset, mux::kMaxPayload));
    frame.flags = offset + mux::kMaxPayload < message.size() ? 1 : 0;
    Queue(frame, id);
  }
  return id;
}

void ControllerMux::Cancel(uint64_t id) {
  requests_.erase(id);
  DiscardUnsent(id);
}

void ControllerMux::DiscardUnsent(uint64_t id) {
  // Once the first fragment is submitted the outcome is uncertain. Finish
  // that message to preserve framing, without replaying it.
  if (partial_request_ == id) return;
  for (auto it = outbound_.begin(); it != outbound_.end();) {
    if (it->request != id) { ++it; continue; }
    outbound_bytes_ -= it->bytes.size();
    it = outbound_.erase(it);
  }
}

std::optional<ControllerMux::Json> ControllerMux::TakeResult(uint64_t id) {
  auto it = requests_.find(id);
  if (it == requests_.end()) return Json{{"error", "SESSION_CLOSED"}};
  if (!it->second.reply) return {};
  auto result = std::move(it->second.reply);
  requests_.erase(it);
  return result;
}

uint32_t ControllerMux::OpenStream(const std::string& host, int port, Data data, State state) {
  if (failed_ || streams_.size() >= 64 || host.empty() || host.size() > 255 ||
      port < 1 || port > 65535) return 0;
  do { ++next_stream_; } while (!next_stream_ || streams_.count(next_stream_));
  const auto payload = Json{{"host", host}, {"port", port}}.dump();
  Queue(MakeFrame(FrameType::Open, next_stream_, payload));
  if (failed_) return 0;
  streams_.emplace(next_stream_, Stream{std::move(data), std::move(state), {}});
  return next_stream_;
}

size_t ControllerMux::Writable(uint32_t id) const {
  auto it = streams_.find(id);
  if (it == streams_.end() || !it->second.open || !outbound_.empty() ||
      queued_() > kHighWater) return 0;
  return std::min<size_t>(mux::kMaxPayload, it->second.credit.send_window());
}

bool ControllerMux::SendStreamData(uint32_t id, std::string_view bytes) {
  if (bytes.empty() || bytes.size() > Writable(id)) return false;
  streams_.at(id).credit.ConsumeSend(bytes.size());
  Queue(MakeFrame(FrameType::Data, id, bytes));
  Flush();
  return !failed_;
}

void ControllerMux::Consumed(uint32_t id, size_t bytes) {
  auto it = streams_.find(id);
  if (it == streams_.end() || bytes > it->second.received) return;
  it->second.received -= bytes;
  if (auto delta = it->second.credit.OnRecvConsumed(bytes))
    Queue(mux::EncodeWindowUpdate(id, delta));
}

void ControllerMux::CloseStream(uint32_t id) {
  if (streams_.erase(id)) Queue({FrameType::Close, 0, id, {}});
}

void ControllerMux::Dispatch(const mux::Frame& frame) {
  const auto id = frame.stream_id;
  const std::string_view bytes(frame.payload.empty() ? "" :
      reinterpret_cast<const char*>(frame.payload.data()), frame.payload.size());
  if (frame.type == FrameType::Ping) return Queue(MakeFrame(FrameType::Pong, id, bytes));
  if (frame.type == FrameType::Pong) return;
  if (!id) {
    if (frame.type != FrameType::RpcResp || fragments_.size() + bytes.size() > kMaxReply)
      return Fail("INVALID_MUX_RESPONSE");
    fragments_.append(bytes);
    if (frame.flags & 1) return;
    auto reply = Json::parse(fragments_, nullptr, false);
    fragments_.clear();
    if (!reply.is_object() || !reply.contains("id") || !reply["id"].is_number_unsigned())
      return Fail("INVALID_MUX_RESPONSE");
    auto it = requests_.find(reply["id"].get<uint64_t>());
    if (it != requests_.end() && !it->second.reply) it->second.reply = std::move(reply);
    return;
  }
  auto it = streams_.find(id);
  if (it == streams_.end()) return; // Late packets after local close.
  auto& stream = it->second;
  if (frame.type == FrameType::OpenAck && !stream.open) {
    stream.open = true;
    return stream.state(frame.type, bytes);
  }
  if (stream.open && frame.type == FrameType::Data &&
      stream.received + stream.credit.recv_consumed() + bytes.size() <= mux::kDefaultInitialWindow) {
    stream.received += bytes.size();
    return stream.data(bytes);
  }
  uint32_t delta;
  if (stream.open && mux::DecodeWindowUpdate(frame, delta) &&
      delta <= mux::kDefaultInitialWindow - stream.credit.send_window() &&
      stream.credit.AddSendCredit(delta)) return;
  auto state = std::move(stream.state);
  streams_.erase(it);
  if (frame.type == FrameType::Close || frame.type == FrameType::Rst)
    return state(frame.type, bytes);
  Queue({FrameType::Rst, 0, id, {}});
  state(FrameType::Rst, "MUX_PROTOCOL_ERROR");
}

void ControllerMux::Poll() {
  if (failed_) return;
  std::deque<std::string> pending;
  bool overflow;
  {
    std::lock_guard lock(mutex_);
    overflow = overflow_;
    pending.swap(inbound_);
    inbound_bytes_ = 0;
  }
  if (overflow) return Fail("MUX_OVERFLOW");
  mux::Frame frame;
  for (auto& bytes : pending) {
    if (!mux::Decode(bytes, frame)) return Fail("INVALID_MUX_FRAME");
    Dispatch(frame);
    if (failed_) return;
  }
  for (auto& [id, request] : requests_) {
    if (!request.reply && Clock::now() >= request.deadline) {
      DiscardUnsent(id);
      request.reply = Json{{"error", "REMOTE_REQUEST_TIMEOUT"}};
    }
  }
  Flush();
}
} // namespace crossdesk
