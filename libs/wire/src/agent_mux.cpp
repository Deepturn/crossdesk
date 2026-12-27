#include "agent_mux.h"

#include <cstring>
#include <limits>
#include <stdexcept>
#include <utility>

namespace crossdesk::mux {
namespace {

constexpr auto kMaxCredit = (std::numeric_limits<std::uint32_t>::max)();

bool IsValidType(FrameType type) {
  return type >= FrameType::Open && type <= FrameType::RpcResp;
}

void WriteU32(std::uint8_t* bytes, std::uint32_t value) {
  bytes[0] = static_cast<std::uint8_t>(value >> 24);
  bytes[1] = static_cast<std::uint8_t>(value >> 16);
  bytes[2] = static_cast<std::uint8_t>(value >> 8);
  bytes[3] = static_cast<std::uint8_t>(value);
}

std::uint32_t ReadU32(const std::uint8_t* bytes) {
  return (std::uint32_t{bytes[0]} << 24) | (std::uint32_t{bytes[1]} << 16) |
         (std::uint32_t{bytes[2]} << 8) | bytes[3];
}

}  // namespace

std::string Encode(const Frame& frame) {
  if (!IsValidType(frame.type)) {
    throw std::invalid_argument("unknown agent_mux frame type");
  }
  if (frame.payload.size() > kMaxPayload) {
    throw std::invalid_argument("agent_mux payload exceeds 16 KiB");
  }

  std::string result(kHeaderSize + frame.payload.size(), '\0');
  auto* bytes = reinterpret_cast<std::uint8_t*>(result.data());
  WriteU32(bytes, kMagic);
  bytes[4] = kVersion;
  bytes[5] = static_cast<std::uint8_t>(frame.type);
  bytes[6] = static_cast<std::uint8_t>(frame.flags >> 8);
  bytes[7] = static_cast<std::uint8_t>(frame.flags);
  WriteU32(bytes + 8, frame.stream_id);
  WriteU32(bytes + 12, static_cast<std::uint32_t>(frame.payload.size()));
  if (!frame.payload.empty()) {
    std::memcpy(bytes + kHeaderSize, frame.payload.data(), frame.payload.size());
  }
  return result;
}

bool Decode(std::string_view bytes, Frame& out, std::string* error) {
  const auto fail = [error](const char* reason) {
    if (error) *error = reason;
    return false;
  };
  if (bytes.size() < kHeaderSize) return fail("truncated header");
  const auto* data = reinterpret_cast<const std::uint8_t*>(bytes.data());
  if (ReadU32(data) != kMagic) return fail("invalid magic");
  if (data[4] != kVersion) return fail("unsupported version");
  const auto type = static_cast<FrameType>(data[5]);
  if (!IsValidType(type)) return fail("unknown frame type");
  const auto length = ReadU32(data + 12);
  if (length > kMaxPayload) return fail("payload exceeds 16 KiB");
  if (bytes.size() < kHeaderSize + length) return fail("truncated payload");
  if (bytes.size() > kHeaderSize + length) return fail("trailing bytes");

  out.type = type;
  out.flags = static_cast<std::uint16_t>((data[6] << 8) | data[7]);
  out.stream_id = ReadU32(data + 8);
  out.payload.assign(data + kHeaderSize, data + kHeaderSize + length);
  if (error) error->clear();
  return true;
}

Frame EncodeWindowUpdate(std::uint32_t stream_id, std::uint32_t delta) {
  Frame frame{FrameType::WindowUpdate, 0, stream_id, {}};
  frame.payload.resize(4);
  WriteU32(frame.payload.data(), delta);
  return frame;
}

bool DecodeWindowUpdate(const Frame& frame, std::uint32_t& delta) {
  if (frame.type != FrameType::WindowUpdate || frame.payload.size() != 4) {
    return false;
  }
  delta = ReadU32(frame.payload.data());
  return true;
}

bool StreamCreditTracker::ConsumeSend(std::size_t bytes) {
  if (!CanSend(bytes)) return false;
  send_window_ -= static_cast<std::uint32_t>(bytes);
  return true;
}

bool StreamCreditTracker::AddSendCredit(std::uint32_t delta) {
  if (delta == 0 || delta > kMaxCredit - send_window_) return false;
  send_window_ += delta;
  return true;
}

std::uint32_t StreamCreditTracker::OnRecvConsumed(std::size_t bytes) {
  if (bytes > kMaxCredit - recv_consumed_) {
    throw std::overflow_error("WINDOW_UPDATE delta exceeds uint32");
  }
  recv_consumed_ += static_cast<std::uint32_t>(bytes);
  if (recv_consumed_ < kWindowUpdateThreshold) return 0;
  return std::exchange(recv_consumed_, 0);
}

}  // namespace crossdesk::mux
