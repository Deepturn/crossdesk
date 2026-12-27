#ifndef CROSSDESK_WIRE_AGENT_MUX_H
#define CROSSDESK_WIRE_AGENT_MUX_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "stream_names.h"

namespace crossdesk::mux {

inline constexpr std::uint32_t kMagic = 0x43444D58u;  // CDMX
inline constexpr std::uint8_t kVersion = 1;
inline constexpr std::size_t kHeaderSize = 16;
inline constexpr std::size_t kMaxPayload = kAgentMuxMaxPayload;
inline constexpr std::uint32_t kDefaultInitialWindow = 128 * 1024;
inline constexpr std::uint32_t kWindowUpdateThreshold = 64 * 1024;

enum class FrameType : std::uint8_t {
  Open = 1,
  OpenAck = 2,
  Data = 3,
  WindowUpdate = 4,
  Close = 5,
  Rst = 6,
  Ping = 7,
  Pong = 8,
  RpcReq = 9,
  RpcResp = 10,
};

struct Frame {
  FrameType type{};
  std::uint16_t flags = 0;
  std::uint32_t stream_id = 0;
  std::vector<std::uint8_t> payload;
};

// One complete frame per reliable message. Encode throws std::invalid_argument
// on invalid type or size. Decode leaves out unchanged on failure.
std::string Encode(const Frame& frame);
bool Decode(std::string_view bytes, Frame& out, std::string* error = nullptr);

// These helpers convert between a credit delta and a WINDOW_UPDATE frame.
Frame EncodeWindowUpdate(std::uint32_t stream_id, std::uint32_t delta);
bool DecodeWindowUpdate(const Frame& frame, std::uint32_t& delta);

class StreamCreditTracker {
 public:
  std::uint32_t send_window() const { return send_window_; }
  std::uint32_t recv_consumed() const { return recv_consumed_; }
  bool CanSend(std::size_t bytes) const { return bytes <= send_window_; }
  bool ConsumeSend(std::size_t bytes);
  bool AddSendCredit(std::uint32_t delta);

  // Report bytes actually consumed by the application. Zero means defer
  // the update. A nonzero return includes all consumption since the last one.
  // Throws std::overflow_error if the accumulated delta cannot fit in a u32.
  std::uint32_t OnRecvConsumed(std::size_t bytes);

 private:
  std::uint32_t send_window_ = kDefaultInitialWindow;
  std::uint32_t recv_consumed_ = 0;
};

}  // namespace crossdesk::mux

#endif
