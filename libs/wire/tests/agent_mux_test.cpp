#include "agent_mux.h"

#include <iostream>
#include <limits>
#include <stdexcept>

namespace {
using namespace crossdesk::mux;

void Check(bool condition, const char* message) {
  if (!condition) throw std::runtime_error(message);
}

void ExpectInvalid(const Frame& frame) {
  try {
    Encode(frame);
  } catch (const std::invalid_argument&) {
    return;
  }
  throw std::runtime_error("Encode accepted an invalid frame");
}

void ExpectRejected(std::string_view bytes) {
  Frame out{FrameType::Close, 7, 9, {1}};
  std::string error;
  Check(!Decode(bytes, out, &error) && !error.empty(),
        "Decode accepted malformed bytes or omitted the error");
  Check(out.type == FrameType::Close && out.flags == 7 && out.stream_id == 9 &&
            out.payload == std::vector<std::uint8_t>{1},
        "Decode changed the output on failure");
}

void TestWireFormat() {
  static_assert(kHeaderSize == 16 && kMaxPayload == 16 * 1024);
  Check(std::string_view(crossdesk::kAgentMuxStream) == "agent_mux",
        "stream name changed");
  const FrameType types[] = {
      FrameType::Open, FrameType::OpenAck, FrameType::Data,
      FrameType::WindowUpdate, FrameType::Close, FrameType::Rst,
      FrameType::Ping, FrameType::Pong, FrameType::RpcReq, FrameType::RpcResp};
  unsigned value = 1;
  for (const auto type : types) {
    const Frame input{type, 0x8123, 0xfedcba98u, {0x00, 0xff, 0x01, 0x80}};
    const auto encoded = Encode(input);
    Check(static_cast<unsigned char>(encoded.at(5)) == value++,
          "frame type wire value changed");
    Frame decoded;
    std::string error = "old error";
    Check(Decode(encoded, decoded, &error) && error.empty() &&
              decoded.type == type && decoded.flags == input.flags &&
              decoded.stream_id == input.stream_id &&
              decoded.payload == input.payload,
          "frame round trip failed");
  }

  const Frame data{FrameType::Data, 0x8123, 0xfedcba98u, {0, 0xff, 1}};
  const std::string expected("CDMX\x01\x03\x81\x23\xfe\xdc\xba\x98"
                             "\x00\x00\x00\x03\x00\xff\x01", 19);
  Check(Encode(data) == expected, "incorrect big-endian wire layout");
  for (std::size_t n = 0; n < expected.size(); ++n) {
    ExpectRejected(std::string_view(expected).substr(0, n));
  }
  ExpectRejected(expected + '\0');
  auto bad = expected;
  bad[0] = 'X';
  ExpectRejected(bad);
  bad = expected;
  bad[4] = 2;
  ExpectRejected(bad);
  for (const auto unknown : {0, 11, 255}) {
    bad = expected;
    bad[5] = static_cast<char>(unknown);
    ExpectRejected(bad);
    ExpectInvalid({static_cast<FrameType>(unknown), 0, 0, {}});
  }

  Frame frame{FrameType::Ping, 0, 0, {}};
  Frame out = data;
  Check(Decode(Encode(frame), out) && out.payload.empty(),
        "empty payload did not replace previous bytes");
  frame.payload.assign(kMaxPayload, 0xff);
  auto full = Encode(frame);
  Check(full.size() == kHeaderSize + kMaxPayload &&
            Decode(full, out) && out.payload == frame.payload,
        "16 KiB payload failed");
  frame.payload.push_back(0);
  ExpectInvalid(frame);
  full[15] = 1;
  full.push_back(0);
  ExpectRejected(full);  // Exact declared length of 16385 bytes.
  full.replace(12, 4, 4, '\xff');
  ExpectRejected(full);
}

void TestWindowUpdate() {
  auto update = EncodeWindowUpdate(42, 0x89abcdefu);
  Check(update.type == FrameType::WindowUpdate && update.stream_id == 42 &&
            update.flags == 0 &&
            update.payload == std::vector<std::uint8_t>{0x89, 0xab, 0xcd, 0xef},
        "incorrect WINDOW_UPDATE frame");
  Frame decoded;
  std::uint32_t delta = 0;
  Check(Decode(Encode(update), decoded) && DecodeWindowUpdate(decoded, delta) &&
            delta == 0x89abcdefu,
        "WINDOW_UPDATE round trip failed");
  update.type = FrameType::Data;
  Check(!DecodeWindowUpdate(update, delta), "accepted wrong update type");
  update.type = FrameType::WindowUpdate;
  update.payload.resize(3);
  Check(!DecodeWindowUpdate(update, delta), "accepted short update");
  update.payload.resize(5);
  Check(!DecodeWindowUpdate(update, delta), "accepted long update");
}

void TestCredit() {
  static_assert(kDefaultInitialWindow == 128 * 1024 &&
                kWindowUpdateThreshold == 64 * 1024);
  StreamCreditTracker credit;
  Check(credit.CanSend(kDefaultInitialWindow) &&
            !credit.ConsumeSend(kDefaultInitialWindow + 1) &&
            credit.send_window() == kDefaultInitialWindow,
        "incorrect initial window or underflow");
  for (int i = 0; i < 8; ++i) {
    Check(credit.ConsumeSend(kMaxPayload), "window exhausted too early");
  }
  Check(!credit.CanSend(1) && !credit.ConsumeSend(1) &&
            !credit.AddSendCredit(0) && credit.send_window() == 0,
        "exhausted window or zero credit accepted");
  Check(credit.OnRecvConsumed(kWindowUpdateThreshold - 1) == 0 &&
            credit.OnRecvConsumed(1) == kWindowUpdateThreshold &&
            credit.recv_consumed() == 0,
        "update threshold or reset failed");
  Check(credit.OnRecvConsumed(5) == 0 &&
            credit.OnRecvConsumed(kWindowUpdateThreshold) ==
                kWindowUpdateThreshold + 5 && credit.OnRecvConsumed(0) == 0,
        "update lost or double counted consumption");
  Check(credit.send_window() == 0 && credit.AddSendCredit(kMaxPayload) &&
            credit.CanSend(kMaxPayload) && !credit.CanSend(kMaxPayload + 1),
        "send credit replenishment failed");
  constexpr auto maximum = (std::numeric_limits<std::uint32_t>::max)();
  Check(!credit.AddSendCredit(maximum) &&
            credit.AddSendCredit(maximum - kMaxPayload) &&
            !credit.AddSendCredit(1) && credit.send_window() == maximum,
        "credit overflow or incorrect boundary");
  credit.OnRecvConsumed(1);
  try {
    credit.OnRecvConsumed(maximum);
    throw std::runtime_error("receive credit overflow accepted");
  } catch (const std::overflow_error&) {
    Check(credit.recv_consumed() == 1, "overflow changed receive credit");
  }
}

}  // namespace

int main() {
  try {
    TestWireFormat();
    TestWindowUpdate();
    TestCredit();
  } catch (const std::exception& e) {
    std::cerr << "agent_mux_test failed: " << e.what() << '\n';
    return 1;
  }
  std::cout << "agent_mux_test passed\n";
  return 0;
}
