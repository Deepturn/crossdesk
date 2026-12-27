#pragma once

#include <controller_mux.h>
#include <memory>

namespace crossdesk::cli {
class LocalTunnels {
 public:
  using Json = nlohmann::json;
  explicit LocalTunnels(ControllerMux& mux);
  ~LocalTunnels();
  Json Open(const Json& options);
  Json Close(const std::string& id);
  Json List() const;
  void Poll();
  void Clear();

 private:
  struct Listener;
  struct Client;
  ControllerMux& mux_;
  std::map<std::string, std::unique_ptr<Listener>> listeners_;
  unsigned sequence_ = 0;
};
} // namespace crossdesk::cli
