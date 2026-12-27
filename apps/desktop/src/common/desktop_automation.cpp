#include "desktop_automation.h"

#include <algorithm>
#include <cctype>
#include <stdexcept>
#if defined(__APPLE__)
#include <ApplicationServices/ApplicationServices.h>
#elif defined(_WIN32)
#include <Windows.h>
#include <UIAutomation.h>
#include <wrl/client.h>
#endif

namespace crossdesk {
using nlohmann::json;
namespace {
// AX and UIA tree providers expose native bounds but no focused flag. Look
// up keyboard focus once and accept only an unambiguous match in this tree.
json FocusedBounds(int pid) {
#if defined(__APPLE__)
  auto system = AXUIElementCreateSystemWide();
  if (!system) return {};
  AXUIElementSetMessagingTimeout(system, 0.1f);
  CFTypeRef focused = nullptr;
  AXUIElementCopyAttributeValue(system, kAXFocusedUIElementAttribute, &focused);
  CFRelease(system);
  if (!focused) return {};
  auto element = static_cast<AXUIElementRef>(focused);
  pid_t owner = 0;
  CFTypeRef position = nullptr, size = nullptr;
  CGPoint point{};
  CGSize extent{};
  if (CFGetTypeID(focused) == AXUIElementGetTypeID() &&
      (!pid || (AXUIElementGetPid(element, &owner) == kAXErrorSuccess && owner == pid))) {
    AXUIElementSetMessagingTimeout(element, 0.1f);
    AXUIElementCopyAttributeValue(element, kAXPositionAttribute, &position);
    AXUIElementCopyAttributeValue(element, kAXSizeAttribute, &size);
  }
  const bool valid = position && size && CFGetTypeID(position) == AXValueGetTypeID() &&
      CFGetTypeID(size) == AXValueGetTypeID() &&
      AXValueGetValue(static_cast<AXValueRef>(position), kAXValueTypeCGPoint, &point) &&
      AXValueGetValue(static_cast<AXValueRef>(size), kAXValueTypeCGSize, &extent);
  if (position) CFRelease(position);
  if (size) CFRelease(size);
  CFRelease(focused);
  if (valid && extent.width > 0 && extent.height > 0)
    return {{"x", point.x}, {"y", point.y}, {"width", extent.width}, {"height", extent.height}};
#elif defined(_WIN32)
  // DesktopTree has already initialized the UI automation apartment.
  Microsoft::WRL::ComPtr<IUIAutomation> automation;
  Microsoft::WRL::ComPtr<IUIAutomationElement> element;
  RECT bounds{};
  int owner = 0;
  if (SUCCEEDED(CoCreateInstance(__uuidof(CUIAutomation), nullptr, CLSCTX_INPROC_SERVER,
                                 IID_PPV_ARGS(&automation))) &&
      SUCCEEDED(automation->GetFocusedElement(&element)) && element &&
      (!pid || (SUCCEEDED(element->get_CurrentProcessId(&owner)) && owner == pid)) &&
      SUCCEEDED(element->get_CurrentBoundingRectangle(&bounds)) &&
      bounds.right > bounds.left && bounds.bottom > bounds.top)
    return {{"x", bounds.left}, {"y", bounds.top}, {"width", bounds.right - bounds.left},
            {"height", bounds.bottom - bounds.top}};
#else
  (void)pid;
#endif
  return {};
}

void MarkFocus(DesktopSnapshot& source, int pid) {
  if (std::any_of(source.items.begin(), source.items.end(),
                  [](const auto& e) { return e.data.contains("focused"); })) return;
  const auto bounds = FocusedBounds(pid);
  DesktopItem* match = nullptr;
  if (!bounds.is_null()) {
    for (auto& entry : source.items) {
      if (entry.data.value("bounds", json{}) != bounds) continue;
      if (match) { source.truncated = true; return; }
      match = &entry;
    }
  }
  if (match) match->data["focused"] = true;
  else source.truncated = true;
}
} // namespace

std::string DesktopText(std::string text, size_t limit) {
  if (text.size() > limit) {
    while (limit && (static_cast<unsigned char>(text[limit]) & 0xc0) == 0x80) --limit;
    text.resize(limit);
  }
  for (auto& character : text) if (static_cast<unsigned char>(character) < 32 && character != '\n') character = ' ';
  return json::parse(json(text).dump(-1, ' ', false, json::error_handler_t::replace)).get<std::string>();
}
json DesktopAutomation::Execute(const std::string& owner, const json& request) {
  const auto now = std::chrono::steady_clock::now();
  while (!snapshots_.empty() && snapshots_.front().expires <= now) snapshots_.pop_front();
  const auto operation = request.at("operation").get<std::string>();
  if (operation == "capabilities") return DesktopCapabilities();
  if (operation == "launch" || operation == "open_url") {
    const auto value = request.at(operation == "launch" ? "application" : "url").get<std::string>();
    if (value.empty() || value.size() > 4096 || value.find_first_of("\r\n") != std::string::npos ||
        value.find('\0') != std::string::npos) throw std::invalid_argument("INVALID_ARGUMENT");
    if (operation == "launch") return DesktopLaunch(value);
    if (value.rfind("https://", 0) != 0 && value.rfind("http://", 0) != 0)
      throw std::invalid_argument("INVALID_URL");
    return DesktopOpenUrl(value);
  }
  DesktopItem item;
  auto found = snapshots_.end();
  if (request.contains("snapshot_id")) {
    const auto id = request.at("snapshot_id").get<std::string>();
    found = std::find_if(snapshots_.begin(), snapshots_.end(), [&](const auto& snapshot) {
      return snapshot.id == id && snapshot.owner == owner;
    });
    if (found == snapshots_.end()) throw std::invalid_argument("STALE_UI_SNAPSHOT");
    const int index = request.at("element_id").get<int>();
    if (index < 0 || size_t(index) >= found->content.items.size()) throw std::invalid_argument("INVALID_ELEMENT");
    item = found->content.items[size_t(index)];
  }
  if (operation == "windows" || operation == "tree") {
    const int limit = request.value("max_nodes", 128), depth = request.value("max_depth", 8);
    const int pid = request.value("pid", 0);
    if (limit < 1 || limit > 128 || depth < 0 || depth > 16 || pid < 0)
      throw std::invalid_argument("INVALID_ARGUMENT");
    const bool focused = request.value("focused_only", false);
    const bool sensitive = request.value("case_sensitive", false);
    const auto normalize = [sensitive](std::string text) {
      if (!sensitive)
        for (char& ch : text) ch = char(std::tolower(static_cast<unsigned char>(ch)));
      return text;
    };
    const auto role = normalize(request.value("role_filter", ""));
    const auto text = normalize(request.value("text_contains", ""));
    const auto title = normalize(request.value("window_title_contains", ""));
    const bool filtered = focused || !role.empty() || !text.empty() || !title.empty();
    // Providers have their own time/depth limits. Give filtered traversals a
    // larger, bounded search budget independent of the returned snapshot.
    const int scan = filtered ? 4096 : limit;
    DesktopSnapshot source;
    if (operation == "windows") source = DesktopWindows();
    else if (found != snapshots_.end()) {
      if (!item.inspect) throw std::invalid_argument("UNSUPPORTED_OPERATION");
      source = item.inspect(scan, depth);
    } else source = DesktopTree(pid, scan, depth);
    if (focused && operation == "tree")
      MarkFocus(source, item.data.is_object() ? item.data.value("pid", pid) : pid);
    DesktopSnapshot content;
    content.truncated = source.truncated;
    json elements = json::array();
    size_t bytes = 0;
    std::vector<int> parents(source.items.size(), -1);
    std::vector<std::string> titles(source.items.size());
    for (size_t index = 0; index < source.items.size(); ++index) {
      auto& entry = source.items[index];
      auto& data = entry.data;
      const int parent = data.value("parent", -1);
      const bool child = parent >= 0 && size_t(parent) < index;
      if (child) parents[index] = parents[parent];
      const auto name = data.value("name", "");
      const auto type = data.value("role", "");
      const bool window = operation == "windows" || type == "window" || type == "AXWindow" ||
                          type == "frame" || type == "dialog";
      if (!title.empty()) {
        const auto inherited = child ? titles[parent] :
            (item.data.is_object() ? item.data.value("name", name) : name);
        titles[index] = data.value("window_title", window ? name : inherited);
      }
      if (focused && !data.value("focused", false) &&
          !(operation == "windows" && data.value("foreground", false))) continue;
      if (pid && operation == "windows" && data.value("pid", 0) != pid) continue;
      if (!role.empty() && normalize(type) != role) continue;
      if (!text.empty() && normalize(name + " " + data.value("value", "")).find(text) == std::string::npos) continue;
      if (!title.empty() && normalize(titles[index]).find(title) == std::string::npos) continue;
      // IDs and parent links refer to retained, actionable elements only.
      if (data.contains("parent")) data["parent"] = parents[index];
      parents[index] = int(content.items.size());
      data["element_id"] = parents[index];
      bytes += data.dump(-1, ' ', false, json::error_handler_t::replace).size() + 1;
      if (bytes > 48000 || parents[index] >= limit) { content.truncated = true; break; }
      elements.push_back(data);
      content.items.push_back(std::move(entry));
    }
    // Intermediate inspections must not evict unrelated live snapshots.
    if (request.value("_waiting", false) && (elements.empty() || request.value("_absent", false)))
      return {{"elements", elements}, {"truncated", content.truncated}};
    const auto id = "ui_" + std::to_string(++sequence_);
    if (snapshots_.size() >= 8) snapshots_.pop_front();
    const bool truncated = content.truncated;
    snapshots_.push_back({id, owner, now + std::chrono::seconds(30), std::move(content)});
    return {{"snapshot_id", id}, {"expires_in_ms", 30000}, {"elements", elements},
      {"truncated", truncated}, {"coordinate_space", "desktop_native"}};
  }
  if (operation != "activate" && operation != "press" && operation != "focus" && operation != "set_value")
    throw std::invalid_argument("UNSUPPORTED_OPERATION");
  if (found == snapshots_.end() || !item.perform) throw std::invalid_argument("INVALID_ELEMENT");
  const auto value = request.value("value", std::string{});
  if (value.size() > 16384 || value.find('\0') != std::string::npos) throw std::invalid_argument("INVALID_ARGUMENT");
  if (item.data.value("secure", false)) throw std::invalid_argument("SECURE_ELEMENT");
  // The next operation must inspect the resulting UI again, even if an OS
  // provider returns an uncertain result after accepting a mutation.
  snapshots_.erase(found);
  return item.perform(operation, value);
}
#if defined(__OHOS__)
json DesktopCapabilities() { return {{"available", false}}; }
DesktopSnapshot DesktopWindows() { throw std::runtime_error("UI_AUTOMATION_UNSUPPORTED"); }
DesktopSnapshot DesktopTree(int, int, int) { throw std::runtime_error("UI_AUTOMATION_UNSUPPORTED"); }
json DesktopLaunch(const std::string&) { throw std::runtime_error("UI_AUTOMATION_UNSUPPORTED"); }
json DesktopOpenUrl(const std::string&) { throw std::runtime_error("UI_AUTOMATION_UNSUPPORTED"); }
#endif
} // namespace crossdesk
