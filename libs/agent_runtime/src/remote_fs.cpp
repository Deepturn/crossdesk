#include "agent_runtime.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <memory>
#include <string_view>
#include <nlohmann/json.hpp>
#include <openssl/evp.h>

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#include <fcntl.h>
#include <io.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace crossdesk::agent_detail {
namespace {
using Clock = std::chrono::steady_clock;
constexpr size_t kBlock = 64 * 1024;
constexpr size_t kLimit = 128 * 1024;

struct File {
  std::unique_ptr<FILE, decltype(&std::fclose)> stream{nullptr, std::fclose};
  int64_t size = 0, mtime = 0;
  bool exists = false, directory = false;

  explicit File(const std::filesystem::path& path) {
#ifdef _WIN32
    HANDLE handle = CreateFileW(path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
      const auto error = GetLastError();
      if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return;
      throw Error{"FILE_UNAVAILABLE"};
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(handle, &info) || GetFileType(handle) != FILE_TYPE_DISK ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
      CloseHandle(handle);
      throw Error{"FILE_UNAVAILABLE"};
    }
    exists = true;
    directory = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    ULARGE_INTEGER timestamp{};
    timestamp.LowPart = info.ftLastWriteTime.dwLowDateTime;
    timestamp.HighPart = info.ftLastWriteTime.dwHighDateTime;
    mtime = static_cast<int64_t>(timestamp.QuadPart / 10000000) - 11644473600LL;
    if (directory) { CloseHandle(handle); return; }
    size = (int64_t(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
    const int fd = _open_osfhandle(reinterpret_cast<intptr_t>(handle), _O_RDONLY | _O_BINARY);
    if (fd < 0) { CloseHandle(handle); throw Error{"FILE_UNAVAILABLE"}; }
    stream.reset(_fdopen(fd, "rb"));
    if (!stream) _close(fd);
#else
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
      if (errno == ENOENT) return;
      throw Error{"FILE_UNAVAILABLE"};
    }
    struct stat st{};
    if (fstat(fd, &st) || (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode))) {
      close(fd);
      throw Error{"FILE_UNAVAILABLE"};
    }
    exists = true;
    mtime = st.st_mtime;
    directory = S_ISDIR(st.st_mode);
    if (directory) { close(fd); return; }
    size = st.st_size;
    stream.reset(fdopen(fd, "rb"));
    if (!stream) close(fd);
#endif
    if (!stream) throw Error{"FILE_UNAVAILABLE"};
  }

  void Seek(int64_t position) {
#ifdef _WIN32
    if (_fseeki64(stream.get(), position, SEEK_SET)) throw Error{"READ_FAILED"};
#else
    if (fseeko(stream.get(), position, SEEK_SET)) throw Error{"READ_FAILED"};
#endif
  }

  void Read(char* dest, size_t count) {
    if (std::fread(dest, 1, count, stream.get()) != count) throw Error{"FILE_CHANGED"};
  }
};

int64_t Number(const Json& params, const char* name, int64_t fallback, int64_t limit) {
  if (!params.contains(name)) return fallback;
  if (!params[name].is_number_integer()) throw Error{"INVALID_ARGUMENT"};
  auto n = params[name].get<int64_t>();
  if (n < 1) throw Error{"INVALID_ARGUMENT"};
  return (std::min)(n, limit);
}

Json Tail(File& file, int64_t lines) {
  int64_t pos = file.size;
  std::array<char, kBlock> block;
  std::string text;
  bool done = false;
  while (pos > 0 && text.size() < kLimit && !done) {
    const size_t n = static_cast<size_t>((std::min)(pos, int64_t{kBlock}));
    pos -= n;
    file.Seek(pos);
    file.Read(block.data(), n);
    size_t start = n;
    while (start) {
      --start;
      if (block[start] == '\n' && pos + static_cast<int64_t>(start) != file.size - 1 &&
          --lines == 0) {
        ++start;
        done = true;
        break;
      }
    }
    text.insert(0, block.data() + start, n - start);
  }
  return {{"text", text}, {"truncated", !done && pos != 0}};
}

std::string Digest(File& file, const std::atomic<bool>& cancelled) {
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
  if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) throw Error{"HASH_FAILED"};
  std::array<char, kBlock> block;
  for (int64_t left = file.size; left > 0;) {
    if (cancelled) throw Error{"CANCELLED"};
    size_t n = static_cast<size_t>((std::min)(left, int64_t{kBlock}));
    file.Read(block.data(), n);
    if (EVP_DigestUpdate(ctx.get(), block.data(), n) != 1) throw Error{"HASH_FAILED"};
    left -= n;
  }
  unsigned char hash[EVP_MAX_MD_SIZE];
  unsigned length = 0;
  if (EVP_DigestFinal_ex(ctx.get(), hash, &length) != 1) throw Error{"HASH_FAILED"};
  constexpr char hex[] = "0123456789abcdef";
  std::string result;
  for (unsigned i = 0; i < length; ++i) {
    result += hex[hash[i] >> 4];
    result += hex[hash[i] & 15];
  }
  return result;
}

// A bounded byte-oriented regular expression. Each bit represents one possible
// position in the pattern. This avoids recursive backtracking on remote input.
struct Matcher {
  bool sensitive, regex, begin = false, end = false;
  std::string pattern;
  std::array<uint64_t, 256> accept{};
  uint64_t repeat = 0, skip = 0, final_bit = 1;

  unsigned char Fold(unsigned char c) const {
    return !sensitive && c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
  }

  explicit Matcher(const Json& p)
      : sensitive(p.value("case_sensitive", true)), regex(p.value("regex", false)),
        pattern(p.at("pattern").get<std::string>()) {
    if (pattern.empty() || pattern.size() > 1024) throw Error{"INVALID_PATTERN"};
    if (!regex) {
      for (char& ch : pattern) ch = static_cast<char>(Fold(ch));
      return;
    }
    begin = pattern.front() == '^';
    for (size_t i = begin ? 1 : 0; i < pattern.size();) {
      unsigned char c = pattern[i++];
      if (c == '$' && i == pattern.size()) { end = true; break; }
      if (final_bit == (uint64_t{1} << 63) ||
          std::string_view("^$?*+()[]{}|").find(c) != std::string_view::npos)
        throw Error{"INVALID_PATTERN"};
      const bool escape = c == '\\';
      if (escape) {
        if (i == pattern.size()) throw Error{"INVALID_PATTERN"};
        c = pattern[i++];
      }
      for (int b = 0; b < 256; ++b) {
        const auto byte = static_cast<unsigned char>(b);
        const bool match = escape && c == 'd' ? b >= '0' && b <= '9' :
            escape && c == 's' ? b == ' ' || b == '\t' :
            (!escape && c == '.') || Fold(c) == Fold(byte);
        if (match) accept[b] |= final_bit;
      }
      if (i < pattern.size() && std::string_view("*+?").find(pattern[i]) != std::string_view::npos) {
        const char modifier = pattern[i++];
        if (modifier != '?') repeat |= final_bit;
        if (modifier != '+') skip |= final_bit;
      }
      final_bit <<= 1;
    }
  }

  uint64_t Closure(uint64_t mask) const {
    while (auto next = ((mask & skip) << 1) & ~mask) mask |= next;
    return mask;
  }

  bool Matches(std::string_view line) const {
    if (!regex) {
      if (sensitive) return line.find(pattern) != std::string_view::npos;
      return std::search(line.begin(), line.end(), pattern.begin(), pattern.end(),
                         [&](unsigned char a, unsigned char b) { return Fold(a) == b; }) != line.end();
    }
    uint64_t mask = Closure(1);
    for (unsigned char ch : line) {
      if (!end && (mask & final_bit)) return true;
      const auto active = mask & accept[ch];
      mask = Closure((active << 1) | (active & repeat) | (begin ? 0 : 1));
      if (!mask) return false;
    }
    return (mask & final_bit) != 0;
  }
};

Json Scan(File& file, const Json& p, bool grep, const std::atomic<bool>& cancelled) {
  const auto started = Clock::now();
  const auto start = Number(p, "start_line", 1, INT32_MAX);
  const auto end = Number(p, "end_line", start + 499, start + 499);
  if (end < start) throw Error{"INVALID_ARGUMENT"};
  std::unique_ptr<Matcher> matcher;
  if (grep) matcher = std::make_unique<Matcher>(p);
  const auto max_matches = static_cast<size_t>(Number(p, "max_matches", 200, 200));
  std::string line, text;
  Json matches = Json::array();
  int64_t scanned = 0, number = 1;
  size_t remaining = kLimit;
  bool truncated = false, stop = false;
  auto consume = [&](bool newline) {
    if (grep) {
      if (!line.empty() && line.back() == '\r') line.pop_back();
      if (matcher->Matches(line)) {
        if (line.size() > remaining) { line.resize(remaining); truncated = true; }
        remaining -= line.size();
        matches.push_back({{"line_no", number}, {"text", line}});
        stop = matches.size() >= max_matches || !remaining;
      }
    } else if (number >= start) {
      if (newline) line += '\n';
      if (line.size() > remaining) { line.resize(remaining); truncated = true; }
      remaining -= line.size();
      text += line;
      stop = number >= end || !remaining;
    }
    ++number;
    line.clear();
  };
  std::array<char, kBlock> block;
  while (scanned < file.size && !stop) {
    if (cancelled) throw Error{"CANCELLED"};
    const size_t count = static_cast<size_t>((std::min)(int64_t{kBlock}, file.size - scanned));
    file.Read(block.data(), count);
    const char* current = block.data();
    const char* limit = current + count;
    while (current < limit && !stop) {
      const auto* next = static_cast<const char*>(std::memchr(current, '\n', limit - current));
      const size_t n = (next ? next : limit) - current;
      if (grep || number >= start) {
        size_t take = (std::min)(kLimit - line.size(), n);
        line.append(current, take);
        if (take < n) truncated = true;
      }
      scanned += n + (next ? 1 : 0);
      if (!next) break;
      consume(true);
      current = next + 1;
    }
  }
  if (!stop && !line.empty()) consume(false);
  truncated = truncated || scanned < file.size;
  if (!grep) return {{"text", text}, {"start_line", start}, {"end_line", number - 1},
                     {"truncated", truncated}};
  return {{"matches_found", matches.size()}, {"matches", std::move(matches)},
          {"bytes_scanned", scanned}, {"truncated", truncated},
          {"duration_ms", std::chrono::duration_cast<std::chrono::milliseconds>(
              Clock::now() - started).count()}};
}
}  // namespace

Json DiagnosticFiles(const AgentRuntimeConfig& config, const Json& params,
                     const std::atomic<bool>& cancelled) {
  const auto operation = params.at("operation").get<std::string>();
  const auto path = params.at("path").get<std::string>();
  auto it = config.diagnostic_files.find(path);
  if (it == config.diagnostic_files.end()) throw Error{"PATH_NOT_ALLOWLISTED"};
  File file(Utf8Path(it->second));
  if (operation == "stat")
    return {{"exists", file.exists}, {"is_file", bool(file.stream)}, {"is_dir", file.directory},
            {"size", file.size}, {"mtime_epoch_s", file.mtime}};
  if (!file.stream) throw Error{"NOT_A_FILE"};
  if (operation == "tail") return Tail(file, Number(params, "lines", 100, 1000));
  if (operation == "sha256") return {{"sha256", Digest(file, cancelled)}};
  if (operation == "read_lines" || operation == "grep")
    return Scan(file, params, operation == "grep", cancelled);
  throw Error{"UNSUPPORTED_OPERATION"};
}
}  // namespace crossdesk::agent_detail
