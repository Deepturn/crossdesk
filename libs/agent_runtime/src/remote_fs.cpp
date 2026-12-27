#include "agent_runtime.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string_view>
#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <openssl/rand.h>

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

namespace fs = std::filesystem;
constexpr size_t kPatchLimit = 4 * 1024 * 1024;

bool IsLink(const fs::path& path) {
#ifdef _WIN32
  const auto attr = GetFileAttributesW(path.c_str());
  return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT);
#else
  std::error_code ec;
  return fs::is_symlink(fs::symlink_status(path, ec));
#endif
}

bool Contains(const fs::path& root, const fs::path& path) {
  return std::mismatch(root.begin(), root.end(), path.begin(), path.end()).first == root.end();
}

fs::path Resolve(const AgentRuntimeConfig& config, const std::string& name, bool write) {
  const auto alias = config.diagnostic_files.find(name);
  const bool mapped = alias != config.diagnostic_files.end();
  const auto& roots = write ? config.fs_write_roots : config.fs_roots;
  if (!mapped && roots.empty()) throw Error{"PATH_NOT_ALLOWLISTED"};
  const auto& text = mapped ? alias->second : name;
  if (text.find('\0') != std::string::npos) throw Error{"PATH_NOT_ALLOWLISTED"};
  auto path = Utf8Path(text);
  if (!path.is_absolute()) throw Error{"PATH_NOT_ALLOWLISTED"};
#ifdef _WIN32
  // Don't probe a remote host or device namespace supplied by a controller.
  if (!mapped && path.root_name().native().size() != 2 &&
      std::none_of(roots.begin(), roots.end(), [&](const auto& root) {
        return Utf8Path(root).root_name() == path.root_name();
      })) throw Error{"PATH_NOT_ALLOWLISTED"};
#endif
  for (const auto& part : path.relative_path()) {
    if (!mapped && part == "..") throw Error{"PATH_NOT_ALLOWLISTED"};
#ifdef _WIN32
    // Reject alternate streams and names Win32 would trim or reinterpret.
    if (part != "." && !part.empty() && (part.native().find(L':') != std::wstring::npos ||
        part.native().back() == L'.' || part.native().back() == L' '))
      throw Error{"PATH_NOT_ALLOWLISTED"};
#endif
  }
  if (!mapped) path = path.lexically_normal();
  if (!path.has_filename()) path = path.parent_path();
  // Canonicalize all but the leaf. Resolving the leaf through a symlink
  // would defeat the no-follow open if it changed during validation.
  std::error_code ec;
  auto resolved = fs::weakly_canonical(path.parent_path(), ec) / path.filename();
  if (ec || !resolved.is_absolute()) throw Error{"PATH_NOT_ALLOWLISTED"};
  if (mapped && !write) return resolved;
  if (IsLink(resolved)) throw Error{"PATH_NOT_ALLOWLISTED"};

  // ValidateConfig has already canonicalized and pinned these roots. Compare
  // components, never string prefixes. A grant to /tmp also works on macOS
  // where /tmp itself resolves to /private/tmp.
  for (const auto& entry : roots) {
    const auto root = Utf8Path(entry);
    if (!Contains(root, resolved) || (write && root == resolved)) continue;
    // A final canonical path alone can hide an excursion through a link
    // outside the grant followed by a second link back into it.
    auto current = path.root_path();
    for (const auto& part : path.parent_path().relative_path()) {
      const bool inside = Contains(root, current);
      current /= part;
      if (!IsLink(current)) continue;
      current = fs::weakly_canonical(current, ec);
      if (ec || (!Contains(root, current) && (inside || !Contains(current, root))))
        throw Error{"PATH_NOT_ALLOWLISTED"};
    }
    return resolved;
  }
  throw Error{"PATH_NOT_ALLOWLISTED"};
}

// Keep the checked parent pinned through open, backup and atomic replacement.
// POSIX operations use the same directory descriptor. On Windows hold each
// ancestor without FILE_SHARE_DELETE and reject junctions/reparse points.
struct Directory {
#ifdef _WIN32
  using Handle = std::unique_ptr<void, decltype(&CloseHandle)>;
  std::vector<Handle> parents;
#else
  int fd = -1;
  ~Directory() { if (fd >= 0) close(fd); }
#endif
  bool missing = false;
  Directory(const Directory&) = delete;
  Directory& operator=(const Directory&) = delete;

  explicit Directory(const fs::path& parent) {
#ifdef _WIN32
    auto current = parent.root_path();
    for (const auto& part : parent.relative_path()) {
      current /= part;
      HANDLE raw = CreateFileW(current.c_str(), FILE_READ_ATTRIBUTES,
          FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
          FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
      if (raw == INVALID_HANDLE_VALUE) {
        const auto err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) { missing = true; return; }
        throw Error{"FILE_UNAVAILABLE"};
      }
      Handle handle(raw, CloseHandle);
      BY_HANDLE_FILE_INFORMATION info{};
      if (!GetFileInformationByHandle(raw, &info) ||
          (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
          !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
        throw Error{"PATH_NOT_ALLOWLISTED"};
      parents.push_back(std::move(handle));
    }
#else
    constexpr int flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW;
    fd = open("/", flags);
    if (fd < 0) throw Error{"FILE_UNAVAILABLE"};
    for (const auto& part : parent.relative_path()) {
      const int next = openat(fd, part.c_str(), flags);
      const int error = errno;
      close(fd);
      fd = next;
      if (fd < 0) {
        if (error == ENOENT) { missing = true; return; }
        throw Error{"PATH_NOT_ALLOWLISTED"};
      }
    }
#endif
  }
};

struct File {
  std::unique_ptr<FILE, decltype(&std::fclose)> stream{nullptr, std::fclose};
  int64_t size = 0, mtime = 0;
  bool exists = false, directory = false;

#ifdef _WIN32
  BY_HANDLE_FILE_INFORMATION info{};
#else
  struct stat st{};
#endif

  File(const Directory& dir, const fs::path& path) {
    if (dir.missing) return;
#ifdef _WIN32
    HANDLE handle = CreateFileW(path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
      const auto error = GetLastError();
      if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return;
      throw Error{"FILE_UNAVAILABLE"};
    }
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
    const int fd = openat(dir.fd, path.filename().c_str(),
                          O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
      if (errno == ENOENT) return;
      throw Error{"FILE_UNAVAILABLE"};
    }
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

  bool SameVersion(const File& other) const {
    if (!other.stream || size != other.size) return false;
#ifdef _WIN32
    return info.dwVolumeSerialNumber == other.info.dwVolumeSerialNumber &&
        info.nFileIndexHigh == other.info.nFileIndexHigh &&
        info.nFileIndexLow == other.info.nFileIndexLow &&
        CompareFileTime(&info.ftLastWriteTime, &other.info.ftLastWriteTime) == 0;
#else
    return st.st_dev == other.st.st_dev && st.st_ino == other.st.st_ino &&
#ifdef __APPLE__
        st.st_ctimespec.tv_sec == other.st.st_ctimespec.tv_sec &&
        st.st_ctimespec.tv_nsec == other.st.st_ctimespec.tv_nsec;
#else
        st.st_ctim.tv_sec == other.st.st_ctim.tv_sec && st.st_ctim.tv_nsec == other.st.st_ctim.tv_nsec;
#endif
#endif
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

std::string Hex(const unsigned char* hash, size_t length) {
  constexpr char hex[] = "0123456789abcdef";
  std::string result;
  for (size_t i = 0; i < length; ++i) {
    result += hex[hash[i] >> 4];
    result += hex[hash[i] & 15];
  }
  return result;
}

std::string Digest(std::string_view text) {
  unsigned char hash[EVP_MAX_MD_SIZE];
  unsigned length = 0;
  if (EVP_Digest(text.data(), text.size(), hash, &length, EVP_sha256(), nullptr) != 1)
    throw Error{"HASH_FAILED"};
  return Hex(hash, length);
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
  return Hex(hash, length);
}

std::string ReadConfig(File& file) {
  if (!file.stream) throw Error{"NOT_A_FILE"};
  if (file.size < 0 || file.size > static_cast<int64_t>(kPatchLimit)) throw Error{"FILE_TOO_LARGE"};
  std::string text(static_cast<size_t>(file.size), '\0');
  file.Read(text.data(), text.size());
  return text;
}

// Only unlink a name after successfully creating it ourselves. In particular,
// a backup collision must leave the previous backup untouched.
struct NewFile {
  const Directory& dir;
  fs::path path;
  bool pending = false;

  void Write(std::string_view text, const File* original = nullptr) {
#ifdef _WIN32
    HANDLE handle = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) throw Error{"CREATE_FAILED"};
    pending = true;
    DWORD written = 0;
    bool ok = WriteFile(handle, text.data(), static_cast<DWORD>(text.size()), &written, nullptr) &&
              written == text.size() && FlushFileBuffers(handle);
    if (!CloseHandle(handle)) ok = false;
#else
    const int fd = openat(dir.fd, path.filename().c_str(),
                          O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) throw Error{"CREATE_FAILED"};
    pending = true;
    while (!text.empty()) {
      const auto n = write(fd, text.data(), text.size());
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) break;
      text.remove_prefix(static_cast<size_t>(n));
    }
    bool ok = text.empty();
    if (ok && original) {
      const auto& st = original->st;
      struct stat current{};
      ok = fstat(fd, &current) == 0 &&
          ((current.st_uid == st.st_uid && current.st_gid == st.st_gid) ||
           fchown(fd, st.st_uid, st.st_gid) == 0) &&
          fchmod(fd, st.st_mode & 0777) == 0;
    }
    if (ok) ok = fsync(fd) == 0;
    if (close(fd)) ok = false;
#endif
    if (!ok) throw Error{"WRITE_FAILED"};
  }

  ~NewFile() {
    if (!pending) return;
#ifdef _WIN32
    DeleteFileW(path.c_str());
#else
    unlinkat(dir.fd, path.filename().c_str(), 0);
#endif
  }
};

void Replace(const Directory& dir, const fs::path& path, File& original,
             std::string_view contents, const std::atomic<bool>& cancelled) {
  std::array<unsigned char, 16> nonce{};
  if (RAND_bytes(nonce.data(), static_cast<int>(nonce.size())) != 1) throw Error{"CREATE_FAILED"};
  NewFile temp{dir, path.parent_path() / (".crossdesk-" + Hex(nonce.data(), nonce.size()))};
  temp.Write(contents, &original);
  if (cancelled) throw Error{"CANCELLED"};
  if (!original.SameVersion(File(dir, path))) throw Error{"FILE_CHANGED"};
  original.stream.reset();
#ifdef _WIN32
  if (!MoveFileExW(temp.path.c_str(), path.c_str(),
                   MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
#else
  if (renameat(dir.fd, temp.path.filename().c_str(), dir.fd, path.filename().c_str()) != 0)
#endif
    throw Error{"REPLACE_FAILED"};
  temp.pending = false;
#ifndef _WIN32
  // Some filesystems do not support directory sync. The rename has committed.
  fsync(dir.fd);
#endif
}

std::string Preview(std::string_view before, size_t pos, size_t length,
                    std::string_view replacement) {
  const auto line = 1 + std::count(before.begin(), before.begin() + pos, '\n');
  const size_t start = pos ? before.rfind('\n', pos - 1) + 1 : 0;
  const size_t end = pos + length;
  const auto prefix = before.substr(start, pos - start);
  const auto suffix = before.substr(end, before.find('\n', end) - end);
  std::string diff = "--- before\n+++ after\n@@ -" + std::to_string(line) +
                     " +" + std::to_string(line) + " @@\n";
  auto append = [&](char marker, std::string_view value) {
    std::string text;
    if (prefix.size() > 128) text = "..." + std::string(prefix.substr(prefix.size() - 128));
    else text = prefix;
    text += value.substr(0, 512);
    if (value.size() > 512) text += "...";
    text += suffix.substr(0, 128);
    if (suffix.size() > 128) text += "...";
    diff += marker;
    for (const char c : text) {
      diff += c;
      if (c == '\n') diff += marker;
    }
    diff += '\n';
  };
  append('-', before.substr(pos, length));
  append('+', replacement);
  return diff;
}

Json Patch(const Directory& dir, const fs::path& path, File& file, const Json& params,
           const std::atomic<bool>& cancelled) {
  const auto& target = params.at("target").get_ref<const std::string&>();
  const auto& replacement = params.at("replacement").get_ref<const std::string&>();
  const bool dry = params.value("dry_run", false);
  if (target.empty() || (params.contains("dry_run") && !params.at("dry_run").is_boolean()))
    throw Error{"INVALID_ARGUMENT"};
  const auto before = ReadConfig(file);
  const auto pos = before.find(target);
  if (pos == std::string::npos) throw Error{"TARGET_NOT_FOUND"};
  if (before.find(target, pos + 1) != std::string::npos) throw Error{"TARGET_NOT_UNIQUE"};
  if (before.size() - target.size() + replacement.size() > kPatchLimit) throw Error{"FILE_TOO_LARGE"};
  Json result{{"dry_run", dry}, {"applied", !dry}, {"sha256_before", Digest(before)},
              {"diff", Preview(before, pos, target.size(), replacement)}};
  if (dry) {
    result["matches"] = 1;
    return result;
  }
  auto after = before;
  after.replace(pos, target.size(), replacement);
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
  auto backup = path;
  backup += ".bak." + std::to_string(ms);
  result["sha256_after"] = Digest(after);
  result["backup_path"] = Utf8String(backup);
  if (cancelled) throw Error{"CANCELLED"};
  NewFile copy{dir, backup};
  copy.Write(before);
  Replace(dir, path, file, after, cancelled);
  copy.pending = false;
  return result;
}

Json Rollback(const AgentRuntimeConfig& config, const Directory& dir, const fs::path& path,
              File& file, const Json& params, const std::atomic<bool>& cancelled) {
  const auto backup = Resolve(config, params.at("backup_path").get<std::string>(), true);
  const auto prefix = Utf8String(path.filename()) + ".bak.";
  const auto name = Utf8String(backup.filename());
  // Equal canonical parents guarantee a shared grant, including nested roots.
  if (backup.parent_path() != path.parent_path() || name.rfind(prefix, 0) != 0 ||
      name.size() == prefix.size())
    throw Error{"PATH_NOT_ALLOWLISTED"};
  File source(dir, backup);
  const auto text = ReadConfig(source);
  Json result{{"rolled_back", true}, {"path", Utf8String(path)}, {"sha256", Digest(text)}};
  Replace(dir, path, file, text, cancelled);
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
  const auto operation = params.value("operation", "");
  const bool write = operation == "patch" || operation == "rollback";
  if (write && config.fs_write_roots.empty()) throw Error{"WRITE_DISABLED"};
  if (!write && !config.allow_diag) throw Error{"DIAG_DISABLED"};
  if (operation.empty()) throw Error{"INVALID_ARGUMENT"};

  // Serialize read/modify/replace transactions across controller workers.
  static std::mutex writers;
  std::unique_lock lock(writers, std::defer_lock);
  if (write) lock.lock();
  if (cancelled) throw Error{"CANCELLED"};
  const auto path = Resolve(config, params.at("path").get<std::string>(), write);
  const Directory dir(path.parent_path());
  File file(dir, path);
  if (operation == "stat")
    return {{"exists", file.exists}, {"is_file", bool(file.stream)}, {"is_dir", file.directory},
            {"size", file.size}, {"mtime_epoch_s", file.mtime}};
  if (!file.stream) throw Error{"NOT_A_FILE"};
  if (operation == "patch") return Patch(dir, path, file, params, cancelled);
  if (operation == "rollback") return Rollback(config, dir, path, file, params, cancelled);
  if (operation == "tail") return Tail(file, Number(params, "lines", 100, 1000));
  if (operation == "sha256") return {{"sha256", Digest(file, cancelled)}};
  if (operation == "read_lines" || operation == "grep")
    return Scan(file, params, operation == "grep", cancelled);
  throw Error{"UNSUPPORTED_OPERATION"};
}
}  // namespace crossdesk::agent_detail
