//===- Reproduce.cpp - The archive of --reproduce -------------------------===//

// --reproduce writes a tar file with all input files and a response file, which reads them below --chroot. Options.cpp
// makes the latter.

#include "Reproduce.h"
#include <algorithm>
#include <fcntl.h>
#include <unistd.h>

using namespace yauld;

constexpr u64 blockSize = 512;

namespace {
struct TarHeader {
  char name[100];
  char mode[8];
  char uid[8];
  char gid[8];
  char size[12];
  char mtime[12];
  char checksum[8];
  char type;
  char linkName[100];
  char magic[6];
  char version[2];
  char userName[32];
  char groupName[32];
  char major[8];
  char minor[8];
  char prefix[155];
  char padding[12];
};
static_assert(sizeof(TarHeader) == blockSize);
} // namespace

static void setSize(TarHeader &header, u64 size) {
  snprintf(header.size, sizeof header.size, "%011llo", (unsigned long long)size);
}

// Sets the constant fields and the checksum, and returns the bytes.
static string_view finish(TarHeader &header) {
  memcpy(header.magic, "ustar", sizeof "ustar");
  memcpy(header.version, "00", 2);
  // The sum has spaces for the checksum itself.
  memset(header.checksum, ' ', sizeof header.checksum);
  const u8 *bytes = (const u8 *)&header;
  u32 sum = 0;
  for (size_t i = 0; i < sizeof header; ++i)
    sum += bytes[i];
  snprintf(header.checksum, sizeof header.checksum, "%06o", sum);
  return {(const char *)&header, sizeof header};
}

// Returns "LENGTH key=value\n", where the length is that of the whole.
static string paxAttribute(const string &key, const string &value) {
  const size_t length = key.size() + value.size() + strlen(" =\n");
  size_t total = length + std::to_string(length).size();
  total = length + std::to_string(total).size();
  return std::to_string(total) + " " + key + "=" + value + "\n";
}

// Splits a path at a slash so that the parts fit the fields prefix and name. Returns false if there is no such slash.
// (LLVM: splitUstar)
static bool split(const string &path, TarHeader &header) {
  constexpr size_t maxPrefix = 137; // Old versions of tar do not expect more.
  size_t nameBegin = 0;
  if (path.size() >= sizeof header.name) {
    const size_t slash = path.rfind('/', maxPrefix);
    if (slash == string::npos || path.size() - slash - 1 >= sizeof header.name)
      return false;
    memcpy(header.prefix, path.data(), slash);
    nameBegin = slash + 1;
  }
  memcpy(header.name, path.data() + nameBegin, path.size() - nameBegin);
  return true;
}

bool TarWriter::open(const string &path) {
  const string name = path.substr(path.rfind('/') + 1);
  baseDir = name.substr(0, name.rfind('.'));
  fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
  return fd >= 0;
}

// Writes the bytes, and moves to the next block.
void TarWriter::write(string_view bytes) {
  for (u64 done = 0; done < bytes.size();) {
    const ssize_t n = pwrite(fd, bytes.data() + done, bytes.size() - done, pos + done);
    if (n <= 0)
      break;
    done += n;
  }
  pos = alignTo(pos + bytes.size(), blockSize);
}

void TarWriter::append(const string &path, string_view contents) {
  const string fullPath = baseDir + "/" + path;
  if (!paths.insert(fullPath).second)
    return;

  // What does not fit the header goes to an extended one before it.
  constexpr u64 maxSize = 077777777777;
  TarHeader header{};
  string attributes;
  if (!split(fullPath, header))
    attributes += paxAttribute("path", fullPath);
  if (contents.size() > maxSize)
    attributes += paxAttribute("size", std::to_string(contents.size()));
  if (!attributes.empty()) {
    TarHeader extended{};
    extended.type = 'x';
    setSize(extended, attributes.size());
    write(finish(extended));
    write(attributes);
  }
  memcpy(header.mode, "0000664", sizeof header.mode);
  setSize(header, contents.size() > maxSize ? 0 : contents.size());
  write(finish(header));
  write(contents);

  // Two empty blocks are the end. The next file overwrites them.
  const u64 end = pos;
  write(string(2 * blockSize, '\0'));
  pos = end;
}

string yauld::relativeToRoot(const string &path) {
  string absolute = path;
  if (!path.starts_with('/')) {
    // As in LLVM, this is $PWD if that is the directory.
    char *dir = get_current_dir_name();
    if (!dir)
      return path;
    absolute = string(dir) + "/" + path;
    free(dir);
  }

  string result;
  for (size_t begin = 0, end; begin < absolute.size(); begin = end + 1) {
    end = std::min(absolute.find('/', begin), absolute.size());
    const string part = absolute.substr(begin, end - begin);
    if (part.empty() || part == ".")
      continue;
    if (part == "..") {
      const size_t slash = result.rfind('/');
      result.resize(slash == string::npos ? 0 : slash);
      continue;
    }
    if (!result.empty())
      result += '/';
    result += part;
  }
  return result;
}
