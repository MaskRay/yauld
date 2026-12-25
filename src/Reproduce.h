//===- Reproduce.h - The archive of --reproduce -----------------*- C++ -*-===//

#pragma once
#include "Support/Base.h"
#include <unordered_set>

namespace yauld {
// A tar file. It is complete after each append(), so that it is of use if the link crashes.
class TarWriter {
public:
  // Creates the file. Returns false if that fails.
  bool open(const string &path);
  // Adds a file to the directory that has the name of the archive, unless there is one with that path.
  void append(const string &path, string_view contents);

private:
  void write(string_view bytes);

  int fd = -1;
  u64 pos = 0;
  string baseDir;
  std::unordered_set<string> paths;
};

// Returns the absolute path without the / at the start and without components that are . or .. .
string relativeToRoot(const string &path);
} // namespace yauld
