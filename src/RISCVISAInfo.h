//===- RISCVISAInfo.h - RISC-V architecture strings -------------*- C++ -*-===//

#pragma once
#include "Base.h"
#include <map>

namespace yauld {
struct ExtensionVersion {
  u32 major;
  u32 minor;
  auto operator<=>(const ExtensionVersion &) const = default;
};

// The order of extensions in an architecture string
struct ExtensionOrder {
  bool operator()(string_view a, string_view b) const;
};

// A set of extensions, as in rv64i2p1_m2p0. The functions return an error message, or an empty string.
// (a port of parts of llvm/lib/TargetParser/RISCVISAInfo.cpp)
class RISCVISAInfo {
public:
  u32 xlen = 0;
  std::map<string, ExtensionVersion, ExtensionOrder> extensions;

  // Parses a string that has the version of each extension. Extensions may be unknown.
  string parse(string_view arch);
  // Adds the extensions that others imply, and checks that all go together.
  string complete();
  string toString() const;

private:
  bool has(string_view name) const { return extensions.count(string(name)); }
  bool add(string_view name);
  string parseExtension(string_view text, char base);
  void addImplied();
  void addCombined();
  string check() const;
};
} // namespace yauld
