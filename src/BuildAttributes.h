//===- BuildAttributes.h - Sections with build attributes -------*- C++ -*-===//

#pragma once
#include "DWARF.h"
#include <span>

namespace yauld {
constexpr u8 attributesVersion = 'A'; // of the format of the section
enum AttributeScope : u8 { FileScope = 1, SectionScope = 2, SymbolScope = 3 };

// An attribute that a target defines
struct KnownAttribute {
  enum Kind : u8 { Number, String, NumberAndString };
  u32 tag;
  Kind kind = Number;
  // If the value has to be less than a limit: the limit, and the name for an error message
  u32 limit = 0;
  const char *name = nullptr;
};

// Reads the attributes of a section, regardless of whether they are for the file or a part of it. Of several with a
// tag, the first one counts, as does what precedes an error. (lld: ELFCompactAttrParser)
// https://github.com/ARM-software/abi-aa/blob/main/addenda32/addenda32.rst
class AttributeReader {
public:
  // vendor: the only one whose attributes count
  AttributeReader(string_view contents, bool isBigEndian, const char *vendor, std::span<const KnownAttribute> known)
      : vendor(vendor), known(known), data(contents, isBigEndian) {}
  // Returns an error message, or an empty string.
  string read();

  DenseMap<u32, u32> numbers;
  DenseMap<u32, string_view> strings;

private:
  string readSubsection(u32 size);
  string readAttributes(u32 size);

  const char *vendor;
  std::span<const KnownAttribute> known;
  dwarf::DataExtractor data;
  dwarf::DataError error;
  u64 offset = 0;
};
} // namespace yauld
