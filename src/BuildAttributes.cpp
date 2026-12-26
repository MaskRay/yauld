//===- BuildAttributes.cpp - Sections with build attributes ---------------===//

#include "BuildAttributes.h"
#include <algorithm>

using namespace yauld;

string AttributeReader::readAttributes(u32 size) {
  const u64 end = offset + size;
  while (offset < end) {
    const u64 tagOffset = offset;
    const u64 tag = data.getULEB128(&offset, &error);
    const auto it = std::find_if(known.begin(), known.end(), [&](const KnownAttribute &k) { return k.tag == tag; });
    // From 32 on, a tag may be unknown. An odd one has a string.
    KnownAttribute attribute{u32(tag), tag % 2 ? KnownAttribute::String : KnownAttribute::Number};
    if (it != known.end())
      attribute = *it;
    else if (tag < 32)
      return "invalid tag " + hex(tag) + " at offset " + hex(tagOffset);

    if (attribute.kind != KnownAttribute::String) {
      const u64 value = data.getULEB128(&offset, &error);
      numbers.try_emplace(attribute.tag, value);
      if (attribute.limit && value >= attribute.limit)
        return string("unknown ") + attribute.name + " value: " + std::to_string(value);
    }
    if (attribute.kind != KnownAttribute::Number)
      strings.try_emplace(attribute.tag, data.getCStrRef(&offset, &error));
  }
  return "";
}

string AttributeReader::readSubsection(u32 size) {
  const u64 end = offset - sizeof(size) + size;
  const string name(data.getCStrRef(&offset, &error));
  if (strcasecmp(name.c_str(), vendor)) {
    offset = end;
    return "";
  }
  while (offset < end) {
    const u8 scope = data.getU8(&offset, &error);
    const u32 scopeSize = data.getU32(&offset, &error);
    if (error)
      return error.message();
    constexpr u32 headerSize = sizeof(scope) + sizeof(scopeSize);
    const string place = " at offset " + hex(offset - headerSize);
    if (scopeSize < headerSize)
      return "invalid attribute size " + std::to_string(scopeSize) + place;
    if (scope < FileScope || scope > SymbolScope)
      return "unrecognized tag " + hex(scope) + place;
    // Skip the indices of the sections or symbols.
    if (scope != FileScope)
      while (data.getULEB128(&offset, &error)) {
      }
    if (const string problem = readAttributes(scopeSize - headerSize); !problem.empty())
      return problem;
  }
  return "";
}

string AttributeReader::read() {
  const u8 version = data.getU8(&offset, &error);
  if (version != attributesVersion)
    return dwarf::format("unrecognized format-version: 0x%X", version);
  while (offset != data.size()) {
    const u64 start = offset;
    const u32 size = data.getU32(&offset, &error);
    if (error)
      return error.message();
    if (size < sizeof(size) || start + size > data.size())
      return dwarf::format("invalid section length %u at offset 0x%lX", size, start);
    if (const string problem = readSubsection(size); !problem.empty())
      return problem;
  }
  return error.message();
}
