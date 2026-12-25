//===- RISCVAttributes.cpp - Merging of .riscv.attributes -----------------===//

// The sections of type SHT_RISCV_ATTRIBUTES tell which extensions, stack alignment and atomic instructions the files
// use. The output has one section for all, in the place of the first one.
// https://github.com/riscv-non-isa/riscv-elf-psabi-doc/blob/master/riscv-elf.adoc#attributes

#include "DWARF.h"
#include "Link.h"
#include "RISCVISAInfo.h"
#include <map>
#include <unordered_set>

using namespace yauld;

namespace {
enum : u8 { FormatVersion = 'A' };
enum Scope : u8 { FileScope = 1, SectionScope = 2, SymbolScope = 3 };
enum AttributeTag : u32 {
  StackAlign = 4,
  ArchString = 5,
  UnalignedAccess = 6,
  PrivSpec = 8,
  PrivSpecMinor = 10,
  PrivSpecRevision = 12,
  AtomicAbi = 14,
};
enum AtomicAbiValue : u32 { AnyAbi, A6C, A6S, A7 };

// The attributes of a section. Of several with a tag, the first one counts.
struct Attributes {
  std::map<u32, u32> numbers;
  std::optional<string_view> arch;
};

// Reads a section. What precedes an error counts. (lld: ELFCompactAttrParser)
class AttributeReader {
public:
  explicit AttributeReader(string_view contents) : data(contents) {}
  // Returns an error message, or an empty string.
  string read();
  Attributes attributes;

private:
  string readSubsection(u32 size);
  string readAttributes(u32 size);

  dwarf::DataExtractor data;
  dwarf::DataError error;
  u64 offset = 0;
};

class AttributeMerger {
public:
  explicit AttributeMerger(Ctx &ctx) : ctx(ctx) {}
  void add(const ObjFile &file, const Sec &sec);
  string finish();

private:
  void report(const string &msg);
  void mergeArch(const string &place, string_view arch);
  void mergeAtomicAbi(const string &place, u32 value);

  Ctx &ctx;
  Attributes merged;
  RISCVISAInfo isa;
  bool hasArch = false;
  // The first section with an attribute, for messages
  string firstStackAlign;
  string firstAtomicAbi;
  // The contents of sections that were merged without a message. The same contents have no effect.
  std::unordered_set<string_view> seen;
  bool hasMessage = false;
};
} // namespace

// Reading

string AttributeReader::readAttributes(u32 size) {
  const u64 end = offset + size;
  while (offset < end) {
    const u64 tagOffset = offset;
    const u64 tag = data.getULEB128(&offset, &error);
    switch (tag) {
    case ArchString: {
      const string_view arch = data.getCStrRef(&offset, &error);
      if (!attributes.arch)
        attributes.arch = arch;
      continue;
    }
    case StackAlign:
    case UnalignedAccess:
    case PrivSpec:
    case PrivSpecMinor:
    case PrivSpecRevision:
    case AtomicAbi: {
      const u64 value = data.getULEB128(&offset, &error);
      attributes.numbers.emplace(tag, value);
      if (tag == UnalignedAccess && value > 1)
        return "unknown Unaligned_access value: " + std::to_string(value);
      continue;
    }
    }

    // From 32 on, a tag may be unknown. An odd one has a string.
    if (tag < 32)
      return "invalid tag " + hex(tag) + " at offset " + hex(tagOffset);
    if (tag % 2)
      data.getCStrRef(&offset, &error);
    else
      data.getULEB128(&offset, &error);
  }
  return "";
}

string AttributeReader::readSubsection(u32 size) {
  const u64 end = offset - sizeof(size) + size;
  const string vendor(data.getCStrRef(&offset, &error));
  if (strcasecmp(vendor.c_str(), "riscv")) {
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
  if (version != FormatVersion)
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

// Merging

void AttributeMerger::report(const string &msg) {
  errorOrWarn(ctx, msg);
  hasMessage = true;
}

// Adds extensions. Of two versions, the later one stays. (lld: mergeArch)
void AttributeMerger::mergeArch(const string &place, string_view arch) {
  hasArch = true;
  RISCVISAInfo info;
  if (const string problem = info.parse(arch); !problem.empty()) {
    report(place + ": " + str(arch) + ": " + problem);
    return;
  }
  if (isa.extensions.empty())
    isa.xlen = info.xlen;
  for (const auto &[name, version] : info.extensions) {
    ExtensionVersion &latest = isa.extensions.try_emplace(name, version).first->second;
    latest = std::max(latest, version);
  }
}

// A6S goes with A6C and with A7, which exclude each other. (lld: mergeAtomic)
void AttributeMerger::mergeAtomicAbi(const string &place, u32 value) {
  const auto [it, isFirst] = merged.numbers.emplace(AtomicAbi, value);
  u32 &old = it->second;
  if (isFirst)
    firstAtomicAbi = place;
  if (old == value || value == AnyAbi)
    return;

  if (old == AnyAbi || (old == A6S && value <= A7)) {
    old = value;
  } else if (old > A7 || value > A7) {
    auto checkValue = [&](const string &where, u32 abi) {
      if (abi > A7)
        report("unknown atomic abi for .riscv.attributes\n>>> " + where + ": atomic_abi=" + std::to_string(abi));
    };
    checkValue(firstAtomicAbi, old);
    checkValue(place, value);
  } else if (value != A6S) {
    report("atomic abi mismatch for .riscv.attributes\n>>> " + firstAtomicAbi + ": atomic_abi=" + std::to_string(old) +
           "\n>>> " + place + ": atomic_abi=" + std::to_string(value));
  }
}

void AttributeMerger::add(const ObjFile &file, const Sec &sec) {
  const string_view contents((const char *)file.data + sec.off, sec.size);
  if (seen.count(contents))
    return;
  hasMessage = false;
  const string place = file.place(&sec);
  AttributeReader reader(contents);
  if (const string problem = reader.read(); !problem.empty()) {
    warn(ctx, place + ": " + problem);
    hasMessage = true;
  }

  // In the order of the messages of lld
  auto numberOf = [&](AttributeTag tag) -> std::optional<u32> {
    const auto it = reader.attributes.numbers.find(tag);
    if (it == reader.attributes.numbers.end())
      return std::nullopt;
    return it->second;
  };
  if (const std::optional<u32> value = numberOf(StackAlign)) {
    const auto [it, isFirst] = merged.numbers.emplace(StackAlign, *value);
    if (isFirst)
      firstStackAlign = place;
    else if (it->second != *value)
      report(place + " has stack_align=" + std::to_string(*value) + " but " + firstStackAlign +
             " has stack_align=" + std::to_string(it->second));
  }
  if (reader.attributes.arch)
    mergeArch(place, *reader.attributes.arch);
  if (const std::optional<u32> value = numberOf(UnalignedAccess))
    merged.numbers[UnalignedAccess] |= *value;
  // Files that disagree leave no attribute.
  for (AttributeTag tag : {PrivSpec, PrivSpecMinor, PrivSpecRevision})
    if (const std::optional<u32> value = numberOf(tag)) {
      u32 &common = merged.numbers.emplace(tag, *value).first->second;
      if (common != *value)
        common = 0;
    }
  if (const std::optional<u32> value = numberOf(AtomicAbi))
    mergeAtomicAbi(place, *value);
  if (!hasMessage)
    seen.insert(contents);
}

// Returns the contents of the merged section. (lld: RISCVAttributesSection::writeTo)
string AttributeMerger::finish() {
  string list;
  // lld iterates over an llvm::DenseMap.
  for (AttributeTag tag : {AtomicAbi, StackAlign, UnalignedAccess, PrivSpec, PrivSpecMinor, PrivSpecRevision})
    if (const auto it = merged.numbers.find(tag); it != merged.numbers.end() && it->second) {
      dwarf::appendULEB(list, tag);
      dwarf::appendULEB(list, it->second);
    }
  if (hasArch && isa.xlen) {
    if (isa.extensions.count("y") && isa.extensions.count("e"))
      unsupported(ctx, "an architecture with the extensions y and e");
    if (const string problem = isa.complete(); !problem.empty())
      errorOrWarn(ctx, problem);
    else
      list += char(ArchString) + isa.toString() + '\0';
  }

  auto appendU32 = [](string &to, u32 value) { to.append((const char *)&value, sizeof(value)); };
  string subsection("riscv\0", 6);
  subsection += char(FileScope);
  appendU32(subsection, sizeof(u8) + sizeof(u32) + list.size());
  subsection += list;
  string contents(1, char(FormatVersion));
  appendU32(contents, sizeof(u32) + subsection.size());
  return contents + subsection;
}

// Returns the sections with attributes of a file. Symbols in them become absolute, as in lld.
static std::vector<Sec *> findSections(Ctx &ctx, ObjFile &file) {
  std::vector<Sec *> found;
  for (u32 i = firstSec; i < file.numSecs; ++i)
    if (secType(ctx, file.secs[i].type) == SHT_RISCV_ATTRIBUTES && !(file.state[i].load(relaxed) & Discarded))
      found.push_back(&file.secs[i]);
  if (found.empty())
    return found;
  for (u32 i = 1; i < file.numSyms; ++i) {
    const ElfSym &sym = file.syms[i];
    const u32 secIndex = file.secOf(sym);
    if (secIndex < firstSec || secType(ctx, file.secs[secIndex].type) != SHT_RISCV_ATTRIBUTES)
      continue;
    if (i >= file.firstGlobal)
      unsupported(ctx, file.name() + ": a global symbol in .riscv.attributes");
    overwrite<u16>(&sym.shndx, SHN_ABS);
  }
  return found;
}

// lld: mergeRISCVAttributesSections
void yauld::mergeRISCVAttributes(Ctx &ctx) {
  std::vector<std::vector<Sec *>> found(ctx.liveObjs.size);
  parallelFor(ctx, ctx.liveObjs.size, [&](size_t pos) { found[pos] = findSections(ctx, *ctx.liveObjs[pos]); });

  AttributeMerger merger(ctx);
  for (u32 pos = 0; pos < ctx.liveObjs.size; ++pos) {
    ObjFile &file = *ctx.liveObjs[pos];
    for (Sec *sec : found[pos]) {
      const Shdr &shdr = file.shdrs[file.headerOf(sec)];
      if (file.secName(sec) != ".riscv.attributes" || shdr.flags || sec->numRel)
        unsupported(ctx, file.place(sec) + ": attributes with another name, flags or relocations");
      merger.add(file, *sec);
      if (ctx.attributes)
        file.state[file.indexOf(sec)].store(Discarded, relaxed);
      else
        ctx.attributes = sec;
    }
  }
  if (!ctx.attributes)
    return;
  ctx.attributeContents = merger.finish();
  ctx.attributes->size = ctx.attributeContents.size();
  ctx.attributes->p2align = 0;
}
