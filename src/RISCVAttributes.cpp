//===- RISCVAttributes.cpp - Merging of .riscv.attributes -----------------===//

// The sections of type SHT_RISCV_ATTRIBUTES tell which extensions, stack alignment and atomic instructions the files
// use. The output has one section for all, in the place of the first one.
// https://github.com/riscv-non-isa/riscv-elf-psabi-doc/blob/master/riscv-elf.adoc#attributes

#include "RISCVAttributes.h"
#include "BuildAttributes.h"
#include "InputFiles.h"
#include "Support/RISCVISAInfo.h"

using namespace yauld;

namespace {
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
constexpr KnownAttribute knownAttributes[] = {
    {StackAlign},
    {ArchString, KnownAttribute::String},
    {UnalignedAccess, KnownAttribute::Number, 2, "Unaligned_access"},
    {PrivSpec},
    {PrivSpecMinor},
    {PrivSpecRevision},
    {AtomicAbi},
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
  DenseMap<u32, u32> numbers; // the values that are integers, by tag
  RISCVISAInfo isa;
  // The first section with an attribute, for messages
  string firstStackAlign;
  string firstAtomicAbi;
  // The contents of sections that were merged without a message. The same contents have no effect.
  DenseSet<string_view> seen;
  bool hasMessage = false;
};
} // namespace

// Merging

void AttributeMerger::report(const string &msg) {
  errorOrWarn(ctx, msg);
  hasMessage = true;
}

// Adds extensions. Of two versions, the later one stays. (lld: mergeArch)
void AttributeMerger::mergeArch(const string &place, string_view arch) {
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
  const auto [it, isFirst] = numbers.try_emplace(AtomicAbi, value);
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
  if (seen.contains(contents))
    return;
  hasMessage = false;
  const string place = file.place(&sec);
  AttributeReader reader(contents, /*isBigEndian=*/false, "riscv", knownAttributes);
  if (const string problem = reader.read(); !problem.empty()) {
    warn(ctx, place + ": " + problem);
    hasMessage = true;
  }

  // In the order of the messages of lld
  auto numberOf = [&](AttributeTag tag) -> std::optional<u32> {
    const auto it = reader.numbers.find(tag);
    if (it == reader.numbers.end())
      return std::nullopt;
    return it->second;
  };
  if (const std::optional<u32> value = numberOf(StackAlign)) {
    const auto [it, isFirst] = numbers.try_emplace(StackAlign, *value);
    if (isFirst)
      firstStackAlign = place;
    else if (it->second != *value)
      report(place + " has stack_align=" + std::to_string(*value) + " but " + firstStackAlign +
             " has stack_align=" + std::to_string(it->second));
  }
  if (const auto it = reader.strings.find(ArchString); it != reader.strings.end())
    mergeArch(place, it->second);
  if (const std::optional<u32> value = numberOf(UnalignedAccess))
    numbers[UnalignedAccess] |= *value;
  // Files that disagree leave no attribute.
  for (AttributeTag tag : {PrivSpec, PrivSpecMinor, PrivSpecRevision})
    if (const std::optional<u32> value = numberOf(tag)) {
      u32 &common = numbers.try_emplace(tag, *value).first->second;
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
  // In lld's order, which is that of a DenseMap
  for (auto [tag, value] : numbers)
    if (value) {
      dwarf::appendULEB(list, tag);
      dwarf::appendULEB(list, value);
    }
  if (isa.xlen) {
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
  string contents(1, char(attributesVersion));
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
