//===- Digest.cpp - One pass over the metadata of each input file ---------===//

// Any thread digests a file: it creates the sections, checks and links them, and interns the names of global symbols.
// The main thread resolves the symbols at the same time. A problem of an object matters only if it becomes part of the
// link, so that what is not supported is recorded in ObjFile::problem. Functions return what is invalid, or null.

#include "Digest.h"
#include "Arch.h"
#include "Compress.h"
#include "Crel.h"
#include "InputFiles.h"
#include "LinkerScript.h"
#include "Names.h"
#include "ScriptSections.h"
#include <algorithm>
#include <span>

using namespace yauld;

static bool isInFile(u64 off, u64 size, u64 fileSize) { return off <= fileSize && size <= fileSize - off; }

// Returns the entries of a table in a file or, if the linker cannot use them in place, copies that it can. Entry32: the
// type in 32-bit files
template <class Entry, class Entry32 = Entry>
static const Entry *readTable(const u8 *data, u64 off, u64 numEntries) {
  if (likely(isNative(data)) || (!copiesTables && std::is_same_v<Entry, Entry32> && !isBigEndian(data)))
    return (const Entry *)(data + off);
  Entry *entries = alloc<Entry>(numEntries);
  const bool is32 = data[EI_CLASS] == ELFCLASS32;
  for (u64 i = 0; i < numEntries; ++i)
    entries[i] = is32 ? Entry(read<Entry32>(data + off + i * sizeof(Entry32), isBigEndian(data)))
                      : read<Entry>(data + off + i * sizeof(Entry), isBigEndian(data));
  return entries;
}

static const char *problem(const string &what) { return save(what).data(); }
static const char *sectionProblem(const char *name, const string &what) {
  return problem(string(":(") + name + "): " + what);
}

// The message of arrayProblem()
[[gnu::cold, gnu::noinline]] static const char *describeArrayProblem(const Shdr &shdr, u32 index, u32 entrySize,
                                                                     u64 fileSize) {
  auto section = [&] { return "section [index " + std::to_string(index) + "] has "; };
  if (shdr.entsize != entrySize && entrySize != 1)
    return problem(section() + "invalid sh_entsize: expected " + std::to_string(entrySize) + ", but got " +
                   std::to_string(shdr.entsize));
  if (shdr.size % entrySize)
    return problem(section() + "an invalid sh_size (" + std::to_string(shdr.size) +
                   ") which is not a multiple of its sh_entsize (" + std::to_string(shdr.entsize) + ")");
  const bool isOverflow = shdr.offset + shdr.size < shdr.offset;
  return problem(section() + "a sh_offset (" + hex(shdr.offset) + ") + sh_size (" + hex(shdr.size) + ") that " +
                 (isOverflow ? "cannot be represented" : "is greater than the file size (" + hex(fileSize) + ")"));
}

// Returns what is wrong with a section that has entries of that size, or null. entrySize 1: of any size (LLVM:
// ELFFile::getSectionContentsAsArray)
static inline const char *arrayProblem(const Shdr &shdr, u32 index, u32 entrySize, u64 fileSize) {
  const bool isSizeValid = (shdr.entsize == entrySize || entrySize == 1) && shdr.size % entrySize == 0;
  if (likely(isSizeValid && isInFile(shdr.offset, shdr.size, fileSize)))
    return nullptr;
  return describeArrayProblem(shdr, index, entrySize, fileSize);
}

void yauld::setUnsupported(ObjFile &file, const string &what) {
  if (!file.problem)
    file.problem = problem(what + " is not supported yet");
}

// Returns a string table that ends with a null and has 16 readable bytes after it, or null if it is invalid.
static const char *stringTable(const u8 *data, u64 size, const Shdr &shdr) {
  constexpr u32 padding = 16;
  if (!isInFile(shdr.offset, shdr.size, size) || !shdr.size || data[shdr.offset + shdr.size - 1])
    return nullptr;
  if (shdr.offset + shdr.size + padding <= size)
    return (const char *)data + shdr.offset;
  char *copy = alloc<char>(shdr.size + padding);
  memcpy(copy, data + shdr.offset, shdr.size);
  return copy;
}

// Names of input sections. Those from stringTable() can be compared without regard to their length.

template <size_t N> static bool startsWith(const char *name, const char (&prefix)[N]) {
  return !memcmp(name, prefix, N - 1);
}
// Whether the name is the prefix, or continues with '.'
template <size_t N> static bool hasPrefix(const char *name, const char (&prefix)[N]) {
  return startsWith(name, prefix) && (!name[N - 1] || name[N - 1] == '.');
}
static bool hasPrefix(string_view name, string_view prefix) {
  return name.starts_with(prefix) && (name.size() == prefix.size() || name[prefix.size()] == '.');
}
template <size_t N> static bool isName(const char *name, const char (&other)[N]) { return !memcmp(name, other, N); }

// The output section due to the target, -z keep-text-section-prefix or -z keep-data-section-prefix, or an empty string
// if they do not affect the section. See Ctx::hasRarePrefixes. (lld: LinkerScript::getOutputSectionName)
static string_view rarePrefix(Ctx &ctx, string_view name) {
  if (ctx.arch->machine == EM_ARM)
    for (string_view prefix : {".ARM.exidx", ".ARM.extab"})
      if (hasPrefix(name, prefix))
        return prefix;
  if (ctx.arg.zKeepTextPrefix)
    for (string_view prefix : {".text", ".ltext"}) {
      if (!hasPrefix(name, prefix))
        continue;
      for (string_view kind : {".hot", ".unknown", ".unlikely", ".startup", ".exit", ".split"})
        if (hasPrefix(name.substr(prefix.size()), kind))
          return name.substr(0, prefix.size() + kind.size());
    }
  if (ctx.arg.zKeepDataPrefix)
    for (string_view prefix : {".data.rel.ro", ".data", ".rodata", ".bss.rel.ro", ".bss"}) {
      if (!name.starts_with(prefix))
        continue;
      for (string_view kind : {".hot.", ".unlikely."}) {
        if (name.substr(prefix.size()).starts_with(kind))
          return name.substr(0, prefix.size() + kind.size() - 1);
        // .rodata.<string size>.<alignment>.hot.
        if (prefix == ".rodata" && name.ends_with(kind))
          return kind == ".hot." ? ".rodata.hot" : ".rodata.unlikely";
      }
    }
  return {};
}

// Returns the class of the output section for a section name. (lld: LinkerScript::getOutputSectionName)
[[gnu::always_inline]] static inline u32 classify(Ctx &ctx, const char *name) {
  if (unlikely(ctx.hasRarePrefixes)) {
    const string_view prefix = rarePrefix(ctx, name);
    if (!prefix.empty())
      return internClass(ctx, prefix);
  }
  if (name[0] == '.')
    switch (name[1]) {
    case 't':
      if (hasPrefix(name, ".text"))
        return OText;
      if (hasPrefix(name, ".tbss"))
        return OTbss;
      if (hasPrefix(name, ".tdata"))
        return OTdata;
      break;
    case 'r':
      if (hasPrefix(name, ".rodata"))
        return ORodata;
      break;
    case 'd':
      if (hasPrefix(name, ".data"))
        return hasPrefix(name, ".data.rel.ro") ? ODataRelRo : OData;
      break;
    case 'b':
      if (hasPrefix(name, ".bss"))
        return hasPrefix(name, ".bss.rel.ro") ? OBssRelRo : OBss;
      break;
    case 'g':
      if (startsWith(name, ".gcc_except_tab") && hasPrefix(name + strlen(".gcc_except_tab"), "le"))
        return OGccExceptTable;
      break;
    case 'e':
      if (isName(name, ".eh_frame"))
        return OEhFrame;
      break;
    case 'i':
      if (hasPrefix(name, ".init_array"))
        return OInitArray;
      break;
    case 'f':
      if (hasPrefix(name, ".fini_array"))
        return OFiniArray;
      break;
    case 'c':
      if (isName(name, ".comment"))
        return OComment;
      break;
    }
  for (string_view prefix : {".ltext", ".ldata", ".lrodata", ".lbss", ".sbss", ".sdata", ".srodata",
                             ".gnu.build.attributes", ".ctors", ".dtors"})
    if (hasPrefix(string_view(name), prefix))
      return internClass(ctx, prefix);
  return internClass(ctx, name);
}

// What is wrong at an address of .note.gnu.property. base: what the message counts from
static const char *propertyProblem(const u8 *base, const u8 *at, const char *what) {
  char place[60];
  snprintf(place, sizeof place, ".note.gnu.property+0x%lX", at - base);
  return sectionProblem(place, what);
}

// Reads the properties of a note: the bits of the one of type Arch::featureAnd. Returns what is wrong with them, or
// null. (lld: parseGnuPropertyNote)
template <class T>
static const char *readProperties(Ctx &ctx, T &file, std::span<const u8> properties, const u8 *base) {
  constexpr u32 headerSize = 8;
  while (!properties.empty()) {
    const u8 *property = properties.data();
    if (properties.size() < headerSize)
      return propertyProblem(base, property, "program property is too short");
    const u32 type = read<u32>(ctx, property);
    const u32 dataSize = read<u32>(ctx, property + 4);
    const u64 size = headerSize + alignTo(u64(dataSize), 8);
    if (size > properties.size())
      return propertyProblem(base, property, "program property is too short");
    if (type == ctx.arch->featureAnd) {
      if (dataSize < 4)
        return propertyProblem(base, property, "FEATURE_1_AND entry is too short");
      file.features |= read<u32>(ctx, property + headerSize);
    }
    if constexpr (std::is_same_v<T, ObjFile>) {
      if (type == GNU_PROPERTY_AARCH64_FEATURE_PAUTH && ctx.arch->machine == EM_AARCH64)
        setUnsupported(file, "the PAuth ABI");
      if (file.features && ctx.arch->machine == EM_RISCV)
        setUnsupported(file, "GNU_PROPERTY_RISCV_FEATURE_1_AND");
    }
    properties = properties.subspan(size);
  }
  return nullptr;
}

constexpr u32 noteHeaderSize = 12;

static bool isPropertyNote(Ctx &ctx, const u8 *note) {
  return read<u32>(ctx, note) == 4 && read<u32>(ctx, note + 8) == NT_GNU_PROPERTY_TYPE_0 &&
         !memcmp(note + noteHeaderSize, "GNU", 4);
}

// Reads .note.gnu.property. Returns what is wrong with it, or null. (lld: readGnuProperty)
static const char *readGnuProperty(Ctx &ctx, ObjFile &file, std::span<const u8> contents, u64 align) {
  const u8 *begin = contents.data();
  const u8 *end = begin + contents.size();
  align = std::max<u64>(align, 1);
  for (const u8 *note = begin; note != end;) {
    if (end - note < noteHeaderSize)
      return propertyProblem(begin, note, "data is too short");
    const u32 nameSize = read<u32>(ctx, note);
    const u32 descSize = read<u32>(ctx, note + 4);
    const u64 descOff = alignTo(u64(noteHeaderSize) + nameSize, align);
    const u64 size = alignTo(descOff + descSize, align);
    if (size > u64(end - note))
      return propertyProblem(begin, note, "data is too short");
    if (isPropertyNote(ctx, note))
      if (const char *problem = readProperties(ctx, file, {note + descOff, descSize}, begin))
        return problem;
    note += size;
  }
  return nullptr;
}

// Sections of objects

namespace {
// Fills in ObjFile::secs and what belongs to them. CopyRelocs is Config::copyRelocs, so that ordinary links do nothing
// for it.
template <bool CopyRelocs> class SectionDigester {
public:
  SectionDigester(Ctx &ctx, ObjFile &file)
      : ctx(ctx), file(file), relocatable(CopyRelocs && ctx.arg.relocatable), scriptKeeps(ctx.script->keeps) {}
  const char *run();

private:
  const char *readHeader(u32 header);
  const char *readSymtab(const Shdr &shdr);
  const char *readSymtabShndx(const Shdr &shdr);
  bool readNote(const Shdr &shdr, const char *name);
  const char *addSection(u32 header, u32 type, u64 shFlags, const char *name);
  void checkSection(const Shdr &shdr, Sec &sec, u32 type, const char *name);
  const char *addUnusualFlags(Sec &sec, u16 &flags, u64 shFlags, const char *name);
  bool isRoot(const Sec &sec, u32 type, const char *name);
  const char *decompressSections();
  const char *readLinks();
  const char *linkRelocs(u32 header);
  const char *readGroup(u32 header);
  const char *readLinkOrder();
  void createPieces();

  const char *nameOf(const Shdr &shdr) const { return file.shstrtab + shdr.name; }
  bool isInFile(const Shdr &shdr) const { return ::isInFile(shdr.offset, shdr.size, file.size); }
  void discard(u32 header) { file.secIdx[header] = discardedSec; }

  Ctx &ctx;
  ObjFile &file;
  const bool relocatable;
  const bool scriptKeeps; // KEEP may match
  u32 numSecs = firstSec;
  u32 numGroups = 0;
  u32 numMerges = 0;
  u64 decompressedSize = 0; // of the sections for decompressSections()
  bool hasLinkOrder = false;
};
} // namespace

template <bool CopyRelocs> const char *SectionDigester<CopyRelocs>::readSymtab(const Shdr &shdr) {
  if (file.syms)
    return "more than one symbol table";
  if (!isInFile(shdr) || shdr.link >= file.numShdrs)
    return "invalid symbol table";
  const u64 numSyms = shdr.size / formatOf(file.data).sym;
  if (!shdr.info || shdr.info > numSyms)
    return "invalid sh_info in symbol table";
  file.syms = readTable<ElfSym, ElfSym32>(file.data, shdr.offset, numSyms);
  file.numSyms = numSyms;
  file.firstGlobal = shdr.info;
  const Shdr &strtab = file.shdrs[shdr.link];
  file.strtab = stringTable(file.data, file.size, strtab);
  file.strtabSize = strtab.size;
  return file.strtab ? nullptr : "invalid string table";
}

// Reads the section header indices of symbols with SHN_XINDEX. (lld: ObjFile::parse)
template <bool CopyRelocs> const char *SectionDigester<CopyRelocs>::readSymtabShndx(const Shdr &shdr) {
  if (!isInFile(shdr))
    return "a section extends past the end of the file";
  if (shdr.link >= file.numShdrs || file.shdrs[shdr.link].type != SHT_SYMTAB) {
    setUnsupported(file, "a SHT_SYMTAB_SHNDX section that is not linked with SHT_SYMTAB");
    return nullptr;
  }
  const u64 numEntries = shdr.size / sizeof(u32);
  const u64 numSyms = file.shdrs[shdr.link].size / formatOf(file.data).sym;
  if (numEntries != numSyms)
    error(ctx, file.name() + ": SHT_SYMTAB_SHNDX has " + std::to_string(numEntries) +
                   " entries, but the symbol table associated has " + std::to_string(numSyms));
  else
    file.shndxTable = readTable<u32>(file.data, shdr.offset, numEntries);
  return nullptr;
}

// Reads a section whose name starts with ".n". Returns whether it is a note for the linker, which is dropped.
template <bool CopyRelocs> bool SectionDigester<CopyRelocs>::readNote(const Shdr &shdr, const char *name) {
  if (isName(name, ".note.GNU-stack")) {
    if (shdr.flags & SHF_EXECINSTR && ctx.arg.gnuStack != Config::ExecStack && !relocatable)
      file.needsExecStack = true;
    return true;
  }
  if (!strcmp(name, ".note.gnu.property")) {
    if (const char *problem = readGnuProperty(ctx, file, {file.data + shdr.offset, shdr.size}, shdr.addralign))
      file.problem = problem;
    return true;
  }
  if (!strcmp(name, ".note.GNU-split-stack")) {
    if (relocatable)
      error(ctx, "cannot mix split-stack and non-split-stack in a relocatable link");
    else
      setUnsupported(file, "-fsplit-stack");
    return true;
  }
  return !strcmp(name, ".note.GNU-no-split-stack") || !strcmp(name, ".note.gnu.build-id");
}

// Creates the section for a section header, or decides that there is none.
template <bool CopyRelocs> const char *SectionDigester<CopyRelocs>::readHeader(u32 header) {
  const Shdr &shdr = file.shdrs[header];
  u32 type = shdr.type;
  if (file.justSymbols && type != SHT_SYMTAB && type != SHT_SYMTAB_SHNDX)
    return nullptr;
  switch (type) {
  case SHT_NULL:
  case SHT_STRTAB:
    return nullptr;
  case SHT_SYMTAB:
    return readSymtab(shdr);
  case SHT_SYMTAB_SHNDX:
    return readSymtabShndx(shdr);
  case SHT_RELA:
  case SHT_CREL:
    if (!CopyRelocs)
      return nullptr;
    break;
  case SHT_GROUP:
    ++numGroups;
    if (!CopyRelocs || ctx.arg.resolveGroups) {
      // A local signature is relative to this section.
      file.secIdx[header] = relocatable ? noSec : discardedSec;
      return nullptr;
    }
    break;
  case SHT_REL:
    if (ctx.arch->usesRel) {
      if (CopyRelocs)
        setUnsupported(file, "-r or --emit-relocs with SHT_REL");
      return nullptr;
    }
    // readCallGraphSections() and findTaggedSymbols() read these.
    if (!relocatable && shdr.info < file.numShdrs && isInFile(shdr) &&
        (file.shdrs[shdr.info].type == SHT_LLVM_CALL_GRAPH_PROFILE ||
         file.shdrs[shdr.info].type == SHT_AARCH64_MEMTAG_GLOBALS_STATIC))
      discard(header);
    else
      setUnsupported(file, "SHT_REL");
    return nullptr;
  case SHT_LLVM_DEPENDENT_LIBRARIES:
    if (relocatable)
      break;
    file.hasDependentLibraries = true;
    discard(header);
    return nullptr;
  }

  const char *name = nameOf(shdr);
  if (type == ctx.arch->unwindType && !relocatable && !strcmp(name, ".eh_frame"))
    type = SHT_PROGBITS;
  const bool isGroup = CopyRelocs && type == SHT_GROUP;
  const u64 shFlags = isGroup ? 0 : shdr.flags;
  if (unlikely(ctx.arg.fatLtoObjects) && !strcmp(name, ".llvm.lto") && shdr.size > 1)
    setUnsupported(file, "LLVM bitcode in .llvm.lto");
  if ((shFlags & SHF_EXCLUDE && !relocatable) || (type == SHT_LLVM_LTO && relocatable)) {
    if (type == SHT_LLVM_CALL_GRAPH_PROFILE && isInFile(shdr))
      file.callGraph = header;
    if (type == SHT_LLVM_ADDRSIG && isInFile(shdr))
      file.addrsig = header;
    discard(header);
    return nullptr;
  }
  if (!::isInFile(shdr.offset, type == SHT_NOBITS ? 0 : shdr.size, file.size))
    return "a section extends past the end of the file";
  if (name[0] == '.' && name[1] == 'n' && !isGroup && readNote(shdr, name)) {
    discard(header);
    return nullptr;
  }
  if (type >= SHT_LOPROC && type <= SHT_HIPROC &&
      ctx.arch->readSection(file, type, {file.data + shdr.offset, shdr.size})) {
    discard(header);
    return nullptr;
  }
  return addSection(header, type, shFlags, name);
}

bool yauld::isKnownType(u32 type, u64 flags) {
  switch (type) {
  case SHT_PROGBITS:
  case SHT_NOBITS:
  case SHT_NOTE:
  case SHT_INIT_ARRAY:
  case SHT_FINI_ARRAY:
  case SHT_PREINIT_ARRAY:
  case SHT_RELA:
  case SHT_GROUP:
    return true;
  }
  if (type >= SHT_LOUSER)
    return !(flags & SHF_ALLOC);
  if (type >= SHT_LOPROC)
    return true;
  return type >= SHT_LOOS && !(flags & SHF_OS_NONCONFORMING);
}

// Returns Sec::type for a type of which there are few sections.
static u8 encodeRareType(Ctx &ctx, ObjFile &file, u32 type) {
  if (type < firstOtherType)
    return type;
  if (type >= SHT_LOOS && secTypeOfCode(secTypeCode(type)) == type)
    return secTypeCode(type);
  for (u32 i = 0; i < maxOtherTypes; ++i) {
    u32 other = 0;
    if (ctx.otherTypes[i].compare_exchange_strong(other, type, relaxed) || other == type)
      return firstOtherType + i;
  }
  setUnsupported(file, "more than " + std::to_string(maxOtherTypes) + " different unknown section types");
  return 0;
}

// Checks the type, the size and the alignment of a section.
template <bool CopyRelocs>
void SectionDigester<CopyRelocs>::checkSection(const Shdr &shdr, Sec &sec, u32 type, const char *name) {
  const bool isOrdinary = type == SHT_PROGBITS || mergesToProgbits(ctx, type) || isRelocType(type) || type == SHT_GROUP;
  if (!isOrdinary) {
    sec.type = encodeRareType(ctx, file, type);
    if (type == SHT_LLVM_DYNDBG_ELF && !strcmp(name, ".debug_llvm_dyndbg"))
      setUnsupported(file, "section type " + hex(type) + " of " + name);
    file.hasBadHeader |= ctx.arg.rejectMismatch && !isKnownType(type, shdr.flags);
  }
  if (type == SHT_LLVM_CFI_JUMP_TABLE && ctx.arg.branchToBranch)
    setUnsupported(file, "--branch-to-branch with a CFI jump table");
  if (unlikely(shdr.addralign > UINT32_MAX || shdr.addralign & (shdr.addralign - 1))) {
    file.hasBadHeader = true;
    sec.p2align = 0;
  }
  if (unlikely(shdr.size >= UINT32_MAX)) {
    if (type != SHT_NOBITS)
      setUnsupported(file, "a section of 4 GiB or more with contents");
    ctx.e.mutex.lock();
    setSize(ctx, sec, shdr.size);
    ctx.e.mutex.unlock();
  }
  if (shdr.entsize > UINT16_MAX)
    setUnsupported(file, "sh_entsize of 65536 or more");
}

// Returns Sec::entsizeCode for an entry size from firstLargeEntsize on.
[[gnu::noinline]] static u32 encodeLargeEntsize(Ctx &ctx, ObjFile &file, u32 entsize) {
  for (u32 i = 0; i < maxLargeEntsizes; ++i) {
    u32 other = 0;
    if (ctx.largeEntsizes[i].compare_exchange_strong(other, entsize, relaxed) || other == entsize)
      return firstLargeEntsize + i;
  }
  setUnsupported(file, "more than " + std::to_string(maxLargeEntsizes) + " different large values of sh_entsize");
  return 0;
}

// Gives a section with SHF_COMPRESSED its size and alignment without compression.
static const char *readCompressionHeader(ObjFile &file, Sec &sec, const char *name) {
  if (sec.size < formatOf(file.data).chdr)
    return sectionProblem(name, "corrupted compressed section");
  const Elf64_Chdr header = readChdr(file, sec.off);
  if (header.ch_type != ELFCOMPRESS_ZLIB && header.ch_type != ELFCOMPRESS_ZSTD)
    return sectionProblem(name, "unsupported compression type (" + std::to_string(header.ch_type) + ")");
  const u32 align = header.ch_addralign;
  if (header.ch_size >= UINT32_MAX || (align & (align - 1)))
    setUnsupported(file, "the size or alignment of a compressed section");
  sec.size = header.ch_size;
  sec.p2align = align ? __builtin_ctz(align) : 0;
  return nullptr;
}

// Adds the flags that few sections have.
template <bool CopyRelocs>
const char *SectionDigester<CopyRelocs>::addUnusualFlags(Sec &sec, u16 &flags, u64 shFlags, const char *name) {
  constexpr u64 commonFlags = SHF_GNU_RETAIN | SHF_LINK_ORDER | SHF_COMPRESSED | SHF_EXCLUDE;
  if (shFlags & ~(usualFlags | ctx.arch->machineFlag | commonFlags) && !(file.hasBadHeader && !ctx.e.noinhibitExec))
    setUnsupported(file, "a section flag");
  if (shFlags & SHF_GNU_RETAIN)
    flags |= SRetain | SRoot;
  if (shFlags & ctx.arch->machineFlag)
    flags |= SMachine;
  if (shFlags & SHF_LINK_ORDER) {
    flags |= SLinkOrder;
    hasLinkOrder = true;
  }
  if (!(shFlags & SHF_COMPRESSED))
    return nullptr;

  if (const char *invalid = readCompressionHeader(file, sec, name))
    return invalid;
  flags |= SCompressed;
  if (shFlags & SHF_ALLOC || ctx.arch->usesRel)
    decompressedSize += alignTo(sec.size, 16);
  else if (sec.osec == OEhFrame && !relocatable)
    setUnsupported(file, "SHF_COMPRESSED without SHF_ALLOC in .eh_frame");
  return nullptr;
}

static inline bool isReservedName(const char *name) {
  return isName(name, ".init") || isName(name, ".fini") || startsWith(name, ".init_array") || isName(name, ".jcr") ||
         startsWith(name, ".ctors") || startsWith(name, ".dtors");
}
bool yauld::hasReservedName(const char *name) { return isReservedName(name); }

// Whether --gc-sections keeps the section because of its name or type. (lld: isReserved)
template <bool CopyRelocs> bool SectionDigester<CopyRelocs>::isRoot(const Sec &sec, u32 type, const char *name) {
  const bool hasReservedType = type >= SHT_INIT_ARRAY && type <= SHT_PREINIT_ARRAY;
  // The names below have one of these classes.
  if (sec.osec < OInit && sec.osec != OInitArray)
    return hasReservedType;
  // glibc before 2.34 needs __libc_atexit and others.
  if (ctx.arg.gcSections && (!ctx.arg.zStartStopGC || startsWith(name, "__libc_")) && isCIdentifier(name)) {
    file.startStop.push(numSecs);
    setFlag(ctx.hasStartStop);
  }
  return hasReservedType || isReservedName(name);
}

template <bool CopyRelocs>
const char *SectionDigester<CopyRelocs>::addSection(u32 header, u32 type, u64 shFlags, const char *name) {
  const Shdr &shdr = file.shdrs[header];
  Sec &sec = file.secs[numSecs];
  sec.off = shdr.offset;
  sec.size = shdr.size;
  sec.file = file.id;
  // matchSections() replaces the class of relocation sections.
  const u32 cls = CopyRelocs && isRelocType(type) ? OText : classify(ctx, name);
  const bool hasLargeEntsize = shdr.entsize >= firstLargeEntsize;
  const u32 entsizeCode = unlikely(hasLargeEntsize) ? encodeLargeEntsize(ctx, file, shdr.entsize) : shdr.entsize;
  sec.osec = cls;
  sec.entsizeCode = entsizeCode;
  sec.p2align = shdr.addralign ? __builtin_ctzll(shdr.addralign) : 0;
  sec.type = secTypeCode(type);
  checkSection(shdr, sec, type, name);

  u16 flags = 0;
  flags |= shFlags & SHF_ALLOC ? SAlloc : 0;
  flags |= shFlags & SHF_WRITE ? SWrite : 0;
  flags |= shFlags & SHF_EXECINSTR ? SExec : 0;
  flags |= shFlags & SHF_TLS ? STls : 0;
  flags |= shFlags & SHF_MERGE ? SMerge : 0;
  flags |= shFlags & SHF_STRINGS ? SStrings : 0;
  flags |= type == SHT_NOBITS ? SNobits : 0;
  if (unlikely(shFlags & ~usualFlags))
    if (const char *invalid = addUnusualFlags(sec, flags, shFlags, name))
      return invalid;

  if (ctx.arg.stripDebug && !(shFlags & SHF_ALLOC) && startsWith(name, ".debug")) {
    flags = 0;
    sec.size = 0;
    sec.entsizeCode = 0;
    sec.p2align = 0;
    sec.type = SHT_PROGBITS;
    sec.osec = OStripped;
  }
  if (sec.osec == OEhFrame && !relocatable) {
    flags |= SEh;
  } else if (flags & SMerge && sec.size && shdr.entsize && !(flags & SLinkOrder) && ctx.arg.optimize) {
    flags |= SPieces;
    ++numMerges;
    if (flags & SNobits)
      setUnsupported(file, "a SHF_MERGE section without contents");
  }
  if (isRoot(sec, type, name))
    flags |= SRoot;
  if (unlikely(scriptKeeps) && isKept(ctx, file, name, outFlags(ctx, flags)))
    flags |= SRoot;
  sec.flags = flags;
  if (CopyRelocs)
    file.headers[numSecs] = header;
  file.secIdx[header] = numSecs++;
  return nullptr;
}

// What reads sections with SHF_ALLOC, or addends in the contents, expects them in the file, so this appends them to a
// copy of it.
template <bool CopyRelocs> const char *SectionDigester<CopyRelocs>::decompressSections() {
  u64 off = alignTo(file.size, 16);
  if (off + decompressedSize > UINT32_MAX) {
    setUnsupported(file, "a file of 4 GiB or more with compressed sections that have SHF_ALLOC");
    return nullptr;
  }
  u8 *copy = alloc<u8>(off + decompressedSize);
  memcpy(copy, file.data, file.size);
  for (u32 header = 1; header < file.numShdrs; ++header) {
    const u32 secIndex = file.secIdx[header];
    Sec &sec = file.secs[secIndex];
    if (secIndex < firstSec || !(sec.flags & SAlloc || ctx.arch->usesRel) || !(sec.flags & SCompressed))
      continue;
    if (const char *reason = decompress(file, header, copy + off))
      return sectionProblem(nameOf(file.shdrs[header]), string("decompress failed: ") + reason);
    sec.flags &= ~SCompressed;
    sec.off = off;
    off += alignTo(sec.size, 16);
  }
  file.data = copy;
  file.size = off;
  return nullptr;
}

// Links a relocation section with the section that it applies to.
template <bool CopyRelocs> const char *SectionDigester<CopyRelocs>::linkRelocs(u32 header) {
  const Shdr &shdr = file.shdrs[header];
  if (shdr.flags & SHF_EXCLUDE && !relocatable)
    return nullptr;
  const u32 relaIndex = CopyRelocs ? file.secIdx[header] : noSec;
  if (shdr.info >= file.numShdrs || !file.secIdx[shdr.info])
    return problem("relocation section (index " + std::to_string(header) + ") has invalid sh_info (" +
                   std::to_string(shdr.info) + ")");
  const u32 targetIndex = file.secIdx[shdr.info];
  if (targetIndex == discardedSec) {
    if (relaIndex)
      file.state[relaIndex].store(Discarded, relaxed);
    return nullptr;
  }
  if (!isInFile(shdr))
    return "a section extends past the end of the file";
  Sec &target = file.secs[targetIndex];
  if (target.relOff)
    return sectionProblem(nameOf(file.shdrs[shdr.info]),
                          "multiple relocation sections to one section are not supported");
  // Pieces with relocations are not merged.
  if (target.flags & SPieces) {
    target.flags &= ~SPieces;
    --numMerges;
  }
  target.relOff = shdr.offset;
  target.numRel = shdr.size / sizeof(Rela);
  if (shdr.type != SHT_RELA) {
    const u64 count = shdr.type == SHT_CREL ? countCrel({file.data + shdr.offset, shdr.size})
                                            : shdr.size / formatOf(file.data).rel;
    if (count == malformedCrel)
      return "malformed SHT_CREL section";
    target.numRel = count;
    file.hasDecodedRels = true;
  }

  if (relaIndex) {
    Sec &rela = file.secs[relaIndex];
    if (rela.flags)
      setUnsupported(file, "a flag of a section with relocations");
    rela.relOff = targetIndex;
    if (target.osec == OStripped)
      rela.osec = OStripped;
    target.flags |= SHasDependents;
    file.dependents.push({targetIndex, relaIndex});
  }
  return nullptr;
}

// Converts the big-endian words of a section group in place, once for all of their readers.
static void swapGroup(const ObjFile &file, const Shdr &shdr) {
  if (!isInFile(shdr.offset, shdr.size, file.size))
    return; // readGroup() reports it.
  u8 *words = const_cast<u8 *>(file.data) + shdr.offset;
  makeWritable(words, shdr.size);
  for (u64 off = 0; off + sizeof(u32) <= shdr.size; off += sizeof(u32))
    write<u32>(words + off, read<u32>(words + off), /*isBigEndian=*/true);
}

// Links the members of a section group for --gc-sections, and records the group. resolveSymbols() decides which group
// with a signature is kept.
template <bool CopyRelocs> const char *SectionDigester<CopyRelocs>::readGroup(u32 header) {
  const Shdr &shdr = file.shdrs[header];
  if (const char *invalid = arrayProblem(shdr, header, sizeof(u32), file.size))
    return invalid;
  if (shdr.info >= file.numSyms)
    return "invalid symbol index";
  if (shdr.size < sizeof(u32))
    return "empty SHT_GROUP";
  const u8 *words = file.data + shdr.offset;
  const u32 numMembers = shdr.size / sizeof(u32) - 1;
  const u32 groupFlags = read<u32>(words);
  if (groupFlags > GRP_COMDAT)
    return "unsupported SHT_GROUP format";
  auto member = [&](u32 i) { return read<u32>(words + sizeof(u32) * (i + 1)); };
  bool hasAlloc = false;
  for (u32 i = 0; i < numMembers; ++i) {
    if (member(i) < file.numShdrs) {
      hasAlloc |= file.secs[file.secIdx[member(i)]].flags & SAlloc;
      continue;
    }
    if (!ctx.arg.resolveGroups)
      return problem("invalid section index in group: " + std::to_string(member(i)));
    // As in lld, such members are not linked. Binder::splitFile() reports the index if the group is not kept.
    hasAlloc = false;
    break;
  }

  // --gc-sections keeps or drops the members together, unless they are all without SHF_ALLOC.
  u32 first = 0;
  u32 previous = 0;
  for (u32 i = 0; hasAlloc && i < numMembers; ++i) {
    const u32 secIndex = file.secIdx[member(i)];
    if (secIndex < firstSec)
      continue;
    if (previous)
      file.secs[previous].group = secIndex;
    else
      first = secIndex;
    previous = secIndex;
  }
  if (previous)
    file.secs[previous].group = first;
  // The signature becomes a symbol id once the symbols have theirs.
  const u32 signature = groupFlags ? u32(shdr.info) : 0;
  file.groups.push({signature, true, u32(shdr.offset + sizeof(u32)), numMembers});
  return nullptr;
}

// Reads the sections that refer to other sections, once all of those exist.
template <bool CopyRelocs> const char *SectionDigester<CopyRelocs>::readLinks() {
  const bool hasSwappedGroups = isBigEndian(file.data);
  for (u32 header = 1; header < file.numShdrs; ++header) {
    const u32 type = file.shdrs[header].type;
    if (likely(type == SHT_PROGBITS))
      continue;
    if (hasSwappedGroups && type == SHT_GROUP)
      swapGroup(file, file.shdrs[header]);
    const char *invalid = nullptr;
    if (isRelocType(type))
      invalid = linkRelocs(header);
    else if (type == SHT_GROUP)
      invalid = readGroup(header);
    if (invalid)
      return invalid;
  }
  return nullptr;
}

// Records sections with SHF_LINK_ORDER as dependents of the ones that they are linked to.
template <bool CopyRelocs> const char *SectionDigester<CopyRelocs>::readLinkOrder() {
  for (u32 header = 1; header < file.numShdrs; ++header) {
    const Shdr &shdr = file.shdrs[header];
    if (!(shdr.flags & SHF_LINK_ORDER) || !shdr.link || file.secIdx[header] < firstSec)
      continue;
    const u32 linked = shdr.link < file.numShdrs ? file.secIdx[shdr.link] : noSec;
    if (linked == noSec)
      return problem("invalid sh_link index: " + std::to_string(shdr.link));
    file.secs[linked].flags |= SHasDependents;
    file.dependents.push({linked, file.secIdx[header]});
    setFlag(ctx.hasLinkOrder);
  }
  return nullptr;
}

// Creates the elements of merges and ehs, and does what depends on all sections.
template <bool CopyRelocs> void SectionDigester<CopyRelocs>::createPieces() {
  file.merges.reserve(numMerges);
  for (Sec &sec : std::span(file.secs + firstSec, file.secs + numSecs)) {
    if (sec.type == SHT_NOTE && !sec.group)
      sec.flags |= SRoot;
    // The section that it is linked to decides.
    if (unlikely(hasLinkOrder) && (sec.flags & (SLinkOrder | SRetain)) == SLinkOrder)
      sec.flags &= ~SRoot;
    if (sec.flags & SPieces) {
      sec.relOff = file.merges.size;
      file.merges.push({&sec, file.data + sec.off, 0, 0, nullptr, nullptr, 0, 0});
    } else if (sec.flags & SEh) {
      file.ehs.push({&sec, {}, {}});
    }
  }
}

template <bool CopyRelocs> const char *SectionDigester<CopyRelocs>::run() {
  file.secIdx = alloc<u32>(file.numShdrs);
  file.secs = alloc<Sec>(file.numShdrs + firstSec);
  if (CopyRelocs)
    file.headers = alloc<u32>(file.numShdrs + firstSec);
  for (u32 header = 1; header < file.numShdrs; ++header)
    if (const char *invalid = readHeader(header))
      return invalid;
  file.numSecs = numSecs;
  if (decompressedSize)
    if (const char *invalid = decompressSections())
      return invalid;
  file.state = alloc<atomic<u8>>(numSecs);
  file.state[discardedSec].store(Discarded, relaxed);
  file.secOff = alloc<u64>(numSecs);
  if (file.justSymbols)
    return nullptr;

  file.groups.reserve(numGroups);
  if (const char *invalid = readLinks())
    return invalid;
  if (hasLinkOrder)
    if (const char *invalid = readLinkOrder())
      return invalid;
  std::sort(file.dependents.begin(), file.dependents.end(),
            [](const Dependent &a, const Dependent &b) { return std::tie(a.on, a.sec) < std::tie(b.on, b.sec); });
  createPieces();
  return nullptr;
}

// Symbols of objects

template <class T> [[noreturn]] static void failInvalid(Ctx &ctx, const T &file, const string &what) {
  fatal(ctx, withoutRecovery(ctx, file.name() + ": invalid " + what));
}

// Returns the section header index of a symbol, or 0, for a st_shndx that is reserved or invalid. After this,
// SHN_XINDEX is only used by symbols that have a section, and others have SHN_ABS as in lld.
[[gnu::noinline]] static u32 resolveIndex(Ctx &ctx, const ObjFile &file, u32 symIndex) {
  const ElfSym &sym = file.syms[symIndex];
  u32 shndx = sym.shndx < SHN_LORESERVE ? sym.shndx : 0;
  if (sym.shndx == SHN_XINDEX) {
    if (file.shndxTable)
      shndx = read<u32>(file.shndxTable + symIndex);
    else
      error(ctx, file.name() + ": found an extended symbol index (" + std::to_string(symIndex) +
                     "), but unable to locate the extended symbol index table");
  }
  if (shndx >= file.numShdrs) {
    fatalOrWarn(ctx, file.name() + ": invalid section index: " + std::to_string(shndx));
    shndx = 0;
  }
  if (!shndx && sym.shndx != SHN_ABS)
    overwrite(&sym.shndx, u16(SHN_ABS));
  return shndx;
}

// A st_shndx less than this is a section header index. resolveIndex() is for the others.
static u32 plainEndOf(const ObjFile &file) { return std::min<u32>(file.numShdrs, SHN_LORESERVE); }

// Decides which local symbols .symtab has.
static void digestLocals(Ctx &ctx, ObjFile &file) {
  const u32 numLocals = file.firstGlobal;
  const u32 plainEnd = plainEndOf(file);
  const bool isFiltered = ctx.retainedSymbols && ctx.arg.discard != Config::DiscardNone;
  const bool discardsAll = ctx.arg.discard == Config::DiscardAll || ctx.arg.stripAll;
  bool hasAt;
  file.localLen = alloc<u16>(numLocals);
  file.localVA = alloc<u64>(numLocals);
  for (u32 i = 0; i < numLocals; ++i) {
    const ElfSym &sym = file.syms[i];
    if (sym.name >= file.strtabSize) {
      fatalOrWarn(ctx, file.name() + ": invalid symbol name offset");
      overwrite(&sym.name, 0u);
    }
    const bool isUndefined = sym.shndx == SHN_UNDEF;
    u32 shndx = sym.shndx;
    if (unlikely(shndx >= plainEnd))
      shndx = resolveIndex(ctx, file, i);
    // This is also true of all symbols that are not local.
    if (unlikely(sym.info >= STT_GNU_IFUNC)) {
      if (sym.binding() != STB_LOCAL)
        fatal(ctx, file.name() + ": non-local symbol (" + std::to_string(i) + ") found at index < .symtab's sh_info (" +
                       std::to_string(numLocals) + ")");
      if (sym.type() == STT_GNU_IFUNC && !shndx)
        setUnsupported(file, "an STT_GNU_IFUNC symbol without a section");
    }
    file.localLen[i] = noName;
    if (sym.type() == STT_SECTION || isUndefined || discardsAll)
      continue;
    // lld: shouldKeepInSymtab
    const char *name = file.strtab + sym.name;
    const bool isTemporary = name[0] == '.' && name[1] == 'L';
    if (isTemporary && ctx.arg.discard != Config::DiscardNone) {
      if (ctx.arg.discard == Config::DiscardLocals || file.secs[file.secIdx[shndx]].flags & SMerge)
        continue;
    }
    const u32 len = scanName(name, hasAt);
    if (len >= noName)
      setUnsupported(file, "a symbol name longer than 65534 bytes");
    if (unlikely(isFiltered) && !ctx.retainedSymbols->contains({name, len}))
      continue;
    file.hasFile |= sym.type() == STT_FILE;
    file.localLen[i] = len;
  }
}

static u8 symInfoOf(const ElfSym &sym) {
  u8 info = sym.other & IVis;
  if (sym.binding() == STB_WEAK)
    info |= IWeak;
  else if (sym.binding() == STB_GNU_UNIQUE)
    info |= IUnique;
  info |= sym.shndx != SHN_UNDEF ? IDefined : 0;
  info |= sym.type() == STT_TLS ? ITls : 0;
  return info;
}

// Checks the global symbols, computes ObjFile::symInfo and interns the names.
static void digestGlobals(Ctx &ctx, ObjFile &file) {
  const u32 numGlobals = file.numSyms - file.firstGlobal;
  const u32 plainEnd = plainEndOf(file);
  file.symId = alloc<u32>(numGlobals);
  file.symInfo = alloc<u8>(numGlobals);
  NameBatch batch(ctx);
  for (u32 i = 0; i < numGlobals; ++i) {
    const ElfSym &sym = file.syms[file.firstGlobal + i];
    if (sym.name >= file.strtabSize)
      fatal(ctx, withoutRecovery(ctx, file.name() + ": st_name (" + hex(sym.name) +
                                          ") is past the end of the string table of size " + hex(file.strtabSize)));
    const u32 binding = sym.binding();
    const u32 type = sym.type();
    const bool isUndefined = sym.shndx == SHN_UNDEF;
    const bool isCommon = sym.shndx == SHN_COMMON;
    file.symInfo[i] = symInfoOf(sym);
    if (type == STT_SECTION)
      setUnsupported(file, "a global section symbol");
    if (binding != STB_GLOBAL && binding != STB_WEAK && binding != STB_GNU_UNIQUE)
      file.checkGlobals = true;
    if (isUndefined && type != STT_NOTYPE && type != STT_TLS)
      file.checkGlobals = true;

    u32 header = sym.shndx;
    if (unlikely(header >= plainEnd)) {
      header = isCommon ? 0 : resolveIndex(ctx, file, file.firstGlobal + i);
      if (isCommon)
        file.symInfo[i] |= ICommon;
    }
    if (unlikely(type >= STT_TLS)) {
      if (type == STT_TLS && !isUndefined)
        file.definesTls = true;
      if (type == STT_TLS && isCommon)
        setUnsupported(file, "a common STT_TLS symbol");
      if (type == STT_GNU_IFUNC)
        file.definesIfunc = true;
    }

    const char *name = file.strtab + sym.name;
    bool hasAt;
    const u32 len = scanName(name, hasAt);
    // insertGlobal() interns the others.
    if (likely(!hasAt))
      batch.add(name, len, &file.symId[i]);
  }
  batch.flush();
}

static void digestSymbols(Ctx &ctx, ObjFile &file) {
  digestLocals(ctx, file);
  digestGlobals(ctx, file);
  for (Group &group : file.groups) {
    if (!group.signature)
      continue;
    const u32 symIndex = group.signature;
    const u32 id = symIndex >= file.firstGlobal ? file.symId[symIndex - file.firstGlobal] : 0;
    // Local symbols and names with '@' have no ids. The signature foo@@v differs from foo.
    group.signature = id ? id : intern(ctx, file.strtab + file.syms[symIndex].name);
  }
}

// Finds the names of the sections. header: that of the string table
static const char *readSectionNames(Ctx &ctx, ObjFile &file, u32 header) {
  if (header < file.numShdrs)
    file.shstrtab = stringTable(file.data, file.size, file.shdrs[header]);
  if (!file.shstrtab)
    return "invalid section headers";

  // The names are visited in random order: read them once in memory order.
  const u64 size = file.shdrs[header].size;
  for (u64 off = 0; off < size; off += 64)
    (void)*(volatile const char *)(file.shstrtab + off);
  for (const Shdr &shdr : std::span(file.shdrs, file.numShdrs))
    if (unlikely(shdr.name >= size)) {
      const bool isUnused = shdr.type == SHT_GROUP && ctx.arg.resolveGroups;
      if (!isUnused)
        return "invalid section name";
    }
  return nullptr;
}

// Finds the tables of an object, then reads its sections and symbols.
static const char *digest(Ctx &ctx, ObjFile &file) {
  const Ehdr ehdr = readEhdr(file.data);
  const u32 shdrSize = formatOf(file.data).shdr;
  if (file.size > UINT32_MAX)
    return "a file of 4 GiB or more is not supported yet";
  if (!ehdr.shoff)
    return nullptr;
  if (ehdr.shentsize != shdrSize || !isInFile(ehdr.shoff, shdrSize, file.size))
    return "invalid section headers";
  file.relBase = file.data;
  file.hasDecodedRels = copiesTables || isBigEndian(file.data);
  // The first header has the numbers that are too large for the ELF header.
  const Shdr &first = *readTable<Shdr, Shdr32>(file.data, ehdr.shoff, 1);
  file.numShdrs = ehdr.shnum ? ehdr.shnum : first.size;
  const u32 namesHeader = ehdr.shstrndx == SHN_XINDEX ? u32(first.link) : ehdr.shstrndx;
  if (!isInFile(ehdr.shoff, u64(file.numShdrs) * shdrSize, file.size))
    return "invalid section headers";
  file.shdrs = readTable<Shdr, Shdr32>(file.data, ehdr.shoff, file.numShdrs);
  auto isRela = [](const Shdr &shdr) { return shdr.type == SHT_RELA; };
  if (shdrSize == sizeof(Shdr32) && std::any_of(file.shdrs, file.shdrs + file.numShdrs, isRela))
    setUnsupported(file, "SHT_RELA in a 32-bit file");
  // The files of --just-symbols have no sections.
  if (!file.justSymbols)
    if (const char *invalid = readSectionNames(ctx, file, namesHeader))
      return invalid;

  const char *invalid =
      ctx.arg.copyRelocs ? SectionDigester<true>(ctx, file).run() : SectionDigester<false>(ctx, file).run();
  if (!invalid && file.syms)
    digestSymbols(ctx, file);
  return invalid;
}

// Shared libraries

namespace {
class DsoDigester {
public:
  DsoDigester(Ctx &ctx, DsoFile &file) : ctx(ctx), file(file) {}
  const char *run();

private:
  const char *findSections();
  const char *readDynamic();
  void readVerdefs();
  void readVerneeds();
  void readSymbols();
  const char *readFeatures();
  // Interns name@version.
  void addVersioned(NameBatch &batch, string_view name, string_view version, u32 *out);

  Ctx &ctx;
  DsoFile &file;
  u64 strtabSize = 0;
  u64 numVersyms = 0;
  const Shdr *verdef = nullptr;
  const Shdr *verneed = nullptr;
  const Shdr *dynamic = nullptr;
};
} // namespace

// Finds the symbol table and the sections for dynamic linking.
const char *DsoDigester::findSections() {
  const Ehdr ehdr = readEhdr(file.data);
  if (!isInFile(ehdr.shoff, u64(ehdr.shnum) * formatOf(file.data).shdr, file.size))
    return "invalid section headers";
  if (ehdr.shoff && !ehdr.shnum)
    return "65280 or more section headers in a shared library are not supported yet";
  file.shdrs = readTable<Shdr, Shdr32>(file.data, ehdr.shoff, ehdr.shnum);
  file.numShdrs = ehdr.shnum;
  for (const Shdr &shdr : std::span(file.shdrs, file.numShdrs)) {
    if (shdr.type != SHT_NOBITS)
      if (const char *invalid = arrayProblem(shdr, &shdr - file.shdrs, 1, file.size))
        return invalid;
    switch (shdr.type) {
    case SHT_DYNSYM:
      file.numSyms = shdr.size / formatOf(file.data).sym;
      file.syms = readTable<ElfSym, ElfSym32>(file.data, shdr.offset, file.numSyms);
      file.firstGlobal = shdr.info;
      if (!file.firstGlobal || file.firstGlobal > file.numSyms)
        return "invalid sh_info in symbol table";
      if (shdr.link >= file.numShdrs)
        return "invalid shared library";
      strtabSize = file.shdrs[shdr.link].size;
      file.strtab = stringTable(file.data, file.size, file.shdrs[shdr.link]);
      if (!file.strtab)
        return "invalid shared library";
      break;
    case SHT_GNU_versym:
      numVersyms = shdr.size / sizeof(u16);
      file.versym = readTable<u16>(file.data, shdr.offset, numVersyms);
      break;
    case SHT_GNU_verdef:
      verdef = &shdr;
      break;
    case SHT_GNU_verneed:
      verneed = &shdr;
      break;
    case SHT_DYNAMIC:
      dynamic = &shdr;
      break;
    }
  }
  return nullptr;
}

// Reads DT_NEEDED and DT_SONAME.
const char *DsoDigester::readDynamic() {
  const u32 wordSize = formatOf(file.data).word;
  const u32 entrySize = 2 * wordSize;
  auto readWord = [&](const u8 *at) { return wordSize == 4 ? read<u32>(ctx, at) : read<u64>(ctx, at); };
  if (const char *invalid = arrayProblem(*dynamic, dynamic - file.shdrs, entrySize, file.size))
    return invalid;
  for (u64 off = 0; off < dynamic->size; off += entrySize) {
    const u8 *entry = file.data + dynamic->offset + off;
    const u64 tag = readWord(entry);
    const u64 value = readWord(entry + wordSize);
    if (tag != DT_NEEDED && tag != DT_SONAME)
      continue;
    if (value >= strtabSize)
      failInvalid(ctx, file, tag == DT_NEEDED ? "DT_NEEDED entry" : "DT_SONAME entry");
    if (tag == DT_NEEDED)
      file.dtNeeded.push(file.strtab + value);
    else
      file.soname = file.strtab + value;
  }
  return nullptr;
}

static void setVersion(Vec<const char *> &versions, u32 index, const char *name) {
  while (versions.size <= index)
    versions.push(nullptr);
  versions[index] = name;
}

// lld: parseVerdefs
void DsoDigester::readVerdefs() {
  const u8 *entry = file.data + verdef->offset;
  for (u32 i = 0; i < verdef->info; ++i) {
    const Elf64_Verdef version = read<Elf64_Verdef>(ctx, entry);
    const u32 name = read<u32>(ctx, entry + version.vd_aux);
    setVersion(file.verdefs, version.vd_ndx, file.strtab + name);
    entry += version.vd_next;
  }
}

// lld: SharedFile::parseVerneed
void DsoDigester::readVerneeds() {
  const u8 *entry = file.data + verneed->offset;
  const u8 *end = entry + verneed->size;
  auto fail = [&](const char *what) { fatal(ctx, withoutRecovery(ctx, file.name() + what)); };
  for (u32 i = 0; i < verneed->info; ++i) {
    if (entry + sizeof(Elf64_Verneed) > end)
      fail(" has an invalid Verneed");
    const Elf64_Verneed library = read<Elf64_Verneed>(ctx, entry);
    const u8 *aux = entry + library.vn_aux;
    for (u32 k = 0; k < library.vn_cnt; ++k) {
      if (aux + sizeof(Elf64_Vernaux) > end)
        fail(" has an invalid Vernaux");
      const Elf64_Vernaux version = read<Elf64_Vernaux>(ctx, aux);
      if (version.vna_name >= strtabSize)
        fail(" has a Vernaux with an invalid vna_name");
      setVersion(file.verneeds, version.vna_other & versionMask, file.strtab + version.vna_name);
      aux += version.vna_next;
    }
    entry += library.vn_next;
  }
}

void DsoDigester::addVersioned(NameBatch &batch, string_view name, string_view version, u32 *out) {
  const u32 len = name.size() + 1 + version.size();
  char *fullName = alloc<char>(len + 1);
  memcpy(fullName, name.data(), name.size());
  fullName[name.size()] = '@';
  memcpy(fullName + name.size() + 1, version.data(), version.size());
  batch.add(fullName, len, out);
}

// Interns the names of the global symbols: name, name@version or both, depending on what can refer to them.
void DsoDigester::readSymbols() {
  const u32 numGlobals = file.numSyms - file.firstGlobal;
  file.symId = alloc<u32>(numGlobals);
  file.versionedId = alloc<u32>(numGlobals);
  NameBatch batch(ctx);
  for (u32 i = 0; i < numGlobals; ++i) {
    const u32 symIndex = file.firstGlobal + i;
    const ElfSym &sym = file.syms[symIndex];
    const char *namePtr = file.strtab + sym.name;
    if (sym.binding() == STB_LOCAL)
      failInvalid(ctx, file, string("local symbol '") + namePtr + "' in global part of symbol table");
    if (sym.name >= strtabSize)
      failInvalid(ctx, file, "symbol name offset");
    bool hasAt;
    const string_view name(namePtr, scanName(namePtr, hasAt));

    const u16 versym = file.versionOf(symIndex);
    const u16 version = versym & versionMask;
    const bool isHidden = versym != version;
    const bool isUndefined = sym.shndx == SHN_UNDEF;
    const bool hasVersion = isUndefined ? versym > VER_NDX_GLOBAL : versym != VER_NDX_GLOBAL;
    const Vec<const char *> &versions = isUndefined ? file.verneeds : file.verdefs;
    if (hasVersion) {
      // addShared() reports an invalid one.
      if (!version || version >= versions.size || !versions[version])
        continue;
      addVersioned(batch, name, versions[version], isUndefined ? &file.symId[i] : &file.versionedId[i]);
    }
    // References without a version see definitions that are not hidden.
    if (isUndefined ? !hasVersion : !isHidden)
      batch.add(name.data(), name.size(), &file.symId[i]);
  }
  batch.flush();
}

std::span<const Phdr> yauld::phdrsOf(const DsoFile &file) {
  const Ehdr ehdr = readEhdr(file.data);
  return {readTable<Phdr, Phdr32>(file.data, ehdr.phoff, ehdr.phnum), ehdr.phnum};
}

// Reads the note of PT_GNU_PROPERTY. (lld: SharedFile::parseGnuAndFeatures)
const char *DsoDigester::readFeatures() {
  const Ehdr ehdr = readEhdr(file.data);
  if (!isInFile(ehdr.phoff, u64(ehdr.phnum) * formatOf(file.data).phdr, file.size))
    return "invalid program headers";
  for (const Phdr &phdr : phdrsOf(file)) {
    if (phdr.type != PT_GNU_PROPERTY)
      continue;
    const u8 *note = file.data + phdr.offset;
    if (!isInFile(phdr.offset, noteHeaderSize + sizeof("GNU"), file.size))
      return "invalid shared library";
    if (!isPropertyNote(ctx, note))
      continue;
    const u64 descOff = alignTo(noteHeaderSize + sizeof("GNU"), std::max<u64>(phdr.align, 1));
    const u32 descSize = read<u32>(ctx, note + 4);
    if (!isInFile(phdr.offset + descOff, descSize, file.size))
      return "invalid shared library";
    if (const char *problem = readProperties(ctx, file, {note + descOff, descSize}, file.data))
      return problem;
  }
  return nullptr;
}

const char *DsoDigester::run() {
  if (const char *invalid = findSections())
    return invalid;
  if (file.versym && !file.numSyms)
    fatal(ctx, "SHT_GNU_versym should be associated with symbol table");
  if (file.versym && numVersyms < file.numSyms)
    return "invalid shared library";
  if (dynamic)
    if (const char *invalid = readDynamic())
      return invalid;
  if (verdef)
    readVerdefs();
  if (verneed)
    readVerneeds();
  readSymbols();
  return ctx.arch->machine == EM_AARCH64 ? readFeatures() : nullptr;
}

static const char *digest(Ctx &ctx, DsoFile &file) { return DsoDigester(ctx, file).run(); }

// Scheduling

// Whichever thread claims the file first digests it.
template <class T> bool yauld::digestNow(Ctx &ctx, T &file) {
  u8 expected = DigestNone;
  if (file.digestState.load(relaxed) != DigestNone ||
      !file.digestState.compare_exchange_strong(expected, DigestClaimed, relaxed))
    return false;
  if constexpr (std::is_same_v<T, ObjFile>)
    mapThin(ctx, file);
  bool isCompatible = ctx.arch->accepts(file.data);
  if constexpr (std::is_same_v<T, ObjFile>)
    isCompatible |= file.isBinary;
  if (isCompatible)
    if (const char *invalid = digest(ctx, file))
      failFile(ctx, file, invalid);
  file.digestState.store(isCompatible ? DigestDone : DigestIncompatible, release);
  return true;
}
template bool yauld::digestNow(Ctx &ctx, ObjFile &);
template bool yauld::digestNow(Ctx &ctx, DsoFile &);

// Shared libraries come first. One of them would otherwise be the last to finish.
bool yauld::digestNext(Ctx &ctx) {
  const u32 numDsos = ctx.dsos.size();
  const u32 numFiles = numDsos + ctx.objs.size() - 1; // The first element of objs is null.
  for (;;) {
    const u32 next = ctx.nextDigest.fetch_add(1, relaxed);
    if (next >= numFiles)
      return false;
    if (next < numDsos ? digestNow(ctx, *ctx.dsos[next]) : digestNow(ctx, *ctx.objs[next - numDsos + 1]))
      return true;
  }
}
