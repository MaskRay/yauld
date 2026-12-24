// Input files, archives, linker scripts, and the digest: one pass over the metadata of each file.
#define XXH_INLINE_ALL
#include "Arch.h"
#include "Compress.h"
#include "LinkerScript.h"
#include <algorithm>
#include <cstdlib>
#include <fcntl.h>
#include <llvm/Demangle/Demangle.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <xxhash.h>

using namespace yauld;

// Output section classes

static const string_view knownClasses[] = {".text",       ".rodata",        ".data.rel.ro",
                                           ".data",       ".bss",           ".bss.rel.ro",
                                           ".tbss",       ".tdata",         ".init_array",
                                           ".fini_array", ".preinit_array", ".gcc_except_table",
                                           ".eh_frame",   ".comment",       {},
                                           ".init",       ".fini",          ".ctors",
                                           ".dtors"};

u32 yauld::numClasses(Ctx &ctx) { return ctx.classNames.size(); }
string_view yauld::className(Ctx &ctx, u32 c) { return ctx.classNames[c]; }

static bool isSectionPrefix(string_view prefix, string_view name) {
  return name.starts_with(prefix) && (name.size() == prefix.size() || name[prefix.size()] == '.');
}

u32 yauld::internClass(Ctx &ctx, string_view name) {
  auto [cached, isNew] = (*ctx.classCache).try_emplace(name);
  if (isNew) {
    ctx.classMutex.lock();
    auto [it, inserted] = ctx.classOf.try_emplace(name, ctx.classNames.size());
    if (inserted)
      newClass(ctx, name);
    cached->second = it->second;
    ctx.classMutex.unlock();
  }
  return cached->second;
}

u32 yauld::newClass(Ctx &ctx, string_view name) {
  ctx.classNames.push_back(name);
  if (ctx.classNames.size() >= SHN_LORESERVE - 64) // The linker adds less than 64 output sections.
    unsupported(ctx, "an output file with about 65280 or more sections");
  return ctx.classNames.size() - 1;
}

// The names of sections are followed by at least 16 readable bytes.
template <size_t N> static bool startsWith(const char *s, const char (&p)[N]) { return !memcmp(s, p, N - 1); }
template <size_t N> static bool isPrefix(const char *s, const char (&p)[N]) {
  return startsWith(s, p) && (!s[N - 1] || s[N - 1] == '.');
}
template <size_t N> static bool isName(const char *s, const char (&p)[N]) { return !memcmp(s, p, N); }

// lld: LinkerScript::getOutputSectionName with -z keep-text-section-prefix and -z keep-data-section-prefix
static string_view keptPrefix(Ctx &ctx, string_view s) {
  for (string_view p : {".text", ".ltext"})
    if (ctx.arg.zKeepTextPrefix && isSectionPrefix(p, s))
      for (string_view v : {".hot", ".unknown", ".unlikely", ".startup", ".exit", ".split"})
        if (isSectionPrefix(v, s.substr(p.size())))
          return s.substr(0, p.size() + v.size());
  for (string_view p : {".data.rel.ro", ".data", ".rodata", ".bss.rel.ro", ".bss"})
    if (ctx.arg.zKeepDataPrefix && s.starts_with(p)) {
      for (string_view v : {".hot.", ".unlikely."}) {
        if (s.substr(p.size()).starts_with(v))
          return s.substr(0, p.size() + v.size() - 1);
        if (p == ".rodata" && s.ends_with(v))
          return v == ".hot." ? ".rodata.hot" : ".rodata.unlikely";
      }
    }
  return {};
}

[[gnu::always_inline]] static inline u32 classify(Ctx &ctx, const char *s) {
  if (unlikely(ctx.arg.zKeepTextPrefix || ctx.arg.zKeepDataPrefix))
    if (string_view name = keptPrefix(ctx, s); !name.empty())
      return internClass(ctx, name);
  if (s[0] == '.')
    switch (s[1]) {
    case 't':
      if (isPrefix(s, ".text"))
        return OText;
      if (isPrefix(s, ".tbss"))
        return OTbss;
      if (isPrefix(s, ".tdata"))
        return OTdata;
      break;
    case 'r':
      if (isPrefix(s, ".rodata"))
        return ORodata;
      break;
    case 'd':
      if (isPrefix(s, ".data"))
        return isPrefix(s, ".data.rel.ro") ? ODataRelRo : OData;
      break;
    case 'b':
      if (isPrefix(s, ".bss"))
        return isPrefix(s, ".bss.rel.ro") ? OBssRelRo : OBss;
      break;
    case 'g':
      if (startsWith(s, ".gcc_except_tab") && isPrefix(s + 15, "le"))
        return OGccExceptTable;
      break;
    case 'e':
      if (isName(s, ".eh_frame"))
        return OEhFrame;
      break;
    case 'i':
      if (isPrefix(s, ".init_array"))
        return OInitArray;
      break;
    case 'f':
      if (isPrefix(s, ".fini_array"))
        return OFiniArray;
      break;
    case 'c':
      if (isName(s, ".comment"))
        return OComment;
      break;
    }
  for (string_view p : {".ltext", ".ldata", ".lrodata", ".lbss", ".sbss", ".sdata", ".srodata", ".gnu.build.attributes",
                        ".ctors", ".dtors"})
    if (isSectionPrefix(p, s))
      return internClass(ctx, p);
  return internClass(ctx, s);
}

// Names

static constexpr u32 idBatch = 256;

static u32 newId(Ctx &ctx) {
  Ctx::IdRange &ids = *ctx.freeSymIds;
  if (ids.next == ids.end) {
    ids.next = ctx.nextSymId.fetch_add(idBatch, relaxed);
    ids.end = ids.next + idBatch;
    if (ids.end > ctx.symBound)
      fatal(ctx, "too many symbols");
  }
  return ids.next++;
}

static u32 lookup(Ctx &ctx, const char *p, u32 len, u32 tag, u32 id, u32 end) {
  for (; id != end; id = ctx.symKeys[id].next.load(relaxed)) {
    SymKey &k = ctx.symKeys[id];
    if (k.name >> 48 == tag && k.len == len && !memcmp((char *)(k.name << 16 >> 16), p, len))
      return id;
  }
  return 0;
}

static u32 internHashed(Ctx &ctx, const char *p, u32 len, u64 hash) {
  atomic<u32> &bucket = ctx.symBuckets[hash & ctx.symBucketMask];
  u32 tag = hash >> 48, end = 0, mine = 0;
  u32 head = bucket.load(acquire);
  for (;;) {
    if (u32 id = lookup(ctx, p, len, tag, head, end)) {
      if (mine)
        --(*ctx.freeSymIds).next;
      return id;
    }
    if (!mine) {
      mine = newId(ctx);
      ctx.symKeys[mine].name = u64(tag) << 48 | u64(p);
      ctx.symKeys[mine].len = len;
    }
    ctx.symKeys[mine].next.store(head, relaxed);
    end = head;
    if (bucket.compare_exchange_strong(head, mine, release, acquire))
      return mine;
  }
}

u32 yauld::intern(Ctx &ctx, string_view s) {
  return internHashed(ctx, s.data(), s.size(), XXH3_64bits(s.data(), s.size()));
}
u32 yauld::findSymbol(Ctx &ctx, string_view s) {
  u64 hash = XXH3_64bits(s.data(), s.size());
  u32 id = lookup(ctx, s.data(), s.size(), hash >> 48, ctx.symBuckets[hash & ctx.symBucketMask].load(acquire), 0);
  auto it = ctx.redirected.find(id);
  return it == ctx.redirected.end() ? id : it->second;
}

namespace {
struct Name {
  const char *p;
  u32 len;
  u64 hash;
  u32 *out;
};
} // namespace
constexpr u32 nameBatch = 32;

// Interleaves the cache misses of up to nameBatch lookups.
static void internBatch(Ctx &ctx, Name *b, u32 n) {
  for (u32 i = 0; i < n; ++i) {
    b[i].hash = XXH3_64bits(b[i].p, b[i].len);
    prefetch(&ctx.symBuckets[b[i].hash & ctx.symBucketMask]);
  }
  for (u32 i = 0; i < n; ++i)
    prefetch(&ctx.symKeys[ctx.symBuckets[b[i].hash & ctx.symBucketMask].load(acquire)]);
  for (u32 i = 0; i < n; ++i) {
    u32 id = ctx.symBuckets[b[i].hash & ctx.symBucketMask].load(acquire);
    if (id && ctx.symKeys[id].name >> 48 == b[i].hash >> 48)
      prefetch((char *)(ctx.symKeys[id].name << 16 >> 16));
  }
  for (u32 i = 0; i < n; ++i)
    *b[i].out = internHashed(ctx, b[i].p, b[i].len, b[i].hash);
}

// The length of a name, and whether it contains '@'. Reads whole aligned blocks.
[[gnu::no_sanitize("address")]] static inline u32 scanName(const char *s, bool &at) {
  const __m128i zero = _mm_setzero_si128(), ats = _mm_set1_epi8('@');
  u32 shift = u64(s) & 15, seen = 0;
  const char *p = s - shift;
  u32 valid = 0xffffu << shift;
  for (;; p += 16, valid = 0xffff) {
    __m128i v = _mm_load_si128((const __m128i *)p);
    u32 z = _mm_movemask_epi8(_mm_cmpeq_epi8(v, zero)) & valid;
    u32 a = _mm_movemask_epi8(_mm_cmpeq_epi8(v, ats)) & valid;
    if (z) {
      seen |= a & (z ^ (z - 1));
      at = seen;
      return p + __builtin_ctz(z) - s;
    }
    seen |= a;
  }
}

string yauld::demangle(string_view name) { return llvm::demangle(name); }
string yauld::demangle(Ctx &ctx, string_view name) { return ctx.arg.demangle ? llvm::demangle(name) : str(name); }

// Files

static bool isBitcode(string_view s) {
  return s.starts_with("BC\xC0\xDE") || s.starts_with("\xDE\xC0\x17\x0B" /* in a wrapper */);
}

void yauld::mapFile(Mapped &m) {
  int fd = open(m.path.c_str(), O_RDONLY | O_CLOEXEC);
  struct stat st;
  if (fd < 0 || fstat(fd, &st)) {
    m.error = errno;
    return;
  }
  m.size = st.st_size;
  if (S_ISDIR(st.st_mode))
    m.error = EISDIR;
  else if (m.size <= 32768 || !S_ISREG(st.st_mode)) {
    // mmap contends on a lock of the process.
    u8 *p = alloc<u8>(m.size + 16);
    u64 n = 0;
    for (ssize_t r; n < m.size && (r = ::read(fd, p + n, m.size - n)) > 0;)
      n += r;
    m.data = p;
    m.size = n;
  } else {
    void *p = mmap(nullptr, m.size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (p == MAP_FAILED)
      m.error = errno;
    m.data = (const u8 *)p;
  }
  close(fd);
}

void yauld::makeWritable(const void *p, size_t size) {
  u64 begin = (u64)p & -4096ull;
  mprotect((void *)begin, (u64)p + size - begin, PROT_READ | PROT_WRITE);
}

static void mapThin(Ctx &ctx, ObjFile &f) {
  if (!f.thin || f.data)
    return;
  Mapped m{(f.member[0] == '/' ? "" : str(f.path.substr(0, f.path.rfind('/') + 1))) + str(f.member)};
  mapFile(m);
  if (m.error)
    fatal(ctx, str(f.path) + ": could not get the buffer for a child of the archive: '" + m.path +
                   "': " + strerror(m.error));
  f.data = m.data;
  f.size = m.size;
  if (isBitcode({(const char *)f.data, f.size}))
    unsupported(ctx, f.name() + ": LLVM bitcode");
}

// Digest

// Those of the output section for the input section. With -r, it also keeps flags without meaning to the linker.
u64 yauld::outFlags(Ctx &ctx, const ObjFile &f, const Sec &s) {
  if (!ctx.arg.relocatable || !f.shdrs)
    return outFlags(s.flags);
  return f.shdrs[f.headerOf(&s)].flags & ~(SHF_INFO_LINK | SHF_COMPRESSED | (ctx.arg.resolveGroups ? SHF_GROUP : 0));
}

u32 ObjFile::headerOf(const Sec *s) const {
  const u32 i = indexOf(s);
  if (headers)
    return headers[i];
  u32 h = 1;
  while (secIdx[h] != i) // The indices of sections increase with those of their headers.
    h += secIdx[h] < firstSec ? 1 : i - secIdx[h];
  return h;
}
string ObjFile::secName(const Sec *s) const {
  return shdrs ? shstrtab + shdrs[headerOf(s)].name : str(names[indexOf(s)]);
}

static bool inFile(u64 off, u64 size, u64 fileSize) { return off <= fileSize && size <= fileSize - off; }

// Returns a string table that ends with a null and has 16 readable bytes after it.
static const char *stringTable(const u8 *data, u64 size, const Shdr &sh) {
  if (!inFile(sh.offset, sh.size, size) || !sh.size || data[sh.offset + sh.size - 1])
    return nullptr;
  if (sh.offset + sh.size + 16 <= size)
    return (const char *)data + sh.offset;
  char *copy = alloc<char>(sh.size + 16);
  memcpy(copy, data + sh.offset, sh.size);
  return copy;
}

static u32 readGnuProperty(u32 featureAnd, const u8 *p, const u8 *end) {
  u32 features = 0;
  while (end - p >= 16) {
    u32 nameSize = read<u32>(p), descSize = read<u32>(p + 4), type = read<u32>(p + 8);
    const u8 *d = p + 12 + alignTo(nameSize, 4), *next = p + alignTo(12 + alignTo(nameSize, 4) + descSize, 8);
    if (next > end)
      break;
    if (type == NT_GNU_PROPERTY_TYPE_0 && nameSize == 4 && !memcmp(p + 12, "GNU", 4))
      for (const u8 *e = d + descSize; e - d >= 8; d += 8 + alignTo(read<u32>(d + 4), 8))
        if (read<u32>(d) == featureAnd && read<u32>(d + 4) >= 4 && e - d >= 12)
          features |= read<u32>(d + 8);
    p = next;
  }
  return features;
}

constexpr u32 shtLlvmAddrsig = 0x6fff4c03, shtLlvmDependentLibraries = 0x6fff4c04, shtLlvmCallGraphProfile = 0x6fff4c09,
              shtLlvmLto = 0x6fff4c0c, shtLlvmDyndbg = 0x6fff4c10, shtCrel = 0x40000014;

static void fail(ObjFile &f, const string &what) {
  if (!f.problem)
    f.problem = save(what + " is not supported yet").data();
}

// Gives a section with SHF_COMPRESSED its size and alignment without compression.
static const char *readCompressionHeader(ObjFile &f, Sec &s, const char *name) {
  if (s.size < sizeof(Elf64_Chdr))
    return save(string(":(") + name + "): corrupted compressed section").data();
  const Elf64_Chdr h = read<Elf64_Chdr>(f.data + s.off);
  if (h.ch_type != ELFCOMPRESS_ZLIB && h.ch_type != ELFCOMPRESS_ZSTD)
    return save(string(":(") + name + "): unsupported compression type (" + std::to_string(h.ch_type) + ")").data();
  u32 align = h.ch_addralign;
  if (h.ch_size >= UINT32_MAX || (align & (align - 1)))
    fail(f, "the size or alignment of a compressed section");
  s.size = h.ch_size;
  s.p2align = align ? __builtin_ctz(align) : 0;
  return nullptr;
}

// What reads sections with SHF_ALLOC expects their contents in the file, so this appends them to a copy of it.
static const char *decompressAllocated(ObjFile &f, u64 extra) {
  u64 off = alignTo(f.size, 16);
  if (off + extra > UINT32_MAX) {
    fail(f, "a file of 4 GiB or more with compressed sections that have SHF_ALLOC");
    return nullptr;
  }
  u8 *copy = alloc<u8>(off + extra);
  memcpy(copy, f.data, f.size);
  for (u32 i = 1; i < f.numShdrs; ++i)
    if (Sec &s = f.secs[f.secIdx[i]]; f.secIdx[i] >= firstSec && (~s.flags & (SAlloc | SCompressed)) == 0) {
      if (const char *e = decompress(f, i, copy + off))
        return save(string(":(") + (f.shstrtab + f.shdrs[i].name) + "): decompress failed: " + e).data();
      s.flags &= ~SCompressed;
      s.off = off;
      off += alignTo(s.size, 16);
    }
  f.data = copy;
  f.size = off;
  return nullptr;
}

// Fills f.secs. Returns what is invalid, or null.
// CopyRelocs is Config::copyRelocs, so that ordinary links do nothing for it.
template <bool CopyRelocs> static const char *digestSections(Ctx &ctx, ObjFile &f) {
  u32 n = f.numShdrs, numGroups = 0, numMerges = 0;
  u64 extra = 0; // size of compressed sections with SHF_ALLOC
  bool hasLinkOrder = false;
  const bool keeps = ctx.script->keeps, relocatable = CopyRelocs && ctx.arg.relocatable;
  const char *names = f.shstrtab;
  f.secIdx = alloc<u32>(n);
  f.secs = alloc<Sec>(n + firstSec);
  if (CopyRelocs)
    f.headers = alloc<u32>(n + firstSec);
  u32 num = firstSec;
  for (u32 i = 1; i < n; ++i) {
    const Shdr &sh = f.shdrs[i];
    u32 type = sh.type;
    if ((type == SHT_RELA && !CopyRelocs) || type == SHT_NULL || type == SHT_STRTAB ||
        (f.justSymbols && type != SHT_SYMTAB && type != SHT_SYMTAB_SHNDX))
      continue;
    if (type == SHT_GROUP) {
      ++numGroups;
      if (!CopyRelocs || ctx.arg.resolveGroups) {
        f.secIdx[i] = relocatable ? noSec : discardedSec; // what a local signature is relative to
        continue;
      }
    }
    if (type == SHT_SYMTAB) {
      if (f.syms)
        return "more than one symbol table";
      if (!inFile(sh.offset, sh.size, f.size) || sh.link >= n)
        return "invalid symbol table";
      if (!sh.info || sh.info > sh.size / sizeof(ElfSym))
        return "invalid sh_info in symbol table";
      f.syms = (const ElfSym *)(f.data + sh.offset);
      f.numSyms = sh.size / sizeof(ElfSym);
      f.firstGlobal = sh.info;
      if (!(f.strtab = stringTable(f.data, f.size, f.shdrs[sh.link])))
        return "invalid string table";
      f.strtabSize = f.shdrs[sh.link].size;
      continue;
    }
    // readCallGraphSections() reads these.
    if (type == SHT_REL && !relocatable && sh.info < n && f.shdrs[sh.info].type == shtLlvmCallGraphProfile &&
        inFile(sh.offset, sh.size, f.size)) {
      f.secIdx[i] = discardedSec;
      continue;
    }
    if (type == SHT_REL || type == shtCrel) {
      fail(f, type == SHT_REL ? "SHT_REL" : "SHT_CREL");
      continue;
    }
    if (type == SHT_SYMTAB_SHNDX) {
      if (!inFile(sh.offset, sh.size, f.size))
        return "a section extends past the end of the file";
      if (sh.link >= n || f.shdrs[sh.link].type != SHT_SYMTAB)
        fail(f, "a SHT_SYMTAB_SHNDX section that is not linked with SHT_SYMTAB");
      else if (u64 have = sh.size / 4, want = f.shdrs[sh.link].size / sizeof(ElfSym); have != want)
        error(ctx, f.name() + ": SHT_SYMTAB_SHNDX has " + std::to_string(have) +
                       " entries, but the symbol table associated has " + std::to_string(want));
      else
        f.shndxTable = (const u32 *)(f.data + sh.offset);
      continue;
    }
    if (type == shtLlvmDependentLibraries && !relocatable) {
      f.hasDependentLibraries = true;
      f.secIdx[i] = discardedSec;
      continue;
    }
    const char *name = names + sh.name;
    if (type == ctx.arch->unwindType && !relocatable && !strcmp(name, ".eh_frame"))
      type = SHT_PROGBITS;
    u64 shf = CopyRelocs && type == SHT_GROUP ? 0 : sh.flags;
    if ((shf & SHF_EXCLUDE && !relocatable) || (type == shtLlvmLto && relocatable)) {
      if (type == shtLlvmCallGraphProfile && inFile(sh.offset, sh.size, f.size))
        f.callGraph = i;
      if (type == shtLlvmAddrsig && inFile(sh.offset, sh.size, f.size))
        f.addrsig = i;
      f.secIdx[i] = discardedSec;
      continue;
    }
    if (!inFile(sh.offset, type == SHT_NOBITS ? 0 : sh.size, f.size))
      return "a section extends past the end of the file";
    if (name[0] == '.' && name[1] == 'n' && !(CopyRelocs && type == SHT_GROUP)) {
      bool stack = isName(name, ".note.GNU-stack"), property = !strcmp(name, ".note.gnu.property"),
           split = !strcmp(name, ".note.GNU-split-stack");
      if (stack || property || split || !strcmp(name, ".note.GNU-no-split-stack") ||
          !strcmp(name, ".note.gnu.build-id")) {
        f.needsExecStack |= stack && shf & SHF_EXECINSTR && ctx.arg.gnuStack != Config::ExecStack && !relocatable;
        if (split && relocatable)
          error(ctx, "cannot mix split-stack and non-split-stack in a relocatable link");
        else if (split)
          fail(f, "-fsplit-stack");
        if (property)
          f.features |= readGnuProperty(ctx.arch->featureAnd, f.data + sh.offset, f.data + sh.offset + sh.size);
        f.secIdx[i] = discardedSec;
        continue;
      }
    }

    Sec &s = f.secs[num];
    s.off = sh.offset;
    s.size = sh.size;
    s.file = f.id;
    s.osec = CopyRelocs && type == SHT_RELA ? OText : classify(ctx, name); // matchSections replaces the former
    s.entsize = sh.entsize;
    s.p2align = sh.addralign ? __builtin_ctzll(sh.addralign) : 0;
    s.type = secTypeCode(type);
    if (type != SHT_PROGBITS && !mergesToProgbits(ctx, type) && type != SHT_RELA && type != SHT_GROUP &&
        (type < SHT_LOOS || secType(s.type) != type || (type == shtLlvmDyndbg && !strcmp(name, ".debug_llvm_dyndbg"))))
      fail(f, "section type " + hex(type) + " of " + name);
    if (type == shtLlvmCfiJumpTable && ctx.arg.branchToBranch)
      fail(f, "--branch-to-branch with a CFI jump table");
    if (sh.size >= UINT32_MAX || sh.entsize > UINT16_MAX || (sh.addralign & (sh.addralign - 1)) ||
        sh.addralign > UINT32_MAX)
      fail(f, "the size or alignment of a section");
    u16 flags = (shf & SHF_ALLOC ? SAlloc : 0) | (shf & SHF_WRITE ? SWrite : 0) | (shf & SHF_EXECINSTR ? SExec : 0) |
                (shf & SHF_TLS ? STls : 0) | (shf & SHF_MERGE ? SMerge : 0) | (shf & SHF_STRINGS ? SStrings : 0) |
                (type == SHT_NOBITS ? SNobits : 0);
    constexpr u64 usual =
        SHF_WRITE | SHF_ALLOC | SHF_EXECINSTR | SHF_MERGE | SHF_STRINGS | SHF_INFO_LINK | SHF_GROUP | SHF_TLS;
    if (unlikely(shf & ~usual)) {
      if (shf & ~(usual | SHF_GNU_RETAIN | shfLarge | SHF_LINK_ORDER | SHF_COMPRESSED | SHF_EXCLUDE))
        fail(f, "a section flag");
      flags |= (shf & SHF_GNU_RETAIN ? SRetain | SRoot : 0) | (shf & shfLarge ? SLarge : 0) |
               (shf & SHF_LINK_ORDER ? SLinkOrder : 0);
      hasLinkOrder |= shf & SHF_LINK_ORDER;
      if (shf & SHF_COMPRESSED) {
        if (const char *problem = readCompressionHeader(f, s, name))
          return problem;
        flags |= SCompressed;
        if (shf & SHF_ALLOC)
          extra += alignTo(s.size, 16);
        else if (s.osec == OEhFrame && !relocatable)
          fail(f, "SHF_COMPRESSED without SHF_ALLOC in .eh_frame");
      }
    }
    if (ctx.arg.stripDebug && !(shf & SHF_ALLOC) && startsWith(name, ".debug")) {
      flags = 0;
      s.size = s.entsize = s.p2align = 0;
      s.type = SHT_PROGBITS;
      s.osec = OStripped;
    }
    if (s.osec == OEhFrame && !relocatable) {
      flags |= SEh;
    } else if (flags & SMerge && s.size && sh.entsize && !(flags & SLinkOrder) && ctx.arg.optimize) {
      flags |= SPieces;
      ++numMerges;
      if (flags & SNobits)
        fail(f, "a SHF_MERGE section without contents");
    }
    if (type >= SHT_INIT_ARRAY && type <= SHT_PREINIT_ARRAY)
      flags |= SRoot;
    if (s.osec >= OInit || s.osec == OInitArray) {
      if (isName(name, ".init") || isName(name, ".fini") || startsWith(name, ".init_array") || isName(name, ".jcr") ||
          startsWith(name, ".ctors") || startsWith(name, ".dtors"))
        flags |= SRoot;
      // glibc before 2.34 needs __libc_atexit and others.
      if (ctx.arg.gcSections && (!ctx.arg.zStartStopGC || startsWith(name, "__libc_")) && isCIdentifier(name)) {
        f.startStop.push(num);
        setFlag(ctx.hasStartStop);
      }
    }
    if (unlikely(keeps) && isKept(ctx, f, name, outFlags(flags)))
      flags |= SRoot;
    s.flags = flags;
    if (CopyRelocs)
      f.headers[num] = i;
    f.secIdx[i] = num++;
  }
  f.numSecs = num;
  if (extra)
    if (const char *problem = decompressAllocated(f, extra))
      return problem;
  f.state = alloc<atomic<u8>>(num);
  f.state[discardedSec].store(Discarded, relaxed);
  f.secOff = alloc<u64>(num);
  if (f.justSymbols)
    return nullptr;

  f.groups.reserve(numGroups);
  for (u32 i = 1; i < n; ++i) {
    const Shdr &sh = f.shdrs[i];
    if (likely(sh.type == SHT_PROGBITS))
      continue;
    if (sh.type == SHT_RELA) {
      if (sh.flags & SHF_EXCLUDE && !relocatable)
        continue;
      const u32 own = CopyRelocs ? f.secIdx[i] : noSec;
      if (sh.info >= n || !f.secIdx[sh.info])
        return save("relocation section (index " + std::to_string(i) + ") has invalid sh_info (" +
                    std::to_string(sh.info) + ")")
            .data();
      if (f.secIdx[sh.info] == discardedSec) {
        if (own)
          f.state[own].store(Discarded, relaxed);
        continue;
      }
      Sec &s = f.secs[f.secIdx[sh.info]];
      if (!inFile(sh.offset, sh.size, f.size))
        return "a section extends past the end of the file";
      if (s.relOff)
        return save(string(":(") + (names + f.shdrs[sh.info].name) +
                    "): multiple relocation sections to one section are not supported")
            .data();
      if (s.flags & SPieces) {
        s.flags &= ~SPieces;
        --numMerges;
      }
      s.relOff = sh.offset;
      s.numRel = sh.size / sizeof(Rela);
      if (own) {
        if (f.secs[own].flags)
          fail(f, "a flag of a section with relocations");
        f.secs[own].relOff = f.secIdx[sh.info];
        if (s.osec == OStripped)
          f.secs[own].osec = OStripped;
        s.flags |= SHasDependents;
        f.dependents.push({f.secIdx[sh.info], own});
      }
    } else if (sh.type == SHT_GROUP) {
      if (!inFile(sh.offset, sh.size, f.size))
        return "a section extends past the end of the file";
      if (sh.info >= f.numSyms)
        return "invalid symbol index";
      if (sh.size < 4)
        return "empty SHT_GROUP";
      const u8 *w = f.data + sh.offset;
      u32 flag = read<u32>(w), num = sh.size / 4 - 1, head = 0, prev = 0;
      if (flag > GRP_COMDAT)
        fail(f, "a section group flag");
      bool hasAlloc = false;
      for (u32 k = 1; k <= num; ++k) {
        u32 m = read<u32>(w + 4 * k);
        if (m >= n)
          return save("invalid section index in group: " + std::to_string(m)).data();
        hasAlloc |= f.secs[f.secIdx[m]].flags & SAlloc;
      }
      for (u32 k = 1; hasAlloc && k <= num; ++k)
        if (u32 s = f.secIdx[read<u32>(w + 4 * k)]; s >= firstSec) {
          (prev ? f.secs[prev].group : head) = s;
          prev = s;
        }
      if (prev)
        f.secs[prev].group = head;
      // The signature becomes a symbol id once the symbols have theirs.
      f.groups.push({flag ? u32(sh.info) : 0, true, u32(sh.offset + 4), num});
    }
  }

  for (u32 i = 1; hasLinkOrder && i < n; ++i) {
    const Shdr &sh = f.shdrs[i];
    if (!(sh.flags & SHF_LINK_ORDER) || !sh.link || f.secIdx[i] < firstSec)
      continue;
    u32 on = sh.link < n ? f.secIdx[sh.link] : noSec;
    if (on == noSec)
      return save("invalid sh_link index: " + std::to_string(sh.link)).data();
    f.secs[on].flags |= SHasDependents;
    f.dependents.push({on, f.secIdx[i]});
    setFlag(ctx.hasLinkOrder);
  }
  std::sort(f.dependents.begin(), f.dependents.end(),
            [](Dependent a, Dependent b) { return std::tie(a.on, a.sec) < std::tie(b.on, b.sec); });

  f.merges.reserve(numMerges);
  for (Sec *s = f.secs + firstSec, *e = f.secs + num; s != e; ++s) {
    if (s->type == SHT_NOTE && !s->group)
      s->flags |= SRoot;
    if (unlikely(hasLinkOrder) && (s->flags & (SLinkOrder | SRetain)) == SLinkOrder)
      s->flags &= ~SRoot;
    if (s->flags & SPieces) {
      s->relOff = f.merges.n;
      f.merges.push({s, f.data + s->off, 0, 0, nullptr, nullptr, nullptr, 0, 0});
    } else if (s->flags & SEh)
      f.ehs.push({s, {}, {}});
  }
  return nullptr;
}

template <class T> [[noreturn]] static void invalid(Ctx &ctx, const T &f, const string &what) {
  fatal(ctx, withoutRecovery(ctx, f.name() + ": invalid " + what));
}

// The section header index of symbol i, or 0, for a st_shndx that is reserved or invalid. After this, SHN_XINDEX is
// only used by symbols that have a section, and others have SHN_ABS as in lld.
[[gnu::noinline]] static u32 resolveIndex(Ctx &ctx, const ObjFile &f, u32 i) {
  const ElfSym &sym = f.syms[i];
  u32 shndx = sym.shndx < SHN_LORESERVE ? sym.shndx : 0;
  if (sym.shndx == SHN_XINDEX) {
    if (f.shndxTable)
      shndx = f.shndxTable[i];
    else
      error(ctx, f.name() + ": found an extended symbol index (" + std::to_string(i) +
                     "), but unable to locate the extended symbol index table");
  }
  if (shndx >= f.numShdrs) {
    fatalOrWarn(ctx, f.name() + ": invalid section index: " + std::to_string(shndx));
    shndx = 0;
  }
  if (!shndx && sym.shndx != SHN_ABS)
    overwrite(&sym.shndx, u16(SHN_ABS));
  return shndx;
}

static const char *digestSymbols(Ctx &ctx, ObjFile &f) {
  u32 first = f.firstGlobal, numGlobals = f.numSyms - first;
  const u32 plainEnd = std::min<u32>(f.numShdrs, SHN_LORESERVE); // resolveIndex() is for others

  f.localLen = alloc<u16>(first);
  f.localVA = alloc<u64>(first);
  const bool discardAll = ctx.arg.discard == Config::DiscardAll || ctx.arg.stripAll;
  bool at = false;
  for (u32 i = 0; i < first; ++i) {
    const ElfSym &sym = f.syms[i];
    if (sym.name >= f.strtabSize) {
      fatalOrWarn(ctx, f.name() + ": invalid symbol name offset");
      overwrite(&sym.name, 0u);
    }
    const bool undef = sym.shndx == SHN_UNDEF;
    u32 shndx = sym.shndx;
    if (unlikely(shndx >= plainEnd))
      shndx = resolveIndex(ctx, f, i);
    if (unlikely(sym.info >= STT_GNU_IFUNC)) {
      if (sym.binding() != STB_LOCAL)
        fatal(ctx, f.name() + ": non-local symbol (" + std::to_string(i) + ") found at index < .symtab's sh_info (" +
                       std::to_string(first) + ")");
      if (sym.type() == STT_GNU_IFUNC && !shndx)
        fail(f, "an STT_GNU_IFUNC symbol without a section");
    }
    f.localLen[i] = noName;
    if (sym.type() == STT_SECTION || undef || discardAll)
      continue;
    f.hasFile |= sym.type() == STT_FILE;
    const char *name = f.strtab + sym.name;
    if (name[0] == '.' && name[1] == 'L' && ctx.arg.discard != Config::DiscardNone &&
        (ctx.arg.discard == Config::DiscardLocals || f.secs[f.secIdx[shndx]].flags & SMerge))
      continue;
    u32 len = scanName(name, at);
    if (len >= noName)
      fail(f, "a symbol name longer than 65534 bytes");
    f.localLen[i] = len;
  }

  f.symId = alloc<u32>(numGlobals);
  f.symInfo = alloc<u8>(numGlobals);
  Name batch[nameBatch];
  u32 k = 0;
  for (u32 i = 0; i < numGlobals; ++i) {
    const ElfSym &sym = f.syms[first + i];
    if (sym.name >= f.strtabSize)
      invalid(ctx, f, "symbol name offset");
    u32 shndx = sym.shndx, bind = sym.binding(), type = sym.type();
    if (bind != STB_GLOBAL && bind != STB_WEAK && bind != STB_GNU_UNIQUE)
      f.checkGlobals = true;
    f.symInfo[i] = (sym.other & 3) |
                   (bind == STB_WEAK         ? IWeak
                    : bind == STB_GNU_UNIQUE ? IUnique
                                             : 0) |
                   (shndx != SHN_UNDEF ? IDefined : 0) | (type == STT_TLS ? ITls : 0);
    if (sym.other & ~3)
      fail(f, "a value of st_other");
    if (type == STT_SECTION)
      fail(f, "a global section symbol");
    f.checkGlobals |= shndx == SHN_UNDEF && type != STT_NOTYPE && type != STT_TLS;
    u32 header = shndx;
    if (unlikely(shndx >= plainEnd)) {
      header = shndx == SHN_COMMON ? 0 : resolveIndex(ctx, f, first + i);
      f.symInfo[i] |= shndx == SHN_COMMON ? ICommon : 0;
    }
    if (unlikely(type >= STT_TLS)) {
      f.definesTls |= shndx != SHN_UNDEF && type == STT_TLS;
      f.definesIfunc |= type == STT_GNU_IFUNC;
      if (type == STT_GNU_IFUNC && !header)
        fail(f, "an STT_GNU_IFUNC symbol without a section");
      if (type == STT_TLS && shndx == SHN_COMMON)
        fail(f, "a common STT_TLS symbol");
    }
    const char *name = f.strtab + sym.name;
    u32 len = scanName(name, at);
    if (unlikely(at)) // insertGlobal() interns it
      continue;
    batch[k++] = {name, len, 0, &f.symId[i]};
    if (k == nameBatch) {
      internBatch(ctx, batch, k);
      k = 0;
    }
  }
  internBatch(ctx, batch, k);
  for (Group &g : f.groups)
    if (g.sig)
      g.sig = g.sig >= first ? f.symId[g.sig - first] : intern(ctx, string_view(f.strtab + f.syms[g.sig].name));
  return nullptr;
}

static const char *digest(Ctx &ctx, ObjFile &f) {
  const Ehdr &eh = *(const Ehdr *)f.data;
  if (f.size > UINT32_MAX)
    return "a file of 4 GiB or more is not supported yet";
  if (!eh.shoff)
    return nullptr;
  if (eh.shentsize != sizeof(Shdr) || !inFile(eh.shoff, sizeof(Shdr), f.size))
    return "invalid section headers";
  f.shdrs = (const Shdr *)(f.data + eh.shoff);
  f.numShdrs = eh.shnum ? eh.shnum : f.shdrs[0].size;
  u32 names = eh.shstrndx == SHN_XINDEX ? u32(f.shdrs[0].link) : eh.shstrndx;
  if (!inFile(eh.shoff, u64(f.numShdrs) * sizeof(Shdr), f.size) || names >= f.numShdrs ||
      !(f.shstrtab = stringTable(f.data, f.size, f.shdrs[names])))
    return "invalid section headers";
  // Section names are visited in random order: read them once in memory order.
  u64 namesSize = f.shdrs[names].size;
  for (u64 i = 0; i < namesSize; i += 64)
    (void)*(volatile const char *)(f.shstrtab + i);
  for (u32 i = 0; i < f.numShdrs; ++i)
    if (f.shdrs[i].name >= namesSize)
      return "invalid section name";
  if (const char *problem = (ctx.arg.copyRelocs ? digestSections<true> : digestSections<false>)(ctx, f))
    return problem;
  return f.syms ? digestSymbols(ctx, f) : nullptr;
}

static const char *digest(Ctx &ctx, DsoFile &f) {
  const Ehdr &eh = *(const Ehdr *)f.data;
  if (!inFile(eh.shoff, u64(eh.shnum) * sizeof(Shdr), f.size))
    return "invalid section headers";
  if (eh.shoff && !eh.shnum)
    return "65280 or more section headers in a shared library are not supported yet";
  u64 strtabSize = 0;
  const Shdr *shdrs = (const Shdr *)(f.data + eh.shoff), *verdef = nullptr, *verneed = nullptr, *dynamic = nullptr;
  for (u32 i = 0; i < eh.shnum; ++i) {
    const Shdr &sh = shdrs[i];
    if (sh.type != SHT_NOBITS && !inFile(sh.offset, sh.size, f.size))
      return "invalid shared library";
    if (sh.type == SHT_DYNSYM) {
      f.syms = (const ElfSym *)(f.data + sh.offset);
      f.numSyms = sh.size / sizeof(ElfSym);
      f.firstGlobal = sh.info;
      strtabSize = sh.link < eh.shnum ? u64(shdrs[sh.link].size) : 0;
      if (!f.firstGlobal || f.firstGlobal > f.numSyms)
        return "invalid sh_info in symbol table";
      if (sh.link >= eh.shnum || !(f.strtab = stringTable(f.data, f.size, shdrs[sh.link])))
        return "invalid shared library";
    } else if (sh.type == SHT_GNU_versym)
      f.versym = (const u16 *)(f.data + sh.offset);
    else if (sh.type == SHT_GNU_verdef)
      verdef = &sh;
    else if (sh.type == SHT_GNU_verneed)
      verneed = &sh;
    else if (sh.type == SHT_DYNAMIC)
      dynamic = &sh;
  }
  if (f.versym && !f.numSyms)
    fatal(ctx, "SHT_GNU_versym should be associated with symbol table");
  auto section = [&](const Shdr *sh) { return "section [index " + std::to_string(sh - shdrs) + "] has "; };
  if (dynamic && dynamic->entsize != 16)
    return save(section(dynamic) + "invalid sh_entsize: expected 16, but got " + std::to_string(dynamic->entsize))
        .data();
  if (dynamic && dynamic->size % 16)
    return save(section(dynamic) + "an invalid sh_size (" + std::to_string(dynamic->size) +
                ") which is not a multiple of its sh_entsize (16)")
        .data();
  for (u64 i = 0; dynamic && i < dynamic->size / 16; ++i) {
    const u8 *d = f.data + dynamic->offset + 16 * i;
    if (u64 tag = read<u64>(d); (tag == DT_NEEDED || tag == DT_SONAME) && read<u64>(d + 8) >= strtabSize)
      invalid(ctx, f, tag == DT_NEEDED ? "DT_NEEDED entry" : "DT_SONAME entry");
    if (read<u64>(d) == DT_NEEDED)
      f.dtNeeded.push(f.strtab + read<u64>(d + 8));
    else if (read<u64>(d) == DT_SONAME)
      f.soname = f.strtab + read<u64>(d + 8);
  }
  auto set = [](Vec<const char *> &v, u32 idx, const char *name) {
    while (v.n <= idx)
      v.push(nullptr);
    v[idx] = name;
  };
  if (verdef) {
    const u8 *p = f.data + verdef->offset;
    for (u32 i = 0; i < verdef->info; ++i) {
      const Elf64_Verdef d = read<Elf64_Verdef>(p);
      set(f.verdefs, d.vd_ndx, f.strtab + read<u32>(p + d.vd_aux));
      p += d.vd_next;
    }
  }
  if (verneed) {
    const u8 *p = f.data + verneed->offset, *end = p + verneed->size;
    for (u32 i = 0; i < verneed->info; ++i) {
      if (p + sizeof(Elf64_Verneed) > end)
        fatal(ctx, withoutRecovery(ctx, f.name() + " has an invalid Verneed"));
      const Elf64_Verneed d = read<Elf64_Verneed>(p);
      const u8 *a = p + d.vn_aux;
      for (u32 j = 0; j < d.vn_cnt; ++j) {
        if (a + sizeof(Elf64_Vernaux) > end)
          fatal(ctx, withoutRecovery(ctx, f.name() + " has an invalid Vernaux"));
        const Elf64_Vernaux x = read<Elf64_Vernaux>(a);
        if (x.vna_name >= strtabSize)
          fatal(ctx, withoutRecovery(ctx, f.name() + " has a Vernaux with an invalid vna_name"));
        set(f.verneeds, x.vna_other & 0x7fff, f.strtab + x.vna_name);
        a += x.vna_next;
      }
      p += d.vn_next;
    }
  }

  f.symId = alloc<u32>(f.numSyms - f.firstGlobal);
  f.versionedId = alloc<u32>(f.numSyms - f.firstGlobal);
  Name batch[nameBatch];
  u32 k = 0;
  bool at;
  for (u32 i = f.firstGlobal; i < f.numSyms; ++i) {
    const ElfSym &sym = f.syms[i];
    if (sym.binding() == STB_LOCAL)
      invalid(ctx, f, string("local symbol '") + (f.strtab + sym.name) + "' in global part of symbol table");
    const char *name = f.strtab + sym.name;
    if (sym.name >= strtabSize)
      invalid(ctx, f, "symbol name offset");
    u32 len = scanName(name, at), g = i - f.firstGlobal;
    u16 ver = f.versionOf(i), idx = ver & 0x7fff;
    bool isUndef = sym.shndx == SHN_UNDEF, hasVersion = isUndef ? ver > VER_NDX_GLOBAL : ver != VER_NDX_GLOBAL;
    const Vec<const char *> &versions = isUndef ? f.verneeds : f.verdefs;
    if (hasVersion && (!idx || idx >= versions.n || !versions[idx]))
      continue; // addShared() reports it
    if (hasVersion) {
      u32 verLen = strlen(versions[idx]);
      char *full = alloc<char>(len + verLen + 2);
      memcpy(full, name, len);
      full[len] = '@';
      memcpy(full + len + 1, versions[idx], verLen);
      batch[k++] = {full, len + verLen + 1, 0, isUndef ? &f.symId[g] : &f.versionedId[g]};
    }
    if (isUndef ? !hasVersion : ver == idx)
      batch[k++] = {name, len, 0, &f.symId[g]};
    if (k + 2 > nameBatch) {
      internBatch(ctx, batch, k);
      k = 0;
    }
  }
  internBatch(ctx, batch, k);
  return nullptr;
}

// Digest order: shared libraries first, one of them would otherwise be the last to finish.

bool yauld::digestNext(Ctx &ctx) {
  for (u32 i; (i = ctx.nextDigest.fetch_add(1, relaxed)) < ctx.dsos.size() + ctx.objs.size() - 1;) {
    if (i < ctx.dsos.size() ? digestNow(ctx, *ctx.dsos[i]) : digestNow(ctx, *ctx.objs[i - ctx.dsos.size() + 1]))
      return true;
  }
  return false;
}

template <class T> bool yauld::digestNow(Ctx &ctx, T &f) {
  u8 free = 0;
  if (f.digestState.load(relaxed) || !f.digestState.compare_exchange_strong(free, 1, relaxed))
    return false;
  if constexpr (std::is_same_v<T, ObjFile>)
    mapThin(ctx, f);
  bool compatible = ctx.arch->accepts(*(const Ehdr *)f.data);
  if (const char *problem = compatible ? digest(ctx, f) : nullptr)
    failFile(ctx, f, problem);
  f.digestState.store(compatible ? 2 : 3, release);
  return true;
}
template bool yauld::digestNow(Ctx &ctx, ObjFile &);
template bool yauld::digestNow(Ctx &ctx, DsoFile &);

bool yauld::fileExists(const string &p) { return !access(p.c_str(), F_OK); }
string yauld::joinPath(const string &dir, string_view name) {
  if (dir.empty())
    return str(name);
  while (dir.ends_with('/') && name.starts_with('/'))
    name.remove_prefix(1);
  return dir + (dir.ends_with('/') || name.starts_with('/') ? "" : "/") + str(name);
}
static string chrooted(Ctx &ctx, const string &p) {
  return !ctx.arg.chroot.empty() && p[0] == '/' ? ctx.arg.chroot + p : p;
}

static ObjFile *newObj(const u8 *data, u64 size, string_view path, string_view member) {
  ObjFile *f = new (alloc<ObjFile>()) ObjFile{};
  f->data = data;
  f->size = size;
  f->path = path;
  f->member = member;
  return f;
}

// Whether it has the magic number. Checks what follows it.
static bool isElf(Ctx &ctx, const string &name, const u8 *p, u64 size) {
  if (size < SELFMAG || memcmp(p, ELFMAG, SELFMAG))
    return false;
  if (size < EI_NIDENT || (p[EI_DATA] != ELFDATA2LSB && p[EI_DATA] != ELFDATA2MSB))
    fatal(ctx, name + ": corrupted ELF file: invalid data encoding");
  if (p[EI_CLASS] != ELFCLASS32 && p[EI_CLASS] != ELFCLASS64)
    fatal(ctx, name + ": corrupted ELF file: invalid file class");
  if (size < (p[EI_CLASS] == ELFCLASS64 ? sizeof(Ehdr) : sizeof(Elf32_Ehdr)))
    fatal(ctx, name + ": corrupted ELF file: file is too short");
  return true;
}
static u16 elfType(const u8 *p) {
  return p[16 + (p[EI_DATA] == ELFDATA2MSB)] | p[17 - (p[EI_DATA] == ELFDATA2MSB)] << 8;
}
static bool isObject(string_view s) {
  return s.size() >= 20 && s.starts_with(ELFMAG) && elfType((const u8 *)s.data()) == ET_REL;
}

static bool isThin(const Mapped &m) { return m.size >= 8 && !memcmp(m.data, "!<thin>\n", 8); }
static bool isArchive(const Mapped &m) { return isThin(m) || (m.size >= 8 && !memcmp(m.data, "!<arch>\n", 8)); }

static void readMembers(Ctx &ctx, Mapped &m, bool wholeArchive) {
  string_view path = save(m.path);
  const char *base = (const char *)m.data;
  string_view longNames;
  auto malformed = [&](const string &why) {
    fatal(ctx, m.path + ": failed to parse archive: truncated or malformed archive (" + why + ")");
  };
  for (u64 pos = 8; pos < m.size;) {
    if (pos + 60 > m.size)
      malformed("remaining size of archive too small for next archive member header at offset " + std::to_string(pos));
    const char *h = base + pos;
    u64 size = strtoull(string(h + 48, 10).c_str(), nullptr, 10);
    pos += 60;
    string_view name(h, 16), data;
    bool special = name.starts_with("// ") || name.starts_with("/ ") || name.starts_with("/SYM64/");
    if (special || !isThin(m)) {
      if (size > m.size - pos)
        malformed("offset to next archive member past the end of the archive after member " +
                  str(name.substr(0, name.find('/'))));
      data = string_view(base + pos, size);
      pos += size + (size & 1);
    }
    if (name.starts_with("// ")) {
      longNames = data;
      continue;
    }
    if (special)
      continue;
    if (name[0] == '/') {
      u64 off = strtoull(string(name.substr(1)).c_str(), nullptr, 10);
      if (off >= longNames.size())
        fatal(ctx, m.path + ": invalid archive member name");
      name = longNames.substr(off);
      name = name.substr(0, name.find('\n'));
    }
    if (size_t e = name.find_last_of('/');
        e != string_view::npos && name.find_first_not_of(' ', e + 1) == string_view::npos)
      name = name.substr(0, e);
    if (isThin(m)) {
      m.members.push_back(newObj(nullptr, size, path, name));
      m.members.back()->thin = true;
      continue;
    }
    if (isBitcode(data))
      unsupported(ctx, m.path + "(" + str(name) + "): LLVM bitcode");
    const u8 *p = (const u8 *)data.data();
    bool isObj = isObject(data);
    if (wholeArchive && !isObj) {
      string fullName = m.path + "(" + str(name) + ")";
      fatal(ctx, fullName + (isElf(ctx, fullName, p, size) ? ": unknown file type" : ": not an ELF file"));
    }
    // The size of a member that is no object file is 0.
    m.members.push_back(newObj((const u8 *)data.data(), isObj ? size : 0, path, name));
  }
}

string yauld::findScript(Ctx &ctx, const string &name) {
  if (fileExists(name))
    return name;
  for (const string &dir : ctx.arg.searchPaths)
    if (string path = joinPath(dir, name); fileExists(path))
      return path;
  return "";
}

string yauld::findLibrary(Ctx &ctx, const Arg &a) {
  for (const string &dir : ctx.arg.searchPaths) {
    const string base = joinPath(dir, "");
    if (a.name[0] == ':') {
      if (fileExists(base + a.name.substr(1)))
        return base + a.name.substr(1);
    } else
      for (const char *ext : {".so", ".a"})
        if ((ext[1] == 'a' || !a.state.isStatic) && fileExists(base + "lib" + a.name + ext))
          return base + "lib" + a.name + ext;
  }
  return "";
}

static void openArg(Ctx &ctx, Arg &a) {
  if (!a.error.empty() || a.kind == Arg::Defsym)
    return;
  string path = a.kind < Arg::Library ? a.name : a.kind == Arg::Library ? findLibrary(ctx, a) : findScript(ctx, a.name);
  if (path.empty()) {
    a.error = (a.kind == Arg::Library ? "unable to find library -l" : "cannot find linker script ") + a.name;
    return;
  }
  a.file.path = chrooted(ctx, path);
  mapFile(a.file);
  if (!a.file.error && !a.state.isBinary && a.kind <= Arg::Library && isArchive(a.file))
    readMembers(ctx, a.file, a.state.wholeArchive);
}

static u32 addObj(Ctx &ctx, ObjFile *f) {
  f->id = ctx.objs.size();
  ctx.objs.push_back(f);
  return f->id;
}

// Makes an object that has the contents of a file as its .data. readFiles() sets the machine.
static ObjFile *wrapBinary(const Mapped &m) {
  string symbol = "_binary_" + m.path;
  for (char &c : symbol)
    if (!isalnum((unsigned char)c))
      c = '_';
  string strtab("\0.data\0.symtab\0.strtab\0", 24);
  Shdr shdrs[4] = {};
  shdrs[1] = {1, SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, 0, sizeof(Ehdr), m.size, 0, 0, 8, 0};
  ElfSym syms[4] = {};
  for (int i = 0; i < 3; ++i) {
    const u8 info = STB_GLOBAL << 4 | STT_OBJECT;
    syms[i + 1] = {u32(strtab.size()), info, STV_DEFAULT, u16(i == 2 ? SHN_ABS : 1), i ? m.size : 0, 0};
    strtab += symbol + (i == 0 ? "_start" : i == 1 ? "_end" : "_size") + '\0';
  }
  const u64 symOff = alignTo(sizeof(Ehdr) + m.size, 8), strOff = symOff + sizeof(syms),
            shOff = alignTo(strOff + strtab.size(), 8), size = shOff + sizeof(shdrs);
  shdrs[2] = {7, SHT_SYMTAB, 0, 0, symOff, sizeof(syms), 3, 1, 8, sizeof(ElfSym)};
  shdrs[3] = {15, SHT_STRTAB, 0, 0, strOff, strtab.size(), 0, 0, 1, 0};
  Ehdr eh = {};
  memcpy(eh.ident, ELFMAG "\2\1\1", 7);
  eh.shoff = shOff;
  eh.shentsize = sizeof(Shdr);
  eh.shnum = 4;
  eh.shstrndx = 3;
  u8 *p = alloc<u8>(size + 16);
  memcpy(p, &eh, sizeof(eh));
  if (m.size)
    memcpy(p + sizeof(Ehdr), m.data, m.size);
  memcpy(p + symOff, syms, sizeof(syms));
  memcpy(p + strOff, strtab.data(), strtab.size());
  memcpy(p + shOff, shdrs, sizeof(shdrs));
  ObjFile *f = newObj(p, size, save(m.path), {});
  f->isBinary = true;
  return f;
}

bool yauld::isUnder(string path, const string &dir) {
  struct stat want, st;
  if (dir.empty() || stat(dir.c_str(), &want))
    return false;
  for (;;) {
    if (!stat(path.empty() ? "/" : path.c_str(), &st) && st.st_dev == want.st_dev && st.st_ino == want.st_ino)
      return true;
    size_t slash = path.rfind('/');
    if (slash == string::npos)
      return false;
    path.resize(slash);
  }
}

static bool checkInput(Ctx &ctx, const Mapped &m) {
  if (m.error)
    error(ctx, "cannot open " + m.path + ": " + strerror(m.error));
  else if (ctx.seenDependencies.insert(m.path).second)
    ctx.dependencies.push_back(m.path);
  return !m.error;
}
bool yauld::mapInput(Ctx &ctx, Mapped &m) {
  m.path = chrooted(ctx, m.path);
  mapFile(m);
  return checkInput(ctx, m);
}

static void addFile(Ctx &ctx, Arg &a) {
  if (a.kind == Arg::Defsym)
    return readDefsym(ctx, save(a.name));
  if (!a.error.empty() && a.kind >= Arg::Library) { // SEARCH_DIR may have added directories
    a.error.clear();
    openArg(ctx, a);
  }
  if (!a.error.empty())
    return a.kind == Arg::Library ? errorWithScript(ctx, a.error, "missing-lib", a.name) : error(ctx, a.error);
  Mapped &m = a.file;
  if (!checkInput(ctx, m))
    return;
  if (a.kind > Arg::Library)
    return readLinkerScript(ctx, a);
  string_view head((const char *)m.data, std::min<u64>(m.size, 20)), path = save(m.path);
  auto nextOrder = [&] {
    ctx.lastOrder += !a.group || a.group != ctx.lastGroup;
    ctx.lastGroup = a.group;
    return ctx.lastOrder;
  };
  if (a.kind == Arg::JustSymbols) {
    if (!isElf(ctx, m.path, m.data, m.size))
      fatal(ctx, m.path + ": not an ELF file");
    ObjFile *f = newObj(m.data, m.size, path, {});
    f->order = nextOrder();
    f->justSymbols = true;
    ctx.items.push_back({InputItem::Obj, addObj(ctx, f)});
    return;
  }
  if (a.state.isBinary) {
    ctx.hasBinary = true;
    ObjFile *f = wrapBinary(m);
    f->order = nextOrder();
    ctx.inputBytes += f->size;
    ctx.items.push_back({InputItem::Obj, addObj(ctx, f)});
    return;
  }
  if (isArchive(m)) {
    u32 order = nextOrder();
    std::vector<u32> &shared = ctx.archives[m.path];
    std::vector<u32> members;
    if (shared.empty() || a.state.wholeArchive) {
      ctx.inputBytes += m.size;
      for (ObjFile *f : m.members)
        if (!f->size)
          warn(ctx, m.path + ": archive member '" + str(f->member) + "' is neither ET_REL nor LLVM bitcode");
        else
          ctx.objs[members.emplace_back(addObj(ctx, f))]->order = order;
      if (!a.state.wholeArchive)
        shared = members;
    } else
      members = shared;
    ctx.archiveUses.push_back({m.path, members.size()});
    for (u32 id : members)
      ctx.items.push_back({a.state.wholeArchive ? InputItem::Obj : InputItem::Lazy, id});
    return;
  }
  ctx.inputBytes += m.size;
  if (isElf(ctx, m.path, m.data, m.size)) {
    u16 type = elfType(m.data);
    if (type == ET_REL) {
      ObjFile *f = newObj(m.data, m.size, path, {});
      f->order = nextOrder();
      ctx.items.push_back({a.inLib ? InputItem::Lazy : InputItem::Obj, addObj(ctx, f)});
      return;
    }
    if (type == ET_DYN) {
      if (a.state.isStatic)
        return errorOrWarn(ctx, "attempted static link of dynamic object " + m.path);
      DsoFile *f = new (alloc<DsoFile>()) DsoFile{};
      f->data = m.data;
      f->size = m.size;
      f->path = path;
      f->soname = a.kind == Arg::Library ? path.substr(path.rfind('/') + 1) : path;
      f->asNeeded = a.state.asNeeded;
      f->id = ctx.dsos.size();
      f->order = nextOrder();
      ctx.items.push_back({InputItem::Dso, f->id});
      ctx.dsos.push_back(f);
      return;
    }
    return errorOrWarn(ctx, m.path + ": unknown file type");
  }
  if (isBitcode(head))
    unsupported(ctx, m.path + ": LLVM bitcode");
  readLinkerScript(ctx, a);
}

void yauld::addInput(Ctx &ctx, Arg &a) {
  openArg(ctx, a);
  addFile(ctx, a);
}

// Sizes the arrays by symbol id for the input files. They keep their contents.
static void allocSymbols(Ctx &ctx) {
  u32 used = std::min(ctx.symBound, ctx.nextSymId.load(relaxed));
  ctx.symBound = ctx.inputBytes / 12 + 65536 + idBatch * ctx.pool.numThreads;
  auto grow = [&]<class T>(T *&p) {
    T *old = p;
    p = allocBound<T>(ctx.symBound);
    if (old)
      memcpy((void *)p, (void *)old, used * sizeof(T));
  };
  grow(ctx.symKeys);
  grow(ctx.symState);
  grow(ctx.symDef);
  grow(ctx.symFlags);
  grow(ctx.symSec);
  grow(ctx.symVA);
}

void yauld::findDependentLibraries(Ctx &ctx, const ObjFile &f) {
  for (u32 i = 1; i < f.numShdrs; ++i) {
    const Shdr &sh = f.shdrs[i];
    const char *p = (const char *)f.data + sh.offset, *end = p + sh.size;
    if (sh.type != shtLlvmDependentLibraries || p == end)
      continue;
    if (end[-1]) {
      errorOrWarn(ctx, f.name() +
                           ": corrupted dependent libraries section (unterminated string): " + (f.shstrtab + sh.name));
      continue;
    }
    for (; ctx.arg.dependentLibraries && p < end; p += strlen(p) + 1) {
      Arg a{p, Arg::Library, ctx.arg.lastState, ctx.arg.lastInLib};
      if (*p != ':')
        openArg(ctx, a);
      if (*p == ':' || !a.error.empty()) {
        a.name.insert(0, ":");
        a.error.clear();
        openArg(ctx, a);
      }
      if (!a.error.empty() && fileExists(p)) {
        a = {p, Arg::File, ctx.arg.lastState, ctx.arg.lastInLib};
        openArg(ctx, a);
      }
      if (a.error.empty())
        ctx.dependentLibraries.push_back(std::move(a));
      else
        error(ctx, f.name() + ": unable to find library from dependent library specifier: " + p);
    }
  }
}

void yauld::addDependentLibraries(Ctx &ctx) {
  if (ctx.dependentLibraries.empty())
    return;
  for (Arg &a : std::exchange(ctx.dependentLibraries, {}))
    addFile(ctx, a);
  allocSymbols(ctx);
}

void yauld::readFiles(Ctx &ctx, std::vector<Arg> &args) {
  for (string_view s : knownClasses) {
    if (!s.empty())
      ctx.classOf[s] = ctx.classNames.size();
    ctx.classNames.push_back(s);
  }
  ctx.pool.start(ctx, std::min(ctx.arg.threads, maxThreads));

  // lld loads these at once, and the others later.
  std::stable_partition(args.begin(), args.end(), [](const Arg &a) { return a.kind == Arg::JustSymbols; });

  // An archive that is listed again shares its members.
  std::unordered_map<string, u32> firstUse;
  std::vector<u32> same(args.size());
  for (u32 i = 0; i < args.size(); ++i) {
    const Arg &a = args[i];
    string key = a.state.isBinary ? "-b " : "";
    key += (a.kind == Arg::File ? "" : a.state.isStatic ? "-Bstatic -l" : "-l") + a.name;
    same[i] = a.state.wholeArchive || !a.error.empty() || (a.kind != Arg::File && a.kind != Arg::Library)
                  ? i
                  : firstUse.try_emplace(key, i).first->second;
  }
  parallelFor(ctx, args.size(), [&](size_t i) {
    if (same[i] == i)
      openArg(ctx, args[i]);
  });
  for (u32 i = 0; i < args.size(); ++i) {
    if (same[i] == i)
      continue;
    Mapped &m = args[i].file = args[same[i]].file;
    args[i].error = args[same[i]].error;
    // An object has contents of its own, which overwrite() may change.
    if (!m.error && isObject({(const char *)m.data, m.size}))
      mapFile(m);
  }
  bool hasInput = false;
  Arg *script = nullptr, *defaultScript = nullptr;
  for (Arg &a : args) {
    hasInput |= a.kind <= Arg::Library;
    if (a.kind == Arg::DefaultScript && a.error.empty())
      defaultScript = &a;
    else
      addFile(ctx, a);
    if (a.kind == Arg::Script && a.error.empty())
      script = &a;
  }
  if (defaultScript && !script)
    addFile(ctx, *defaultScript);
  collectPatterns(ctx);
  if (ctx.items.empty() && !hasInput && !ctx.e.count)
    error(ctx, "no input files");
  checkErrors(ctx);
  // lld: inferMachineType
  bool inferred = !ctx.arch;
  for (size_t i = 0; inferred && !ctx.osabi && i < ctx.items.size(); ++i) {
    InputItem it = ctx.items[i];
    if (it.kind != InputItem::Dso && ctx.objs[it.id]->isBinary)
      continue;
    if (it.kind != InputItem::Dso)
      mapThin(ctx, *ctx.objs[it.id]);
    const u8 *p = it.kind == InputItem::Dso ? ctx.dsos[it.id]->data : ctx.objs[it.id]->data;
    ctx.osabi = p[EI_OSABI];
    if (!ctx.arch && !(ctx.arch = findArch(*(const Ehdr *)p)))
      unsupported(ctx, "the machine type " + std::to_string(((const Ehdr *)p)->machine));
  }

  if (!ctx.arch)
    fatal(ctx, "target emulation unknown: -m or at least one .o file required");
  for (u32 i = 1; ctx.hasBinary && i < ctx.objs.size(); ++i)
    if (ObjFile *f = ctx.objs[i]; f->isBinary)
      ((Ehdr *)f->data)->machine = ctx.arch->machine;
  if (ctx.osabi == ELFOSABI_OPENBSD)
    unsupported(ctx, "ELFOSABI_OPENBSD");

  allocSymbols(ctx);
  u32 n = std::bit_ceil(u32(ctx.inputBytes / 1024 | 1023));
  ctx.symBuckets = allocBound<atomic<u32>>(n);
  ctx.symBucketMask = n - 1;
}
