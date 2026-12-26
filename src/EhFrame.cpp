//===- EhFrame.cpp - .eh_frame and .eh_frame_hdr --------------------------===//

// Merges equal CIEs and gives CIEs and live FDEs offsets. All CIEs precede the FDEs. Writes .eh_frame and
// .eh_frame_hdr.

#include "EhFrame.h"
#include "Arch.h"
#include "Diagnostics.h"
#include "GotRelax.h"
#include "InputFiles.h"
#include "Layout.h"
#include "LinkerScript.h"
#include "OutputSections.h"
#include "Relocations.h"
#include <algorithm>
#include <bitset>

using namespace yauld;

// DW_EH_PE_*
constexpr u8 ehAbsolute = 0;
constexpr u8 ehPcRelative = 0x10;
constexpr u8 ehAligned = 0x50;
constexpr u8 ehApplicationMask = 0x70;

namespace {
// Reads the encoding of the addresses in FDEs from a CIE. Like lld's, it goes on after an error.
class EhReader {
public:
  EhReader(Ctx &ctx, const ObjFile &file, const Sec &sec, const EhPiece &cie)
      : ctx(ctx), file(file), sec(sec), pos(file.data + sec.off + cie.off), end(pos + cie.size) {}
  u8 fdeEncoding();

private:
  void corrupt(const u8 *at, const string &why) {
    const u64 off = at - (file.data + sec.off);
    errorOrWarn(ctx, "corrupted .eh_frame: " + why + "\n>>> defined in " + placeOf(ctx, file, &sec, off));
  }
  u8 readByte();
  void skipLeb128();
  string_view readString();
  string_view readAugmentation();
  void skipPersonality();

  Ctx &ctx;
  const ObjFile &file;
  const Sec &sec;
  const u8 *pos;
  const u8 *end;
};
} // namespace

u8 EhReader::readByte() {
  if (pos < end)
    return *pos++;
  corrupt(pos, "unexpected end of CIE");
  return 0;
}

void EhReader::skipLeb128() {
  const u8 *start = pos;
  while (pos < end)
    if (!(*pos++ & 0x80))
      return;
  corrupt(start, "corrupted CIE (failed to read LEB128)");
}

string_view EhReader::readString() {
  const string_view s((const char *)pos, strnlen((const char *)pos, end - pos));
  if (pos + s.size() == end) {
    corrupt(pos, "corrupted CIE (failed to read string)");
    return "";
  }
  pos += s.size() + 1;
  return s;
}

// Reads the augmentation string and skips what is between it and the augmentation data.
string_view EhReader::readAugmentation() {
  pos += 8; // length and CIE id
  const u8 version = readByte();
  if (version != 1 && version != 3) {
    corrupt(pos - 1, "FDE version 1 or 3 expected, but got " + std::to_string(version));
    return "";
  }
  const string_view augmentation = readString();
  skipLeb128(); // code alignment factor
  skipLeb128(); // data alignment factor
  // return address register
  if (version == 1)
    readByte();
  else
    skipLeb128();
  return augmentation;
}

void EhReader::skipPersonality() {
  const u8 encoding = readByte();
  const u32 size = ehPointerSize(encoding);
  if ((encoding & 0xf0) == ehAligned)
    corrupt(pos - 1, "DW_EH_PE_aligned encoding is not supported");
  else if (!size)
    corrupt(pos - 1, "unknown FDE encoding");
  else if (size >= end - pos)
    corrupt(pos - 1, "corrupted CIE");
  else
    pos += size;
}

// Returns the DW_EH_PE_* that the augmentation has for the addresses. (lld: EhReader::getFdeEncoding)
u8 EhReader::fdeEncoding() {
  const string_view augmentation = readAugmentation();
  for (char c : augmentation) {
    switch (c) {
    case 'R':
      return readByte();
    case 'z':
      skipLeb128();
      break;
    case 'L':
      readByte();
      break;
    case 'P':
      skipPersonality();
      break;
    case 'B':
    case 'S':
    case 'G':
      break;
    default:
      corrupt((const u8 *)augmentation.data(), "unknown .eh_frame augmentation string: " + str(augmentation));
      return ehAbsolute;
    }
  }
  return ehAbsolute;
}

namespace {
// CIEs are equal if they have the same bytes and personality function.
struct CieKey {
  string_view bytes;
  u64 personality; // symbol id, or for a local symbol its file and index
  bool operator==(const CieKey &) const = default;
  u32 hash() const { return DenseHash<string_view>()(bytes) ^ mixBits(personality); }
};
} // namespace

static CieKey keyOf(const ObjFile &file, const Sec &sec, const EhPiece &cie) {
  const string_view bytes((const char *)file.data + sec.off + cie.off, cie.size);
  if (cie.rel == noRel)
    return {bytes, 0};
  const u32 symIndex = file.rels(&sec)[cie.rel].sym;
  if (symIndex >= file.firstGlobal)
    return {bytes, file.symId[symIndex - file.firstGlobal]};
  return {bytes, u64(file.id) << 32 | symIndex};
}

template <bool IsBigEndian> static void splitEh(Ctx &ctx, ObjFile &file, EhSec &eh) {
  Sec &sec = *eh.sec;
  const u8 *data = file.data + sec.off;
  const Rela *rels = file.rels(&sec);
  u32 offset = 0;
  auto corrupt = [&](const char *problem) {
    const string msg =
        string("corrupted .eh_frame: ") + problem + "\n>>> defined in " + placeOf(ctx, file, &sec, offset);
    fatal(ctx, withoutRecovery(ctx, msg));
  };
  // As in lld, this includes the relocations of dropped functions.
  std::bitset<1024> isValid; // by type
  for (u32 i = 0; i < sec.numRel; ++i) {
    const u32 type = rels[i].type;
    if (type < isValid.size() && isValid[type])
      continue;
    if (checkEhReloc(ctx, file, sec, i) && type < isValid.size())
      isValid.set(type);
  }
  // The output of -r may have them in another order.
  auto precedes = [](const Rela &a, const Rela &b) { return a.offset < b.offset; };
  if (unlikely(!std::is_sorted(rels, rels + sec.numRel, precedes))) {
    if (ctx.arg.copyRelocs)
      unsupported(ctx, file.name() + ": --emit-relocs for .eh_frame with unsorted relocations");
    makeWritable(rels, sec.numRel * sizeof(Rela));
    std::stable_sort((Rela *)rels, (Rela *)rels + sec.numRel, precedes);
  }

  // Most FDEs have two relocations: for the function and for its exception table.
  eh.fdes.reserve(sec.numRel / 2 + 1);
  u32 rel = 0;
  while (offset < sec.size) {
    if (sec.size - offset < 4)
      corrupt("CIE/FDE too small");
    u64 size = read<u32>(data + offset, IsBigEndian);
    // A terminator
    if (!size)
      break;
    size += 4;
    if (size > sec.size - offset)
      corrupt(size == u64(UINT32_MAX) + 4 ? "CIE/FDE too large" : "CIE/FDE ends past the end of the section");
    if (size < 8)
      corrupt("CIE is too small");

    while (rel < sec.numRel && rels[rel].offset < offset)
      ++rel;
    const bool hasRel = rel < sec.numRel && rels[rel].offset < offset + size;
    EhPiece piece{offset, u32(size), hasRel ? rel : noRel, 0, dead};

    // The second word is 0 in a CIE. In an FDE, it is the distance back to its CIE.
    if (u32 id = read<u32>(data + offset + 4, IsBigEndian)) {
      const u32 cieOffset = offset + 4 - id;
      const EhPiece *cie =
          std::partition_point(eh.cies.begin(), eh.cies.end(), [=](auto &c) { return c.off < cieOffset; });
      if (cie == eh.cies.end() || cie->off != cieOffset)
        corrupt("invalid CIE reference");
      piece.cie = cie - eh.cies.begin();
      eh.fdes.push(piece);
    } else {
      eh.cies.push(piece);
    }
    offset += size;
  }
  eh.end = offset;
}

// Splits an .eh_frame section into CIEs and FDEs. (lld: EhInputSection::split)
void yauld::splitEh(Ctx &ctx, ObjFile &file, EhSec &eh) {
  if (ctx.arch->elf.isBigEndian)
    ::splitEh</*IsBigEndian=*/true>(ctx, file, eh);
  else
    ::splitEh</*IsBigEndian=*/false>(ctx, file, eh);
}

void yauld::layoutCies(Ctx &ctx) {
  if (!synSec(ctx, SynEhFrame).type)
    return;
  DenseMap<CieKey, u32> offsets;
  u32 &size = ctx.ciesSize;
  u8 p2align = 0;
  for (ObjFile *file : ctx.liveObjs)
    for (EhSec &eh : file->ehs) {
      if (!(file->stateOf(eh.sec) & Live))
        continue;
      p2align = std::max(p2align, eh.sec->p2align);
      for (EhPiece &cie : eh.cies) {
        const auto [it, isNew] = offsets.try_emplace(keyOf(*file, *eh.sec, cie), size);
        cie.cie = it->second;
        // Only the first one of equal CIEs is written.
        if (!isNew)
          continue;
        cie.out = size;
        size += cie.size;
        const u8 encoding = EhReader(ctx, *file, *eh.sec, cie).fdeEncoding();
        ctx.fdeEncodings[cie.out] = encoding;
        const u8 application = encoding & ehApplicationMask;
        if (application != ehAbsolute && application != ehPcRelative)
          errorOrWarn(ctx, "unknown FDE size encoding");
      }
    }
  // Descriptions may have SUBALIGN.
  if (!ctx.script->hasDescriptions)
    synSec(ctx, SynEhFrame).p2align = p2align;
}

u64 yauld::layoutEhFrame(Ctx &ctx) {
  u64 size = ctx.ciesSize;
  std::vector<u64> firstOffset; // of the FDEs, by position in liveObjs
  for (const ObjFile *file : ctx.liveObjs) {
    firstOffset.push_back(size);
    ctx.firstFde.push(ctx.numFdes);
    size += file->ehSize;
    ctx.numFdes += file->numFdes;
  }
  if (size > INT32_MAX)
    unsupported(ctx, ".eh_frame of 2 GiB or more");
  parallelFor(ctx, ctx.liveObjs.size, [&](size_t pos) {
    for (EhSec &eh : ctx.liveObjs[pos]->ehs)
      for (EhPiece &fde : eh.fdes)
        if (fde.out != dead)
          fde.out += firstOffset[pos];
  });
  constexpr u32 terminatorSize = 4;
  return size + terminatorSize;
}

// Returns the last piece that starts at the offset or before it, or null.
static const EhPiece *lastPieceBefore(const Vec<EhPiece> &pieces, u64 off) {
  const EhPiece *next = std::upper_bound(pieces.begin(), pieces.end(), off,
                                         [](u64 off, const EhPiece &piece) { return off < piece.off; });
  return next == pieces.begin() ? nullptr : next - 1;
}

u64 yauld::ehOffset(const ObjFile &file, const Sec &sec, u64 off) {
  const auto eh = std::find_if(file.ehs.begin(), file.ehs.end(), [&](const EhSec &eh) { return eh.sec == &sec; });
  if (eh == file.ehs.end())
    return off;
  const EhPiece *piece = lastPieceBefore(eh->fdes, off);
  if (!piece || piece->off + piece->size <= off)
    piece = lastPieceBefore(eh->cies, off);
  if (!piece)
    return off;
  const u64 start = piece->out == dead ? 0 : piece->out;
  return start + (off - piece->off);
}

// Writing

// Copies a CIE or FDE and relocates it.
template <bool IsBigEndian>
static void copyEhPiece(Ctx &ctx, const ObjFile &file, const Sec &sec, const EhPiece &piece) {
  u8 *at = synAt(ctx, SynEhFrame) + piece.out;
  ctx.out.prepare(at - ctx.out.buf, piece.size);
  memcpy(at, file.data + sec.off + piece.off, piece.size);
  // The size may include padding.
  write<u32>(at, piece.size - 4, IsBigEndian);
  if (piece.rel == noRel)
    return;

  const Rela *rels = file.rels(&sec);
  const Rela *begin = rels + piece.rel;
  const Rela *end = begin;
  while (end != rels + sec.numRel && end->offset < piece.off + piece.size)
    ++end;
  ctx.arch->relocate(ctx, file, sec, begin, end, at - piece.off, synAddr(ctx, SynEhFrame) + piece.out - piece.off);
}

namespace {
// An FdeEntry before it is known whether 32 bits are enough
struct WideFdeEntry {
  i64 pc; // INT64_MAX if the FDE covers nothing
  i64 fde;
};
} // namespace

// Whether relocations change the size of the range of an FDE, which is 0 in the input. offset: of the field in the
// section (lld: hasZeroPcRange)
static bool isRangeRelocated(Ctx &ctx, const ObjFile &file, const Sec &sec, const EhPiece &fde, u64 offset, u32 size) {
  if (ctx.arch->machine != EM_RISCV || fde.rel == noRel)
    return false;
  const Rela *rels = file.rels(&sec);
  u32 numRels = 0;
  u64 values[2];
  for (u32 i = fde.rel; i < sec.numRel && rels[i].offset < offset + size; ++i) {
    if (rels[i].offset < offset)
      continue;
    if (numRels < 2)
      values[numRels] = targetVA(ctx, file, rels[i], symbolVA(ctx, file, rels[i].sym));
    ++numRels;
  }
  return numRels && !(numRels == 2 && values[0] == values[1]);
}

// Calls fn(eh, fde, entry) for the live FDEs of a file. (lld: EhFrameHeader::forEachFde)
static void forEachFde(Ctx &ctx, const ObjFile &file, auto fn) {
  const u64 headerVA = synAddr(ctx, SynEhFrameHdr);
  const bool hasHeader = synOut(ctx, SynEhFrameHdr);
  for (const EhSec &eh : file.ehs) {
    const Sec &sec = *eh.sec;
    const u8 *data = file.data + sec.off;
    const Rela *rels = file.rels(&sec);
    // The size of the addresses in the FDEs of the last CIE, or 0 if it is not known
    u32 pointerSize = 0;
    u32 lastCie = ~0u;
    for (const EhPiece &fde : eh.fdes) {
      if (fde.out == dead)
        continue;
      if (!hasHeader) {
        fn(eh, fde, WideFdeEntry{});
        continue;
      }

      if (fde.cie != lastCie) {
        lastCie = fde.cie;
        pointerSize = ehPointerSize(ctx.fdeEncodings.find(eh.cies[fde.cie].cie)->second);
      }
      const u8 *rangeSize = data + fde.off + 8 + pointerSize;
      const bool hasRange = pointerSize && fde.size >= 8 + 2 * pointerSize;
      const bool isZero =
          hasRange && std::all_of(rangeSize, rangeSize + pointerSize, [](u8 byte) { return byte == 0; });
      if (isZero && !isRangeRelocated(ctx, file, sec, fde, rangeSize - data, pointerSize)) {
        fn(eh, fde, WideFdeEntry{INT64_MAX, 0});
        continue;
      }
      const Rela &rel = rels[fde.rel];
      const i64 pc = addressOf(symbolVA(ctx, file, rel.sym)) + rel.addend - headerVA;
      const i64 fdeOff = synOut(ctx, SynEhFrame)->addr + fde.out - headerVA;
      fn(eh, fde, WideFdeEntry{pc, fdeOff});
    }
  }
}

template <bool IsBigEndian> static void writeEhFrame(Ctx &ctx, u32 pos) {
  const ObjFile &file = *ctx.liveObjs[pos];
  for (const EhSec &eh : file.ehs)
    for (const EhPiece &cie : eh.cies)
      if (cie.out != dead)
        copyEhPiece<IsBigEndian>(ctx, file, *eh.sec, cie);

  u8 *ehFrame = synAt(ctx, SynEhFrame);
  FdeEntry *entry = ctx.fdeEntries + ctx.firstFde[pos];
  forEachFde(ctx, file, [&](const EhSec &eh, const EhPiece &fde, const WideFdeEntry &wide) {
    copyEhPiece<IsBigEndian>(ctx, file, *eh.sec, fde);
    write<u32>(ehFrame + fde.out + 4, fde.out + 4 - eh.cies[fde.cie].cie, IsBigEndian);
    if (ctx.isEhFrameHdrWide)
      return;
    if (unlikely(wide.pc != i32(wide.pc) && wide.pc != INT64_MAX))
      unsupported(ctx, file.name() + ": an FDE for an address that is not in the image");
    // writeEhFrameHdr() drops the entries of FDEs that cover nothing.
    *entry++ = {i32(std::min<i64>(wide.pc, INT32_MAX)), i32(wide.fde)};
  });
}

// Writes the CIEs and FDEs of a file, and its entries for .eh_frame_hdr to ctx.fdeEntries.
void yauld::writeEhFrame(Ctx &ctx, u32 pos) {
  if (ctx.arch->elf.isBigEndian)
    ::writeEhFrame</*IsBigEndian=*/true>(ctx, pos);
  else
    ::writeEhFrame</*IsBigEndian=*/false>(ctx, pos);
}

bool yauld::updateEhFrameHdr(Ctx &ctx) {
  if (!synOut(ctx, SynEhFrameHdr))
    return false;
  ctx.isEhFrameHdrWide = false;
  if (isSmallImage(ctx))
    return false;
  assignValues(ctx);
  const i64 ehFrame = synOut(ctx, SynEhFrame)->addr - synAddr(ctx, SynEhFrameHdr) - 4;
  atomic<bool> isWide = ehFrame != i32(ehFrame);
  parallelFor(ctx, ctx.liveObjs.size, [&](size_t i) {
    forEachFde(ctx, *ctx.liveObjs[i], [&](const EhSec &, const EhPiece &, const WideFdeEntry &entry) {
      if (entry.pc != INT64_MAX && (entry.pc != i32(entry.pc) || entry.fde != i32(entry.fde)))
        isWide.store(true, relaxed);
    });
  });
  ctx.isEhFrameHdrWide = isWide;
  // It never shrinks, as the addresses could alternate otherwise.
  const u64 size = 16 + sizeof(WideFdeEntry) * u64(ctx.numFdes);
  if (!isWide || synSec(ctx, SynEhFrameHdr).size >= size)
    return false;
  resizeSynthetic(ctx, SynEhFrameHdr, size);
  return true;
}

// Sorts the entries by address. They consist of a few sorted runs, because the files are mostly in the order of the
// output. Returns the sorted array, which is ctx.fdeEntries or a new one.
static FdeEntry *sortFdeEntries(Ctx &ctx) {
  auto isLess = [](const FdeEntry &a, const FdeEntry &b) { return a.pc < b.pc; };
  std::vector<u32> runs{0}; // where each run starts, and then the end
  for (u32 i = 1; i < ctx.numFdes; ++i)
    if (isLess(ctx.fdeEntries[i], ctx.fdeEntries[i - 1]))
      runs.push_back(i);
  runs.push_back(ctx.numFdes);

  FdeEntry *from = ctx.fdeEntries;
  FdeEntry *to = alloc<FdeEntry>(ctx.numFdes);
  while (runs.size() > 2) {
    // Merge each two runs.
    std::vector<u32> merged;
    for (size_t i = 0; i + 1 < runs.size(); i += 2) {
      const u32 begin = runs[i];
      const u32 middle = runs[i + 1];
      const u32 end = i + 2 < runs.size() ? runs[i + 2] : middle;
      std::merge(from + begin, from + middle, from + middle, from + end, to + begin, isLess);
      merged.push_back(begin);
    }
    merged.push_back(ctx.numFdes);
    runs.swap(merged);
    std::swap(from, to);
  }
  return from;
}

// Writes .eh_frame_hdr with fields of 64 bits.
static void writeWideEhFrameHdr(Ctx &ctx) {
  std::vector<WideFdeEntry> entries;
  for (const ObjFile *file : ctx.liveObjs)
    forEachFde(ctx, *file, [&](const EhSec &, const EhPiece &, const WideFdeEntry &entry) {
      if (entry.pc != INT64_MAX)
        entries.push_back(entry);
    });
  std::stable_sort(entries.begin(), entries.end(),
                   [](const WideFdeEntry &a, const WideFdeEntry &b) { return a.pc < b.pc; });
  auto hasSamePc = [](const WideFdeEntry &a, const WideFdeEntry &b) { return a.pc == b.pc; };
  entries.erase(std::unique(entries.begin(), entries.end(), hasSamePc), entries.end());

  const u64 off = ctx.syn[SynEhFrameHdr].off;
  const u64 size = synSec(ctx, SynEhFrameHdr).size;
  const u64 entriesSize = entries.size() * sizeof(WideFdeEntry);
  u8 *at = ctx.out.buf + off;
  ctx.out.prepare(off, size);
  write<u32>(at, 0x3c031c01); // version 1; DW_EH_PE_pcrel | sdata8, udata4, datarel | sdata8
  write<u64>(ctx, at + 4, synOut(ctx, SynEhFrame)->addr - synAddr(ctx, SynEhFrameHdr) - 4);
  write<u32>(ctx, at + 12, entries.size());
  writeArray(ctx, at + 16, (const i64 *)entries.data(), entriesSize / sizeof(i64));
  ctx.out.fillGap(off + 16 + entriesSize, off + size);
}

// lld: EhFrameHeader::writeTo
void yauld::writeEhFrameHdr(Ctx &ctx) {
  if (ctx.isEhFrameHdrWide) {
    writeWideEhFrameHdr(ctx);
    return;
  }
  FdeEntry *begin = sortFdeEntries(ctx);
  FdeEntry *end =
      std::unique(begin, begin + ctx.numFdes, [](const FdeEntry &a, const FdeEntry &b) { return a.pc == b.pc; });
  // writeEhFrame() has given this address to all FDEs that cover nothing.
  if (end != begin && end[-1].pc == INT32_MAX)
    --end;

  const u64 off = ctx.syn[SynEhFrameHdr].off;
  const u64 size = synSec(ctx, SynEhFrameHdr).size;
  const u64 entriesSize = (end - begin) * sizeof(FdeEntry);
  u8 *at = ctx.out.buf + off;
  ctx.out.prepare(off, size);
  write<u32>(at, 0x3b031b01); // version 1; DW_EH_PE_pcrel | sdata4, udata4, datarel | sdata4
  write<u32>(ctx, at + 4, synOut(ctx, SynEhFrame)->addr - synAddr(ctx, SynEhFrameHdr) - 4);
  write<u32>(ctx, at + 8, end - begin);
  writeArray(ctx, at + 12, (const i32 *)begin, entriesSize / sizeof(i32));
  ctx.out.fillGap(off + 12 + entriesSize, off + size);
}
