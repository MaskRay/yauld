//===- EhFrame.cpp - Layout of .eh_frame ----------------------------------===//

// Merges equal CIEs and gives CIEs and live FDEs offsets. All CIEs precede the FDEs.

#include "Layout.h"
#include "LinkerScript.h"
#include <algorithm>
#include <unordered_map>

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
};
struct CieHash {
  size_t operator()(const CieKey &key) const {
    return std::hash<string_view>()(key.bytes) ^ key.personality * 0x9e3779b97f4a7c15;
  }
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

// Merges the CIEs of all files and returns their size.
static u32 layoutCies(Ctx &ctx) {
  std::unordered_map<CieKey, u32, CieHash> offsets;
  u32 size = 0;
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
  return size;
}

u64 yauld::layoutEhFrame(Ctx &ctx) {
  u64 size = layoutCies(ctx);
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
