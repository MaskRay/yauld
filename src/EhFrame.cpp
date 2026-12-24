//===- EhFrame.cpp - Layout of .eh_frame --------------------------------===//

// Merges equal CIEs and gives CIEs and FDEs offsets.

#include "Layout.h"
#include "LinkerScript.h"
#include <algorithm>
#include <unordered_map>

using namespace yauld;

constexpr u8 ehAbs = 0, ehPcRel = 0x10; // DW_EH_PE_*

// lld: EhReader, which goes on after an error
static u8 fdeEncoding(Ctx &ctx, const ObjFile &f, const Sec &s, const EhPiece &cie) {
  const u8 *data = f.data + s.off, *p = data + cie.off, *end = p + cie.size;
  auto corrupt = [&](const u8 *at, const string &why) {
    errorOrWarn(ctx, "corrupted .eh_frame: " + why + "\n>>> defined in " + placeOf(ctx, f, &s, at - data));
  };
  auto byte = [&]() -> u8 {
    if (p < end)
      return *p++;
    corrupt(p, "unexpected end of CIE");
    return 0;
  };
  auto leb = [&] {
    const u8 *start = p;
    while (p < end)
      if (!(*p++ & 0x80))
        return;
    corrupt(start, "corrupted CIE (failed to read LEB128)");
  };
  auto augmentation = [&]() -> string_view {
    p += 8;
    u8 version = byte();
    if (version != 1 && version != 3) {
      corrupt(p - 1, "FDE version 1 or 3 expected, but got " + std::to_string(version));
      return "";
    }
    string_view aug((const char *)p, strnlen((const char *)p, end - p));
    if (p + aug.size() == end) {
      corrupt(p, "corrupted CIE (failed to read string)");
      aug = "";
    } else
      p += aug.size() + 1;
    leb();
    leb();
    if (version == 1)
      byte();
    else
      leb();
    return aug;
  };
  auto personality = [&] {
    u8 enc = byte();
    u32 size = ehPointerSize(enc);
    if ((enc & 0xf0) == 0x50)
      corrupt(p - 1, "DW_EH_PE_aligned encoding is not supported");
    else if (!size)
      corrupt(p - 1, "unknown FDE encoding");
    else if (size >= end - p)
      corrupt(p - 1, "corrupted CIE");
    else
      p += size;
  };
  string_view aug = augmentation();
  for (char c : aug) {
    if (c == 'R')
      return byte();
    if (c == 'z')
      leb();
    else if (c == 'L')
      byte();
    else if (c == 'P')
      personality();
    else if (c != 'B' && c != 'S' && c != 'G') {
      corrupt((const u8 *)aug.data(), "unknown .eh_frame augmentation string: " + str(aug));
      break;
    }
  }
  return ehAbs;
}

// Returns the size of the output section.
u64 yauld::layoutEhFrame(Ctx &ctx) {
  struct Key {
    string_view bytes;
    u64 personality;
    bool operator==(const Key &) const = default;
  };
  struct Hash {
    size_t operator()(const Key &k) const {
      return std::hash<string_view>()(k.bytes) ^ k.personality * 0x9e3779b97f4a7c15;
    }
  };
  std::unordered_map<Key, u32, Hash> cies;
  u32 off = 0;
  u8 p2align = 0;
  for (ObjFile *f : ctx.liveObjs)
    for (EhSec &eh : f->ehs) {
      if (!(f->stateOf(eh.sec) & Live))
        continue;
      p2align = std::max(p2align, eh.sec->p2align);
      for (EhPiece &c : eh.cies) {
        string_view bytes((const char *)f->data + eh.sec->off + c.off, c.size);
        u64 personality = 0;
        if (c.rel != noRel) {
          u32 sym = f->rels(eh.sec)[c.rel].sym;
          personality = sym >= f->firstGlobal ? f->symId[sym - f->firstGlobal] : u64(f->id) << 32 | sym;
        }
        auto [it, inserted] = cies.try_emplace({bytes, personality}, off);
        // cie holds the offset of the first equal CIE; only that one is written.
        c.cie = it->second;
        if (inserted) {
          c.out = off;
          off += c.size;
          u8 enc = ctx.fdeEncodings[c.out] = fdeEncoding(ctx, *f, *eh.sec, c);
          if (enc &= 0x70; enc && enc != ehPcRel)
            errorOrWarn(ctx, "unknown FDE size encoding");
        }
      }
    }
  if (!ctx.script->hasDescriptions) // which may have SUBALIGN
    synSec(ctx, SynEhFrame).p2align = p2align;
  u64 at = off;
  std::vector<u64> starts;
  for (ObjFile *f : ctx.liveObjs) {
    starts.push_back(at);
    ctx.firstFde.push(ctx.numFdes);
    at += f->ehSize;
    ctx.numFdes += f->numFdes;
  }
  if (at > INT32_MAX)
    unsupported(ctx, ".eh_frame of 2 GiB or more");
  parallelFor(ctx, ctx.liveObjs.n, [&](size_t i) {
    for (EhSec &eh : ctx.liveObjs[i]->ehs)
      for (EhPiece &d : eh.fdes)
        if (d.out != dead)
          d.out += starts[i];
  });
  return at + 4;
}

// In the output section.
u64 yauld::ehOffset(const ObjFile &f, const Sec &s, u64 off) {
  for (const EhSec &eh : f.ehs) {
    if (eh.sec != &s)
      continue;
    const EhPiece *best = nullptr;
    auto find = [&](const Vec<EhPiece> &v) {
      const EhPiece *p = std::upper_bound(v.begin(), v.end(), off, [](u64 o, const EhPiece &p) { return o < p.off; });
      return p == v.begin() ? nullptr : p - 1;
    };
    best = find(eh.fdes);
    if (!best || best->off + best->size <= off)
      best = find(eh.cies);
    if (!best)
      return off;
    return (best->out == dead ? 0 : best->out) + (off - best->off);
  }
  return off;
}
