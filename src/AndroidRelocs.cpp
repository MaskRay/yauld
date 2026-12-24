//===- AndroidRelocs.cpp - Packed relocations of Android ------------------===//

// Encodes .rela.dyn for --pack-dyn-relocs=android. "APS2", the number of relocations and an offset of 0 are followed
// by groups. A group has a number of relocations, flags, the fields that the flags declare to be common, and then the
// other fields of each relocation. All numbers are SLEB128. Offsets and addends are relative to those of the previous
// relocation.

#include "Crel.h"
#include "Layout.h"
#include <algorithm>
#include <span>
#include <tuple>

using namespace yauld;

namespace {
class Encoder {
public:
  explicit Encoder(string &out) : out(out) {}
  void add(i64 value) { appendSLEB(out, value); }
  void startGroup(size_t numRels, u32 flags) {
    add(numRels);
    add(flags);
  }
  void addOffset(const Rela &rel) {
    add(rel.offset - offset);
    offset = rel.offset;
  }
  void addAddend(const Rela &rel) {
    add(rel.addend - addend);
    addend = rel.addend;
  }
  // The offset of the relocation is known already.
  void skipTo(const Rela &rel) { offset = rel.offset; }
  // After a group without addends, the previous addend counts as 0.
  void resetAddend() { addend = 0; }

private:
  string &out;
  u64 offset = 0;
  u64 addend = 0;
};
} // namespace

static u64 infoOf(const Rela &rel) { return u64(rel.sym) << 32 | rel.type; }

static bool isBefore(const Rela &a, const Rela &b) { return a.offset < b.offset; }

// Encodes relocations of adjacent words with two groups: the second one has the distance only once.
static void addAdjacent(Encoder &encoder, std::span<const Rela> rels) {
  constexpr u32 flags =
      RELOCATION_GROUPED_BY_OFFSET_DELTA_FLAG | RELOCATION_GROUPED_BY_INFO_FLAG | RELOCATION_GROUP_HAS_ADDEND_FLAG;
  encoder.startGroup(1, flags);
  encoder.addOffset(rels[0]);
  encoder.add(rels[0].type);
  encoder.addAddend(rels[0]);

  encoder.startGroup(rels.size() - 1, flags);
  encoder.add(sizeof(u64));
  encoder.add(rels[0].type);
  for (const Rela &rel : rels.subspan(1))
    encoder.addAddend(rel);
  encoder.skipTo(rels.back());
}

// rels: the relative relocations
static void encodeRelative(Ctx &ctx, Encoder &encoder, std::vector<Rela> &rels) {
  constexpr size_t minAdjacent = 8;
  if (!std::is_sorted(rels.begin(), rels.end(), isBefore))
    std::sort(rels.begin(), rels.end(), isBefore);
  std::vector<Rela> others;
  for (auto first = rels.begin(); first != rels.end();) {
    auto last = first + 1;
    while (last != rels.end() && last[-1].offset + sizeof(u64) == last->offset)
      ++last;
    if (size_t(last - first) < minAdjacent)
      others.insert(others.end(), first, last);
    else
      addAdjacent(encoder, {first, last});
    first = last;
  }

  if (others.empty())
    return;
  encoder.startGroup(others.size(), RELOCATION_GROUPED_BY_INFO_FLAG | RELOCATION_GROUP_HAS_ADDEND_FLAG);
  encoder.add(ctx.arch->relativeRel);
  for (const Rela &rel : others) {
    encoder.addOffset(rel);
    encoder.addAddend(rel);
  }
}

// rels: the other ones. Those of a symbol are next to each other for the cache of the dynamic linker.
static void encodeOthers(Encoder &encoder, Vec<Rela> &rels) {
  constexpr size_t minGroup = 3;
  std::sort(rels.begin(), rels.end(), [](const Rela &a, const Rela &b) {
    return std::tuple(infoOf(a), a.addend, a.offset) < std::tuple(infoOf(b), b.addend, b.offset);
  });
  std::vector<Rela> others;
  for (Rela *first = rels.begin(); first != rels.end();) {
    Rela *last = std::find_if(first, rels.end(), [&](const Rela &rel) {
      return infoOf(rel) != infoOf(*first) || rel.addend != first->addend;
    });
    if (size_t(last - first) < minGroup || first->addend) {
      others.insert(others.end(), first, last);
    } else {
      encoder.startGroup(last - first, RELOCATION_GROUPED_BY_INFO_FLAG);
      encoder.add(infoOf(*first));
      std::for_each(first, last, [&](const Rela &rel) { encoder.addOffset(rel); });
      encoder.resetAddend();
    }
    first = last;
  }

  if (others.empty())
    return;
  std::sort(others.begin(), others.end(), isBefore);
  encoder.startGroup(others.size(), RELOCATION_GROUP_HAS_ADDEND_FLAG);
  for (const Rela &rel : others) {
    encoder.addOffset(rel);
    encoder.add(infoOf(rel));
    encoder.addAddend(rel);
  }
}

// lld: AndroidPackedRelocationSection::updateAllocSize
bool yauld::encodeAndroidRelocs(Ctx &ctx) {
  std::vector<Rela> relatives(ctx.numRelative);
  parallelFor(
      ctx, ctx.relativeWords.size,
      [&](size_t i) {
        const RelativeWords &words = ctx.relativeWords[i];
        computeRelative(ctx, words, relatives.data() + words.firstRela);
      },
      16);
  Vec<Rela> others = computeOtherDynRelocs(ctx);

  const size_t oldSize = ctx.androidRelocs.size();
  ctx.androidRelocs = "APS2";
  Encoder encoder(ctx.androidRelocs);
  encoder.add(relatives.size() + others.size);
  encoder.add(0);
  encodeRelative(ctx, encoder, relatives);
  encodeOthers(encoder, others);
  // It must not shrink, or the addresses might never settle.
  if (ctx.androidRelocs.size() < oldSize)
    ctx.androidRelocs.resize(oldSize);
  return ctx.androidRelocs.size() != oldSize;
}
