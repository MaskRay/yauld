//===- Segments.h - Program headers and file offsets ------------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
u32 rankOf(Ctx &ctx, OutSec &out);
// Whether a section comes before another one because of its rank
bool precedes(const OutSec &a, const OutSec &b);
// Returns the address of the output section in --section-start, or null.
const u64 *startOption(Ctx &ctx, string_view name);
bool isRelro(Ctx &ctx, const OutSec &out);

// Creates the segments without PHDRS.
void createPhdrs(Ctx &ctx);
// Adds a segment for the first output section of a type, also to those of PHDRS.
void addPhdrForType(Ctx &ctx, u32 sectionType, u32 type);
// PT_PHDR and the addresses keep the space for the program headers.
void removeEmptyLoads(Ctx &ctx);
// Returns the PF_* for an output section.
u32 phdrFlags(const OutSec &out);
// Adds the output section to the end of a segment.
void extend(Ctx &ctx, OutPhdr &phdr, int out);
u64 loadStart(Ctx &ctx, const OutPhdr &load, u64 dot);

void assignFileOffsets(Ctx &ctx);
// Leaves the sections without SHF_ALLOC out of the file, for --oformat=binary.
void dropUnallocated(Ctx &ctx);
// Reports output sections that overlap, and refuses to write those that do in the file.
void checkSections(Ctx &ctx);
// Stops if addresses are too large for this linker.
void checkSupported(Ctx &ctx);
} // namespace yauld
