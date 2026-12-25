//===- OutputSections.h - Output sections without SECTIONS ------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
// Finds the output sections, and gives the input sections offsets. Not with descriptions
void layoutInputs(Ctx &ctx);
// Gives the sections of an output section with thunks offsets, and returns its size. Not with descriptions
u64 placeMoved(Ctx &ctx, const OutSec &out);
// Adds a section of synFile or copyFile to the end of its output section. As in lld, one that is not needed still has a
// say in the attributes of the output section.
void appendSection(Ctx &ctx, ObjFile &file, u32 secIndex, bool needed = true);
// Changes the size of the only or last section of an output section.
void resizeSynthetic(Ctx &ctx, Synthetic syn, u64 size);
// Returns the size of a section, which has to be less than 4 GiB.
u32 checkedSize(Ctx &ctx, u64 size, string_view name);
// Brings the output sections into their order.
void sortOutputs(Ctx &ctx);
// Orders sections with SHF_LINK_ORDER as those that they are linked to. (lld: Writer::resolveShfLinkOrder)
void resolveLinkOrder(Ctx &ctx);
// Returns the priority in a name like .init_array.123. (lld: getPriority)
int priority(string_view name);
// Returns a key for the order of .ctors and .dtors. (lld: compCtors)
i64 ctorsPriority(const ObjFile &file, string_view name);
} // namespace yauld
