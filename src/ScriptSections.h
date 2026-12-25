//===- ScriptSections.h - The layout with a linker script -------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
// Fills in LinkerScript::patterns after the last script.
void collectPatterns(Ctx &ctx);
// Whether KEEP matches the section.
bool isKept(Ctx &ctx, const ObjFile &file, string_view name, u64 flags);
// Sets the classes of all input sections, and Ctx::outs.
void matchSections(Ctx &ctx);
// Sets the attributes of Ctx::outs, after merging.
void commitSections(Ctx &ctx);
// Updates the attributes of an output section for a section that it gets. (lld: OutputSection::commitSection)
void commitSection(Ctx &ctx, OutSec &out, const ObjFile &file, const Sec &sec);
// Adds a section for copy relocations.
void addSection(Ctx &ctx, ObjFile &file, u32 secIndex);
void orderOutputs(Ctx &ctx);
// Does the same for the default layout.
void describeOutputs(Ctx &ctx);
// Creates the segments of PHDRS.
void createDescribedPhdrs(Ctx &ctx);
// Reports the references that NOCROSSREFS prohibits.
void checkCrossRefs(Ctx &ctx);
void checkExecuteOnly(Ctx &ctx);
void printMemoryUsage(Ctx &ctx);

// Returns the merge sections in the order of input section descriptions.
std::vector<Merge *> mergesInOrder(Ctx &ctx);
} // namespace yauld
