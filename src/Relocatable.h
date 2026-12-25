//===- Relocatable.h - -r and --emit-relocs ---------------------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
// Returns the section header indices of the members of a section group that are in the output.
std::vector<u32> membersInOutput(Ctx &ctx, const ObjFile &file, const Sec &group);
// Sets sh_link and sh_info of relocation sections and groups. (lld: OutputSection::finalize)
void linkCopiedSections(Ctx &ctx);
// Writes a relocation section for -r and --emit-relocs.
void copyRelocs(Ctx &ctx, const ObjFile &file, const Sec &relSec, u8 *at);
// Gives SHT_CREL output sections, which -r and --emit-relocs create, their contents and sizes.
void encodeCrels(Ctx &ctx);
} // namespace yauld
