//===- MarkLive.h - Garbage collection and relocation scan ------*- C++ -*-===//

#pragma once
#include "Link.h"
#include <span>

namespace yauld {
// Whether an FDE does not keep the section: it is code or something that code keeps.
inline bool isKeptByCode(const Sec &sec) { return sec.flags & (SExec | SLinkOrder) || sec.group; }
std::span<Dependent> dependentsOf(ObjFile &file, u32 secIndex);

void markLive(Ctx &ctx);
void printGcSections(Ctx &ctx);
} // namespace yauld
