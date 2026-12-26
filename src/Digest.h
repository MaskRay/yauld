//===- Digest.h - Reading of input files ------------------------*- C++ -*-===//

#pragma once
#include "Link.h"
#include <span>

namespace yauld {
// Returns false if another thread has claimed the file.
template <class T> bool digestNow(Ctx &ctx, T &file);
// Returns the program headers of a shared library.
std::span<const Phdr> phdrsOf(const DsoFile &file);
// Digests some file. Returns false if none is left.
bool digestNext(Ctx &ctx);
// Whether --gc-sections keeps sections with this name.
bool hasReservedName(const char *name);
// Whether lld accepts a section with this type and flags. (lld: isKnownSpecificSectionType)
bool isKnownType(u32 type, u64 flags);
// Ends the link if the file, which is being digested, is a part of it. what: is not supported yet
void setUnsupported(ObjFile &file, const string &what);
} // namespace yauld
