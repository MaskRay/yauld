//===- Link.cpp - The data model of a link --------------------------------===//

#include "Arch.h"

using namespace yauld;

u64 yauld::outFlags(Ctx &ctx, u16 flags) {
  u64 shFlags = 0;
  shFlags |= flags & SAlloc ? SHF_ALLOC : 0;
  shFlags |= flags & SWrite ? SHF_WRITE : 0;
  shFlags |= flags & SExec ? SHF_EXECINSTR : 0;
  shFlags |= flags & STls ? SHF_TLS : 0;
  shFlags |= flags & SMerge ? SHF_MERGE : 0;
  shFlags |= flags & SStrings ? SHF_STRINGS : 0;
  shFlags |= flags & SRetain ? SHF_GNU_RETAIN : 0;
  shFlags |= flags & SMachine ? ctx.arch->machineFlag : 0;
  shFlags |= flags & SLinkOrder ? SHF_LINK_ORDER : 0;
  return shFlags;
}

// The flags of a section for its output section. With -r, it also keeps flags without meaning to the linker.
u64 yauld::outFlags(Ctx &ctx, const ObjFile &file, const Sec &sec) {
  if (!ctx.arg.relocatable || !file.shdrs)
    return outFlags(ctx, sec.flags);
  u64 dropped = SHF_INFO_LINK | SHF_COMPRESSED;
  if (ctx.arg.resolveGroups)
    dropped |= SHF_GROUP;
  return file.shdrs[file.headerOf(&sec)].flags & ~dropped;
}

u32 ObjFile::headerOf(const Sec *sec) const {
  const u32 secIndex = indexOf(sec);
  if (headers)
    return headers[secIndex];
  // The indices of sections increase with those of their headers, by at most as much.
  u32 header = 1;
  while (secIdx[header] != secIndex)
    header += secIdx[header] < firstSec ? 1 : secIndex - secIdx[header];
  return header;
}

string ObjFile::secName(const Sec *sec) const {
  return shdrs ? shstrtab + shdrs[headerOf(sec)].name : str(names[indexOf(sec)]);
}

const ElfSym &yauld::elfSym(Ctx &ctx, SymDef def) {
  return def.file & dsoBit ? ctx.dsos[def.file & ~dsoBit]->syms[def.sym] : ctx.objs[def.file]->syms[def.sym];
}

const ElfSym &yauld::elfSym(Ctx &ctx, u32 id) { return elfSym(ctx, ctx.symDef[id]); }
