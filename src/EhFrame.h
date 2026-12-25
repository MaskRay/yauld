//===- EhFrame.h - .eh_frame and .eh_frame_hdr ------------------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
// Returns the size of a pointer with a DW_EH_PE_* encoding, or 0 if it is unknown.
inline u32 ehPointerSize(u8 encoding) {
  switch (encoding & 15) {
  case 0x0: // DW_EH_PE_absptr
  case 0x4: // DW_EH_PE_udata8
  case 0x8: // DW_EH_PE_signed
  case 0xc: // DW_EH_PE_sdata8
    return 8;
  case 0x3: // DW_EH_PE_udata4
  case 0xb: // DW_EH_PE_sdata4
    return 4;
  case 0x2: // DW_EH_PE_udata2
  case 0xa: // DW_EH_PE_sdata2
    return 2;
  default:
    return 0;
  }
}
// Splits a section into CIEs and FDEs.
void splitEh(Ctx &ctx, ObjFile &file, EhSec &eh);
// Merges equal CIEs of all files. EhPiece::out of all but the first one stays `dead`.
void layoutCies(Ctx &ctx);
// Returns the size of .eh_frame.
u64 layoutEhFrame(Ctx &ctx);
// Returns the offset in .eh_frame of an offset in an input section.
u64 ehOffset(const ObjFile &file, const Sec &sec, u64 off);
// Widens the fields of .eh_frame_hdr if an address is too far away. Returns whether its size has changed.
// (lld: EhFrameHeader::updateAllocSize)
bool updateEhFrameHdr(Ctx &ctx);
// Writes the CIEs and FDEs of a file, and its entries for .eh_frame_hdr to Ctx::fdeEntries. pos: in Ctx::liveObjs
void writeEhFrame(Ctx &ctx, u32 pos);
// Writes .eh_frame_hdr, after all of .eh_frame.
void writeEhFrameHdr(Ctx &ctx);
} // namespace yauld
