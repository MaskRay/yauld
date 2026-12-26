//===- ARM.h - What other files need to know about ARM -----------*- C++ -*-===//

#pragma once
#include "../Link.h"

namespace yauld {
// A thunk that reaches every address. It consists of Thumb code, ARM code and an address, not all of which it needs to
// have.
struct ARMLongThunk {
  const char *prefix;                         // of its name
  std::initializer_list<u16> halfwords = {}; // Thumb code
  std::initializer_list<u32> words = {};     // ARM code, and the address
  struct Fixup {
    u32 offset;
    u32 type;
  };
  std::initializer_list<Fixup> fixups = {}; // of the instructions that have the address, if no word has it
  // For position-independent code, the address is relative to that of the thunk plus this number, which is not 0.
  u32 base = 0;
  u32 shortBranch = R_ARM_NONE; // the type of the one branch that can replace it

  bool isThumb() const { return halfwords.size(); }
  bool hasAddress() const { return !fixups.size(); }
  u32 size() const { return 2 * halfwords.size() + 4 * words.size(); }
};

inline bool isThumbBranch(u32 type) {
  return type == R_ARM_THM_CALL || type == R_ARM_THM_JUMP24 || type == R_ARM_THM_JUMP19;
}
// Returns how far the program counter is ahead of the branch.
inline u32 pcBiasOf(u32 type) { return isThumbBranch(type) ? 4 : 8; }

// For --be8, makes the code of all input sections and thunks in the output little-endian.
void swapCode(Ctx &ctx);
bool hasThumbPlt(const Ctx &ctx);
// Whether the symbol is a function, whose address tells its instruction set
bool isArmFunction(Ctx &ctx, const ObjFile &file, u32 sym);
// Whether the instruction sets of a branch and its destination differ, and the branch cannot change it
bool needsInterworking(const Ctx &ctx, u32 type, u64 destination, bool isFunction);
// Returns the thunk for a branch in the output section to a symbol.
const ARMLongThunk &longThunkFor(Ctx &ctx, u32 type, bool toThumb, const OutSec &out, const ObjFile &file, u32 sym);
} // namespace yauld
