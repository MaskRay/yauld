//===- Arch.cpp - the list of targets -------------------------------------===//

#include "Arch.h"
#include <algorithm>

using namespace yauld;

static bool contains(const std::vector<string_view> &names, string_view name) {
  return std::find(names.begin(), names.end(), name) != names.end();
}

template <class Pred> static const Arch *findIf(Pred pred) {
  static const Arch *const arches[] = {getX86_64(), getAArch64(),   getRISCV(),
                                       getARM(),    getAArch64BE(), getARMBE()};
  auto it = std::find_if(std::begin(arches), std::end(arches), pred);
  return it == std::end(arches) ? nullptr : *it;
}

const Arch *yauld::findArch(const u8 *data) {
  return findIf([&](const Arch *arch) { return arch->accepts(data); });
}

const Arch *yauld::findArch(string_view emulation) {
  return findIf([&](const Arch *arch) { return contains(arch->emulations, emulation); });
}

const Arch *yauld::findArchOfFormat(string_view outputFormat) {
  return findIf([&](const Arch *arch) { return contains(arch->outputFormats, outputFormat); });
}
