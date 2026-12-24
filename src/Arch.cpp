//===- Arch.cpp - the list of targets -------------------------------------===//

#include "Arch.h"
#include <algorithm>

using namespace yauld;

template <class Pred> static const Arch *findIf(Pred pred) {
  static const Arch *const arches[] = {getX86_64()};
  auto it = std::find_if(std::begin(arches), std::end(arches), pred);
  return it == std::end(arches) ? nullptr : *it;
}

const Arch *yauld::findArch(const Ehdr &ehdr) {
  return findIf([&](const Arch *arch) { return arch->accepts(ehdr); });
}

const Arch *yauld::findArch(string_view emulation) {
  return findIf([&](const Arch *arch) {
    const std::vector<string_view> &names = arch->emulations;
    return std::find(names.begin(), names.end(), emulation) != names.end();
  });
}

const Arch *yauld::findArchOfFormat(string_view outputFormat) {
  return findIf([&](const Arch *arch) { return arch->outputFormat == outputFormat; });
}
