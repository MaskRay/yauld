#include "Arch.h"
#include <algorithm>

template <class Pred> static const Arch *find(Pred pred) {
  static const Arch *const all[] = {getX86_64()};
  auto it = std::find_if(std::begin(all), std::end(all), pred);
  return it == std::end(all) ? nullptr : *it;
}
const Arch *findArch(u16 machine) {
  return find([&](const Arch *a) { return a->machine == machine; });
}
const Arch *findArch(string_view emulation) {
  return find([&](const Arch *a) {
    return std::find(a->emulations.begin(), a->emulations.end(), emulation) != a->emulations.end();
  });
}
const Arch *findArchOfFormat(string_view outputFormat) {
  return find([&](const Arch *a) { return a->outputFormat == outputFormat; });
}
