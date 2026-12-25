//===- RISCVISAInfo.cpp - RISC-V architecture strings ---------------------===//

#include "RISCVISAInfo.h"
#include <algorithm>
#include <charconv>
#include <optional>

using namespace yauld;

namespace {
struct Extension {
  string_view name;
  ExtensionVersion version;
};

struct Implication {
  string_view name;
  string_view implied;
};
} // namespace

static constexpr Extension knownExtensions[] = {
#define EXTENSION(name, major, minor) {name, {major, minor}},
#include "RISCVExtensions.inc"
#undef EXTENSION
};

static constexpr Implication implications[] = {
#define IMPLIES(name, implied) {name, implied},
#include "RISCVExtensions.inc"
#undef IMPLIES
};

// The extensions that are added if all that they imply are there
static constexpr string_view combinedExtensions[] = {"a",     "b",    "zk",    "zkn",   "zks",  "zvkn",    "zvknc",
                                                     "zvkng", "zvks", "zvksc", "zvksg", "xqci", "xsfmm32a"};

static bool isDigit(char c) { return '0' <= c && c <= '9'; }

// Removes a number from the start of s.
static std::optional<u32> consumeNumber(string_view &s) {
  u32 value;
  const auto [end, error] = std::from_chars(s.data(), s.data() + s.size(), value);
  if (error != std::errc())
    return std::nullopt;
  s.remove_prefix(end - s.data());
  return value;
}

static std::optional<u32> toNumber(string_view s) {
  const std::optional<u32> value = consumeNumber(s);
  return s.empty() ? value : std::nullopt;
}

// Order

static constexpr string_view standardLetters = "mafdqlcbkjtvph";

static u32 rankOfLetter(char letter) {
  constexpr string_view bases = "iey";
  if (const size_t pos = bases.find(letter); pos != string_view::npos)
    return pos;
  if (const size_t pos = standardLetters.find(letter); pos != string_view::npos)
    return bases.size() + pos;
  return bases.size() + standardLetters.size() + (letter - 'a');
}

// Single letters come first, then z extensions by their second letter, s, x and all others.
static u32 rankOf(string_view name) {
  enum { ZRank = 1 << 6, SRank = 2 << 6, XRank = 3 << 6, OtherRank = 4 << 6 };
  switch (name[0]) {
  case 'z':
    return ZRank | rankOfLetter(name[1]);
  case 's':
    return SRank;
  case 'x':
    return XRank;
  default:
    return name.size() == 1 ? rankOfLetter(name[0]) : OtherRank;
  }
}

bool ExtensionOrder::operator()(string_view a, string_view b) const {
  return std::pair(rankOf(a), a) < std::pair(rankOf(b), b);
}

// Parsing

static bool isBase(char c) { return c == 'i' || c == 'e' || c == 'y'; }

// Parses a name and a version, such as m2p0. (lld: RISCVISAInfo::parseNormalizedArchString)
string RISCVISAInfo::parseExtension(string_view text, char base) {
  const size_t separator = text.rfind('p');
  if (separator == string_view::npos || separator + 1 == text.size())
    return "extension lacks version in expected format";
  const std::optional<u32> minor = toNumber(text.substr(separator + 1));
  if (!minor)
    return "failed to parse minor version number";

  const string_view prefix = text.substr(0, separator);
  size_t nameSize = prefix.size();
  while (nameSize && isDigit(prefix[nameSize - 1]))
    --nameSize;
  if (nameSize == prefix.size())
    return "extension lacks version in expected format";
  if (!nameSize)
    return "missing extension name";
  const string name(prefix.substr(0, nameSize));
  const std::optional<u32> major = toNumber(prefix.substr(nameSize));
  if (!major)
    return "failed to parse major version number";

  const char first = name[0];
  const string quoted = string("'") + first + "'";
  if (isBase(first)) {
    if (name.size() > 1)
      return "base ISA " + quoted + " is missing version number";
    if (first != base)
      return string("conflicting base ISAs '") + base + "' and " + quoted;
  } else if (name.size() > 1 && standardLetters.find(first) != string_view::npos) {
    return "extension " + quoted + " is missing version number";
  }
  if ((first == 'z' || first == 's' || first == 'x') && (name.size() == 1 || isDigit(name[1])))
    return quoted + " must be followed by a letter";
  if (!extensions.emplace(name, ExtensionVersion{*major, *minor}).second)
    return "duplicate extension '" + name + "'";
  return "";
}

string RISCVISAInfo::parse(string_view arch) {
  const bool isValid =
      std::all_of(arch.begin(), arch.end(), [](char c) { return isDigit(c) || ('a' <= c && c <= 'z') || c == '_'; });
  if (!isValid)
    return "string may only contain [a-z0-9_]";
  if (arch.starts_with("rv32"))
    xlen = 32;
  else if (arch.starts_with("rv64"))
    xlen = 64;
  if (!xlen || arch.size() == 4 || !isBase(arch[4]))
    return "arch string must begin with valid base ISA";
  arch.remove_prefix(4);
  const char base = arch[0];

  while (!arch.empty()) {
    if (arch[0] == '_') {
      arch.remove_prefix(1);
      if (arch.empty() || arch[0] == '_')
        return "extension name missing after separator '_'";
    }
    const string_view text = arch.substr(0, arch.find('_'));
    arch.remove_prefix(text.size());
    if (const string problem = parseExtension(text, base); !problem.empty())
      return problem;
  }
  // The string leaves out that y implies i.
  if (base == 'y')
    add("i");
  return "";
}

// Completion

// Adds an extension with its default version. Returns false if it is there.
bool RISCVISAInfo::add(string_view name) {
  const auto known = std::find_if(std::begin(knownExtensions), std::end(knownExtensions),
                                  [&](const Extension &extension) { return extension.name == name; });
  return extensions.try_emplace(string(name), known->version).second;
}

// lld: RISCVISAInfo::updateImplication
void RISCVISAInfo::addImplied() {
  const bool is64 = xlen == 64;
  if (has("zce") && !(is64 && has("y")))
    for (string_view name : {"zcmp", "zcmt"})
      add(name);

  std::vector<string> worklist;
  for (const auto &[name, version] : extensions)
    worklist.push_back(name);
  while (!worklist.empty()) {
    const string name = std::move(worklist.back());
    worklist.pop_back();
    for (const Implication &implication : implications)
      if (implication.name == name && add(implication.implied))
        worklist.emplace_back(implication.implied);
  }

  const bool hasY = has("y");
  const bool hasD = has("d");
  const bool isCompressed = has("c") || has("zce");
  if (hasY && isCompressed)
    add("zcy");
  if (has("c") && hasD && !(is64 && hasY))
    add("zcd");
  if (!is64 && has("f") && isCompressed && !hasY)
    add("zcf");

  // C is Zca with what the other extensions need, and Zce is all of its parts. D implies F.
  const bool lacksZcy = hasY && !has("zcy");
  const bool lacksZcf = !is64 && !hasY && has("f") && !has("zcf");
  const bool lacksZcd = hasD && !(is64 && hasY) && !has("zcd");
  const bool lacksJumps = !(is64 && hasY) && !(has("zcmp") && has("zcmt"));
  if (has("zca") && !lacksZcy && !lacksZcf) {
    if (!lacksZcd)
      add("c");
    if (has("zcb") && !lacksJumps)
      add("zce");
  }

  if (has("e"))
    extensions.erase("i");
  else
    add("i");
}

// lld: RISCVISAInfo::updateCombination
void RISCVISAInfo::addCombined() {
  auto isComplete = [&](string_view name) {
    return std::all_of(std::begin(implications), std::end(implications), [&](const Implication &implication) {
      return implication.name != name || has(implication.implied);
    });
  };
  bool isChanged = true;
  while (isChanged) {
    isChanged = false;
    for (string_view name : combinedExtensions)
      if (isComplete(name))
        isChanged |= add(name);
  }
}

// lld: RISCVISAInfo::checkDependency
string RISCVISAInfo::check() const {
  auto incompatible = [](string_view a, string_view b) {
    return "'" + str(a) + "' and '" + str(b) + "' extensions are incompatible";
  };
  auto needs = [](string_view name, string_view other) {
    return "'" + str(name) + "' requires '" + str(other) + "' extension to also be specified";
  };
  static constexpr string_view overlapsZcd[] = {"zcmt", "zcmp", "xqccmi", "xqccmp", "xqccmt", "xqciac", "xqcicm"};
  static constexpr string_view only32[] = {"zcf",     "zclsd",   "zilsd",   "xwchc",   "xqccmi",  "xqci",
                                           "xqcia",   "xqciac",  "xqcibi",  "xqcibm",  "xqcicli", "xqcicm",
                                           "xqcics",  "xqcicsr", "xqciint", "xqciio",  "xqcilb",  "xqcili",
                                           "xqcilia", "xqcilo",  "xqcilsm", "xqcisim", "xqcisls", "xqcisync"};

  // Whether there is a vector length, from an extension zvl*b
  const bool hasVectorLength = std::any_of(extensions.begin(), extensions.end(), [](const auto &extension) {
    string_view name = extension.first;
    if (!name.starts_with("zvl"))
      return false;
    name.remove_prefix(3);
    return consumeNumber(name).value_or(0) && name == "b";
  });

  if (has("i") && has("e"))
    return incompatible("i", "e");
  if (has("f") && has("zfinx"))
    return incompatible("f", "zfinx");
  if (hasVectorLength && !has("zve32x"))
    return needs("zvl*b", "v' or 'zve*");
  if (has("xsfvfbfexp16e") && !has("zvfbfmin") && !has("zvfbfa"))
    return needs("xsfvfbfexp16e", "zvfbfmin' or 'zvfbfa");
  if (has("zcd"))
    for (string_view name : overlapsZcd)
      if (has(name))
        return incompatible(name, "zcd");
  if (xlen != 32)
    for (string_view name : only32)
      if (has(name))
        return "'" + str(name) + "' is only supported for 'rv32'";
  if (has("xwchc")) {
    if (has("d"))
      return incompatible("d", "xwchc");
    if (has("zcb"))
      return incompatible("xwchc", "zcb");
  }
  if (has("zclsd") && has("zcf"))
    return incompatible("zclsd", "zcf");

  // Zcy has the encodings of Zcf and Zclsd on RV32, and those of Zcd on RV64.
  if (has("zcy")) {
    if (!has("y"))
      return needs("zcy", "y");
    if (xlen == 32) {
      for (string_view name : {"zclsd", "zcf"})
        if (has(name))
          return incompatible(name, "zcy");
    } else {
      if (has("zcd"))
        return incompatible("zcd", "zcy");
      for (string_view name : overlapsZcd)
        if (has(name))
          return incompatible(name, "zcy");
    }
  }
  if (has("zcmp") && has("xqccmp"))
    return incompatible("zcmp", "xqccmp");
  if (has("zcmt") && has("xqccmt"))
    return incompatible("zcmt", "xqccmt");
  return "";
}

string RISCVISAInfo::complete() {
  addImplied();
  addCombined();
  return check();
}

string RISCVISAInfo::toString() const {
  string arch = "rv" + std::to_string(xlen);
  const size_t prefixSize = arch.size();
  for (const auto &[name, version] : extensions) {
    if (name == "i" && has("y"))
      continue;
    if (arch.size() != prefixSize)
      arch += '_';
    arch += name + std::to_string(version.major) + "p" + std::to_string(version.minor);
  }
  return arch;
}
