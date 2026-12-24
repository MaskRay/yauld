//===- Options.cpp - The command line -------------------------------------===//

// The table of options is generated from that of lld by tools/make-options.py. parseCommandLine() finds the option of
// each argument, and then one function for each topic asks for the options that it needs. What nobody has asked for is
// not supported.

#include "Arch.h"
#include "InputFiles.h"
#include "LinkerScript.h"
#include "Reproduce.h"
#include <algorithm>
#include <bit>
#include <charconv>
#include <cstdlib>
#include <thread>
#include <unistd.h>
#include <utility>

using namespace yauld;

namespace {
enum OptId : u16 {
#define OPTION_ID(id) OPT_##id,
#include "Options.inc"
#undef OPTION_ID
  OPT_ignored,
  OPT_input,
};

enum OptKind : u8 { Flag, Joined, JoinedOrSeparate, Separate, SeparateOrEq };

// An entry of the table
struct Option {
  OptId id;
  u8 prefixes; // bits: 1 for "-", 2 for "--"
  const char *name;
  OptKind kind;
  bool isAlias; // of another option with the same ID
  const char *aliasValue;
  const char *help;
  const char *valueName;
};

// An option of the command line
struct OptArg {
  OptId id;
  // For --o=v: --o=v, --o and v
  string text;
  string spelling; // that of the option which an alias stands for
  string value;
  const Option *option = nullptr; // never an alias
  bool handled = false;
};
} // namespace

// If a name starts with another, it precedes it: the first match is the longest.
static const Option options[] = {
#define OPTION(id, prefixes, name, kind, isAlias, aliasValue, help, valueName)                                         \
  {OPT_##id, prefixes, name, kind, isAlias, aliasValue, help, valueName},
#include "Options.inc"
#undef OPTION
};

// Response files

// Splits a response file into arguments. (LLVM: cl::TokenizeGNUCommandLine)
static std::vector<string> tokenize(const string &text) {
  std::vector<string> tokens;
  string token;
  bool inToken = false;
  char quote = 0;
  for (size_t i = 0; i < text.size(); ++i) {
    const char c = text[i];
    if (c == '\\' && i + 1 < text.size()) {
      ++i;
      token += text[i];
      inToken = true;
    } else if (quote) {
      if (c == quote)
        quote = 0;
      else
        token += c;
    } else if (c == '\'' || c == '"') {
      quote = c;
      inToken = true;
    } else if (isspace((unsigned char)c)) {
      if (inToken)
        tokens.push_back(token);
      token.clear();
      inToken = false;
    } else {
      token += c;
      inToken = true;
    }
  }
  if (inToken)
    tokens.push_back(token);
  return tokens;
}

// Appends an argument to `out`, or the arguments in the response file if it is @file. active: the response files that
// are being expanded
static void expand(Ctx &ctx, const string &arg, std::vector<string> &out, std::vector<string> &active) {
  if (!arg.starts_with('@')) {
    out.push_back(arg);
    return;
  }
  Mapped file{arg.substr(1)};
  mapFile(file);
  if (file.error == ENOENT) {
    out.push_back(arg);
    return;
  }
  if (file.error)
    fatal(ctx, "cannot open " + file.path + ": " + strerror(file.error));

  char *realPath = realpath(file.path.c_str(), nullptr);
  active.push_back(realPath ? realPath : file.path);
  free(realPath);
  if (std::count(active.begin(), active.end(), active.back()) > 1)
    fatal(ctx, "recursive expansion of: '" + active.back() + "'");
  for (const string &token : tokenize(string((const char *)file.data, file.size)))
    expand(ctx, token, out, active);
  active.pop_back();
}

// Matching of arguments with the table

// Returns the number of insertions, deletions and replacements that turn one string into the other.
static u32 editDistance(string_view from, string_view to) {
  std::vector<u32> row(to.size() + 1);
  for (u32 j = 0; j <= to.size(); ++j)
    row[j] = j;
  for (u32 i = 0; i < from.size(); ++i) {
    u32 diagonal = std::exchange(row[0], i + 1);
    for (u32 j = 0; j < to.size(); ++j) {
      const u32 replaced = diagonal + (from[i] != to[j]);
      diagonal = std::exchange(row[j + 1], std::min({row[j] + 1, row[j + 1] + 1, replaced}));
    }
  }
  return row.back();
}

// Returns the option whose distance from the argument is at most 1, with the value of the argument, or an empty string.
// (LLVM: OptTable::findNearest)
static string findNearest(const string &arg) {
  string nearest;
  u32 bestDistance = 2;
  const size_t equalSign = arg.find('=');
  const bool hasValue = equalSign != string::npos && equalSign + 1 != arg.size();
  for (const Option &option : options) {
    const string_view name = option.name;
    if (name.size() < 4)
      continue;
    // Compare without the value.
    const bool endsWithEqualSign = name.back() == '=';
    string given = arg;
    if (equalSign != string::npos && (endsWithEqualSign || option.kind == SeparateOrEq))
      given = arg.substr(0, equalSign + endsWithEqualSign);
    for (const char *prefix : {"--", "-"}) {
      if (!(option.prefixes & strlen(prefix)))
        continue;
      const string candidate = prefix + str(name);
      u32 distance = editDistance(candidate, given);
      if (endsWithEqualSign && !hasValue)
        ++distance;
      if (distance < bestDistance) {
        bestDistance = distance;
        nearest = candidate + arg.substr(given.size());
      }
    }
  }
  return nearest;
}

// If argv[i] is this option, appends it to `args` and returns the number of arguments that it takes. Otherwise returns
// 0.
static int matchOption(const std::vector<string> &argv, size_t i, const Option &option, std::vector<OptArg> &args,
                       std::vector<string> &errors) {
  const string &arg = argv[i];
  for (size_t numDashes : {2, 1}) {
    // The first check is only for speed.
    if (arg[numDashes] != option.name[0] || !(option.prefixes & numDashes))
      continue;
    const size_t nameEnd = numDashes + strlen(option.name);
    if (arg.compare(0, numDashes, "--", numDashes) || arg.compare(numDashes, nameEnd - numDashes, option.name))
      continue;

    const Option *target = &option;
    string spelling = arg.substr(0, nameEnd);
    if (option.isAlias) {
      target = std::find_if(std::begin(options), std::end(options),
                            [&](const Option &other) { return other.id == option.id && !other.isAlias; });
      spelling = (target->prefixes & 2 ? "--" : "-") + string(target->name);
    }
    const string rest = arg.substr(nameEnd);
    if (option.kind == Joined || (option.kind == JoinedOrSeparate && !rest.empty())) {
      args.push_back({option.id, arg, spelling, rest, target});
      return 1;
    }
    if (option.kind == SeparateOrEq && rest[0] == '=') {
      args.push_back({option.id, arg, spelling, rest.substr(1), target});
      return 1;
    }
    if (!rest.empty())
      return 0;
    if (option.kind == Flag) {
      args.push_back({option.id, arg, spelling, option.aliasValue ? option.aliasValue : "", target});
      return 1;
    }
    // The value is the next argument.
    if (i + 1 < argv.size())
      args.push_back({option.id, arg + " " + argv[i + 1], spelling, argv[i + 1], target});
    else
      errors.insert(errors.begin(), arg + ": missing argument");
    return 2;
  }
  return 0;
}

// Splits a command line into options and input files.
static std::vector<OptArg> parse(const std::vector<string> &argv, std::vector<string> &errors) {
  std::vector<OptArg> args;
  args.reserve(argv.size());
  size_t i = 0;
  while (i < argv.size()) {
    const string &arg = argv[i];
    if (arg.empty()) {
      ++i;
      continue;
    }
    if (arg[0] != '-' || arg.size() == 1) {
      args.push_back({OPT_input, "", "", arg});
      ++i;
      continue;
    }

    int numUsed = 0;
    for (const Option &option : options) {
      numUsed = matchOption(argv, i, option, args, errors);
      if (numUsed)
        break;
    }
    if (!numUsed) {
      const string nearest = findNearest(arg);
      const string hint = nearest.empty() ? "" : ", did you mean '" + nearest + "'";
      errors.push_back("unknown argument '" + arg + "'" + hint);
      numUsed = 1;
    }
    i += numUsed;
  }
  return args;
}

static void printHelp(const char *program) {
  printf("OVERVIEW: lld\n\nUSAGE: %s [options] file...\n\nOPTIONS:\n", program);
  constexpr int width = 23;
  for (const Option &option : options) {
    if (!option.help)
      continue;
    string usage = string(option.prefixes & 2 ? "--" : "-") + option.name;
    if (option.kind == SeparateOrEq)
      usage += "=";
    else if (option.kind == JoinedOrSeparate || option.kind == Separate)
      usage += " ";
    if (option.kind != Flag)
      usage += option.valueName ? option.valueName : "<value>";
    // The help is on a line of its own if the option is too long.
    if (usage.size() > width)
      usage += "\n" + string(width + 2, ' ');
    printf("  %-*s %s\n", width, usage.c_str(), option.help);
  }
  printf("\n%s: supported targets: elf\n", program);
}

namespace {
// The options that are not inputs. Each query marks all options that it asks about as handled.
class OptArgList {
public:
  OptArgList(Ctx &ctx, std::vector<OptArg> &args) : ctx(ctx) {
    for (OptArg &arg : args)
      if (arg.id != OPT_input)
        list.push_back(&arg);
  }
  auto begin() const { return list.begin(); }
  auto end() const { return list.end(); }
  size_t size() const { return list.size(); }

  // Returns the last one of these options, or null.
  OptArg *last(std::initializer_list<OptId> ids) const {
    return lastOf([&](const OptArg &arg) { return std::count(ids.begin(), ids.end(), arg.id); });
  }
  // The same for `-z value`.
  OptArg *lastZ(std::initializer_list<string_view> values) const {
    return lastOf(
        [&](const OptArg &arg) { return arg.id == OPT_z && std::count(values.begin(), values.end(), arg.value); });
  }

  bool has(OptId id) const { return last({id}); }
  bool hasZ(string_view value) const { return lastZ({value}); }
  bool flag(OptId on, OptId off, bool defaultValue) const {
    const OptArg *arg = last({on, off});
    return arg ? arg->id == on : defaultValue;
  }
  bool zFlag(string_view on, string_view off, bool defaultValue) const {
    const OptArg *arg = lastZ({on, off});
    return arg ? arg->value == on : defaultValue;
  }

  // Calls fn(arg) for each option with this ID.
  void each(OptId id, auto fn) const {
    for (OptArg *arg : list) {
      if (arg->id != id)
        continue;
      arg->handled = true;
      fn(*arg);
    }
  }
  // Calls fn(value) for each `-z key=value`.
  void eachZ(string_view key, auto fn) const {
    for (OptArg *arg : list) {
      const string &value = arg->value;
      if (arg->id != OPT_z || value.substr(0, value.find('=')) != key)
        continue;
      arg->handled = true;
      fn(value.substr(std::min(key.size() + 1, value.size())));
    }
  }
  std::optional<u64> zInteger(const string &key) const {
    std::optional<u64> result;
    eachZ(key, [&](const string &text) {
      u64 value;
      if (toInteger(text, value))
        result = value;
      else
        error(ctx, "invalid " + key + ": " + text);
    });
    return result;
  }

private:
  OptArg *lastOf(auto matches) const {
    OptArg *last = nullptr;
    for (OptArg *arg : list) {
      if (!matches(*arg))
        continue;
      arg->handled = true;
      last = arg;
    }
    return last;
  }

  Ctx &ctx;
  std::vector<OptArg *> list;
};
} // namespace

// Keywords of -z that set DT_FLAGS and DT_FLAGS_1.
static constexpr struct {
  const char *name;
  u32 flags;
  u32 flags1;
} dynamicFlags[] = {
    {"global", 0, DF_1_GLOBAL},         {"initfirst", 0, DF_1_INITFIRST}, {"interpose", 0, DF_1_INTERPOSE},
    {"nodefaultlib", 0, DF_1_NODEFLIB}, {"nodelete", 0, DF_1_NODELETE},   {"nodlopen", 0, DF_1_NOOPEN},
    {"origin", DF_ORIGIN, DF_1_ORIGIN},
};
// Options without any effect on the links that are supported.
static constexpr OptId noEffect[] = {
    OPT_ignored,
    OPT_plugin,
    OPT_check_dynamic_relocations,
    OPT_no_check_dynamic_relocations,
    OPT_merge_exidx_entries,
    OPT_no_merge_exidx_entries,
    OPT_mmap_output_file,
    OPT_no_mmap_output_file,
    OPT_no_android_memtag_note,
    OPT_warn_ifunc_textrel,
    OPT_no_warn_ifunc_textrel,
    // For other machines
    OPT_power10_stubs_eq,
    OPT_target1_abs,
    OPT_target1_rel,
    // LTO, which is not supported
    OPT_disable_verify,
    OPT_lto_aa_pipeline,
    OPT_lto_basic_block_address_map,
    OPT_no_lto_basic_block_address_map,
    OPT_lto_cs_profile_file,
    OPT_lto_cs_profile_generate,
    OPT_lto_debug_pass_manager,
    OPT_lto_newpm_passes,
    OPT_lto_partitions_use_thinlto_cache,
    OPT_no_lto_partitions_use_thinlto_cache,
    OPT_lto_pgo_warn_mismatch,
    OPT_no_lto_pgo_warn_mismatch,
    OPT_lto_unique_basic_block_section_names,
    OPT_no_lto_unique_basic_block_section_names,
    OPT_lto_whole_program_visibility,
    OPT_no_lto_whole_program_visibility,
    OPT_opt_remarks_filename,
    OPT_opt_remarks_format,
    OPT_opt_remarks_passes,
    OPT_opt_remarks_with_hotness,
    OPT_plugin_opt_dwo_dir_eq,
    OPT_plugin_opt_mcpu_eq,
    OPT_plugin_opt_stats_file,
};
// The options of LLVM that Clang passes for LTO. Others may be misspelled.
static constexpr string_view llvmOptions[] = {
    "-call-graph-section",
    "-code-model=kernel",
    "-code-model=large",
    "-code-model=medium",
    "-code-model=small",
    "-code-model=tiny",
    "-crel",
    "-data-sections=0",
    "-data-sections=1",
    "-emulated-tls",
    "-enable-machine-outliner",
    "-enable-machine-outliner=never",
    "-enable-matrix",
    "-enable-tlsdesc",
    "-function-sections=0",
    "-function-sections=1",
    "-function-splitting=all",
    "-generate-arange-section",
    "-global-isel=0",
    "-global-isel=1",
    "-implicit-mapsyms",
    "-partition-static-data-sections",
    "-stack-size-section",
    "-strict-dwarf=true",
};

// Values

bool yauld::toInteger(const string &s, u64 &value, int base) {
  char *end;
  errno = 0;
  value = strtoull(s.c_str(), &end, base);
  // strtoull() would skip spaces and take a sign.
  const bool startsWithDigit = !s.empty() && isdigit((unsigned char)s[0]);
  return startsWithDigit && !*end && !errno;
}

// Parses all of a string as a hexadecimal number.
template <class T> static bool parseHex(string_view s, T &value) {
  const char *end = s.data() + s.size();
  const auto [parsed, problem] = std::from_chars(s.data(), end, value, 16);
  return problem == std::errc() && parsed == end;
}

// Parses the address of --section-start and -Ttext.
static u64 parseAddress(Ctx &ctx, const OptArg &arg, string_view text) {
  if (text.starts_with("0x"))
    text.remove_prefix(2);
  u64 address = 0;
  if (!parseHex(text, address))
    error(ctx, "invalid argument: " + arg.spelling + "=" + arg.value);
  return address;
}

static Compression parseCompression(Ctx &ctx, string_view type, const string &option) {
  if (type == "zlib")
    return {ELFCOMPRESS_ZLIB, 0};
  if (type == "zstd")
    return {ELFCOMPRESS_ZSTD, 0};
  if (type != "none")
    error(ctx, "unknown " + option + " value: " + str(type));
  return {};
}

// --compress-sections=<section-glob>=[none|zlib|zstd][:level]
static void parseCompressSections(Ctx &ctx, const OptArg &arg) {
  const string &option = arg.spelling;
  const string &value = arg.value;
  const size_t equalSign = value.find('=');
  if (equalSign == string::npos || equalSign + 1 == value.size() || value.find('=', equalSign + 1) != string::npos) {
    error(ctx, option + ": parse error, not 'section-glob=[none|zlib|zstd]'");
    return;
  }

  const string typeAndLevel = value.substr(equalSign + 1);
  const size_t colon = typeAndLevel.find(':');
  Compression compression = parseCompression(ctx, typeAndLevel.substr(0, colon), option);
  if (colon != string::npos) {
    const string levelText = typeAndLevel.substr(colon + 1);
    u64 level = 0;
    if (!toInteger(levelText, level) || level > UINT32_MAX)
      error(ctx, option + ": expected a non-negative integer compression level, but got '" + levelText + "'");
    compression.level = level;
  }

  GlobPattern pattern;
  const string problem = pattern.parse(save(value.substr(0, equalSign)));
  if (problem.empty())
    ctx.arg.compressSections.push_back({std::move(pattern), compression});
  else
    error(ctx, option + ": " + problem);
}

// -z dead-reloc-in-nonalloc=<section_glob>=<value>
static void parseDeadRelocValue(Ctx &ctx, const string &text) {
  const string option = "-z dead-reloc-in-nonalloc=: ";
  const size_t equalSign = text.find('=');
  if (equalSign == 0 || equalSign == string::npos || equalSign + 1 == text.size()) {
    error(ctx, option + "expected <section_glob>=<value>");
    return;
  }
  const string glob = text.substr(0, equalSign);
  const string number = text.substr(equalSign + 1);
  u64 value;
  if (!toInteger(number, value)) {
    error(ctx, option + "expected a non-negative integer, but got '" + number + "'");
    return;
  }
  GlobPattern pattern;
  const string problem = pattern.parse(save(glob));
  if (problem.empty())
    ctx.arg.deadRelocValues.push_back({std::move(pattern), value});
  else
    error(ctx, option + problem + ": " + glob);
}

// Parses the value of --shuffle-sections: <section_glob>=<seed>. The seed may be any i64, whose low half counts.
static void parseShuffleSections(Ctx &ctx, const string &value) {
  const string option = "--shuffle-sections=: ";
  const size_t equalSign = value.find('=');
  if (equalSign == 0 || equalSign == string::npos || equalSign + 1 == value.size()) {
    error(ctx, option + "expected <section_glob>=<seed>, but got '" + value + "'");
    return;
  }
  const string glob = value.substr(0, equalSign);
  const string seedText = value.substr(equalSign + 1);

  const bool isNegative = seedText[0] == '-';
  u64 seed;
  if (!toInteger(seedText.substr(isNegative), seed) || seed > u64(INT64_MAX) + isNegative) {
    error(ctx, option + "expected an integer, but got '" + seedText + "'");
    return;
  }
  if (isNegative)
    seed = -seed;

  GlobPattern pattern;
  const string problem = pattern.parse(save(glob));
  if (!problem.empty()) {
    error(ctx, option + problem + ": " + glob);
    return;
  }
  ctx.arg.shuffleSections.push_back({std::move(pattern), u32(seed)});
}

// --package-metadata: %xx stands for a byte.
static void parsePackageMetadata(Ctx &ctx, const OptArg &arg) {
  const string &value = arg.value;
  string metadata;
  for (size_t i = 0; i < value.size(); ++i) {
    if (value[i] != '%') {
      metadata += value[i];
      continue;
    }
    u8 byte;
    if (i + 2 >= value.size() || !parseHex(string_view(value).substr(i + 1, 2), byte)) {
      error(ctx, arg.spelling + ": invalid % escape at byte " + std::to_string(i) +
                     "; supports only %[0-9a-fA-F][0-9a-fA-F]");
      return;
    }
    metadata += char(byte);
    i += 2;
  }
  ctx.arg.packageMetadata = metadata;
}

// --build-id=style
static void parseBuildId(Ctx &ctx, string_view style) {
  Config &config = ctx.arg;
  if (style == "none")
    return;
  if (style == "fast") {
    config.buildIdHash = Config::XXH3;
    config.buildId.emplace(8, 0);
  } else if (style == "md5" || style == "sha1" || style == "tree") {
    config.buildIdHash = Config::BLAKE3;
    config.buildId.emplace(style == "md5" ? 16 : 20, 0);
  } else if (style == "uuid") {
    config.buildId.emplace(16, 0);
    if (getentropy(config.buildId->data(), 16))
      error(ctx, string("entropy source failure: ") + strerror(errno));
  } else if (style.starts_with("0x")) {
    config.buildId.emplace();
    for (size_t i = 2; i < style.size(); i += 2) {
      const string_view digits = style.substr(i, 2);
      u8 byte;
      if (!parseHex(digits, byte)) {
        error(ctx, "not a hexadecimal value: " + str(digits));
        break;
      }
      *config.buildId += char(byte);
    }
  } else {
    error(ctx, "unknown --build-id style: " + str(style));
  }
}

// The options by topic. The order of the functions and of the errors in them is that of lld.

// Diagnostics. parseErrors: messages about arguments that are no options
static void readDiagnosticOptions(Ctx &ctx, const OptArgList &args, const std::vector<string> &parseErrors) {
  ctx.e.color = isatty(STDERR_FILENO);
  if (const OptArg *arg = args.last({OPT_color_diagnostics})) {
    if (arg->value == "always")
      ctx.e.color = true;
    else if (arg->value == "never")
      ctx.e.color = false;
    else if (arg->value != "auto")
      error(ctx, "unknown option: --color-diagnostics=" + arg->value);
  }
  for (const string &message : parseErrors)
    error(ctx, message);
  const OptArg *limit = args.last({OPT_error_limit});
  if (limit && !toInteger(limit->value, ctx.e.limit, 10))
    error(ctx, limit->text + ": number expected, but got '" + limit->value + "'");
  ctx.e.suppressWarnings = args.has(OPT_no_warnings);
  ctx.e.fatalWarnings = args.flag(OPT_fatal_warnings, OPT_no_fatal_warnings, false) && !ctx.e.suppressWarnings;
  ctx.e.noinhibitExec = args.has(OPT_noinhibit_exec);
  ctx.e.verbose = args.has(OPT_verbose);
}

// lld: setUnresolvedSymbolPolicy
static void readUnresolvedPolicy(Ctx &ctx, const OptArgList &args) {
  Config &config = ctx.arg;
  // Whether undefined symbols of objects and of shared libraries are reported
  bool inObjects = !config.shared;
  bool inShlib = !config.shared;
  for (const OptArg *arg : args) {
    const string &value = arg->value;
    switch (arg->id) {
    case OPT_unresolved_symbols:
      if (value != "ignore-all" && value != "ignore-in-object-files" && value != "ignore-in-shared-libs" &&
          value != "report-all") {
        error(ctx, "unknown --unresolved-symbols value: " + value);
        break;
      }
      inObjects = value == "report-all" || value == "ignore-in-shared-libs";
      inShlib = value == "report-all" || value == "ignore-in-object-files";
      break;
    case OPT_no_undefined:
      inObjects = true;
      break;
    case OPT_z:
      if (value == "defs")
        inObjects = true;
      else if (value == "undefs")
        inObjects = false;
      break;
    case OPT_allow_shlib_undefined:
      inShlib = false;
      break;
    case OPT_no_allow_shlib_undefined:
      inShlib = true;
      break;
    default:
      break;
    }
  }
  args.last({OPT_unresolved_symbols, OPT_no_undefined, OPT_allow_shlib_undefined, OPT_no_allow_shlib_undefined});
  args.lastZ({"defs", "undefs"});

  const bool isError = args.flag(OPT_error_unresolved_symbols, OPT_warn_unresolved_symbols, true);
  const Unresolved report = isError ? Unresolved::Error : Unresolved::Warn;
  config.unresolved = inObjects ? report : Unresolved::Ignore;
  config.unresolvedInShlib = inShlib ? report : Unresolved::Ignore;
}

// The kind of the output, its dynamic section and symbols
static void readOutputOptions(Ctx &ctx, const OptArgList &args) {
  Config &config = ctx.arg;
  const std::pair<OptId, string *> strings[] = {
      {OPT_chroot, &config.chroot},
      {OPT_dependency_file, &config.dependencyFile},
      {OPT_error_handling_script, &config.errorHandlingScript},
      {OPT_fini, &config.fini},
      {OPT_init, &config.init},
      {OPT_Map, &config.mapFile},
      {OPT_print_archive_stats, &config.printArchiveStats},
      {OPT_soname, &config.soname},
      {OPT_why_extract, &config.whyExtract},
      {OPT_sysroot, &config.sysroot},
  };
  if (const OptArg *arg = args.last({OPT_oformat})) {
    config.oformatBinary = arg->value == "binary";
    if (!config.oformatBinary && !arg->value.starts_with("elf"))
      error(ctx, "unknown --oformat value: " + str(arg->value));
  }
  for (const auto &[id, string] : strings)
    if (const OptArg *arg = args.last({id}))
      *string = arg->value;
  if (const OptArg *arg = args.last({OPT_dynamic_linker, OPT_no_dynamic_linker}))
    config.interp = arg->value;
  const OptArg *output = args.last({OPT_o});
  if (output && !output->value.empty())
    config.output = output->value;
  const OptArg *entry = args.last({OPT_entry});
  if (entry && !entry->value.empty())
    config.entry = entry->value;

  config.relocatable = args.has(OPT_relocatable);
  config.pie = args.flag(OPT_pie, OPT_no_pie, false);
  config.shared = args.has(OPT_shared);
  config.pic = config.pie || config.shared;
  config.exportDynamic = args.flag(OPT_export_dynamic, OPT_no_export_dynamic, false) || config.shared;
  config.copyRelocs = args.has(OPT_emit_relocs) || config.relocatable;
  config.resolveGroups = args.has(OPT_force_group_allocation) || !config.relocatable;
  config.gcSections = args.flag(OPT_gc_sections, OPT_no_gc_sections, false);
  config.ehFrameHdr = args.flag(OPT_eh_frame_hdr, OPT_no_eh_frame_hdr, false);
  config.demangle = args.flag(OPT_demangle, OPT_no_demangle, true);
  config.relax = args.flag(OPT_relax, OPT_no_relax, true);
  config.newDtags = args.flag(OPT_enable_new_dtags, OPT_disable_new_dtags, true);
  config.gnuUnique = args.flag(OPT_gnu_unique, OPT_no_gnu_unique, true);
  config.rejectMismatch = !args.last({OPT_no_warn_mismatch});
  config.isRela = args.zFlag("rela", "rel", true);
  config.applyDynamicRelocs = args.flag(OPT_apply_dynamic_relocs, OPT_no_apply_dynamic_relocs, false) || !config.isRela;
  config.zMarkPlt = args.zFlag("mark-plt", "nomark-plt", false);
  config.zNow = args.zFlag("now", "lazy", false);
  config.zText = args.zFlag("text", "notext", true);
  config.zIfuncNoplt = args.hasZ("ifunc-noplt");
  config.zCopyreloc = args.zFlag("copyreloc", "nocopyreloc", true);
  config.zCombreloc = args.zFlag("combreloc", "nocombreloc", true);
  if (const OptArg *arg = args.lastZ({"dynamic-undefined-weak", "nodynamic-undefined-weak"}))
    config.zDynamicUndefined = arg->value == "dynamic-undefined-weak";
  for (const auto &[name, flags, flags1] : dynamicFlags) {
    if (!args.hasZ(name))
      continue;
    config.dtFlags |= flags;
    config.dtFlags1 |= flags1;
  }

  const OptArg *symbolic = args.last({OPT_Bno_symbolic, OPT_Bsymbolic_non_weak_functions, OPT_Bsymbolic_functions,
                                      OPT_Bsymbolic_non_weak, OPT_Bsymbolic});
  switch (symbolic ? symbolic->id : OPT_Bno_symbolic) {
  case OPT_Bsymbolic:
    config.symbolic = Config::All;
    break;
  case OPT_Bsymbolic_non_weak:
    config.symbolic = Config::NonWeak;
    break;
  case OPT_Bsymbolic_functions:
    config.symbolic = Config::Functions;
    break;
  case OPT_Bsymbolic_non_weak_functions:
    config.symbolic = Config::NonWeakFunctions;
    break;
  default:
    config.symbolic = Config::None;
  }
}

// Reads `-z key=name`, where the last one wins. (lld: getZEnum)
template <class T>
static void readZEnum(Ctx &ctx, const OptArgList &args, const string &key, T &value,
                      std::initializer_list<std::pair<string_view, int>> names) {
  args.eachZ(key, [&](const string &text) {
    for (const auto &[name, number] : names)
      if (text == name) {
        value = T(number);
        return;
      }
    errorOrWarn(ctx, "unknown -z " + key + "= value '" + text + "'");
  });
}

// lld: args::getInteger
static u64 integerOf(Ctx &ctx, const OptArgList &args, OptId id, u64 byDefault) {
  const OptArg *arg = args.last({id});
  if (!arg)
    return byDefault;
  u64 value = 0;
  const bool isNegative = arg->value.starts_with('-');
  if (!toInteger(arg->value.substr(isNegative), value, 10)) {
    const string option = arg->text.substr(0, arg->text.find(' '));
    error(ctx, option + ": number expected, but got '" + arg->value + "'");
  }
  return isNegative ? -value : value;
}

// Checks the values of options for LTO, and marks those as handled that have no effect on a link without bitcode.
static void readLtoOptions(Ctx &ctx, const OptArgList &args) {
  const u32 level = integerOf(ctx, args, OPT_lto_O, 2);
  if (level > 3)
    error(ctx, "invalid optimization level for LTO: " + std::to_string(level));
  const u32 codegenLevel = integerOf(ctx, args, OPT_lto_CGO, 2);
  if (codegenLevel > 3)
    error(ctx, "invalid codegen optimization level for LTO: " + std::to_string(codegenLevel));
  if (const OptArg *arg = args.last({OPT_lto}))
    if (arg->value != "thin" && arg->value != "full" && arg->value != "default")
      error(ctx, "unknown LTO mode: " + arg->value);
  if (integerOf(ctx, args, OPT_lto_partitions, 1) == 0)
    error(ctx, "--lto-partitions: number of threads must be > 0");
  if (OptArg *arg = args.last({OPT_lto_basic_block_sections}))
    arg->handled = arg->value == "all" || arg->value == "none";

  // It would belong in the archive.
  if (OptArg *arg = args.last({OPT_lto_sample_profile}))
    arg->handled = !ctx.tar;

  // --threads is the default.
  u64 numJobs;
  const OptArg *jobs = args.last({OPT_thinlto_jobs_eq});
  if (!jobs)
    jobs = args.last({OPT_threads});
  if (jobs && !jobs->value.empty() && jobs->value != "all" && !toInteger(jobs->value, numJobs, 10))
    error(ctx, "--thinlto-jobs: invalid job count: " + jobs->value);

  for (OptArg *arg : args) {
    const bool lacksDash = arg->id == OPT_plugin_opt_eq_minus;
    if (lacksDash || arg->id == OPT_mllvm)
      arg->handled = std::count(std::begin(llvmOptions), std::end(llvmOptions), (lacksDash ? "-" : "") + arg->value);
  }
  ctx.arg.fatLtoObjects = args.flag(OPT_fat_lto_objects, OPT_no_fat_lto_objects, false);
}

// Reads the options of machines that are not supported, which checkOptions() reports.
static void readOtherTargetOptions(Ctx &ctx, const OptArgList &args) {
  Config &config = ctx.arg;
  config.cmseImplib = args.has(OPT_cmse_implib);
  config.outImplib = args.has(OPT_out_implib);
  config.fixCortexA8 = args.has(OPT_fix_cortex_a8);
  config.be8 = args.has(OPT_be8);
  config.tocOptimize = args.flag(OPT_toc_optimize, OPT_no_toc_optimize, false);
  config.pcrelOptimize = args.flag(OPT_pcrel_optimize, OPT_no_pcrel_optimize, false);
  config.relaxGp = args.flag(OPT_relax_gp, OPT_no_relax_gp, false);
  readZEnum(ctx, args, "zicfilp", config.hasZicfilp,
            {{"unlabeled", 1}, {"func-sig", 1}, {"never", 1}, {"implicit", 0}});
  readZEnum(ctx, args, "zicfiss", config.hasZicfiss, {{"always", 1}, {"never", 1}, {"implicit", 0}});
  integerOf(ctx, args, OPT_mips_got_size, 0);
  args.hasZ("hazardplt");
  const OptArg *target2 = args.last({OPT_target2});
  if (target2 && target2->value != "rel" && target2->value != "abs" && target2->value != "got-rel")
    error(ctx, "unknown --target2 option: " + target2->value);
}

// lld: getMemtagMode
static void readMemtag(Ctx &ctx, const OptArgList &args) {
  Config &config = ctx.arg;
  config.memtagHeap = args.hasZ("memtag-heap");
  config.memtagStack = args.hasZ("memtag-stack");
  config.androidMemtagNote = args.has(OPT_android_memtag_note);
  readZEnum(ctx, args, "memtag-mode", config.memtagMode,
            {{"none", NT_MEMTAG_LEVEL_NONE}, {"sync", NT_MEMTAG_LEVEL_SYNC}, {"async", NT_MEMTAG_LEVEL_ASYNC}});
  if (config.memtagMode)
    return;
  const std::pair<bool, const char *> uses[] = {{config.memtagStack, "-z memtag-stack"},
                                                {config.memtagHeap, "-z memtag-heap"},
                                                {config.androidMemtagNote, "--android-memtag-note"}};
  for (const auto &[isUsed, option] : uses)
    if (isUsed)
      warn(ctx, string("-z memtag-mode is none, leaving ") + option + " a no-op");
}

// What to print and which problems to report
static void readReportOptions(Ctx &ctx, const OptArgList &args) {
  Config &config = ctx.arg;
  if (const OptArg *arg = args.last({OPT_print_gc_sections, OPT_no_print_gc_sections, OPT_print_gc_sections_eq}))
    config.printGcSections = arg->id == OPT_print_gc_sections ? "-" : arg->value;
  ctx.e.vsDiagnostics = args.has(OPT_visual_studio_diagnostics_format);
  config.trace = args.has(OPT_trace);
  config.printMemoryUsage = args.has(OPT_print_memory_usage);
  config.undefinedVersion = args.flag(OPT_undefined_version, OPT_no_undefined_version, false);
  config.allowMultipleDefinition = args.flag(OPT_allow_multiple_definition, OPT_no_allow_multiple_definition, false);
  if (args.hasZ("muldefs"))
    config.allowMultipleDefinition = true;
  readMemtag(ctx, args);
  config.timeTraceGranularity = integerOf(ctx, args, OPT_time_trace_granularity, config.timeTraceGranularity);
  if (const OptArg *arg = args.last({OPT_time_trace_eq}))
    config.timeTrace = arg->value;
  config.warnBackrefs = args.flag(OPT_warn_backrefs, OPT_no_warn_backrefs, false);
  config.warnCommon = args.flag(OPT_warn_common, OPT_no_warn_common, false);
  readUnresolvedPolicy(ctx, args);
}

// Options that may be repeated, and those for finding libraries
static void readListOptions(Ctx &ctx, const OptArgList &args) {
  Config &config = ctx.arg;
  config.nostdlib = args.has(OPT_nostdlib);
  config.dependentLibraries = args.flag(OPT_dependent_libraries, OPT_no_dependent_libraries, true);
  config.tagAll = args.has(OPT_tag_all_sections) || config.zIfuncNoplt;
  config.unique = args.has(OPT_unique);

  const std::pair<OptId, std::vector<string> *> lists[] = {
      {OPT_undefined, &config.undefined},
      {OPT_undefined_glob, &config.undefinedGlobs},
      {OPT_trace_symbol, &config.tracedSymbols},
      {OPT_wrap, &config.wrap},
      {OPT_filter, &config.filters},
      {OPT_auxiliary, &config.auxiliaries},
      {OPT_keep_unique, &config.keepUnique},
      {OPT_version_script, &config.versionScripts},
  };
  for (const auto &[id, list] : lists)
    args.each(id, [&](const OptArg &arg) { list->push_back(arg.value); });
  // Both kinds of files are read in the order of the command line.
  for (OptArg *arg : args) {
    if (arg->id != OPT_dynamic_list && arg->id != OPT_export_dynamic_symbol_list)
      continue;
    arg->handled = true;
    config.dynamicLists.push_back(arg->value);
  }
  config.symbolicList = args.has(OPT_dynamic_list);
  args.each(OPT_export_dynamic_symbol, [&](const OptArg &arg) {
    config.dynamicList.emplace_back(save(arg.value), /*isCpp=*/false, /*mayBeGlob=*/true);
  });

  args.each(OPT_rpath, [&](const OptArg &arg) {
    if (!config.rpath.empty())
      config.rpath += ":";
    config.rpath += arg.value;
  });
  args.each(OPT_library_path, [&](const OptArg &arg) {
    const bool inSysroot = arg.value.starts_with('=');
    config.searchPaths.push_back(inSysroot ? joinPath(config.sysroot, arg.value.substr(1)) : arg.value);
  });
  args.each(OPT_exclude_libs, [&](const OptArg &arg) {
    size_t begin = 0;
    for (;;) {
      const size_t end = arg.value.find_first_of(",:", begin);
      config.excludeLibs.push_back(arg.value.substr(begin, end - begin));
      if (end == string::npos)
        break;
      begin = end + 1;
    }
  });

  // GCC passes these even without LTO.
  args.each(OPT_plugin_opt_eq, [&](const OptArg &arg) {
    if (!arg.value.ends_with("lto-wrapper") && !arg.value.ends_with("lto-wrapper.exe"))
      error(ctx, arg.spelling + ": unknown plugin option '" + arg.value + "'");
  });
}

// --reproduce

static string quote(const string &s) { return s.find(' ') == string::npos ? s : "\"" + s + "\""; }

// Returns the contents of the response file with which the archive reproduces the link. (lld: createResponseFile)
static string makeResponseFile(const std::vector<OptArg> &args) {
  auto rewrite = [](const string &path) { return quote(fileExists(path) ? relativeToRoot(path) : path); };
  string text = "--chroot .\n";
  for (const OptArg &arg : args) {
    switch (arg.id) {
    case OPT_reproduce:
      break;
    case OPT_input:
      text += rewrite(arg.value) + "\n";
      break;
    case OPT_o:
    case OPT_Map:
    case OPT_dependency_file:
    case OPT_print_archive_stats:
    case OPT_why_extract:
      // The archive has no directories for the output.
      text += arg.spelling + (arg.option->kind == Joined ? "" : " ") +
              quote(arg.value.substr(arg.value.rfind('/') + 1)) + "\n";
      break;
    case OPT_call_graph_ordering_file:
    case OPT_default_script:
    case OPT_dynamic_list:
    case OPT_export_dynamic_symbol_list:
    case OPT_just_symbols:
    case OPT_library_path:
    case OPT_remap_inputs_file:
    case OPT_retain_symbols_file:
    case OPT_rpath:
    case OPT_script:
    case OPT_symbol_ordering_file:
    case OPT_sysroot:
    case OPT_version_script:
      text += arg.spelling + " " + rewrite(arg.value) + "\n";
      break;
    default:
      text += arg.spelling;
      if (arg.option->kind != Flag)
        text += (arg.option->kind == Joined ? "" : " ") + quote(arg.value);
      text += "\n";
    }
  }
  return text;
}

static void startReproducer(Ctx &ctx, const OptArgList &args, const std::vector<OptArg> &opts) {
  const OptArg *arg = args.last({OPT_reproduce});
  const char *path = arg ? arg->value.c_str() : getenv("LLD_REPRODUCE");
  if (!path)
    return;
  TarWriter *tar = new TarWriter;
  if (!tar->open(path)) {
    error(ctx, "--reproduce: cannot open " + string(path));
    return;
  }
  ctx.tar = tar;
  tar->append("response.txt", makeResponseFile(opts));
  tar->append("version.txt", "LLD 24.0.0\n");
}

// --remap-inputs

// location: of the text, for an error. Returns whether the text is valid.
static bool addRemapping(Ctx &ctx, string_view text, const string &location) {
  const size_t equalSign = text.find('=');
  const bool isValid = equalSign != string_view::npos && equalSign + 1 < text.size() &&
                       text.find('=', equalSign + 1) == string_view::npos;
  if (!isValid) {
    error(ctx, location + ": parse error, not 'from-glob=to-file'");
    return false;
  }
  const string_view from = text.substr(0, equalSign);
  const string to(text.substr(equalSign + 1));
  if (from.find_first_of("?*[") == string_view::npos) {
    ctx.arg.remappedInputs[string(from)] = to;
    return true;
  }
  GlobPattern pattern;
  const string problem = pattern.parse(from);
  if (!problem.empty()) {
    error(ctx, location + ": " + problem + ": " + str(from));
    return false;
  }
  ctx.arg.remappedGlobs.emplace_back(pattern, to);
  return true;
}

static void readRemappings(Ctx &ctx, const OptArgList &args) {
  args.each(OPT_remap_inputs, [&](const OptArg &arg) { addRemapping(ctx, save(arg.value), arg.spelling); });
  args.each(OPT_remap_inputs_file, [&](const OptArg &arg) {
    u32 lineNumber = 0;
    for (string_view line : readLines(ctx, arg.value))
      if (!addRemapping(ctx, line, arg.value + ":" + std::to_string(++lineNumber)))
        break;
  });
}

static void readThreads(Ctx &ctx, const OptArgList &args) {
  const OptArg *arg = args.last({OPT_threads});
  if (!arg) {
    constexpr int defaultMaxThreads = 16;
    ctx.arg.threads = std::thread::hardware_concurrency();
    if (ctx.arg.threads > defaultMaxThreads) {
      log(ctx, "set maximum concurrency to 16, specify --threads= to change");
      ctx.arg.threads = defaultMaxThreads;
    }
    return;
  }
  u64 threads = 0;
  if (!toInteger(arg->value, threads) || threads == 0 || threads > UINT32_MAX)
    error(ctx, arg->spelling + ": expected a positive integer, but got '" + arg->value + "'");
  ctx.arg.threads = std::min<u64>(threads, INT32_MAX);
}

// -m
static void readEmulation(Ctx &ctx, const OptArgList &args) {
  OptArg *arg = args.last({OPT_m});
  if (!arg)
    return;
  ctx.arg.emulation = arg->value;
  string_view name = ctx.arg.emulation;
  constexpr string_view freebsdSuffix = "_fbsd";
  if (name.ends_with(freebsdSuffix)) {
    name.remove_suffix(freebsdSuffix.size());
    ctx.osabi = ELFOSABI_FREEBSD;
  }
  // The names that lld knows besides those of Arch::emulations. (lld: parseEmulation)
  constexpr string_view otherNames =
      " aarch64elfb aarch64linuxb armelf armelf_linux_eabi armelfb armelfb_linux_eabi elf32_x86_64 elf32btsmip "
      "elf32btsmipn32 elf32ltsmip elf32ltsmipn32 elf32lriscv elf32ppc elf32ppclinux elf32lppc elf32lppclinux "
      "elf32loongarch elf64btsmip elf64ltsmip elf64ppc elf64lppc elf_i386 elf_iamcu elf64_sparc msp430elf "
      "elf64_amdgpu elf64loongarch elf64_s390 hexagonelf ";
  ctx.arch = findArch(name);
  arg->handled = ctx.arch;
  if (!ctx.arch && otherNames.find(" " + str(name) + " ") == string_view::npos) {
    error(ctx, "unknown emulation: " + ctx.arg.emulation);
    arg->handled = true;
  }
}

// --icf and the order of sections
static void readOrderOptions(Ctx &ctx, const OptArgList &args) {
  Config &config = ctx.arg;
  if (const OptArg *arg = args.last({OPT_sort_section})) {
    if (arg->value == "alignment")
      config.sortSection = SortBy::Alignment;
    else if (arg->value == "name")
      config.sortSection = SortBy::Name;
    else
      error(ctx, "unknown --sort-section rule: " + arg->value);
  }

  const OptArg *icf = args.last({OPT_icf_none, OPT_icf_safe, OPT_icf_all});
  if (icf && icf->id == OPT_icf_all)
    config.icf = Config::FoldAll;
  else if (icf && icf->id == OPT_icf_safe)
    config.icf = Config::FoldSafe;
  config.printIcfSections = args.flag(OPT_print_icf_sections, OPT_no_print_icf_sections, false);
  config.ignoreFunctionAddress = args.has(OPT_ignore_function_address_equality);
  config.ignoreDataAddress = args.has(OPT_ignore_data_address_equality);

  if (const OptArg *arg = args.last({OPT_call_graph_profile_sort})) {
    config.callGraphSort = Config::NoCallGraphSort;
    if (arg->value == "hfsort")
      config.callGraphSort = Config::Hfsort;
    else if (arg->value == "cdsort")
      config.callGraphSort = Config::Cdsort;
    else if (arg->value != "none")
      error(ctx, "unknown --call-graph-profile-sort= value: " + arg->value);
  }
  if (const OptArg *arg = args.last({OPT_call_graph_ordering_file}))
    config.callGraphFile = arg->value;
  if (const OptArg *arg = args.last({OPT_symbol_ordering_file}))
    config.symbolOrderingFile = arg->value;
  if (const OptArg *arg = args.last({OPT_print_symbol_order}))
    config.symbolOrderOutput = arg->value;
  config.warnSymbolOrdering = args.flag(OPT_warn_symbol_ordering, OPT_no_warn_symbol_ordering, true);
  args.each(OPT_shuffle_sections, [&](const OptArg &arg) { parseShuffleSections(ctx, arg.value); });
  if (!config.symbolOrderingFile.empty() && !config.callGraphFile.empty())
    error(ctx, "--symbol-ordering-file and --call-graph-order-file may not be used together");
}

// Which sections there are, and segments
static void readLayoutOptions(Ctx &ctx, const OptArgList &args) {
  Config &config = ctx.arg;
  if (const OptArg *arg = args.last({OPT_hash_style})) {
    if (arg->value != "sysv" && arg->value != "gnu" && arg->value != "both")
      error(ctx, "unknown --hash-style: " + arg->value);
    config.gnuHash = arg->value != "sysv";
    config.sysvHash = arg->value != "gnu";
  }
  config.nmagic = args.flag(OPT_nmagic, OPT_no_nmagic, false);
  config.omagic = args.flag(OPT_omagic, OPT_no_omagic, false);
  config.roSegment = args.flag(OPT_rosegment, OPT_no_rosegment, true);
  config.fixCortexA53Errata843419 = args.has(OPT_fix_cortex_a53_843419) && !config.relocatable;
  config.picVeneer = args.last({OPT_pic_veneer});
  config.xoSegment = args.flag(OPT_xosegment, OPT_no_xosegment, false);
  config.executeOnly = args.flag(OPT_execute_only, OPT_no_execute_only, false);
  config.checkSections = args.flag(OPT_check_sections, OPT_no_check_sections, true);
  config.zRelro = args.zFlag("relro", "norelro", true) && !config.nmagic && !config.omagic;
  config.zLrodataAfterBss = args.zFlag("lrodata-after-bss", "nolrodata-after-bss", true);
  config.zStartStopGC = args.zFlag("start-stop-gc", "nostart-stop-gc", true);
  config.zKeepTextPrefix = args.zFlag("keep-text-section-prefix", "nokeep-text-section-prefix", false);
  config.zKeepDataPrefix = args.zFlag("keep-data-section-prefix", "nokeep-data-section-prefix", false);
  config.zRodynamic = args.hasZ("rodynamic");
  config.zNoBtCfi = args.hasZ("nobtcfi");
  config.zWxneeded = args.hasZ("wxneeded");

  if (const OptArg *arg = args.last({OPT_discard_all, OPT_discard_locals, OPT_discard_none})) {
    if (arg->id == OPT_discard_all)
      config.discard = Config::DiscardAll;
    else if (arg->id == OPT_discard_locals)
      config.discard = Config::DiscardLocals;
    else
      config.discard = Config::DiscardNone;
  }
  if (const OptArg *arg = args.lastZ({"noseparate-code", "separate-code", "separate-loadable-segments"})) {
    if (arg->value == "separate-code")
      config.separate = Config::SeparateCode;
    else if (arg->value == "separate-loadable-segments")
      config.separate = Config::SeparateLoadable;
  }
  if (const OptArg *arg = args.lastZ({"execstack", "noexecstack", "nognustack"})) {
    if (arg->value == "execstack")
      config.gnuStack = Config::ExecStack;
    else if (arg->value == "nognustack")
      config.gnuStack = Config::NoGnuStack;
  }

  config.optimize = std::min<u64>(integerOf(ctx, args, OPT_O, config.optimize), 2);
  config.branchToBranch = args.flag(OPT_branch_to_branch, OPT_no_branch_to_branch, config.optimize == 2);
  if (const OptArg *arg = args.last({OPT_orphan_handling})) {
    if (arg->value == "warn")
      config.orphanHandling = Config::WarnOrphans;
    else if (arg->value == "error")
      config.orphanHandling = Config::RejectOrphans;
    else if (arg->value != "place")
      error(ctx, "unknown --orphan-handling mode: " + arg->value);
  }
  readOrderOptions(ctx, args);
}

// The contents of sections, and options of the target
// Reads what to do about files without a feature. (lld: readConfigs)
static void readReports(Ctx &ctx, const OptArgList &args) {
  Config &config = ctx.arg;
  if (config.zForceBti) {
    config.zBtiReport = Config::Warning;
    config.zBtiReportSource = "-z force-bti";
  }
  if (config.zGcs == Config::GcsAlways) {
    config.zGcsReport = Config::Warning;
    config.zGcsReportSource = "-z gcs";
  }

  const std::pair<string_view, Config::Report *> reports[] = {
      {"bti-report", &config.zBtiReport},
      {"cet-report", &config.zCetReport},
      {"execute-only-report", &config.zExecuteOnlyReport},
      {"gcs-report", &config.zGcsReport},
      {"gcs-report-dynamic", &config.zGcsReportDynamic},
      {"pauth-report", &config.zPauthReport},
      {"zicfilp-unlabeled-report", &config.zZicfilpUnlabeledReport},
      {"zicfilp-func-sig-report", &config.zZicfilpFuncSigReport},
      {"zicfiss-report", &config.zZicfissReport},
  };
  constexpr string_view names[] = {"none", "warning", "error"}; // by Config::Report
  bool hasGcsReportDynamic = false;
  for (OptArg *arg : args) {
    if (arg->id != OPT_z)
      continue;
    const string_view option = arg->value;
    const string_view key = option.substr(0, option.find('='));
    const string_view value = option.substr(std::min(key.size() + 1, option.size()));
    for (const auto &[name, report] : reports) {
      if (key != name)
        continue;
      arg->handled = true;
      const auto *it = std::find(std::begin(names), std::end(names), value);
      if (it == std::end(names)) {
        errorOrWarn(ctx, "unknown -z " + str(key) + "= value '" + str(value) + "'");
        continue;
      }
      *report = Config::Report(it - names);
      if (key == "bti-report")
        config.zBtiReportSource = "-z bti-report";
      else if (key == "gcs-report")
        config.zGcsReportSource = "-z gcs-report";
      else if (key == "gcs-report-dynamic")
        hasGcsReportDynamic = true;
    }
  }
  // An error would ask for a new version of the shared library.
  if (!hasGcsReportDynamic && config.zGcsReport)
    config.zGcsReportDynamic = Config::Warning;
}

static void readContentsOptions(Ctx &ctx, const OptArgList &args) {
  Config &config = ctx.arg;
  config.debugNames = args.flag(OPT_debug_names, OPT_no_debug_names, false);
  config.gdbIndex = args.flag(OPT_gdb_index, OPT_no_gdb_index, false);
  config.cref = args.has(OPT_cref);
  if (args.has(OPT_print_map))
    config.mapFile = "-";
  if (const OptArg *arg = args.last({OPT_eb, OPT_el})) {
    config.bigEndian = arg->id == OPT_eb;
    config.littleEndian = arg->id == OPT_el;
  }
  config.zForceIbt = args.hasZ("force-ibt");
  config.zShstk = args.hasZ("shstk");
  config.zForceBti = args.hasZ("force-bti");
  config.zPacPlt = args.zFlag("pac-plt", "nopac-plt", false);
  config.zRetpolineplt = args.hasZ("retpolineplt");
  config.sectionHeader = args.zFlag("sectionheader", "nosectionheader", true);
  const OptArg *strip = args.last({OPT_strip_all, OPT_strip_debug});
  config.stripAll = !config.sectionHeader || (strip && strip->id == OPT_strip_all);
  config.stripDebug = config.stripAll || strip;

  if (const OptArg *arg = args.last({OPT_retain_symbols_file}))
    config.retainSymbolsFile = arg->value;
  if (const OptArg *arg = args.last({OPT_package_metadata}))
    parsePackageMetadata(ctx, *arg);
  if (const OptArg *arg = args.last({OPT_compress_debug_sections}))
    config.debugCompression = parseCompression(ctx, arg->value, "--compress-debug-sections");
  config.stackSize = args.zInteger("stack-size").value_or(0);
  readZEnum(ctx, args, "gcs", config.zGcs,
            {{"implicit", Config::GcsImplicit}, {"never", Config::GcsNever}, {"always", Config::GcsAlways}});
  readZEnum(
      ctx, args, "start-stop-visibility", config.startStopVisibility,
      {{"default", STV_DEFAULT}, {"internal", STV_INTERNAL}, {"hidden", STV_HIDDEN}, {"protected", STV_PROTECTED}});
  readReports(ctx, args);
  args.each(OPT_compress_sections, [&](const OptArg &arg) { parseCompressSections(ctx, arg); });
  args.eachZ("dead-reloc-in-nonalloc", [&](const string &value) { parseDeadRelocValue(ctx, value); });
  args.each(OPT_warn_backrefs_exclude, [&](const OptArg &arg) {
    const string problem = config.warnBackrefsExclude.emplace_back().parse(save(arg.value));
    if (!problem.empty())
      error(ctx, arg.spelling + ": " + problem + ": " + arg.value);
  });
  args.each(OPT_why_live, [&](const OptArg &arg) {
    const string problem = config.whyLive.emplace_back().parse(save(arg.value));
    if (!problem.empty())
      error(ctx, arg.spelling + ": " + problem);
  });
  if (const OptArg *arg = args.last({OPT_build_id}))
    parseBuildId(ctx, arg->value);
}

// Addresses and page sizes
static void readAddressOptions(Ctx &ctx, const OptArgList &args) {
  Config &config = ctx.arg;
  config.maxPageSize = args.zInteger("max-page-size");
  config.commonPageSize = args.zInteger("common-page-size");
  if (const OptArg *arg = args.last({OPT_image_base}))
    config.imageBase = arg->value;
  if (args.has(OPT_Ttext_segment))
    error(ctx, "-Ttext-segment is not supported. Use --image-base if you intend to set the base address");
  args.each(OPT_section_start, [&](const OptArg &arg) {
    const size_t equalSign = arg.value.find('=');
    const string address = equalSign == string::npos ? "" : arg.value.substr(equalSign + 1);
    config.sectionStarts.push_back({arg.value.substr(0, equalSign), parseAddress(ctx, arg, address)});
  });
  const std::pair<OptId, const char *> starts[] = {{OPT_Ttext, ".text"}, {OPT_Tdata, ".data"}, {OPT_Tbss, ".bss"}};
  for (const auto &[id, name] : starts)
    if (const OptArg *arg = args.last({id}))
      config.sectionStarts.push_back({name, parseAddress(ctx, *arg, arg->value)});

  config.relrGlibc = args.zFlag("pack-relative-relocs", "nopack-relative-relocs", false);
  config.relrPack = config.relrGlibc;
  config.androidRelrTags = args.flag(OPT_use_android_relr_tags, OPT_no_use_android_relr_tags, false);
  const OptArg *pack = args.last({OPT_pack_dyn_relocs});
  if (pack && !config.relrPack) {
    const string &format = pack->value;
    config.androidPack = format.starts_with("android");
    config.relrPack = format.ends_with("relr");
    if (format != "relr" && format != "none" && format != "android" && format != "android+relr")
      error(ctx, "unknown --pack-dyn-relocs format: " + format);
  }
}

// Resets what has no effect with -r.
static void adjustForRelocatable(Config &config) {
  config.zRelro = false;
  config.branchToBranch = false;
  config.stripAll = false;
  config.stripDebug = false;
  config.ehFrameHdr = false;
  config.relrPack = false;
  config.gnuUnique = true;
  config.optimize = std::max(config.optimize, 1); // -O0 merges, too
  config.interp.clear();
  config.packageMetadata.clear();
}

// Marks the options that have no effect, and the keywords of -z that lld does not know, as handled.
static void ignoreOptions(Ctx &ctx, const OptArgList &args) {
  if (OptArg *arg = args.last({OPT_optimize_bb_jumps, OPT_no_optimize_bb_jumps}))
    arg->handled = arg->id == OPT_no_optimize_bb_jumps;
  for (OptId id : noEffect)
    args.last({id});
  if (OptArg *arg = args.last({OPT_rsp_quoting}))
    arg->handled = arg->value == "posix";

  for (OptArg *arg : args) {
    if (arg->id != OPT_z || arg->handled)
      continue;
    arg->handled = true;
    warn(ctx, "unknown -z value '" + arg->value + "'");
  }
}

// Returns the inputs with the state that the options before them have set. (lld: LinkerDriver::createFiles)
static std::vector<Arg> collectInputs(Ctx &ctx, std::vector<OptArg> &opts) {
  Config &config = ctx.arg;
  std::vector<Arg> inputs;
  inputs.reserve(opts.size());
  // These errors are reported in the order of the inputs.
  auto addError = [&](const string &message) { inputs.push_back({.name = "", .error = message}); };

  std::vector<InputState> savedStates;
  InputState state;
  state.isStatic = config.relocatable;
  bool inGroup = false;
  bool inLib = false;
  auto addInput = [&](OptArg &opt, Arg::Kind kind) {
    // The state does not matter for --just-symbols.
    const InputState &inputState = kind == Arg::JustSymbols ? InputState{} : state;
    inputs.push_back({std::move(opt.value), kind, inputState, inLib, inGroup ? config.numGroups : 0});
  };
  for (OptArg &opt : opts) {
    switch (opt.id) {
    case OPT_input:
      addInput(opt, Arg::File);
      break;
    case OPT_just_symbols:
      addInput(opt, Arg::JustSymbols);
      break;
    case OPT_library:
      addInput(opt, Arg::Library);
      break;
    case OPT_script:
      addInput(opt, Arg::Script);
      break;
    case OPT_default_script:
      addInput(opt, Arg::DefaultScript);
      break;
    case OPT_defsym:
      addInput(opt, Arg::Defsym);
      break;
    case OPT_as_needed:
    case OPT_no_as_needed:
      state.asNeeded = opt.id == OPT_as_needed;
      break;
    case OPT_whole_archive:
    case OPT_no_whole_archive:
      state.wholeArchive = opt.id == OPT_whole_archive;
      break;
    case OPT_Bstatic:
    case OPT_nmagic:
    case OPT_omagic:
      state.isStatic = true;
      break;
    case OPT_Bdynamic:
      state.isStatic = config.relocatable;
      break;
    case OPT_format:
      state.isBinary = opt.value == "binary";
      if (opt.value != "binary" && opt.value != "elf" && opt.value != "default")
        addError("unknown --format value: " + opt.value + " (supported formats: elf, default, binary)");
      break;
    case OPT_push_state:
      savedStates.push_back(state);
      break;
    case OPT_pop_state: {
      if (savedStates.empty()) {
        addError("unbalanced --push-state/--pop-state");
        break;
      }
      // --format is not part of the state.
      const bool isBinary = state.isBinary;
      state = savedStates.back();
      state.isBinary = isBinary;
      savedStates.pop_back();
      break;
    }
    case OPT_start_group:
      if (inGroup)
        addError("nested --start-group");
      inGroup = true;
      ++config.numGroups;
      break;
    case OPT_end_group:
      if (!inGroup)
        addError("stray --end-group");
      inGroup = false;
      break;
    case OPT_start_lib:
      if (inLib)
        addError("nested --start-lib");
      if (inGroup)
        addError("may not nest --start-lib in --start-group");
      inLib = true;
      inGroup = true;
      ++config.numGroups;
      break;
    case OPT_end_lib:
      if (!inLib)
        addError("stray --end-lib");
      inLib = false;
      inGroup = false;
      break;
    default:
      if (!opt.handled)
        unsupported(ctx, "option " + opt.text);
    }
  }
  config.lastState = state;
  config.lastInLib = inLib;
  return inputs;
}

std::vector<Arg> yauld::parseCommandLine(Ctx &ctx, int argc, char **argv) {
  if (argc) {
    const string program = argv[0];
    ctx.e.program = program.substr(program.rfind('/') + 1);
  }
  std::vector<string> expanded;
  std::vector<string> activeFiles;
  for (int i = 1; i < argc; ++i)
    expand(ctx, argv[i], expanded, activeFiles);
  // `-plugin-opt x` is `-plugin-opt=x`.
  for (size_t i = 0; i + 1 < expanded.size(); ++i) {
    if (expanded[i] != "-plugin-opt" && expanded[i] != "--plugin-opt")
      continue;
    expanded[i] += "=" + expanded[i + 1];
    expanded.erase(expanded.begin() + i + 1);
  }

  std::vector<string> parseErrors;
  std::vector<OptArg> opts = parse(expanded, parseErrors);
  const OptArgList args(ctx, opts);
  readDiagnosticOptions(ctx, args, parseErrors);
  if (args.has(OPT_help)) {
    printHelp(argv[0]);
    fflush(stdout);
    checkErrors(ctx);
    _exit(0);
  }
  const bool version = args.has(OPT_version);
  const bool verbose = args.has(OPT_v);
  if (version || verbose)
    puts("LLD 24.0.0 (compatible with GNU linkers)");
  fflush(stdout);
  startReproducer(ctx, args, opts);

  readOutputOptions(ctx, args);
  readReportOptions(ctx, args);
  readListOptions(ctx, args);
  readThreads(ctx, args);
  readLtoOptions(ctx, args);
  readOtherTargetOptions(ctx, args);
  readEmulation(ctx, args);
  readLayoutOptions(ctx, args);
  readContentsOptions(ctx, args);
  readAddressOptions(ctx, args);
  if (ctx.arg.relocatable)
    adjustForRelocatable(ctx.arg);
  readRemappings(ctx, args);
  ignoreOptions(ctx, args);

  // -v without inputs only prints the version.
  const bool hasInputs = args.size() != opts.size();
  if (version || (verbose && !hasInputs)) {
    checkErrors(ctx);
    _exit(0);
  }
  return collectInputs(ctx, opts);
}

// Checks that need more than the command line

void yauld::reportMissing(Ctx &ctx, Config::Report policy, const string &message) {
  if (policy == Config::Error)
    error(ctx, message);
  else if (policy == Config::Warning)
    warn(ctx, message);
}

// Returns the bits of the GNU property that a file has or gets by an option. Reports what it lacks.
static u32 featuresOf(Ctx &ctx, const ObjFile &file) {
  const Config &config = ctx.arg;
  u32 features = file.features;
  auto check = [&](Config::Report policy, u32 bit, const char *option, const char *property) {
    if (policy && !(features & bit))
      reportMissing(ctx, policy, file.name() + ": " + option + ": file does not have " + property + " property");
  };
  check(config.zBtiReport, GNU_PROPERTY_AARCH64_FEATURE_1_BTI, config.zBtiReportSource,
        "GNU_PROPERTY_AARCH64_FEATURE_1_BTI");
  check(config.zGcsReport, GNU_PROPERTY_AARCH64_FEATURE_1_GCS, config.zGcsReportSource,
        "GNU_PROPERTY_AARCH64_FEATURE_1_GCS");
  check(config.zCetReport, GNU_PROPERTY_X86_FEATURE_1_IBT, "-z cet-report", "GNU_PROPERTY_X86_FEATURE_1_IBT");
  check(config.zCetReport, GNU_PROPERTY_X86_FEATURE_1_SHSTK, "-z cet-report", "GNU_PROPERTY_X86_FEATURE_1_SHSTK");

  if (config.zForceBti)
    features |= GNU_PROPERTY_AARCH64_FEATURE_1_BTI;
  if (config.zForceIbt && !(features & GNU_PROPERTY_X86_FEATURE_1_IBT)) {
    if (!config.zCetReport)
      warn(ctx, file.name() + ": -z force-ibt: file does not have GNU_PROPERTY_X86_FEATURE_1_IBT property");
    features |= GNU_PROPERTY_X86_FEATURE_1_IBT;
  }
  if (config.zPacPlt && !(features & GNU_PROPERTY_AARCH64_FEATURE_1_PAC)) {
    warn(ctx, file.name() + ": -z pac-plt: file does not have GNU_PROPERTY_AARCH64_FEATURE_1_PAC property and no "
                            "valid PAuth core info present for this link job");
    features |= GNU_PROPERTY_AARCH64_FEATURE_1_PAC;
  }
  return features;
}

// lld: readSecurityNotes. The output has the features that all files have.
void yauld::combineFeatures(Ctx &ctx) {
  const Config &config = ctx.arg;
  u32 common = ~0u;
  bool hasObjects = false;
  for (const ObjFile *file : ctx.liveObjs) {
    if (!file->isObject())
      continue;
    common &= featuresOf(ctx, *file);
    hasObjects = true;
  }
  ctx.features = hasObjects ? common : 0;
  if (config.zShstk)
    ctx.features |= GNU_PROPERTY_X86_FEATURE_1_SHSTK;
  if (config.zGcs == Config::GcsAlways)
    ctx.features |= GNU_PROPERTY_AARCH64_FEATURE_1_GCS;
  else if (config.zGcs == Config::GcsNever)
    ctx.features &= ~GNU_PROPERTY_AARCH64_FEATURE_1_GCS;

  if (!config.zGcsReportDynamic || !(ctx.features & GNU_PROPERTY_AARCH64_FEATURE_1_GCS))
    return;
  for (const DsoFile *file : ctx.liveDsos)
    if (!(file->features & GNU_PROPERTY_AARCH64_FEATURE_1_GCS))
      reportMissing(ctx, config.zGcsReportDynamic,
                    file->name() +
                        ": GCS is required by -z gcs, but this shared library lacks the necessary property note. "
                        "The dynamic loader might not enable GCS or refuse to load the program unless all shared "
                        "library dependencies have the GCS marking.");
}

// Returns the value of -z max-page-size or -z common-page-size.
static u64 pageSize(Ctx &ctx, const char *name, std::optional<u64> value, u64 byDefault) {
  const u64 size = value.value_or(byDefault);
  if (!std::has_single_bit(size)) {
    error(ctx, string(name) + ": value isn't a power of 2");
    return byDefault;
  }
  if (!ctx.arg.nmagic && !ctx.arg.omagic)
    return size;
  if (size != byDefault)
    warn(ctx, string("-z ") + name + " set, but paging disabled by omagic or nmagic");
  return 1;
}

void yauld::setPageSizes(Ctx &ctx) {
  const Config &config = ctx.arg;
  ctx.maxPageSize = pageSize(ctx, "max-page-size", config.maxPageSize, ctx.arch->maxPageSize);
  ctx.commonPageSize = pageSize(ctx, "common-page-size", config.commonPageSize, ctx.arch->commonPageSize);
  ctx.commonPageSize = std::min(ctx.commonPageSize, ctx.maxPageSize);

  ctx.imageBase = config.pic ? 0 : ctx.arch->imageBase;
  if (!config.imageBase)
    return;
  if (!toInteger(*config.imageBase, ctx.imageBase))
    error(ctx, "--image-base: number expected, but got " + *config.imageBase);
  else if (ctx.imageBase % ctx.maxPageSize)
    warn(ctx, "--image-base: address isn't multiple of page size: " + *config.imageBase);
}

// lld: checkOptions. The files may have ENTRY and OUTPUT, so this comes after them.
void yauld::checkOptions(Ctx &ctx) {
  Config &config = ctx.arg;
  config.warnMissingEntry = !config.entry.empty() || (!config.shared && !config.relocatable);
  if (config.entry.empty() && !config.relocatable)
    config.entry = "_start";
  if (config.output.empty())
    config.output = "a.out";

  const bool isAArch64 = ctx.arch->machine == EM_AARCH64;
  const bool isRISCV = ctx.arch->machine == EM_RISCV;
  const bool isX86 = ctx.arch->machine == EM_X86_64;
  const std::pair<bool, const char *> wrongOptions[] = {
      {config.cmseImplib, "--cmse-implib is only supported on ARM targets"},
      {config.outImplib, "--out-implib is only supported on ARM targets"},
      {config.fixCortexA8, "--fix-cortex-a8 is only supported on ARM targets"},
      {config.be8, "--be8 is only supported on ARM targets"},
      {!isAArch64 && config.executeOnly, "--execute-only is only supported on AArch64 targets"},
      {!isAArch64 && config.fixCortexA53Errata843419, "--fix-cortex-a53-843419 is only supported on AArch64"},
      {!isAArch64 && config.zPacPlt, "-z pac-plt only supported on AArch64"},
      {!isAArch64 && config.zForceBti, "-z force-bti only supported on AArch64"},
      {!isAArch64 && config.zBtiReport, "-z bti-report only supported on AArch64"},
      {!isAArch64 && config.zPauthReport, "-z pauth-report only supported on AArch64"},
      {!isAArch64 && config.zGcsReport, "-z gcs-report only supported on AArch64"},
      {!isAArch64 && config.zGcsReportDynamic, "-z gcs-report-dynamic only supported on AArch64"},
      {!isAArch64 && config.zGcs != Config::GcsImplicit, "-z gcs only supported on AArch64"},
      {!isAArch64 && config.zExecuteOnlyReport, "-z execute-only-report only supported on AArch64 and ARM"},
      {config.tocOptimize, "--toc-optimize is only supported on PowerPC64 targets"},
      {config.pcrelOptimize, "--pcrel-optimize is only supported on PowerPC64 targets"},
      {!isRISCV && config.relaxGp, "--relax-gp is only supported on RISC-V targets"},
      {!isRISCV && config.zZicfilpUnlabeledReport, "-z zicfilip-unlabeled-report is only supported on RISC-V targets"},
      {!isRISCV && config.zZicfilpFuncSigReport, "-z zicfilip-func-sig-report is only supported on RISC-V targets"},
      {!isRISCV && config.zZicfissReport, "-z zicfiss-report is only supported on RISC-V targets"},
      {!isRISCV && config.hasZicfilp, "-z zicfilp is only supported on RISC-V targets"},
      {!isRISCV && config.hasZicfiss, "-z zicfiss is only supported on RISC-V targets"},
      {!isX86 && config.zCetReport, "-z cet-report only supported on X86 and X86_64"},
      {!isX86 && config.zMarkPlt, "-z mark-plt only supported on X86_64"},
      {isX86 && config.zMarkPlt && !config.isRela, "-z mark-plt requires -z rela"},
  };
  for (const auto &[isGiven, message] : wrongOptions)
    if (isGiven)
      error(ctx, message);
  if (config.pie && config.shared)
    error(ctx, "-shared and -pie may not be used together");
  if (!config.shared && !config.filters.empty())
    error(ctx, "-F may not be used without -shared");
  if (!config.shared && !config.auxiliaries.empty())
    error(ctx, "-f may not be used without -shared");
  if (config.stripAll && config.copyRelocs)
    error(ctx, "--strip-all and --emit-relocs may not be used together");
  if (config.zText && config.zIfuncNoplt)
    error(ctx, "-z text and -z ifunc-noplt may not be used together");
  if (config.relocatable) {
    const std::pair<bool, const char *> conflicts[] = {
        {config.shared, "-shared"},
        {config.gdbIndex, "--gdb-index"},
        {config.icf != Config::NoFolding, "--icf"},
        {config.pie, "-pie"},
        {config.exportDynamic, "--export-dynamic"},
        {config.debugNames, "--debug-names"},
        {!config.sectionHeader, "-z nosectionheader"},
    };
    for (const auto &[isGiven, option] : conflicts)
      if (isGiven)
        error(ctx, string("-r and ") + option + " may not be used together");
  }
  if (config.executeOnly && !config.roSegment && !ctx.script->hasSections)
    error(ctx, "--execute-only and --no-rosegment cannot be used together");
  if (config.zRetpolineplt && config.zForceIbt)
    error(ctx, "-z force-ibt may not be used with -z retpolineplt");
  checkErrors(ctx);
  if (isRISCV) {
    const std::pair<bool, const char *> missing[] = {
        {config.relocatable, "-r"},
        {config.copyRelocs && config.relax, "--emit-relocs without --no-relax"},
        {config.relaxGp, "--relax-gp"},
        {config.zZicfilpUnlabeledReport || config.zZicfilpFuncSigReport || config.hasZicfilp, "-z zicfilp"},
        {config.zZicfissReport || config.hasZicfiss, "-z zicfiss"},
    };
    for (const auto &[isGiven, option] : missing)
      if (isGiven)
        unsupported(ctx, string(option) + " for RISC-V");
  }
  // ld.lld loses relocations.
  if (config.copyRelocs && config.branchToBranch)
    unsupported(ctx, "--emit-relocs with --branch-to-branch, which -O2 implies,");
  // These need the relocations that ExactScanner drops.
  const std::pair<bool, const char *> readers[] = {
      {config.copyRelocs, "--emit-relocs"},
      {config.applyDynamicRelocs, "--apply-dynamic-relocs"},
      {config.branchToBranch, "--branch-to-branch, which -O2 implies,"},
  };
  for (const auto &[isGiven, option] : readers)
    if (isGiven && config.zIfuncNoplt && !config.relocatable)
      unsupported(ctx, string("-z ifunc-noplt with ") + option);
}
