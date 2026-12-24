// The command line: the options of lld, from the table that tools/make-options.py generates.
#include "Arch.h"
#include "InputFiles.h"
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
struct Option {
  OptId id;
  u8 prefixes; // bits: 1 for "-", 2 for "--"
  const char *name;
  OptKind kind;
  const char *aliasValue, *help, *valueName;
};
struct OptArg {
  OptId id;
  string text, spelling, value; // --o=v: --o=v, --o, v
  bool handled = false;
};
} // namespace

// If a name starts with another, it precedes it: the first match is the longest.
static const Option options[] = {
#define OPTION(id, prefixes, name, kind, aliasValue, help, valueName)                                                  \
  {OPT_##id, prefixes, name, kind, aliasValue, help, valueName},
#include "Options.inc"
#undef OPTION
};

static std::vector<string> tokenize(const string &s) {
  std::vector<string> v;
  string cur;
  bool in = false;
  char quote = 0;
  for (size_t i = 0; i < s.size(); ++i) {
    char c = s[i];
    if (c == '\\' && i + 1 < s.size()) {
      cur += s[++i];
      in = true;
    } else if (quote) {
      if (c == quote)
        quote = 0;
      else
        cur += c;
    } else if (c == '\'' || c == '"') {
      quote = c;
      in = true;
    } else if (isspace((unsigned char)c)) {
      if (in)
        v.push_back(cur);
      cur.clear();
      in = false;
    } else {
      cur += c;
      in = true;
    }
  }
  if (in)
    v.push_back(cur);
  return v;
}

// active: the response files that are being expanded
static void expand(Ctx &ctx, const string &a, std::vector<string> &out, std::vector<string> &active) {
  Mapped m{a.starts_with('@') ? a.substr(1) : ""};
  if (a.starts_with('@'))
    mapFile(m);
  if (!a.starts_with('@') || m.error == ENOENT) {
    out.push_back(a);
    return;
  }
  if (m.error)
    fatal(ctx, "cannot open " + m.path + ": " + strerror(m.error));
  char *real = realpath(m.path.c_str(), nullptr);
  active.push_back(real ? real : m.path);
  free(real);
  if (std::count(active.begin(), active.end(), active.back()) > 1)
    fatal(ctx, "recursive expansion of: '" + active.back() + "'");
  for (const string &t : tokenize(string((const char *)m.data, m.size)))
    expand(ctx, t, out, active);
  active.pop_back();
}

static u32 editDistance(string_view a, string_view b) {
  std::vector<u32> row(b.size() + 1);
  for (u32 j = 0; j <= b.size(); ++j)
    row[j] = j;
  for (u32 i = 0; i < a.size(); ++i) {
    u32 diagonal = std::exchange(row[0], i + 1);
    for (u32 j = 0; j < b.size(); ++j)
      diagonal = std::exchange(row[j + 1], std::min({row[j] + 1, row[j + 1] + 1, diagonal + (a[i] != b[j])}));
  }
  return row.back();
}

// The option whose distance from the argument is at most 1, with the value of the argument, or an empty string.
static string findNearest(const string &arg) {
  string nearest;
  u32 best = 2;
  for (const Option &o : options) {
    string_view name = o.name;
    if (name.size() < 4)
      continue;
    string given = arg;
    size_t eq = arg.find('=');
    bool delimiter = name.back() == '=', noValue = eq == string::npos || eq + 1 == arg.size();
    if (delimiter || o.kind == SeparateOrEq)
      given = arg.substr(0, eq == string::npos ? eq : eq + delimiter);
    for (const char *prefix : {"--", "-"})
      if (o.prefixes & strlen(prefix)) {
        string candidate = prefix + str(name);
        u32 d = editDistance(candidate, given) + (delimiter && noValue);
        if (d < best) {
          best = d;
          nearest = candidate + arg.substr(given.size());
        }
      }
  }
  return nearest;
}

static std::vector<OptArg> parse(const std::vector<string> &av, std::vector<string> &errors) {
  std::vector<OptArg> args;
  args.reserve(av.size());
  // Returns the number of arguments that are used, or 0.
  auto match = [&](size_t i, const Option &o) {
    const string &a = av[i];
    for (size_t dashes : {2, 1}) {
      if (a[dashes] != o.name[0])
        continue;
      size_t n = dashes + strlen(o.name);
      if (!(o.prefixes & dashes) || a.compare(0, dashes, "--", dashes) || a.compare(dashes, n - dashes, o.name))
        continue;
      string spelling = a.substr(0, n), rest = a.substr(n);
      if (o.kind == Joined || (o.kind == JoinedOrSeparate && !rest.empty()))
        args.push_back({o.id, a, spelling, rest});
      else if (o.kind == SeparateOrEq && rest[0] == '=')
        args.push_back({o.id, a, spelling, rest.substr(1)});
      else if (!rest.empty())
        return 0;
      else if (o.kind == Flag)
        args.push_back({o.id, a, spelling, o.aliasValue ? o.aliasValue : ""});
      else {
        if (i + 1 < av.size())
          args.push_back({o.id, a + " " + av[i + 1], spelling, av[i + 1]});
        else
          errors.insert(errors.begin(), a + ": missing argument");
        return 2;
      }
      return 1;
    }
    return 0;
  };
  for (size_t i = 0; i < av.size();) {
    int used = 0;
    if (av[i].empty())
      used = 1;
    else if (av[i][0] != '-' || av[i].size() == 1) {
      args.push_back({OPT_input, "", "", av[i]});
      used = 1;
    }
    for (const Option &o : options)
      if (used || (used = match(i, o)))
        break;
    if (!used) {
      string nearest = findNearest(av[i]);
      errors.push_back("unknown argument '" + av[i] + "'" +
                       (nearest.empty() ? "" : ", did you mean '" + nearest + "'"));
    }
    i += std::max(used, 1);
  }
  return args;
}

static void printHelp(const char *program) {
  printf("OVERVIEW: lld\n\nUSAGE: %s [options] file...\n\nOPTIONS:\n", program);
  constexpr int width = 23;
  for (const Option &o : options) {
    if (!o.help)
      continue;
    string s = string(o.prefixes & 2 ? "--" : "-") + o.name;
    if (o.kind != Flag)
      s += string(o.kind == SeparateOrEq ? "=" : o.kind == Joined ? "" : " ") + (o.valueName ? o.valueName : "<value>");
    if (s.size() > width)
      s += "\n" + string(width + 2, ' ');
    printf("  %-*s %s\n", width, s.c_str(), o.help);
  }
  printf("\n%s: supported targets: elf\n", program);
}

bool yauld::toInteger(const string &s, u64 &v, int base) {
  char *end;
  errno = 0;
  v = strtoull(s.c_str(), &end, base);
  return !s.empty() && isdigit((unsigned char)s[0]) && !*end && !errno;
}

// An option that is not supported yet, and the default that cancels it. The last one of the two wins.
static constexpr OptId unsupportedOr[][2] = {
    {OPT_execute_only, OPT_no_execute_only},
    {OPT_fat_lto_objects, OPT_no_fat_lto_objects},
    {OPT_optimize_bb_jumps, OPT_no_optimize_bb_jumps},
    {OPT_relax_gp, OPT_no_relax_gp},
    {OPT_use_android_relr_tags, OPT_no_use_android_relr_tags},
};
// The same for the keywords of -z.
static constexpr const char *unsupportedZOr[][2] = {
    {"mark-plt", "nomark-plt"},
    {"rel", "rela"},
    {"pac-plt", "nopac-plt"},
};
static constexpr string_view unsupportedZ =
    " force-bti hazardplt ifunc-noplt memtag-heap memtag-stack nobtcfi wxneeded "
    "zicfilp zicfiss gcs memtag-mode bti-report execute-only-report gcs-report gcs-report-dynamic "
    "pauth-report zicfilp-unlabeled-report zicfilp-func-sig-report zicfiss-report ";
// Keywords of -z that set DT_FLAGS and DT_FLAGS_1.
static constexpr struct {
  const char *name;
  u32 flags, flags1;
} dynamicFlags[] = {
    {"global", 0, DF_1_GLOBAL},         {"initfirst", 0, DF_1_INITFIRST}, {"interpose", 0, DF_1_INTERPOSE},
    {"nodefaultlib", 0, DF_1_NODEFLIB}, {"nodelete", 0, DF_1_NODELETE},   {"nodlopen", 0, DF_1_NOOPEN},
    {"origin", DF_ORIGIN, DF_1_ORIGIN},
};
// Options without any effect on the links that are supported.
static constexpr OptId noEffect[] = {
    OPT_ignored,
    OPT_plugin,
    OPT_merge_exidx_entries,
    OPT_no_merge_exidx_entries,
    OPT_mmap_output_file,
    OPT_no_mmap_output_file,
    OPT_warn_ifunc_textrel,
    OPT_no_warn_ifunc_textrel,
    OPT_xosegment, // all sections are readable
    OPT_no_xosegment,
};

static u64 sectionAddress(Ctx &ctx, const OptArg &a, string_view s) {
  if (s.starts_with("0x"))
    s.remove_prefix(2);
  u64 va = 0;
  if (auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), va, 16);
      ec != std::errc() || end != s.data() + s.size())
    error(ctx, "invalid argument: " + a.spelling + "=" + a.value);
  return va;
}

static Compression parseCompression(Ctx &ctx, string_view v, const string &option) {
  if (v != "none" && v != "zlib" && v != "zstd")
    error(ctx, "unknown " + option + " value: " + str(v));
  return {v == "zlib" ? ELFCOMPRESS_ZLIB : v == "zstd" ? ELFCOMPRESS_ZSTD : 0u, 0};
}

static void parseCompressSections(Ctx &ctx, const OptArg &a) {
  size_t eq = a.value.find('=');
  if (eq == string::npos || eq + 1 == a.value.size() || a.value.find('=', eq + 1) != string::npos)
    return error(ctx, a.spelling + ": parse error, not 'section-glob=[none|zlib|zstd]'");
  string_view glob = save(a.value.substr(0, eq)), v = string_view(a.value).substr(eq + 1);
  size_t colon = v.find(':');
  Compression c = parseCompression(ctx, v.substr(0, colon), a.spelling);
  if (u64 level = 0; colon != string::npos) {
    if (!toInteger(str(v.substr(colon + 1)), level) || level > UINT32_MAX)
      error(ctx, a.spelling + ": expected a non-negative integer compression level, but got '" +
                     str(v.substr(colon + 1)) + "'");
    c.level = level;
  }
  GlobPattern pattern;
  if (string e = pattern.parse(glob); !e.empty())
    return error(ctx, a.spelling + ": " + e);
  ctx.arg.compressSections.push_back({std::move(pattern), c});
}

static void parseDeadRelocValue(Ctx &ctx, string_view v) {
  const string option = "-z dead-reloc-in-nonalloc=: ";
  size_t eq = v.find('=');
  if (!eq || eq == string_view::npos || eq + 1 == v.size())
    return error(ctx, option + "expected <section_glob>=<value>");
  string glob = str(v.substr(0, eq)), number = str(v.substr(eq + 1));
  u64 value;
  GlobPattern pattern;
  if (!toInteger(number, value))
    error(ctx, option + "expected a non-negative integer, but got '" + number + "'");
  else if (string e = pattern.parse(save(glob)); !e.empty())
    error(ctx, option + e + ": " + glob);
  else
    ctx.arg.deadRelocValues.push_back({std::move(pattern), value});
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

static void parsePackageMetadata(Ctx &ctx, const OptArg &a) {
  const string &s = a.value;
  for (size_t i = 0; i < s.size(); ++i)
    if (s[i] != '%')
      ctx.arg.packageMetadata += s[i];
    else if (i + 2 < s.size() && isxdigit((unsigned char)s[i + 1]) && isxdigit((unsigned char)s[i + 2])) {
      ctx.arg.packageMetadata += char(strtoul(s.substr(i + 1, 2).c_str(), nullptr, 16));
      i += 2;
    } else {
      ctx.arg.packageMetadata.clear();
      return error(ctx, a.spelling + ": invalid % escape at byte " + std::to_string(i) +
                            "; supports only %[0-9a-fA-F][0-9a-fA-F]");
    }
}

static void parseBuildId(Ctx &ctx, string_view v) {
  Config &c = ctx.arg;
  if (v == "fast") {
    c.buildIdHash = Config::XXH3;
    c.buildId.emplace(8, 0);
  } else if (v == "md5" || v == "sha1" || v == "tree") {
    c.buildIdHash = Config::BLAKE3;
    c.buildId.emplace(v == "md5" ? 16 : 20, 0);
  } else if (v == "uuid") {
    c.buildId.emplace(16, 0);
    if (getentropy(c.buildId->data(), 16))
      error(ctx, string("entropy source failure: ") + strerror(errno));
  } else if (v.starts_with("0x")) {
    c.buildId.emplace();
    for (v.remove_prefix(2); !v.empty(); v.remove_prefix(std::min<size_t>(2, v.size()))) {
      string_view s = v.substr(0, 2);
      u8 byte;
      if (auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), byte, 16);
          ec != std::errc() || end != s.data() + s.size()) {
        error(ctx, "not a hexadecimal value: " + string(s));
        break;
      }
      *c.buildId += char(byte);
    }
  } else if (v != "none")
    error(ctx, "unknown --build-id style: " + string(v));
}

std::vector<Arg> yauld::parseCommandLine(Ctx &ctx, int argc, char **argv) {
  std::vector<string> av, active, errors;
  if (argc)
    ctx.e.program = string(argv[0]).substr(string(argv[0]).rfind('/') + 1);
  for (int i = 1; i < argc; ++i)
    expand(ctx, argv[i], av, active);
  for (size_t i = 0; i + 1 < av.size(); ++i)
    if (av[i] == "-plugin-opt" || av[i] == "--plugin-opt") {
      av[i] += "=" + av[i + 1];
      av.erase(av.begin() + i + 1);
    }
  ctx.e.color = isatty(2);
  std::vector<OptArg> opts = parse(av, errors);
  std::vector<OptArg *> named; // without the many input files
  for (OptArg &a : opts)
    if (a.id != OPT_input)
      named.push_back(&a);

  auto lastOf = [&](auto matches) {
    OptArg *r = nullptr;
    for (OptArg *a : named)
      if (matches(*a)) {
        a->handled = true;
        r = a;
      }
    return r;
  };
  auto last = [&](std::initializer_list<OptId> ids) {
    return lastOf([&](const OptArg &a) { return std::count(ids.begin(), ids.end(), a.id); });
  };
  auto lastZ = [&](std::initializer_list<string_view> values) {
    return lastOf([&](const OptArg &a) { return a.id == OPT_z && std::count(values.begin(), values.end(), a.value); });
  };
  auto flag = [&](OptId on, OptId off, bool value) {
    const OptArg *a = last({on, off});
    return a ? a->id == on : value;
  };
  auto zFlag = [&](const char *on, const char *off, bool value) {
    const OptArg *a = lastZ({on, off});
    return a ? a->value == on : value;
  };
  // Calls use(value) for each -z key=value.
  auto eachZ = [&](string_view key, auto use) {
    for (OptArg *a : named)
      if (string_view v = a->value; a->id == OPT_z && v.substr(0, v.find('=')) == key) {
        a->handled = true;
        use(str(v.substr(std::min(key.size() + 1, v.size()))));
      }
  };
  auto zValue = [&](const string &key) {
    std::optional<u64> r;
    eachZ(key, [&](const string &s) {
      if (u64 v; toInteger(s, v))
        r = v;
      else
        error(ctx, "invalid " + key + ": " + s);
    });
    return r;
  };

  if (OptArg *a = last({OPT_color_diagnostics})) {
    if (a->value == "always" || a->value == "never")
      ctx.e.color = a->value == "always";
    else if (a->value != "auto")
      error(ctx, "unknown option: --color-diagnostics=" + a->value);
  }
  for (const string &message : errors)
    error(ctx, message);
  if (OptArg *a = last({OPT_error_limit}); a && !toInteger(a->value, ctx.e.limit, 10))
    error(ctx, a->text + ": number expected, but got '" + a->value + "'");
  ctx.e.suppressWarnings = last({OPT_no_warnings});
  ctx.e.fatalWarnings = flag(OPT_fatal_warnings, OPT_no_fatal_warnings, false) && !ctx.e.suppressWarnings;
  ctx.e.noinhibitExec = last({OPT_noinhibit_exec});
  bool help = last({OPT_help}), version = last({OPT_version}), v = last({OPT_v});
  if (help)
    printHelp(argv[0]);
  else if (version || v)
    puts("LLD 24.0.0 (compatible with GNU linkers)");
  fflush(stdout);

  Config &c = ctx.arg;
  c.demangle = flag(OPT_demangle, OPT_no_demangle, true);
  c.relax = flag(OPT_relax, OPT_no_relax, true);
  if (OptArg *a = last({OPT_dynamic_linker, OPT_no_dynamic_linker}))
    c.interp = a->value;
  for (auto [id, value] : {std::pair(OPT_chroot, &c.chroot), std::pair(OPT_dependency_file, &c.dependencyFile),
                           std::pair(OPT_error_handling_script, &c.errorHandlingScript), std::pair(OPT_fini, &c.fini),
                           std::pair(OPT_init, &c.init), std::pair(OPT_Map, &c.mapFile),
                           std::pair(OPT_print_archive_stats, &c.printArchiveStats), std::pair(OPT_soname, &c.soname),
                           std::pair(OPT_why_extract, &c.whyExtract), std::pair(OPT_sysroot, &c.sysroot)})
    if (OptArg *a = last({id}))
      *value = a->value;
  if (OptArg *a = last({OPT_o}); a && !a->value.empty())
    c.output = a->value;
  c.ehFrameHdr = flag(OPT_eh_frame_hdr, OPT_no_eh_frame_hdr, false);
  c.gcSections = flag(OPT_gc_sections, OPT_no_gc_sections, false);
  c.relocatable = last({OPT_relocatable});
  c.pie = flag(OPT_pie, OPT_no_pie, false);
  c.shared = last({OPT_shared});
  c.pic = c.pie || c.shared;
  c.exportDynamic = flag(OPT_export_dynamic, OPT_no_export_dynamic, false) || c.shared;
  c.newDtags = flag(OPT_enable_new_dtags, OPT_disable_new_dtags, true);
  c.gnuUnique = flag(OPT_gnu_unique, OPT_no_gnu_unique, true);
  c.applyDynamicRelocs = flag(OPT_apply_dynamic_relocs, OPT_no_apply_dynamic_relocs, false);
  if (OptArg *a = last({OPT_Bno_symbolic, OPT_Bsymbolic_non_weak_functions, OPT_Bsymbolic_functions,
                        OPT_Bsymbolic_non_weak, OPT_Bsymbolic}))
    c.symbolic = a->id == OPT_Bsymbolic                      ? Config::All
                 : a->id == OPT_Bsymbolic_non_weak           ? Config::NonWeak
                 : a->id == OPT_Bsymbolic_functions          ? Config::Functions
                 : a->id == OPT_Bsymbolic_non_weak_functions ? Config::NonWeakFunctions
                                                             : Config::None;
  c.undefinedVersion = flag(OPT_undefined_version, OPT_no_undefined_version, false);
  c.zNow = zFlag("now", "lazy", false);
  c.zText = zFlag("text", "notext", true);
  c.zCopyreloc = zFlag("copyreloc", "nocopyreloc", true);
  c.zCombreloc = zFlag("combreloc", "nocombreloc", true);
  if (OptArg *a = lastZ({"dynamic-undefined-weak", "nodynamic-undefined-weak"}))
    c.zDynamicUndefined = a->value[0] == 'd';
  for (auto [name, flags, flags1] : dynamicFlags)
    if (lastZ({name})) {
      c.dtFlags |= flags;
      c.dtFlags1 |= flags1;
    }
  if (OptArg *a = last({OPT_print_gc_sections, OPT_no_print_gc_sections, OPT_print_gc_sections_eq}))
    c.printGcSections = a->id == OPT_print_gc_sections ? "-" : a->value;
  c.trace = last({OPT_trace});
  c.nostdlib = last({OPT_nostdlib});
  c.allowMultipleDefinition = flag(OPT_allow_multiple_definition, OPT_no_allow_multiple_definition, false);
  c.allowMultipleDefinition |= bool(lastZ({"muldefs"}));
  c.dependentLibraries = flag(OPT_dependent_libraries, OPT_no_dependent_libraries, true);
  ctx.e.vsDiagnostics = last({OPT_visual_studio_diagnostics_format});
  c.warnBackrefs = flag(OPT_warn_backrefs, OPT_no_warn_backrefs, false);
  c.unique = last({OPT_unique});
  c.copyRelocs = last({OPT_emit_relocs}) || c.relocatable;
  c.resolveGroups = last({OPT_force_group_allocation}) || !c.relocatable;
  c.printMemoryUsage = last({OPT_print_memory_usage});
  c.warnCommon = flag(OPT_warn_common, OPT_no_warn_common, false);
  if (OptArg *a = last({OPT_entry}); a && !a->value.empty())
    c.entry = a->value;
  // lld: setUnresolvedSymbolPolicy
  bool inObjects = !c.shared, inShlib = !c.shared;
  for (OptArg *a : named)
    if (a->id == OPT_unresolved_symbols) {
      const string &v = a->value;
      if (v != "ignore-all" && v != "ignore-in-object-files" && v != "ignore-in-shared-libs" && v != "report-all")
        error(ctx, "unknown --unresolved-symbols value: " + v);
      else {
        inObjects = v == "report-all" || v == "ignore-in-shared-libs";
        inShlib = v == "report-all" || v == "ignore-in-object-files";
      }
    } else if (a->id == OPT_no_undefined || (a->id == OPT_z && (a->value == "defs" || a->value == "undefs")))
      inObjects = a->value != "undefs";
    else if (a->id == OPT_allow_shlib_undefined || a->id == OPT_no_allow_shlib_undefined)
      inShlib = a->id == OPT_no_allow_shlib_undefined;
  last({OPT_unresolved_symbols, OPT_no_undefined, OPT_allow_shlib_undefined, OPT_no_allow_shlib_undefined});
  lastZ({"defs", "undefs"});
  Unresolved report =
      flag(OPT_error_unresolved_symbols, OPT_warn_unresolved_symbols, true) ? Unresolved::Error : Unresolved::Warn;
  c.unresolved = inObjects ? report : Unresolved::Ignore;
  c.unresolvedInShlib = inShlib ? report : Unresolved::Ignore;
  c.tagAll = last({OPT_tag_all_sections});
  const std::pair<OptId, std::vector<string> *> lists[] = {{OPT_undefined, &c.undefined},
                                                           {OPT_undefined_glob, &c.undefinedGlobs},
                                                           {OPT_trace_symbol, &c.tracedSymbols},
                                                           {OPT_wrap, &c.wrap},
                                                           {OPT_filter, &c.filters},
                                                           {OPT_auxiliary, &c.auxiliaries},
                                                           {OPT_keep_unique, &c.keepUnique},
                                                           {OPT_version_script, &c.versionScripts},
                                                           {OPT_dynamic_list, &c.dynamicLists},
                                                           {OPT_export_dynamic_symbol_list, &c.dynamicLists}};
  for (OptArg *a : named) {
    for (auto [id, list] : lists)
      if (a->id == id)
        list->push_back(a->value);
    if (a->id == OPT_rpath)
      c.rpath += (c.rpath.empty() ? "" : ":") + a->value;
    else if (a->id == OPT_library_path)
      c.searchPaths.push_back(a->value.starts_with('=') ? joinPath(c.sysroot, a->value.substr(1)) : a->value);
    else if (a->id == OPT_export_dynamic_symbol)
      c.dynamicList.emplace_back(save(a->value), false, true);
    else if (a->id == OPT_exclude_libs)
      for (size_t i = 0, e = 0; e != string::npos; i = e + 1) {
        e = a->value.find_first_of(",:", i);
        c.excludeLibs.push_back(a->value.substr(i, e - i));
      }
  }
  last({OPT_rpath, OPT_library_path, OPT_undefined, OPT_undefined_glob, OPT_trace_symbol, OPT_wrap, OPT_filter,
        OPT_auxiliary, OPT_keep_unique, OPT_version_script, OPT_export_dynamic_symbol_list, OPT_export_dynamic_symbol,
        OPT_exclude_libs});
  c.symbolicList = last({OPT_dynamic_list});
  for (OptArg *a : named)
    if (a->id == OPT_plugin_opt_eq) {
      a->handled = true;
      if (!a->value.ends_with("lto-wrapper") && !a->value.ends_with("lto-wrapper.exe"))
        error(ctx, a->spelling + ": unknown plugin option '" + a->value + "'");
    }
  if (OptArg *a = last({OPT_threads})) {
    u64 n = 0;
    if (!toInteger(a->value, n) || !n || n > ~0u)
      error(ctx, a->spelling + ": expected a positive integer, but got '" + a->value + "'");
    if (a->value != "all" && !toInteger(a->value, n, 10)) // the default of the option
      error(ctx, "--thinlto-jobs: invalid job count: " + a->value);
    c.threads = std::min<u64>(n, INT32_MAX);
  } else
    c.threads = std::min(16u, std::thread::hardware_concurrency());
  if (OptArg *a = last({OPT_m})) {
    string_view name = c.emulation = a->value;
    if (name.ends_with("_fbsd")) {
      name.remove_suffix(strlen("_fbsd"));
      ctx.osabi = ELFOSABI_FREEBSD;
    }
    ctx.arch = findArch(name);
    a->handled = ctx.arch;
  }
  if (OptArg *a = last({OPT_hash_style})) {
    if (a->value != "sysv" && a->value != "gnu" && a->value != "both")
      error(ctx, "unknown --hash-style: " + a->value);
    c.gnuHash = a->value != "sysv";
    c.sysvHash = a->value != "gnu";
  }
  c.nmagic = flag(OPT_nmagic, OPT_no_nmagic, false);
  c.omagic = flag(OPT_omagic, OPT_no_omagic, false);
  c.roSegment = flag(OPT_rosegment, OPT_no_rosegment, true);
  c.checkSections = flag(OPT_check_sections, OPT_no_check_sections, true);
  c.zRelro = zFlag("relro", "norelro", true) && !c.nmagic && !c.omagic;
  c.zLrodataAfterBss = zFlag("lrodata-after-bss", "nolrodata-after-bss", true);
  if (OptArg *a = last({OPT_discard_all, OPT_discard_locals, OPT_discard_none}))
    c.discard = a->id == OPT_discard_all      ? Config::DiscardAll
                : a->id == OPT_discard_locals ? Config::DiscardLocals
                                              : Config::DiscardNone;
  if (OptArg *a = last({OPT_O})) {
    u64 v = 0;
    if (!toInteger(a->value, v, 10))
      error(ctx, a->text.substr(0, a->text.find(' ')) + ": number expected, but got '" + a->value + "'");
    c.optimize = std::min<u64>(v, 2);
  }
  c.branchToBranch = flag(OPT_branch_to_branch, OPT_no_branch_to_branch, c.optimize == 2);
  if (OptArg *a = last({OPT_orphan_handling})) {
    c.orphanHandling = a->value == "warn"    ? Config::WarnOrphans
                       : a->value == "error" ? Config::RejectOrphans
                                             : Config::PlaceOrphans;
    if (c.orphanHandling == Config::PlaceOrphans && a->value != "place")
      error(ctx, "unknown --orphan-handling mode: " + a->value);
  }
  if (OptArg *a = last({OPT_sort_section})) {
    c.sortSection = a->value == "alignment" ? SortBy::Alignment : a->value == "name" ? SortBy::Name : SortBy::Default;
    if (c.sortSection == SortBy::Default)
      error(ctx, "unknown --sort-section rule: " + a->value);
  }
  if (OptArg *a = last({OPT_icf_none, OPT_icf_safe, OPT_icf_all}))
    c.icf = a->id == OPT_icf_all ? Config::FoldAll : a->id == OPT_icf_safe ? Config::FoldSafe : Config::NoFolding;
  if (OptArg *a = last({OPT_call_graph_profile_sort})) {
    c.callGraphSort = a->value == "hfsort"   ? Config::Hfsort
                      : a->value == "cdsort" ? Config::Cdsort
                                             : Config::NoCallGraphSort;
    if (!c.callGraphSort && a->value != "none")
      error(ctx, "unknown --call-graph-profile-sort= value: " + a->value);
  }
  c.debugNames = flag(OPT_debug_names, OPT_no_debug_names, false);
  c.gdbIndex = flag(OPT_gdb_index, OPT_no_gdb_index, false);
  c.warnSymbolOrdering = flag(OPT_warn_symbol_ordering, OPT_no_warn_symbol_ordering, true);
  for (auto [id, path] : {std::pair(OPT_call_graph_ordering_file, &c.callGraphFile),
                          {OPT_symbol_ordering_file, &c.symbolOrderingFile},
                          {OPT_print_symbol_order, &c.symbolOrderOutput}})
    if (OptArg *a = last({id}))
      *path = a->value;
  for (OptArg *a : named)
    if (a->id == OPT_shuffle_sections) {
      a->handled = true;
      parseShuffleSections(ctx, a->value);
    }
  if (!c.symbolOrderingFile.empty() && !c.callGraphFile.empty())
    error(ctx, "--symbol-ordering-file and --call-graph-order-file may not be used together");
  c.printIcfSections = flag(OPT_print_icf_sections, OPT_no_print_icf_sections, false);
  c.ignoreFunctionAddress = last({OPT_ignore_function_address_equality});
  c.ignoreDataAddress = last({OPT_ignore_data_address_equality});
  if (OptArg *a = last({OPT_eb, OPT_el}))
    (a->id == OPT_eb ? c.bigEndian : c.littleEndian) = true;
  c.zRodynamic = lastZ({"rodynamic"});
  c.zForceIbt = lastZ({"force-ibt"});
  c.zShstk = lastZ({"shstk"});
  c.zRetpolineplt = lastZ({"retpolineplt"});
  if (OptArg *a = last({OPT_package_metadata}))
    parsePackageMetadata(ctx, *a);
  if (OptArg *a = last({OPT_compress_debug_sections}))
    c.debugCompression = parseCompression(ctx, a->value, "--compress-debug-sections");
  c.stackSize = zValue("stack-size").value_or(0);
  eachZ("start-stop-visibility", [&](const string &value) {
    static constexpr const char *names[] = {"default", "internal", "hidden", "protected"}; // by STV_*
    auto it = std::find(std::begin(names), std::end(names), value);
    if (it == std::end(names))
      error(ctx, "unknown -z start-stop-visibility= value '" + value + "'");
    else
      c.startStopVisibility = it - names;
  });
  eachZ("cet-report", [&](const string &value) {
    if (value == "none" || value == "warning" || value == "error")
      c.zCetReport = value == "none" ? Config::NoReport : value == "warning" ? Config::Warning : Config::Error;
    else
      errorOrWarn(ctx, "unknown -z cet-report= value '" + value + "'");
  });
  for (OptArg *a : named)
    if (a->id == OPT_compress_sections) {
      a->handled = true;
      parseCompressSections(ctx, *a);
    }
  eachZ("dead-reloc-in-nonalloc", [&](const string &value) { parseDeadRelocValue(ctx, value); });
  for (OptArg *a : named)
    if (a->id == OPT_warn_backrefs_exclude) {
      a->handled = true;
      if (string e = c.warnBackrefsExclude.emplace_back().parse(save(a->value)); !e.empty())
        error(ctx, a->spelling + ": " + e + ": " + a->value);
    }
  if (last({OPT_print_map}))
    c.mapFile = "-";
  c.cref = last({OPT_cref});
  if (OptArg *a = last({OPT_build_id}))
    parseBuildId(ctx, a->value);
  c.sectionHeader = zFlag("sectionheader", "nosectionheader", true);
  OptArg *strip = last({OPT_strip_all, OPT_strip_debug});
  c.stripAll = !c.sectionHeader || (strip && strip->id == OPT_strip_all);
  c.stripDebug = c.stripAll || strip;
  c.zStartStopGC = zFlag("start-stop-gc", "nostart-stop-gc", true);
  c.zKeepTextPrefix = zFlag("keep-text-section-prefix", "nokeep-text-section-prefix", false);
  c.zKeepDataPrefix = zFlag("keep-data-section-prefix", "nokeep-data-section-prefix", false);
  if (OptArg *a = lastZ({"noseparate-code", "separate-code", "separate-loadable-segments"}))
    c.separate = a->value[0] == 'n'            ? Config::NoSeparate
                 : a->value == "separate-code" ? Config::SeparateCode
                                               : Config::SeparateLoadable;
  if (OptArg *a = lastZ({"execstack", "noexecstack", "nognustack"}))
    c.gnuStack = a->value[0] == 'e'         ? Config::ExecStack
                 : a->value == "nognustack" ? Config::NoGnuStack
                                            : Config::NoExecStack;
  c.maxPageSize = zValue("max-page-size");
  c.commonPageSize = zValue("common-page-size");
  if (OptArg *a = last({OPT_image_base}))
    c.imageBase = a->value;
  if (last({OPT_Ttext_segment}))
    error(ctx, "-Ttext-segment is not supported. Use --image-base if you intend to set the base address");
  for (OptArg *a : named) {
    if (a->id != OPT_section_start)
      continue;
    a->handled = true;
    size_t eq = a->value.find('=');
    c.sectionStarts.push_back(
        {a->value.substr(0, eq), sectionAddress(ctx, *a, eq == string::npos ? "" : a->value.substr(eq + 1))});
  }
  for (auto [id, name] : {std::pair{OPT_Ttext, ".text"}, {OPT_Tdata, ".data"}, {OPT_Tbss, ".bss"}})
    if (OptArg *a = last({id}))
      c.sectionStarts.push_back({name, sectionAddress(ctx, *a, a->value)});
  c.relrPack = c.relrGlibc = zFlag("pack-relative-relocs", "nopack-relative-relocs", false);
  if (OptArg *a = last({OPT_pack_dyn_relocs}); a && !c.relrPack) {
    c.relrPack = a->value == "relr";
    a->handled = !a->value.starts_with("android");
    if (a->value != "relr" && a->value != "none" && a->value != "android" && a->value != "android+relr")
      error(ctx, "unknown --pack-dyn-relocs format: " + a->value);
  }
  if (c.relocatable) { // These have no effect.
    c.zRelro = c.branchToBranch = c.stripAll = c.stripDebug = c.ehFrameHdr = c.relrPack = false;
    c.gnuUnique = true;
    c.optimize = std::max(c.optimize, 1); // -O0 merges, too
    c.interp.clear();
    c.packageMetadata.clear();
  }

  for (auto [option, byDefault] : unsupportedOr)
    if (OptArg *a = last({option, byDefault}))
      a->handled = a->id == byDefault;
  for (auto [option, byDefault] : unsupportedZOr)
    if (OptArg *a = lastZ({option, byDefault}))
      a->handled = a->value == byDefault;
  for (OptId id : noEffect)
    last({id});
  if (OptArg *a = last({OPT_rsp_quoting}))
    a->handled = a->value == "posix";
  for (OptArg *a : named) {
    if (a->id != OPT_z || a->handled)
      continue;
    string key = a->value.substr(0, a->value.find('='));
    a->handled =
        std::none_of(std::begin(unsupportedZOr), std::end(unsupportedZOr), [&](auto &z) { return z[0] == a->value; }) &&
        unsupportedZ.find(" " + key + " ") == string_view::npos;
    if (a->handled)
      warn(ctx, "unknown -z value '" + a->value + "'");
  }

  if (help || version || (v && named.size() == opts.size())) {
    checkErrors(ctx);
    _exit(0);
  }

  std::vector<Arg> args;
  args.reserve(opts.size());
  auto positionalError = [&](const string &message) { args.push_back({.name = "", .error = message}); };
  std::vector<InputState> states;
  InputState state;
  state.isStatic = c.relocatable;
  bool inGroup = false, inLib = false;
  for (OptArg &a : opts)
    switch (a.id) {
    case OPT_input:
    case OPT_just_symbols:
    case OPT_library:
    case OPT_script:
    case OPT_default_script:
    case OPT_defsym:
      args.push_back({std::move(a.value),
                      a.id == OPT_input          ? Arg::File
                      : a.id == OPT_just_symbols ? Arg::JustSymbols
                      : a.id == OPT_library      ? Arg::Library
                      : a.id == OPT_script       ? Arg::Script
                      : a.id == OPT_defsym       ? Arg::Defsym
                                                 : Arg::DefaultScript,
                      a.id == OPT_just_symbols ? InputState{} : state, inLib, inGroup ? c.numGroups : 0});
      break;
    case OPT_as_needed:
    case OPT_no_as_needed:
      state.asNeeded = a.id == OPT_as_needed;
      break;
    case OPT_whole_archive:
    case OPT_no_whole_archive:
      state.wholeArchive = a.id == OPT_whole_archive;
      break;
    case OPT_Bstatic:
    case OPT_Bdynamic:
    case OPT_nmagic:
    case OPT_omagic:
      state.isStatic = a.id != OPT_Bdynamic || c.relocatable;
      break;
    case OPT_format:
      state.isBinary = a.value == "binary";
      if (a.value != "binary" && a.value != "elf" && a.value != "default")
        positionalError("unknown --format value: " + a.value + " (supported formats: elf, default, binary)");
      break;
    case OPT_push_state:
      states.push_back(state);
      break;
    case OPT_pop_state:
      if (states.empty()) {
        positionalError("unbalanced --push-state/--pop-state");
        break;
      }
      states.back().isBinary = state.isBinary;
      state = states.back();
      states.pop_back();
      break;
    case OPT_start_group:
    case OPT_end_group:
      if (inGroup == (a.id == OPT_start_group))
        positionalError(inGroup ? "nested --start-group" : "stray --end-group");
      inGroup = a.id == OPT_start_group;
      c.numGroups += inGroup;
      break;
    case OPT_start_lib:
    case OPT_end_lib:
      if (inLib == (a.id == OPT_start_lib))
        positionalError(inLib ? "nested --start-lib" : "stray --end-lib");
      if (inGroup && a.id == OPT_start_lib)
        positionalError("may not nest --start-lib in --start-group");
      inGroup = inLib = a.id == OPT_start_lib;
      c.numGroups += inGroup;
      break;
    default:
      if (!a.handled)
        unsupported(ctx, "option " + a.text);
    }
  c.lastState = state;
  c.lastInLib = inLib;
  return args;
}

// lld: readSecurityNotes. The output has the features that all files have.
void yauld::combineFeatures(Ctx &ctx) {
  u32 all = ~0u, n = 0;
  for (ObjFile *f : ctx.liveObjs)
    if (f->isObject()) {
      all &= ctx.arch->featuresOf(ctx, *f);
      ++n;
    }
  ctx.features = (n ? all : 0) | ctx.arch->addedFeatures(ctx.arg);
}

// Options that depend on the target
void yauld::setPageSizes(Ctx &ctx) {
  const Config &c = ctx.arg;
  auto pageSize = [&](const char *name, std::optional<u64> value, u64 byDefault) {
    u64 v = value.value_or(byDefault);
    if (!std::has_single_bit(v)) {
      error(ctx, string(name) + ": value isn't a power of 2");
      return byDefault;
    }
    if (!c.nmagic && !c.omagic)
      return v;
    if (v != byDefault)
      warn(ctx, string("-z ") + name + " set, but paging disabled by omagic or nmagic");
    return u64(1);
  };
  ctx.maxPageSize = pageSize("max-page-size", c.maxPageSize, ctx.arch->maxPageSize);
  ctx.commonPageSize =
      std::min(pageSize("common-page-size", c.commonPageSize, ctx.arch->commonPageSize), ctx.maxPageSize);
  ctx.imageBase = c.pic ? 0 : ctx.arch->imageBase;
  if (c.imageBase && !toInteger(*c.imageBase, ctx.imageBase))
    error(ctx, "--image-base: number expected, but got " + *c.imageBase);
  else if (c.imageBase && ctx.imageBase % ctx.maxPageSize)
    warn(ctx, "--image-base: address isn't multiple of page size: " + *c.imageBase);
}

void yauld::checkOptions(Ctx &ctx) {
  Config &c = ctx.arg;
  // The files may have ENTRY and OUTPUT.
  c.warnMissingEntry = !c.entry.empty() || (!c.shared && !c.relocatable);
  if (c.entry.empty() && !c.relocatable)
    c.entry = "_start";
  if (c.output.empty())
    c.output = "a.out";
  if (c.pie && c.shared)
    error(ctx, "-shared and -pie may not be used together");
  if (!c.shared && !c.filters.empty())
    error(ctx, "-F may not be used without -shared");
  if (!c.shared && !c.auxiliaries.empty())
    error(ctx, "-f may not be used without -shared");
  if (c.stripAll && c.copyRelocs)
    error(ctx, "--strip-all and --emit-relocs may not be used together");
  for (auto [isGiven, option] : {std::pair(c.shared, "-shared"),
                                 {c.gdbIndex, "--gdb-index"},
                                 {bool(c.icf), "--icf"},
                                 {c.pie, "-pie"},
                                 {c.exportDynamic, "--export-dynamic"},
                                 {c.debugNames, "--debug-names"},
                                 {!c.sectionHeader, "-z nosectionheader"}})
    if (c.relocatable && isGiven)
      error(ctx, string("-r and ") + option + " may not be used together");
  if (c.zRetpolineplt && c.zForceIbt)
    error(ctx, "-z force-ibt may not be used with -z retpolineplt");
  checkErrors(ctx);
  if (c.copyRelocs && c.branchToBranch) // ld.lld loses relocations
    unsupported(ctx, "--emit-relocs with --branch-to-branch, which -O2 implies,");
}
