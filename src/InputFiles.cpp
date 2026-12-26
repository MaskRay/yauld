//===- InputFiles.cpp - Finding and opening input files -------------------===//

// Opens the files of the command line, of linker scripts and of dependent libraries, and lists the members of archives.
// Digest.cpp reads what is in them.

#include "InputFiles.h"
#include "Arch.h"
#include "Diagnostics.h"
#include "Names.h"
#include "Reproduce.h"
#include "ScriptParser.h"
#include "ScriptSections.h"
#include <algorithm>
#include <cstdlib>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

using namespace yauld;

// Contents of files

static bool isBitcode(string_view contents) {
  constexpr string_view magic = "BC\xC0\xDE";
  constexpr string_view wrapperMagic = "\xDE\xC0\x17\x0B";
  return contents.starts_with(magic) || contents.starts_with(wrapperMagic);
}

void yauld::mapFile(Mapped &file) {
  constexpr u64 maxReadSize = 32768;
  constexpr u32 padding = 16;
  const int fd = open(file.path.c_str(), O_RDONLY | O_CLOEXEC);
  struct stat st;
  if (fd < 0 || fstat(fd, &st)) {
    file.error = errno;
    return;
  }
  file.size = st.st_size;
  if (S_ISDIR(st.st_mode)) {
    file.error = EISDIR;
  } else if (file.size <= maxReadSize || !S_ISREG(st.st_mode)) {
    // For small files, this is faster than mmap(), which contends on a lock of the process.
    u8 *contents = alloc<u8>(file.size + padding);
    u64 numRead = 0;
    while (numRead < file.size) {
      const ssize_t n = ::read(fd, contents + numRead, file.size - numRead);
      if (n <= 0)
        break;
      numRead += n;
    }
    file.data = contents;
    file.size = numRead;
  } else {
    void *contents = mmap(nullptr, file.size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (contents == MAP_FAILED)
      file.error = errno;
    file.data = (const u8 *)contents;
  }
  close(fd);
}

void yauld::makeWritable(const void *p, size_t size) {
  constexpr u64 pageSize = 4096;
  const u64 begin = u64(p) & -pageSize;
  mprotect((void *)begin, u64(p) + size - begin, PROT_READ | PROT_WRITE);
}

// Returns the path of a member of a thin archive. The archive has it relative to its own directory.
static string thinPath(const ObjFile &file) {
  const string dir = file.member[0] == '/' ? "" : str(file.path.substr(0, file.path.rfind('/') + 1));
  return dir + str(file.member);
}

static void checkMember(Ctx &ctx, ObjFile &member);

// Maps a member of a thin archive, unless it is mapped. Returns the value of errno.
static int tryMapThin(Ctx &ctx, ObjFile &file) {
  if (!file.thin || file.data)
    return 0;
  Mapped member{thinPath(file)};
  mapFile(member);
  if (member.error)
    return member.error;
  file.data = member.data;
  file.size = member.size;
  checkMember(ctx, file);
  return 0;
}

void yauld::mapThin(Ctx &ctx, ObjFile &file) {
  if (const int error = tryMapThin(ctx, file))
    fatal(ctx, str(file.path) + ": could not get the buffer for a child of the archive: '" + thinPath(file) +
                   "': " + strerror(error));
}

// Returns the lines without surrounding space. Skips empty lines and comments.
static std::vector<string_view> splitIntoLines(string_view text) {
  constexpr const char *space = " \t\n\v\f\r";
  std::vector<string_view> lines;
  while (!text.empty()) {
    string_view line = text.substr(0, text.find('\n'));
    text.remove_prefix(std::min(line.size() + 1, text.size()));

    const size_t begin = line.find_first_not_of(space);
    if (begin == string_view::npos || line[begin] == '#')
      continue;
    const size_t end = line.find_last_not_of(space) + 1;
    lines.push_back(line.substr(begin, end - begin));
  }
  return lines;
}

std::vector<string_view> yauld::readLines(Ctx &ctx, const string &path) {
  Mapped file{path};
  if (!mapInput(ctx, file))
    return {};
  return splitIntoLines({(const char *)file.data, file.size});
}

// Paths

bool yauld::fileExists(const string &path) { return !access(path.c_str(), F_OK); }

string yauld::joinPath(const string &dir, string_view name) {
  if (dir.empty())
    return str(name);
  while (dir.ends_with('/') && name.starts_with('/'))
    name.remove_prefix(1);
  const bool hasSlash = dir.ends_with('/') || name.starts_with('/');
  return dir + (hasSlash ? "" : "/") + str(name);
}

// Applies --chroot and --remap-inputs.
static string redirected(Ctx &ctx, string path) {
  if (!ctx.arg.chroot.empty() && path[0] == '/')
    path = ctx.arg.chroot + path;
  if (const auto it = ctx.arg.remappedInputs.find(path); it != ctx.arg.remappedInputs.end())
    return it->second;
  for (const auto &[pattern, to] : ctx.arg.remappedGlobs)
    if (pattern.match(path))
      return to;
  return path;
}

bool yauld::isUnder(string path, const string &dir) {
  struct stat dirStat;
  if (dir.empty() || stat(dir.c_str(), &dirStat))
    return false;
  for (;;) {
    struct stat st;
    const char *parent = path.empty() ? "/" : path.c_str();
    if (!stat(parent, &st) && st.st_dev == dirStat.st_dev && st.st_ino == dirStat.st_ino)
      return true;
    const size_t slash = path.rfind('/');
    if (slash == string::npos)
      return false;
    path.resize(slash);
  }
}

string yauld::findScript(Ctx &ctx, const string &name) {
  if (fileExists(name))
    return name;
  for (const string &dir : ctx.arg.searchPaths) {
    const string path = joinPath(dir, name);
    if (fileExists(path))
      return path;
  }
  return "";
}

string yauld::findLibrary(Ctx &ctx, const Arg &arg) {
  for (const string &searchPath : ctx.arg.searchPaths) {
    const string dir = joinPath(searchPath, "");
    if (arg.name[0] == ':') {
      const string path = dir + arg.name.substr(1);
      if (fileExists(path))
        return path;
      continue;
    }
    const string stem = dir + "lib" + arg.name;
    if (!arg.state.isStatic && fileExists(stem + ".so"))
      return stem + ".so";
    if (fileExists(stem + ".a"))
      return stem + ".a";
  }
  return "";
}

// Kinds of files

// Whether the file has the magic number. Checks what follows it.
static bool isElf(Ctx &ctx, const string &name, const u8 *data, u64 size) {
  if (size < strlen(ElfMagic) || memcmp(data, ElfMagic, strlen(ElfMagic)))
    return false;
  if (size < EI_NIDENT || (data[EI_DATA] != ELFDATA2LSB && data[EI_DATA] != ELFDATA2MSB))
    fatal(ctx, name + ": corrupted ELF file: invalid data encoding");
  const u8 elfClass = data[EI_CLASS];
  if (elfClass != ELFCLASS32 && elfClass != ELFCLASS64)
    fatal(ctx, name + ": corrupted ELF file: invalid file class");
  if (size < (elfClass == ELFCLASS64 ? sizeof(Ehdr) : sizeof(Elf32_Ehdr)))
    fatal(ctx, name + ": corrupted ELF file: file is too short");
  return true;
}

// Returns e_type for either byte order.
static u16 elfType(const u8 *data) {
  const u8 first = data[offsetof(Elf64_Ehdr, e_type)];
  const u8 second = data[offsetof(Elf64_Ehdr, e_type) + 1];
  return data[EI_DATA] == ELFDATA2MSB ? first << 8 | second : second << 8 | first;
}

static bool isObject(string_view contents) {
  constexpr u32 minSize = 20; // up to e_machine
  return contents.size() >= minSize && contents.starts_with(ElfMagic) && elfType((const u8 *)contents.data()) == ET_REL;
}

static bool hasMagic(const Mapped &file, string_view magic) {
  return string_view((const char *)file.data, file.size).starts_with(magic);
}
static bool isThin(const Mapped &file) { return hasMagic(file, "!<thin>\n"); }
static bool isArchive(const Mapped &file) { return isThin(file) || hasMagic(file, "!<arch>\n"); }

static ObjFile *newObj(const u8 *data, u64 size, string_view path, string_view member) {
  ObjFile *file = new (alloc<ObjFile>()) ObjFile{};
  file->data = data;
  file->size = size;
  file->path = path;
  file->member = member;
  return file;
}

// Archives

static void checkMember(Ctx &ctx, ObjFile &member) {
  const string_view contents((const char *)member.data, member.size);
  if (isBitcode(contents))
    unsupported(ctx, member.name() + ": LLVM bitcode");
  member.isOther = !isObject(contents);
}

namespace {
// Fills in Mapped::members.
class ArchiveReader {
public:
  ArchiveReader(Ctx &ctx, Mapped &archive) : ctx(ctx), archive(archive), path(save(archive.path)) {}
  void run();

private:
  static constexpr u32 magicSize = 8;
  static constexpr u32 headerSize = 60;

  [[noreturn]] void failMalformed(const string &why) {
    fatal(ctx, archive.path + ": failed to parse archive: truncated or malformed archive (" + why + ")");
  }
  string_view memberName(string_view field);
  string_view takeLongName(string_view field, string_view &contents, u64 headerPos);

  Ctx &ctx;
  Mapped &archive;
  const string_view path;
  string_view longNames; // the contents of the member "//"
};
} // namespace

// Returns the name for that field of a member header.
string_view ArchiveReader::memberName(string_view field) {
  string_view name = field;
  if (field[0] == '/') {
    const u64 off = strtoull(string(field.substr(1)).c_str(), nullptr, 10);
    if (off >= longNames.size())
      fatal(ctx, archive.path + ": invalid archive member name");
    name = longNames.substr(off);
    name = name.substr(0, name.find('\n'));
  }
  // A slash marks the end of a name.
  const size_t slash = name.find_last_of('/');
  if (slash != string_view::npos && name.find_first_not_of(' ', slash + 1) == string_view::npos)
    return name.substr(0, slash);
  // Without one, spaces fill the field.
  return name.substr(0, name.find_last_not_of(' ') + 1);
}

// Removes the name from the start of the contents, where the BSD format has it if the field is #1/ and its length.
string_view ArchiveReader::takeLongName(string_view field, string_view &contents, u64 headerPos) {
  const u64 size = strtoull(string(field.substr(3)).c_str(), nullptr, 10);
  if (size > contents.size())
    fatal(ctx, archive.path +
                   ": could not get the buffer for a child of the archive: truncated or malformed archive (" +
                   "long name length: " + std::to_string(size) +
                   " extends past the end of the member or archive for archive member header at offset " +
                   std::to_string(headerPos) + ")");
  const string_view name = contents.substr(0, size);
  contents.remove_prefix(size);
  return name.substr(0, name.find_last_not_of('\0') + 1);
}

void ArchiveReader::run() {
  const char *base = (const char *)archive.data;
  const bool thin = isThin(archive);
  for (u64 pos = magicSize; pos < archive.size;) {
    if (pos + headerSize > archive.size)
      failMalformed("remaining size of archive too small for next archive member header at offset " +
                    std::to_string(pos));
    const u64 headerPos = pos;
    const char *header = base + pos;
    const string_view nameField(header, 16);
    const u64 size = strtoull(string(header + 48, 10).c_str(), nullptr, 10);
    pos += headerSize;

    const bool hasLongNames = nameField.starts_with("// ");
    const bool isSymbolTable = nameField.starts_with("/ ") || nameField.starts_with("/SYM64/");
    // A thin archive has the contents of these only.
    string_view contents;
    if (hasLongNames || isSymbolTable || !thin) {
      if (size > archive.size - pos) {
        const string_view name = isSymbolTable ? nameField.substr(0, nameField.find(' ')) : memberName(nameField);
        failMalformed("offset to next archive member (" + hex(pos + alignTo(size, 2)) +
                      ") past the end of the archive (size " + hex(archive.size) + ") after member " + str(name));
      }
      contents = string_view(base + pos, size);
      pos += alignTo(size, 2);
    }
    if (hasLongNames)
      longNames = contents;
    if (hasLongNames || isSymbolTable)
      continue;

    const bool startsWithName = nameField.starts_with("#1/") && !thin;
    const string_view name = startsWithName ? takeLongName(nameField, contents, headerPos) : memberName(nameField);
    if (startsWithName && headerPos == magicSize && name.starts_with("__.SYMDEF")) // the symbol table
      continue;
    ObjFile *member = newObj((const u8 *)contents.data(), contents.size(), path, name);
    member->thin = thin;
    if (!thin)
      checkMember(ctx, *member);
    archive.members.push_back(member);
  }
}

// --format=binary

// Makes an object that has the contents of a file as its .data, and symbols for its start, end and size. readFiles()
// sets the machine. (lld: BinaryFile::parse)
static ObjFile *wrapBinary(const Mapped &file) {
  string prefix = "_binary_" + file.path;
  for (char &c : prefix)
    if (!isalnum((unsigned char)c))
      c = '_';

  // Offsets of section names in the string table
  constexpr u32 dataName = 1;
  constexpr u32 symtabName = 7;
  constexpr u32 strtabName = 15;
  string strtab("\0.data\0.symtab\0.strtab\0", 24);
  auto addName = [&](const string &name) {
    const u32 off = strtab.size();
    strtab += name + '\0';
    return off;
  };
  enum { DataHeader = 1, SymtabHeader, StrtabHeader, numHeaders };
  const u8 info = STB_GLOBAL << 4 | STT_OBJECT;
  ElfSym syms[4] = {};
  syms[1] = {addName(prefix + "_start"), info, STV_DEFAULT, DataHeader, 0, 0};
  syms[2] = {addName(prefix + "_end"), info, STV_DEFAULT, DataHeader, file.size, 0};
  syms[3] = {addName(prefix + "_size"), info, STV_DEFAULT, SHN_ABS, file.size, 0};

  const u64 dataOff = sizeof(Ehdr);
  const u64 symOff = alignTo(dataOff + file.size, 8);
  const u64 strOff = symOff + sizeof(syms);
  Shdr shdrs[numHeaders] = {};
  const u64 shdrOff = alignTo(strOff + strtab.size(), 8);
  const u64 size = shdrOff + sizeof(shdrs);
  shdrs[DataHeader] = {dataName, SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, 0, dataOff, file.size, 0, 0, 8, 0};
  shdrs[SymtabHeader] = {symtabName, SHT_SYMTAB, 0, 0, symOff, sizeof(syms), StrtabHeader, 1, 8, sizeof(ElfSym)};
  shdrs[StrtabHeader] = {strtabName, SHT_STRTAB, 0, 0, strOff, strtab.size(), 0, 0, 1, 0};
  Ehdr ehdr = {};
  memcpy(ehdr.ident, "\177ELF\2\1\1", 7);
  ehdr.shoff = shdrOff;
  ehdr.shentsize = sizeof(Shdr);
  ehdr.shnum = numHeaders;
  ehdr.shstrndx = StrtabHeader;

  constexpr u32 padding = 16;
  u8 *data = alloc<u8>(size + padding);
  memcpy(data, &ehdr, sizeof(ehdr));
  if (file.size)
    memcpy(data + dataOff, file.data, file.size);
  memcpy(data + symOff, syms, sizeof(syms));
  memcpy(data + strOff, strtab.data(), strtab.size());
  memcpy(data + shdrOff, shdrs, sizeof(shdrs));
  ObjFile *obj = newObj(data, size, save(file.path), {});
  obj->isBinary = true;
  return obj;
}

// Inputs

// Finds and maps the file of an argument, on any thread. Errors are reported when the turn of the argument comes.
static void openArg(Ctx &ctx, Arg &arg) {
  if (!arg.error.empty() || arg.kind == Arg::Defsym)
    return;
  string path;
  if (arg.kind == Arg::Library)
    path = findLibrary(ctx, arg);
  else if (arg.isScript())
    path = findScript(ctx, arg.name);
  else
    path = arg.name;
  if (path.empty()) {
    arg.error = (arg.kind == Arg::Library ? "unable to find library -l" : "cannot find linker script ") + arg.name;
    return;
  }
  arg.file.path = redirected(ctx, path);
  mapFile(arg.file);
  if (!arg.file.error && !arg.state.isBinary && !arg.isScript() && isArchive(arg.file))
    ArchiveReader(ctx, arg.file).run();
}

// Reports a file that could not be opened, or records it for --dependency-file and --reproduce.
static bool checkInput(Ctx &ctx, const Mapped &file) {
  log(ctx, file.path);
  if (file.error) {
    error(ctx, "cannot open " + file.path + ": " + strerror(file.error));
    return false;
  }
  if (ctx.seenDependencies.insert(file.path))
    ctx.dependencies.push_back(file.path);
  if (ctx.tar)
    ctx.tar->append(relativeToRoot(file.path), {(const char *)file.data, file.size});
  return true;
}

bool yauld::mapInput(Ctx &ctx, Mapped &file) {
  file.path = redirected(ctx, file.path);
  mapFile(file);
  return checkInput(ctx, file);
}

// Returns the number of the next file. The files of a group have the same one.
static u32 nextOrder(Ctx &ctx, const Arg &arg) {
  if (!arg.group || arg.group != ctx.lastGroup)
    ++ctx.lastOrder;
  ctx.lastGroup = arg.group;
  return ctx.lastOrder;
}

static u32 addObj(Ctx &ctx, ObjFile *file, u32 order) {
  file->id = ctx.objs.size();
  file->order = order;
  ctx.objs.push_back(file);
  return file->id;
}

static void addDso(Ctx &ctx, const Arg &arg) {
  if (arg.state.isStatic) {
    errorOrWarn(ctx, "attempted static link of dynamic object " + arg.file.path);
    return;
  }
  DsoFile *file = new (alloc<DsoFile>()) DsoFile{};
  file->data = arg.file.data;
  file->size = arg.file.size;
  file->path = save(arg.file.path);
  // DT_SONAME replaces this.
  file->soname = file->path;
  if (arg.kind == Arg::Library)
    file->soname.remove_prefix(file->path.rfind('/') + 1);
  file->asNeeded = arg.state.asNeeded;
  file->id = ctx.dsos.size();
  file->order = nextOrder(ctx, arg);
  ctx.items.push_back({InputItem::Dso, file->id});
  ctx.dsos.push_back(file);
}

// Adds the members of an archive as lazy objects or, with --whole-archive, as ordinary ones.
static void addArchive(Ctx &ctx, const Arg &arg) {
  const Mapped &archive = arg.file;
  const bool wholeArchive = arg.state.wholeArchive;
  const u32 order = nextOrder(ctx, arg);
  // An archive that is listed again has the same members, unless all of them are to be linked.
  std::vector<u32> &shared = ctx.archives[archive.path];
  std::vector<u32> members;
  const bool isNew = shared.empty() || wholeArchive;
  if (isNew)
    ctx.inputBytes += archive.size;
  else
    members = shared;
  for (ObjFile *member : archive.members)
    mapThin(ctx, *member);
  for (ObjFile *member : archive.members) {
    if (member->isOther && wholeArchive) {
      const bool isOtherElf = isElf(ctx, member->name(), member->data, member->size);
      fatal(ctx, member->name() + (isOtherElf ? ": unknown file type" : ": not an ELF file"));
    }
    if (ctx.tar && member->thin)
      ctx.thinMembers.push_back(member);
    if (member->isOther)
      warn(ctx, archive.path + ": archive member '" + str(member->member) + "' is neither ET_REL nor LLVM bitcode");
    if (member->isOther || !isNew)
      continue;
    if (member->thin)
      ctx.inputBytes += member->size;
    members.push_back(addObj(ctx, member, order));
  }
  if (isNew && !wholeArchive)
    shared = members;
  ctx.archiveUses.push_back({archive.path, members.size()});
  for (u32 id : members)
    ctx.items.push_back({wholeArchive ? InputItem::Obj : InputItem::Lazy, id});
}

// Adds the members of thin archives since the last call to the archive of --reproduce.
static void reproduceThinMembers(Ctx &ctx) {
  for (const ObjFile *member : std::exchange(ctx.thinMembers, {}))
    ctx.tar->append(relativeToRoot(thinPath(*member)), {(const char *)member->data, member->size});
}

// lld: LinkerDriver::addFile
static void addFile(Ctx &ctx, Arg &arg) {
  if (arg.kind == Arg::Defsym) {
    readDefsym(ctx, save(arg.name));
    return;
  }
  // SEARCH_DIR may have added directories since openArg() has failed.
  const bool isSearched = arg.kind == Arg::Library || arg.isScript();
  if (!arg.error.empty() && isSearched) {
    arg.error.clear();
    openArg(ctx, arg);
  }
  if (!arg.error.empty()) {
    if (arg.kind == Arg::Library)
      errorWithScript(ctx, arg.error, "missing-lib", arg.name);
    else
      error(ctx, arg.error);
    return;
  }
  const Mapped &file = arg.file;
  if (!checkInput(ctx, file))
    return;
  if (arg.isScript()) {
    readLinkerScript(ctx, arg);
    return;
  }

  if (arg.kind == Arg::JustSymbols) {
    if (!isElf(ctx, file.path, file.data, file.size))
      fatal(ctx, file.path + ": not an ELF file");
    const u64 shoff = ((const Ehdr *)file.data)->shoff;
    const bool is64Bit = file.data[EI_CLASS] == ELFCLASS64;
    if (is64Bit && (shoff > file.size || file.size - shoff < sizeof(Shdr)))
      fatal(ctx, file.path + ": section header table goes past the end of the file: e_shoff = " + hex(shoff));
    ObjFile *obj = newObj(file.data, file.size, save(file.path), {});
    obj->justSymbols = true;
    ctx.items.push_back({InputItem::Obj, addObj(ctx, obj, /*order=*/0)});
    return;
  }
  if (arg.state.isBinary) {
    ctx.hasBinary = true;
    ObjFile *obj = wrapBinary(file);
    ctx.inputBytes += obj->size;
    ctx.items.push_back({InputItem::Obj, addObj(ctx, obj, nextOrder(ctx, arg))});
    return;
  }
  if (isArchive(file)) {
    addArchive(ctx, arg);
    return;
  }

  ctx.inputBytes += file.size;
  if (isElf(ctx, file.path, file.data, file.size)) {
    const u16 type = elfType(file.data);
    if (type == ET_REL) {
      ObjFile *obj = newObj(file.data, file.size, save(file.path), {});
      const u32 id = addObj(ctx, obj, nextOrder(ctx, arg));
      ctx.items.push_back({arg.inLib ? InputItem::Lazy : InputItem::Obj, id});
    } else if (type == ET_DYN) {
      addDso(ctx, arg);
    } else {
      errorOrWarn(ctx, file.path + ": unknown file type");
    }
    return;
  }
  if (isBitcode({(const char *)file.data, file.size}))
    unsupported(ctx, file.path + ": LLVM bitcode");
  readLinkerScript(ctx, arg);
}

void yauld::addInput(Ctx &ctx, Arg &arg) {
  openArg(ctx, arg);
  addFile(ctx, arg);
}

// Sizes the arrays by symbol id for the input files. They keep their contents.
static void allocSymbols(Ctx &ctx) {
  // Even the shortest symbol takes more bytes in a file.
  constexpr u32 bytesPerSymbol = 12;
  const u32 numUsed = std::min(ctx.symBound, ctx.nextSymId.load(relaxed));
  ctx.symBound = ctx.inputBytes / bytesPerSymbol + 65536 + symIdBatch * ctx.pool.numThreads;
  auto grow = [&]<class T>(T *&array) {
    T *old = array;
    array = allocBound<T>(ctx.symBound);
    if (old)
      memcpy((void *)array, (void *)old, numUsed * sizeof(T));
  };
  grow(ctx.symKeys);
  grow(ctx.symState);
  grow(ctx.symDef);
  grow(ctx.symFlags);
  grow(ctx.symSec);
  grow(ctx.symVA);
}

// Dependent libraries

// Opens the file for a dependent library specifier: a library, a name in the search paths, or a path. (lld:
// LinkerDriver::addDependentLibrary)
static Arg openDependentLibrary(Ctx &ctx, const char *specifier) {
  Arg arg{specifier, Arg::Library, ctx.arg.lastState, ctx.arg.lastInLib};
  if (*specifier != ':')
    openArg(ctx, arg);
  if (*specifier == ':' || !arg.error.empty()) {
    arg.name = ":" + arg.name;
    arg.error.clear();
    openArg(ctx, arg);
  }
  if (!arg.error.empty() && fileExists(specifier)) {
    arg = {specifier, Arg::File, ctx.arg.lastState, ctx.arg.lastInLib};
    openArg(ctx, arg);
  }
  return arg;
}

void yauld::findDependentLibraries(Ctx &ctx, const ObjFile &file) {
  for (u32 header = 1; header < file.numShdrs; ++header) {
    const Shdr &shdr = file.shdrs[header];
    if (shdr.type != SHT_LLVM_DEPENDENT_LIBRARIES || !shdr.size)
      continue;
    const char *specifier = (const char *)file.data + shdr.offset;
    const char *end = specifier + shdr.size;
    if (end[-1]) {
      errorOrWarn(ctx, file.name() + ": corrupted dependent libraries section (unterminated string): " +
                           (file.shstrtab + shdr.name));
      continue;
    }
    if (!ctx.arg.dependentLibraries)
      continue;
    for (; specifier < end; specifier += strlen(specifier) + 1) {
      Arg arg = openDependentLibrary(ctx, specifier);
      if (arg.error.empty())
        ctx.dependentLibraries.push_back(std::move(arg));
      else
        error(ctx, file.name() + ": unable to find library from dependent library specifier: " + specifier);
    }
  }
}

void yauld::addDependentLibraries(Ctx &ctx) {
  if (ctx.dependentLibraries.empty())
    return;
  std::vector<Arg> libraries = std::exchange(ctx.dependentLibraries, {});
  for (Arg &arg : libraries) {
    addFile(ctx, arg);
    reproduceThinMembers(ctx);
  }
  allocSymbols(ctx);
}

// All input files

// Opens the files of all arguments in parallel. An archive that is listed again shares its members.
static void openArgs(Ctx &ctx, std::vector<Arg> &args) {
  DenseMap<string, u32> firstUse;
  std::vector<u32> sameAs(args.size()); // the index of the first argument with the same file
  for (u32 i = 0; i < args.size(); ++i) {
    const Arg &arg = args[i];
    sameAs[i] = i;
    if (arg.state.wholeArchive || !arg.error.empty() || (arg.kind != Arg::File && arg.kind != Arg::Library))
      continue;
    string key = arg.state.isBinary ? "-b " : "";
    if (arg.kind == Arg::Library)
      key += arg.state.isStatic ? "-Bstatic -l" : "-l";
    key += arg.name;
    sameAs[i] = firstUse.try_emplace(key, i).first->second;
  }
  parallelFor(ctx, args.size(), [&](size_t i) {
    if (sameAs[i] == i)
      openArg(ctx, args[i]);
  });
  std::vector<ObjFile *> thinMembers;
  for (const Arg &arg : args)
    if (!arg.file.members.empty() && arg.file.members[0]->thin)
      thinMembers.insert(thinMembers.end(), arg.file.members.begin(), arg.file.members.end());
  // addArchive() reports those that are missing.
  parallelFor(ctx, thinMembers.size(), [&](size_t i) { tryMapThin(ctx, *thinMembers[i]); }, 16);
  for (u32 i = 0; i < args.size(); ++i) {
    if (sameAs[i] == i)
      continue;
    const Arg &first = args[sameAs[i]];
    Mapped &file = args[i].file;
    file = first.file;
    args[i].error = first.error;
    // An object has contents of its own, which overwrite() may change.
    if (!file.error && isObject({(const char *)file.data, file.size}))
      mapFile(file);
  }
}

// Adds all arguments in order. Returns whether there is an input file among them.
static bool addArgs(Ctx &ctx, std::vector<Arg> &args) {
  bool hasInput = false;
  bool hasScript = false;
  Arg *defaultScript = nullptr;
  for (Arg &arg : args) {
    hasInput |= arg.kind == Arg::File || arg.kind == Arg::JustSymbols || arg.kind == Arg::Library;
    if (arg.kind == Arg::DefaultScript && arg.error.empty()) {
      if (checkInput(ctx, arg.file))
        defaultScript = &arg;
      continue;
    }
    addFile(ctx, arg);
    hasScript |= arg.kind == Arg::Script && arg.error.empty();
  }
  // -T replaces --default-script.
  if (defaultScript && !hasScript)
    readLinkerScript(ctx, *defaultScript);
  return hasInput;
}

// The first file decides about the target, and the first one with an EI_OSABI about the latter. (lld:
// inferMachineType)
static void inferTarget(Ctx &ctx) {
  for (const InputItem &item : ctx.items) {
    if (ctx.osabi)
      return;
    const u8 *data;
    if (item.kind == InputItem::Dso) {
      data = ctx.dsos[item.id]->data;
    } else {
      ObjFile &file = *ctx.objs[item.id];
      if (file.isBinary)
        continue;
      mapThin(ctx, file);
      data = file.data;
    }
    ctx.osabi = data[EI_OSABI];
    if (ctx.arch)
      continue;
    const Ehdr &ehdr = *(const Ehdr *)data;
    ctx.arch = findArch(ehdr);
    if (!ctx.arch)
      unsupported(ctx, "the machine type " + std::to_string(ehdr.machine));
  }
}

void yauld::readFiles(Ctx &ctx, std::vector<Arg> &args) {
  addKnownClasses(ctx);
  ctx.pool.start(std::min(ctx.arg.threads, maxThreads));
  openArgs(ctx, args);
  const bool hasInput = addArgs(ctx, args);
  // lld loads the files of --just-symbols at once, and the others later.
  std::stable_partition(ctx.items.begin(), ctx.items.end(), [&](const InputItem &item) {
    return item.kind == InputItem::Obj && ctx.objs[item.id]->justSymbols;
  });
  reproduceThinMembers(ctx);
  collectPatterns(ctx);
  if (ctx.items.empty() && !hasInput && !ctx.e.count)
    error(ctx, "no input files");
  checkErrors(ctx);

  if (!ctx.arch)
    inferTarget(ctx);
  if (!ctx.arch)
    fatal(ctx, "target emulation unknown: -m or at least one .o file required");
  ctx.hasRarePrefixes = ctx.arg.zKeepTextPrefix || ctx.arg.zKeepDataPrefix;
  if (ctx.hasBinary)
    for (u32 id = 1; id < ctx.objs.size(); ++id)
      if (ctx.objs[id]->isBinary)
        ((Ehdr *)ctx.objs[id]->data)->machine = ctx.arch->machine;

  allocSymbols(ctx);
  // One bucket for each KiB of input
  const u32 numBuckets = std::bit_ceil(u32(ctx.inputBytes / 1024 | 1023));
  ctx.symBuckets = allocBound<atomic<u32>>(numBuckets);
  ctx.symBucketMask = numBuckets - 1;
}
