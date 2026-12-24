//===- InputFiles.h - Arguments and input files -----------------*- C++ -*-===//

#pragma once
#include "Link.h"

namespace yauld {
// The contents of a file
struct Mapped {
  string path;
  const u8 *data = nullptr;
  u64 size = 0;
  int error = 0; // errno
  // Of an archive
  std::vector<ObjFile *> members;
};

// Something on the command line that takes effect in order
struct Arg {
  // A path, the name of a library, or an assignment
  string name;
  enum Kind { File, JustSymbols, Library, Script, DefaultScript, Defsym } kind = File;
  InputState state = {};
  // Between --start-lib and --end-lib
  bool inLib = false;
  // The number of the --start-group or GROUP that it is in, or 0
  u32 group = 0;
  // Reported when its turn comes
  string error = {};
  Mapped file = {};

  bool isScript() const { return kind == Script || kind == DefaultScript; }
};

// Options.cpp

// Does not return for --help, --version, and -v.
std::vector<Arg> parseCommandLine(Ctx &ctx, int argc, char **argv);
// Checks options against each other.
void checkOptions(Ctx &ctx);
void setPageSizes(Ctx &ctx);

// InputFiles.cpp

void mapFile(Mapped &file);
// Maps a file that --dependency-file lists. Reports an error.
bool mapInput(Ctx &ctx, Mapped &file);
// Returns the lines of such a file that are neither empty nor comments, or none after an error.
std::vector<string_view> readLines(Ctx &ctx, const string &path);
// Maps a member of a thin archive.
void mapThin(Ctx &ctx, ObjFile &file);
bool fileExists(const string &path);
string joinPath(const string &dir, string_view name);
// Whether the directory is one of the parents of the path.
bool isUnder(string path, const string &dir);
// These return an empty string if there is none.
string findLibrary(Ctx &ctx, const Arg &arg);
string findScript(Ctx &ctx, const string &name);

// Creates the files of all arguments, and what depends on the target and the size of the input.
void readFiles(Ctx &ctx, std::vector<Arg> &args);
// Opens and adds one file.
void addInput(Ctx &ctx, Arg &arg);
void readVersionScripts(Ctx &ctx);
// Appends to Ctx::dependentLibraries.
void findDependentLibraries(Ctx &ctx, const ObjFile &file);
void addDependentLibraries(Ctx &ctx);

// Digest.cpp

// Returns false if another thread has claimed the file.
template <class T> bool digestNow(Ctx &ctx, T &file);
// Whether --gc-sections keeps sections with this name.
bool hasReservedName(const char *name);
// Whether lld accepts a section with this type and flags. (lld: isKnownSpecificSectionType)
bool isKnownType(u32 type, u64 flags);
// Digests some file. Returns false if none is left.
bool digestNext(Ctx &ctx);
} // namespace yauld
