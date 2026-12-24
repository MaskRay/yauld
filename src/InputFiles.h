#pragma once
#include "Link.h"

namespace yauld {
struct Mapped {
  string path;
  const u8 *data = nullptr;
  u64 size = 0;
  int error = 0;
  std::vector<ObjFile *> members; // of an archive
};

struct Arg {
  string name; // a path, the name of a library, or an assignment
  enum Kind { File, JustSymbols, Library, Script, DefaultScript, Defsym } kind = File;
  InputState state = {};
  bool inLib = false; // between --start-lib and --end-lib
  u32 group = 0;      // counts --start-group and GROUP; 0: in none
  string error = {};  // reported when its turn comes
  Mapped file = {};
};

string joinPath(const string &dir, string_view name);
std::vector<Arg> parseCommandLine(Ctx &ctx, int argc, char **argv); // does not return for --help, --version, and -v
void checkOptions(Ctx &ctx);                                        // against each other
void setPageSizes(Ctx &ctx);
void mapFile(Mapped &m);
bool mapInput(Ctx &ctx, Mapped &m); // that --dependency-file lists; reports an error
bool fileExists(const string &path);
bool isUnder(string path, const string &dir);
string findLibrary(Ctx &ctx, const Arg &a); // empty if there is none
void addInput(Ctx &ctx, Arg &a);
string findScript(Ctx &ctx, const string &name); // empty if it does not exist
void readVersionScripts(Ctx &ctx);
void readFiles(Ctx &ctx, std::vector<Arg> &args);
void findDependentLibraries(Ctx &ctx, const ObjFile &f); // appends to ctx.dependentLibraries
void addDependentLibraries(Ctx &ctx);

template <class T> bool digestNow(Ctx &ctx, T &f); // false if another thread has claimed the file
bool digestNext(Ctx &ctx);                         // digests some file; false if none is left
} // namespace yauld
