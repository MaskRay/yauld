#pragma once
#include "Link.h"

struct Mapped {
  string path;
  const u8 *data = nullptr;
  u64 size = 0;
  int error = 0;
  std::vector<ObjFile *> members; // of an archive
};

// Positional options that apply to an input file.
struct InputState {
  bool asNeeded = false, wholeArchive = false, isStatic = false;
};

struct Arg {
  string name; // a path, or the name of a library
  bool isLibrary = false;
  InputState state = {};
  string error = {}; // reported when its turn comes
  Mapped file = {};
};

std::vector<Arg> parseCommandLine(Ctx &ctx, int argc, char **argv); // does not return for --help, --version, and -v
void mapFile(Mapped &m);
void readFiles(Ctx &ctx, std::vector<Arg> &args);

template <class T> bool digestNow(Ctx &ctx, T &f); // false if another thread has claimed the file
bool digestNext(Ctx &ctx);                         // digests some file; false if none is left
