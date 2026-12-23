#pragma once
#include "Link.h"

template <class T> bool digestNow(Ctx &ctx, T &f); // false if another thread has claimed the file
bool digestNext(Ctx &ctx);                         // digests some file; false if none is left
