//===- TimeTrace.cpp - How long the phases of a link take -----------------===//

// --time-trace writes them in the trace event format, for chrome://tracing and similar viewers.

#include "TimeTrace.h"
#include "Reports.h"
#include <sys/prctl.h>
#include <unistd.h>

using namespace yauld;

static double millisecondsOf(clockid_t clock) {
  timespec time;
  clock_gettime(clock, &time);
  return time.tv_sec * 1e3 + time.tv_nsec / 1e6;
}

void yauld::startPhases(Ctx &ctx) { ctx.startTime = ctx.lastPhase = millisecondsOf(CLOCK_MONOTONIC); }

void yauld::phase(Ctx &ctx, const char *name) {
  if (!ctx.arg.time && !ctx.arg.timeTrace)
    return;
  const double now = millisecondsOf(CLOCK_MONOTONIC);
  if (ctx.arg.time)
    fprintf(stderr, "%-12s %7.2f ms\n", name, now - ctx.lastPhase);
  ctx.phases.push_back({name, ctx.lastPhase, now});
  ctx.lastPhase = now;
}

// lld: timeTraceProfilerWrite
void yauld::writeTimeTrace(Ctx &ctx) {
  const Config &config = ctx.arg;
  string path = *config.timeTrace;
  if (path.empty())
    path = (config.output == "-" ? "out" : config.output) + ".time-trace.json";
  if (path.ends_with(".zst"))
    unsupported(ctx, "a compressed --time-trace file");
  FILE *file = path == "-" ? stdout : fopen(path.c_str(), "w");
  if (!file) {
    error(ctx, "Could not open " + path);
    checkErrors(ctx);
  }

  const double now = millisecondsOf(CLOCK_MONOTONIC);
  const int pid = getpid();
  auto microseconds = [](double milliseconds) { return (long long)(milliseconds * 1e3); };
  auto writeEvent = [&](const Phase &phase) {
    const long long start = microseconds(phase.start - ctx.startTime);
    const long long duration = microseconds(phase.end - phase.start);
    if (u64(duration) >= config.timeTraceGranularity)
      fprintf(file, R"({"pid":%d,"tid":%d,"ts":%lld,"ph":"X","dur":%lld,"name":"%s"},)", pid, pid, start, duration,
              phase.name);
  };
  auto writeName = [&](const char *kind, const char *name) {
    fprintf(file, R"({"cat":"","pid":%d,"tid":%d,"ts":0,"ph":"M","name":"%s","args":{"name":"%s"}})", pid, pid, kind,
            name);
  };

  fputs(R"({"traceEvents":[)", file);
  for (const Phase &phase : ctx.phases)
    writeEvent(phase);
  writeEvent({"ExecuteLinker", ctx.startTime, now});
  char threadName[16];
  prctl(PR_GET_NAME, threadName);
  writeName("process_name", ctx.e.program.c_str());
  fputc(',', file);
  writeName("thread_name", threadName);
  const double beginning = millisecondsOf(CLOCK_REALTIME) - (now - ctx.startTime);
  fprintf(file, R"(],"beginningOfTime":%lld})", microseconds(beginning));
  if (!isWritten(file))
    error(ctx, "cannot write " + path);
  checkErrors(ctx);
}
