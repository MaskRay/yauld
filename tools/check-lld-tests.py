#!/usr/bin/env python3
"""Runs every link of lld's test suite with ld.lld and LINKER and compares messages, status and bytes.

Each link runs as it is and, unless it makes no executable, with -pie and with -no-pie. A link that LINKER refuses
with "not supported yet" is no failure. Needs the lit driver of auld, which runs this script in place of ld.lld.

usage: check-lld-tests.py [--linker build/yauld] [--reference LD.LLD] [--driver AULD/tools/lit/run.py] [--filter REGEX]
                          [--list KIND] [-j N]"""
import argparse, collections, json, os, re, shutil, subprocess, sys, tempfile

RELR = ["-z", "pack-relative-relocs"]
VARIANTS = {
    "as is": [],
    "pie": ["-pie", "--hash-style=gnu", "--eh-frame-hdr", *RELR],
    "no-pie": ["-no-pie", "--hash-style=sysv", "--eh-frame-hdr", *RELR],
}
# Links whose output differs for a reason
KNOWN = {
    "arm-combined-dynrel-ifunc.s": "--script",  # the offset in the GOT of the ifunc is -4
    "arm-thumb-plt-reloc.s": "-shared",  # blx to the PLT, although no file tells that the processor has it
    "gnu-ifunc-plt.s": "--shuffle-sections=*=0",  # a random order
    "linkerscript/discard-plt.s": "",  # calls the PLT that it discards
    "time-trace.s": "--time-trace=-",  # prints times
}
# (EI_DATA, e_machine): x86-64, ARM, AArch64 and RISC-V, of which two can be big-endian
MACHINES = ((1, 62), (1, 40), (2, 40), (1, 183), (2, 183), (1, 243))
BAD = ("DIFFERENT", "DIFFERENT REPLACED", "WRONGLY ACCEPTED", "WRONGLY REJECTED", "CRASHED")


def without_output(args):
    r, i = [], 0
    while i < len(args):
        if args[i] in ("-o", "--output"):
            i += 2
            continue
        if not re.match(r"--?output=|-o(?!format|magic).", args[i]):
            r.append(args[i])
        i += 1
    return r


def link(ld, args, out):
    try:
        p = subprocess.run([ld, *args, "-o", out], stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
        status, msg = p.returncode, p.stdout + p.stderr
    except subprocess.TimeoutExpired:
        status, msg = -1, b"timeout"
    data = None
    if os.path.isfile(out):
        with open(out, "rb") as f:
            data = f.read()
        os.unlink(out)
        if "--build-id=uuid" in args:  # random bytes
            data = re.sub(rb"((?:\x04\0{3}\x10\0{3}\x03\0{3}|\0{3}\x04\0{3}\x10\0{3}\x03)GNU\0).{16}", rb"\1", data,
                          count=1, flags=re.S)
    return status, msg.replace(os.path.basename(ld).encode() + b": ", b"").decode(errors="replace"), data


def machine_of(data):
    order = data[5:6]
    return ord(order), int.from_bytes(data[18:20], "big" if order == b"\2" else "little")


def compare(conf, args, out):
    want = link(conf["reference"], args, out)
    got = link(conf["linker"], args, out)
    if got[0] not in (0, 1):
        kind = "CRASHED"
    elif got[0] and "not supported yet" in got[1]:
        kind = "refused"
    elif want[0] not in (0, 1):
        kind = "the reference crashed"
    elif want[0]:
        kind = "rejected by both" if got[0] else "WRONGLY ACCEPTED"
        if got[0] and got[1] != want[1]:
            want = link(conf["reference"], args + ["--threads=1"], out)  # with more threads the order varies
            if got[1] != want[1]:
                kind = "rejected with other messages"
    elif got[0]:
        kind = "WRONGLY REJECTED"
    elif got != want:
        kind = "DIFFERENT"
    else:
        kind = "same"
        with open(out, "wb") as f:
            f.write(b"\xff" * (len(want[2] or b"") + 4096))
        if link(conf["linker"], args, out) != want:
            kind = "DIFFERENT REPLACED"
    return {"kind": kind, "machine": len(want[2] or b"") > 20 and machine_of(want[2]) in MACHINES,
            "want": want[1][:5000], "got": got[1][:5000], "status": want[0]}


def wrapper():
    work = os.path.dirname(os.path.dirname(os.path.abspath(sys.argv[0])))
    with open(work + "/replay.json") as f:
        conf = json.load(f)
    args = sys.argv[1:]
    if not any(re.match(r"-$|-v$|-V$|--?(version|help|reproduce)", a) for a in args):
        d = tempfile.mkdtemp(dir=conf["records"])
        base = without_output(args)
        plain = any(re.match(r"-r$|--?(shared|relocatable|Bshareable|pie|no-pie)$", a) for a in args)
        rec = {"cwd": os.getcwd(), "args": args,
               "results": {v: compare(conf, base + extra, d + "/out") for v, extra in VARIANTS.items()
                           if v == "as is" or not plain}}
        shutil.rmtree(d)
        with open(d + ".json", "w") as f:
            json.dump(rec, f)
    os.execv(conf["reference"], ["ld.lld"] + args)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--linker", default="build/yauld")
    p.add_argument("--reference", default=os.environ.get("YAULD_ORACLE", "/tmp/out/custom1/bin/ld.lld"))
    p.add_argument("--driver", default="/data/code/auld/tools/lit/run.py")
    p.add_argument("--filter", help="only run tests whose path matches REGEX")
    p.add_argument("--list", action="append", default=[], help="also list the links of KIND")
    p.add_argument("-j", default="16")
    a = p.parse_args()
    name = "yauld-replay-%d" % os.getpid()
    work = "/tmp/t/auld-lit-" + name
    os.makedirs(work)
    records_dir = tempfile.mkdtemp()  # the driver's directory may be in memory
    try:
        with open(work + "/replay.json", "w") as f:
            json.dump({"linker": os.path.abspath(a.linker), "reference": a.reference, "records": records_dir}, f)
        cmd = [sys.executable, a.driver, "--linker", os.path.abspath(__file__), "--name", name, "-j", a.j]
        r = subprocess.run(cmd + (["--filter", a.filter] if a.filter else []), capture_output=True, text=True)
        records = []
        for f in os.listdir(records_dir):
            if f.endswith(".json"):
                with open(f"{records_dir}/{f}") as g:
                    records.append(json.load(g))
    finally:
        shutil.rmtree(work)
        shutil.rmtree(records_dir)
    if not records:
        sys.exit(r.stdout + r.stderr)
    bad = False
    for v in VARIANTS:
        # A link that ld.lld rejects counts, whatever its machine is.
        results = [(rec, rec["results"][v]) for rec in records if v in rec["results"]]
        results = [(rec, x) for rec, x in results if x["machine"] or x["status"]]
        for rec, x in results:
            rec["test"] = re.sub(r"\.dir(/.*)?$", "", rec["cwd"].split("/obj/test/")[-1])
            known = KNOWN.get(rec["test"].removeprefix("ELF/"))
            if x["kind"].startswith("DIFFERENT") and known is not None and known in " ".join(rec["args"]):
                x["kind"] = "known to differ"
        count = collections.Counter(x["kind"] for _, x in results)
        print(f"{v:7} {len(results)} links:", ", ".join(f"{k} {n}" for k, n in sorted(count.items())))
        for rec, x in sorted(results, key=lambda r: (r[1]["kind"], r[0]["cwd"])):
            bad |= x["kind"] in BAD
            if x["kind"] in BAD or x["kind"] in a.list:
                args = " ".join(re.sub(r"^/\S*/", "", s) for s in rec["args"])
                print(f"  {x['kind']}: {rec['test']}: {args[:160]}")
                want, got = (x[who].splitlines() for who in ("want", "got"))
                n = next((i for i, (w, g) in enumerate(zip(want, got)) if w != g), min(len(want), len(got)))
                for who, lines in ("want", want), ("got", got):
                    if x["kind"] != "same" and n < len(lines):
                        print(f"    {who}: {lines[n][:200]}")
    sys.exit(bad)


wrapper() if os.path.basename(sys.argv[0]) == "ld.lld" else main()
