"""Runs lld's own tests with yauld as ld.lld:

  LIT=/data/tmp/yauld-llvm-1f4bb2f/src/llvm/utils/lit/lit.py
  python3 $LIT -sj14 tests/lld/ELF                 # all tests
  python3 $LIT -v tests/lld/ELF/basic.s            # one test
  python3 $LIT -sj14 -Dlinker=build-address/yauld -Dobj=build-address/lld-test tests/lld/ELF

No test may be lost. pass.txt lists those that pass:

  AULD_LLVM_SRC=/data/tmp/yauld-llvm-1f4bb2f/src /data/code/auld/tools/lit/run.py --linker build/yauld -j14 \\
    --baseline tests/lld/pass.txt ELF

llvm_src must be the revision that ld.lld is built from. llvm_tools has FileCheck, llvm-mc and so on."""
import os
import lit.llvm

root = os.path.realpath(os.path.dirname(__file__) + "/../..")
param = lit_config.params.get
linker = os.path.abspath(param("linker", root + "/build/yauld"))
src = param("llvm_src", "/data/tmp/yauld-llvm-1f4bb2f/src")
tools = param("llvm_tools", "/data/tmp/yauld-llvm-1f4bb2f/build/bin")
lld_tools = param("lld_tools", "/tmp/out/custom1/bin")  # lld-link, ld64.lld, wasm-ld and lld, which some ELF tests run
obj = os.path.abspath(param("obj", root + "/build/lld-test"))

if not os.access(linker, os.X_OK):
    lit_config.fatal(f"no linker {linker}")
os.makedirs(obj + "/bin", exist_ok=True)
for name, target in ("ld.lld", linker), *((n, f"{lld_tools}/{n}") for n in ("ld64.lld", "lld", "lld-link", "wasm-ld")):
    link = f"{obj}/bin/{name}"
    if not os.path.islink(link) or os.readlink(link) != target:
        if os.path.islink(link):
            os.unlink(link)
        os.symlink(target, link)

config.llvm_src_root = src + "/llvm"
config.llvm_obj_root = os.path.dirname(tools)
config.llvm_tools_dir = tools
config.lld_tools_dir = obj + "/bin"
config.lld_obj_root = obj
config.lld_libs_dir = config.llvm_libs_dir = config.llvm_shlib_dir = config.lit_tools_dir = ""
config.llvm_shlib_ext = ".so"
config.errc_messages = ";".join(os.strerror(e) for e in (2, 21, 22, 13))  # ENOENT, EISDIR, EINVAL, EACCES
config.host_triple = config.target_triple = "x86_64-unknown-linux-gnu"
config.python_executable = "/usr/bin/python3"
config.sizeof_void_p = 8
config.enable_backtrace = config.have_zlib = config.have_zstd = config.build_examples = config.enable_threads = True
config.have_dia_sdk = config.have_libxml2 = config.ld_lld_default_mingw = False
config.has_plugins = config.linked_bye_extension = False

lit.llvm.initialize(lit_config, config)
lit_config.load_config(config, src + "/lld/test/lit.cfg.py")
