// The address of a symbol from the GOT, and relative to the instruction
#ifdef __aarch64__
#define LOAD_FROM_GOT(sym) "adrp %0, :got:" #sym "; ldr %0, [%0, :got_lo12:" #sym "]"
#define LOAD_ADDRESS(sym) "adrp %0, " #sym "; add %0, %0, :lo12:" #sym
#else
#define LOAD_FROM_GOT(sym) "mov 0(%%rip), %0; .reloc .-4, R_X86_64_GOTPCREL, " #sym "-4"
#define LOAD_ADDRESS(sym) "lea " #sym "(%%rip), %0"
#endif
#define RUN(code)                                                                                                      \
  ({                                                                                                                   \
    int *p;                                                                                                            \
    asm(code : "=r"(p));                                                                                               \
    p;                                                                                                                 \
  })
#define GOT(sym) RUN(LOAD_FROM_GOT(sym))
#define ADDRESS(sym) RUN(LOAD_ADDRESS(sym))
