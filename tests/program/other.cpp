__thread int other_tls = 11;
inline int counter() {
  static int n;
  return ++n;
}
// R_X86_64_GOTPCREL always needs the GOT entry, also for a local symbol.
asm(".local in_other; .comm in_other,4,4");
int *other_got() {
  int *p;
  asm("mov 0(%%rip), %0; .reloc .-4, R_X86_64_GOTPCREL, in_other-4" : "=r"(p));
  return p;
}
// --debug-names folds the case of names.
static int ÀÉ = 1, straßE = 2, ΣΑΣ = 3, İI = 4, ʞꞰ = 5, 𐐀 = 6;
int other_names() { return ÀÉ++ + straßE++ + ΣΑΣ++ + İI++ + ʞꞰ++ + 𐐀++; }
int other(int x) {
  if (counter() > 0 && x > 3)
    throw x;
  return x;
}
