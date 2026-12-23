// Unwinding runs a destructor only if .eh_frame refers to __gxx_personality_v0 correctly.
int other(int);
struct Count {
  int &n;
  ~Count() { ++n; }
};
int cleanup(int &n) {
  Count c{n};
  return other(5);
}
