// Replaces glibc's getrandom in the PGO training binary, and only there.
//
// Rust seeds its hash maps with it. With real random numbers the number of
// probes, and so the profile and the image built from it, would differ between
// two runs of the same training workload.
#include <stddef.h>
#include <sys/types.h>

ssize_t getrandom(void *buf, size_t len, unsigned int flags) {
  (void)flags;
  unsigned char *bytes = buf;
  for (size_t i = 0; i < len; i++) {
    bytes[i] = (unsigned char)(i * 37 + 11);
  }
  return (ssize_t)len;
}
