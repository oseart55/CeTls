/* seed.c - host test only: wolfSSL's seed source on Linux. */
#include <sys/random.h>
int host_seed(unsigned char* out, unsigned int sz)
{
    while (sz) { long n = getrandom(out, sz, 0); if (n <= 0) return -1; out += n; sz -= (unsigned)n; }
    return 0;
}
