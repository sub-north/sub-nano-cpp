#include <stdint.h>
#if defined(_WIN32)
#define DEMO __declspec(dllexport)
#elif defined(PE_FIXTURE)
#define DEMO __attribute__((ms_abi,noinline))
#else
#define DEMO __attribute__((noinline))
#endif

DEMO uint32_t shift_left(uint32_t count,uint32_t x) { return x << (count & 31); }
DEMO uint32_t shift_right(uint32_t count,uint32_t x) { return x >> (count & 31); }
DEMO uint32_t sign_shift(uint32_t count,uint32_t x) { return (uint32_t)((int32_t)x >> (count & 31)); }
DEMO uint64_t shift_wide(uint32_t count,uint64_t x) { return x >> (count & 63); }
DEMO uint64_t sign_wide(uint32_t count,uint64_t x) { return (uint64_t)((int64_t)x >> (count & 63)); }
DEMO uint64_t wide_left(uint32_t count,uint64_t x) { return x << (count & 63); }
DEMO uint32_t constant_step(uint32_t x) { return x >> 1; }
DEMO uint64_t constant_wide(uint64_t x) { return x << 13; }
DEMO uint32_t masks(uint32_t x,uint32_t y) { return (x & 0x7ff1u) | y; }
DEMO uint64_t bit_union(uint64_t x,uint64_t y,uint64_t z) { return (x & y) | z; }
DEMO uint32_t choose_shift(uint32_t count,uint32_t x,uint32_t fallback) {
    uint32_t shifted=x<<(count&31);
    return shifted==0 ? fallback : shifted;
}
