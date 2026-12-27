#include <stdio.h>
#include <stdint.h>
#include <string.h>
static uint32_t crc32_buf(const uint8_t *p, size_t n) {
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; ++i) {
        c ^= p[i];
        for (int b = 0; b < 8; ++b) c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1u)));
    }
    return ~c;
}
int main(int argc, char **argv) {
    const char *msg = (argc > 1) ? argv[1] : "graphshield-crc";
    printf("%08x\n", crc32_buf((const uint8_t *)msg, strlen(msg)));
    return 0;
}
