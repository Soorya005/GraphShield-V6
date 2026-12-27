#include <stdio.h>
#include <string.h>
static int rle_encode(const char *src, char *dst, int cap) {
    int n = (int)strlen(src), out = 0;
    for (int i = 0; i < n && out + 3 < cap;) {
        char ch = src[i];
        int run = 1;
        while (i + run < n && src[i + run] == ch && run < 9) run++;
        dst[out++] = (char)('0' + run);
        dst[out++] = ch;
        i += run;
    }
    dst[out] = '\0';
    return out;
}
int main(void) {
    char buf[128];
    rle_encode("aaabbbbccdddddd", buf, sizeof(buf));
    printf("%s\n", buf);
    return 0;
}
