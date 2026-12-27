#include <stdio.h>
#include <stdlib.h>
int main(void) {
    const char *rows[] = {"10,20,30", "15,25,35", "22,18,40", "9,14,19"};
    double sum = 0.0;
    int cnt = 0;
    for (int i = 0; i < 4; ++i) {
        const char *p = rows[i];
        while (*p) {
            char *end = NULL;
            sum += strtod(p, &end);
            cnt++;
            p = (*end == ',') ? end + 1 : end;
        }
    }
    printf("n=%d mean=%.2f\n", cnt, cnt ? sum / cnt : 0.0);
    return 0;
}
