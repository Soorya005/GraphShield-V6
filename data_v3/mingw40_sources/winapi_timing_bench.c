#include <stdio.h>
#include <windows.h>
int main(void) {
    LARGE_INTEGER f, a, b;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&a);
    ULONGLONG ticks = GetTickCount64();
    volatile unsigned long acc = 0;
    for (unsigned long i = 0; i < 1000; ++i) acc += i * 3u;
    QueryPerformanceCounter(&b);
    printf("ticks=%llu dt=%lld acc=%lu\n", ticks, (long long)(b.QuadPart - a.QuadPart), acc);
    return 0;
}
