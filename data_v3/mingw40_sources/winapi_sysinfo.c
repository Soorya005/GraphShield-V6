#include <stdio.h>
#include <windows.h>
int main(void) {
    SYSTEM_INFO si;
    MEMORYSTATUSEX ms;
    GetSystemInfo(&si);
    ms.dwLength = sizeof(ms);
    GlobalMemoryStatusEx(&ms);
    printf("cpus=%lu mem_mb=%llu\n", (unsigned long)si.dwNumberOfProcessors,
           (unsigned long long)(ms.ullTotalPhys / (1024ULL * 1024ULL)));
    return 0;
}
