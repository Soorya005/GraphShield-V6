#include <stdio.h>
#include <windows.h>
int main(void) {
    char tmp[MAX_PATH], cur[MAX_PATH], env[128];
    DWORD t = GetTempPathA(MAX_PATH, tmp);
    DWORD c = GetCurrentDirectoryA(MAX_PATH, cur);
    DWORD e = GetEnvironmentVariableA("COMPUTERNAME", env, sizeof(env));
    printf("t=%lu c=%lu e=%lu\n", (unsigned long)t, (unsigned long)c, (unsigned long)e);
    return 0;
}
