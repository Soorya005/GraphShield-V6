#include <stdio.h>
#include <windows.h>
int main(void) {
    char cname[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD sz = sizeof(cname);
    GetComputerNameA(cname, &sz);
    char msg[256] = {0};
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                   NULL, ERROR_SUCCESS, 0, msg, sizeof(msg), NULL);
    printf("host=%s msg=%s\n", cname, msg);
    return 0;
}
