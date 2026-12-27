#include <stdio.h>
#include <windows.h>
int main(void) {
    DWORD drives = GetLogicalDrives();
    DWORD attr = GetFileAttributesA(".");
    char vol[64] = {0};
    GetVolumeInformationA(NULL, vol, sizeof(vol), NULL, NULL, NULL, NULL, 0);
    printf("drives=%lx attr=%lx vol=%s\n", (unsigned long)drives, (unsigned long)attr, vol);
    return 0;
}
