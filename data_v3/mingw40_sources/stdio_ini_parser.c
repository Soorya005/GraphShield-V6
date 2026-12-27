#include <stdio.h>
#include <string.h>
int main(void) {
    const char *lines[] = {"[core]", "threads=4", "timeout=180", "[web]", "port=8000"};
    char section[32] = "global";
    int keys = 0;
    for (int i = 0; i < 5; ++i) {
        const char *l = lines[i];
        if (l[0] == '[') {
            snprintf(section, sizeof(section), "%s", l + 1);
            char *r = strchr(section, ']');
            if (r) *r = '\0';
        } else if (strchr(l, '=')) {
            keys++;
            printf("%s:%s\n", section, l);
        }
    }
    return keys > 0 ? 0 : 1;
}
