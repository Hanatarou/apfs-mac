#include <stdio.h>
#include <stdint.h>
#include <errno.h>
#include <string.h>
#include <sys/ioctl.h>
int fsctl(const char *, unsigned long, void *, unsigned int);
int main(int c, char **v) {
    uint64_t x = 1;
    if (c != 2) return 2;
    int r = fsctl(v[1], _IOW('J', 2, uint64_t), &x, 0);
    if (r) fprintf(stderr, "fsctl: %s\n", strerror(errno));
    return r != 0;
}
