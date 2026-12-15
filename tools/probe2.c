// Which fsctl requests change something on a file or a folder of an APFS volume?
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
int fsctl(const char *, unsigned long, void *, unsigned int);
int main(int argc, char **argv) {
    const char L[] = {'J', 'A', 'a', 'F', 'f', 'H', 'h'};
    for (unsigned li = 0; li < sizeof L; li++)
    for (int n = 0; n < 256; n++)
    for (int var = 0; var < 8; var++) {
        for (int isdir = 0; isdir < 2; isdir++) {
            char p[512];
            snprintf(p, sizeof p, "%s/%c%03d_%d%c", argv[1], L[li], n, var, isdir ? 'd' : 'f');
            if (isdir) mkdir(p, 0755); else { int fd = open(p, O_CREAT | O_WRONLY, 0644); if (fd >= 0) { write(fd, "hello", 5); close(fd); } }
            uint64_t buf[4] = {var & 1, 0, 0, 0};
            unsigned long req;
            switch (var >> 1) {
                case 0: req = _IOW(L[li], n, uint64_t); break;
                case 1: req = _IOWR(L[li], n, uint64_t); break;
                case 2: req = _IO(L[li], n); break;
                default: req = _IOR(L[li], n, uint64_t); break;
            }
            int r = fsctl(p, req, buf, 0);
            if (r == 0 || errno != ENOTTY)
                printf("%c %d var=%d %s -> %d errno=%d buf0=%llu\n", L[li], n, var, isdir ? "dir" : "file", r, r ? errno : 0, (unsigned long long)buf[0]);
        }
    }
    return 0;
}
