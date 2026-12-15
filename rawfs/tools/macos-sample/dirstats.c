// Probes which fsctl request turns on directory statistics on an APFS volume.
// Usage: dirstats MOUNTPOINT   (makes MOUNTPOINT/pN dirs, one per candidate request)
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
int fsctl(const char *, unsigned long, void *, unsigned int);
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    const char letters[] = {'J', 'A', 'F', 'a', 'j'};
    for (unsigned li = 0; li < sizeof letters; li++)
    for (int n = 0; n < 128; n++) {
        for (int sz = 0; sz < 2; sz++) {
            char p[512];
            snprintf(p, sizeof p, "%s/p%c%03d%s", argv[1], letters[li], n, sz ? "w" : "r");
            mkdir(p, 0755);
            uint64_t v = 1;
            unsigned long req = sz ? _IOW(letters[li], n, uint64_t) : _IOWR(letters[li], n, uint64_t);
            int r = fsctl(p, req, &v, 0);
            printf("%c %d %s -> %d errno=%d\n", letters[li], n, sz ? "IOW" : "IOWR", r, r ? errno : 0);
        }
    }
    return 0;
}
