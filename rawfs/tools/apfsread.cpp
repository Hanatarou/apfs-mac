// apfsread MAIN [TIER2] OUTDIR : writes every regular file of volume 0 under OUTDIR
// using the apfs-fuse library (reads tier 2 blocks of Fusion containers).
#include <ApfsLib/ApfsContainer.h>
#include <ApfsLib/ApfsVolume.h>
#include <ApfsLib/ApfsDir.h>
#include <ApfsLib/DeviceLinux.h>
#include <sys/stat.h>
#include <iostream>
#include <fstream>
#include <vector>
#include <string>

static ApfsDir *dir;
static void walk(uint64_t ino, const std::string &out) {
    std::vector<ApfsDir::DirRec> v;
    if (!dir->ListDirectory(v, ino)) { std::cerr << "list failed " << out << "\n"; return; }
    for (auto &d : v) {
        ApfsDir::Inode r;
        if (!dir->GetInode(r, d.file_id)) { std::cerr << "inode failed " << d.name << "\n"; continue; }
        std::string p = out + "/" + d.name;
        if (S_ISDIR(r.mode)) { mkdir(p.c_str(), 0755); walk(d.file_id, p); }
        else if (S_ISREG(r.mode)) {
            uint64_t sz = (r.optional_present_flags & ApfsDir::Inode::INO_HAS_DSTREAM) ? r.ds_size : 0;
            std::ofstream f(p, std::ios::binary);
            std::vector<char> buf(1 << 20);
            for (uint64_t o = 0; o < sz; o += buf.size()) {
                size_t n = std::min<uint64_t>(buf.size(), sz - o);
                if (!dir->ReadFile(buf.data(), d.file_id, o, n)) { std::cerr << "READ FAILED " << p << " at " << o << "\n"; break; }
                f.write(buf.data(), n);
            }
        }
    }
}
int main(int argc, char **argv) {
    if (argc < 3) return 2;
    Device *m = Device::OpenDevice(argv[1]);
    Device *t = argc > 3 ? Device::OpenDevice(argv[2]) : nullptr;
    std::string out = argv[argc - 1];
    ApfsContainer c(m, 0, m->GetSize(), t, 0, t ? t->GetSize() : 0);
    if (!c.Init(0)) { std::cerr << "container init failed\n"; return 1; }
    ApfsVolume *v = c.GetVolume(0);
    if (!v) { std::cerr << "no volume\n"; return 1; }
    dir = new ApfsDir(*v);
    mkdir(out.c_str(), 0755);
    walk(2, out);
    std::cout << "DONE\n";
    return 0;
}
