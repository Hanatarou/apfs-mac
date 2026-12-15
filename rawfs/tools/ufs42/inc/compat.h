#include <stddef.h>
const char *getdiskrawname(char *, size_t, const char *);
const char *getdiskcookedname(char *, size_t, const char *);
#include <arpa/inet.h>
const char *getprogname(void);
#include <time.h>
#include <stdio.h>
#include <unistd.h>
#include <stdint.h>
#include <sys/types.h>
#include <byteswap.h>
#include <endian.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
typedef uint8_t u_int8_t; 
#define __IDSTRING(x,y) static const char x[] __attribute__((__used__)) = y
#define __RCSID(x) __IDSTRING(rcsid,x)
#define __SCCSID(x) __IDSTRING(sccsid,x)
#define __COPYRIGHT(x) __IDSTRING(copyright,x)
#define __KERNEL_RCSID(x,y) __IDSTRING(kernelrcsid_ ## x,y)
#define __dead __attribute__((__noreturn__))
#define __packed __attribute__((__packed__))
#define __unused __attribute__((__unused__))
#define _DIAGASSERT(x)
#define __arraycount(a) (sizeof(a)/sizeof((a)[0]))
#define __UNCONST(a) ((void *)(unsigned long)(const void *)(a))
#define __BIT(n) (1ULL<<(n))
#ifndef MAXBSIZE
#define MAXBSIZE 65536
#endif
#define DEV_BSIZE 512
#define dbtob(x) ((x)<<9)
#define btodb(x) ((x)>>9)
#define roundup2(x,y) (((x)+((y)-1))&(~((y)-1)))
#define howmany(x,y) (((x)+((y)-1))/(y))
#define NBBY 8
#define bswap16 bswap_16
#define bswap32 bswap_32
#define bswap64 bswap_64

#define __printflike(a,b) __attribute__((__format__(__printf__,a,b)))
#define __predict_false(x) __builtin_expect((x)!=0,0)
#define __predict_true(x) __builtin_expect((x)!=0,1)
#include <inttypes.h>
#define SF_SNAPSHOT 0x00200000
#define UF_IMMUTABLE 0x2
struct export_args30 { char pad[64]; };
struct dkwedge_info { char dkw_parent[16]; char dkw_ptype[32]; };
struct disk_geom { unsigned dg_secsize, dg_nsectors, dg_ntracks, dg_ncylinders, dg_secpercyl; };
#define DKW_PTYPE_FFS "ffs"
#define DKW_PTYPE_APPLEUFS "appleufs"
#define MAXFRAG 8
#include <sys/cdefs.h>
#ifndef __BEGIN_DECLS
#define __BEGIN_DECLS
#define __END_DECLS
#endif
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <err.h>
#include <sys/statvfs.h>
#include <signal.h>
#ifndef SIGINFO
#define SIGINFO SIGUSR1
#endif
#define MNT_RDONLY 1
#define MNT_UPDATE 2
#define MNT_RELOAD 4
#define MOUNT_FFS "ffs"
/* WAPBL: sys/kern/vfs_wapbl.c is compiled in its userland mode (replay only) */
#define __GNUC_PREREQ__(a, b) __GNUC_PREREQ(a, b)
#ifndef EFTYPE
#define EFTYPE 79
#endif
#ifndef SF_LOG
#define SF_LOG 0x00400000
#endif
typedef int kmutex_t;
typedef int krwlock_t;
typedef int kcondvar_t;
