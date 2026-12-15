#define _GNU_SOURCE
const char *getprogname(void);
#include <sys/types.h>
#include <errno.h>
#include <stdlib.h>
#include <stdio.h>
struct disk_geom; struct dkwedge_info;
int getdiskinfo(const char *a, int b, const char *c, struct disk_geom *g, struct dkwedge_info *d){ errno=ENOTTY; return -1; }
int getdisksize(const char *a, unsigned *b, off_t *c){ return -1; }
const char *findspecial(const char *a, int b){ return a; }
#include <string.h>
char *getfsspecname(char *buf, size_t len, const char *name){ strncpy(buf,name,len); return buf; }
int snap_open(const char *a, const char *b, void *c, char **d){ return -1; }
const char *getdiskrawname(char *buf, size_t len, const char *name){ strncpy(buf,name,len); return buf; }
const char *getdiskcookedname(char *buf, size_t len, const char *name){ strncpy(buf,name,len); return buf; }
void quota2_addfreeq2e(void){ }
void quota2_create_blk0(void){ }
const char *getprogname(void){ return "fsck_ffs"; }
