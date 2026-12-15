#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/types.h>
typedef struct { off_t fta_offset; off_t fta_length; } ftrim_t;
int main(int c,char**v){ int fd=open(v[1],O_RDWR); if(fd<0){perror("open");return 1;}
  ftrim_t t={0,4096}; int r=fcntl(fd,100,&t); printf("F_TRIM_ACTIVE_FILE rc=%d errno=%d (%s)\n",r,errno,strerror(errno)); return 0;}
