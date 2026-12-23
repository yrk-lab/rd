#include <u.h>
#include <libc.h>
/* fsb dir phase...: time file system operations */
enum { Nd=50, Nf=100, Fsz=3000, Big=192, Io=32768, Nbig=8000, Nproc=4 };
char *dir; char *obuf; int scale=1;
static void
phase(char *s)
{
	int fd;
	if((fd = create("/mnt/host/out/phase", OWRITE, 0666)) >= 0){ write(fd, s, strlen(s)); close(fd); }
}
static void
res(char *s, vlong t0, long ops, vlong bytes)
{
	double t = (nsec()-t0)/1e9;
	phase("idle");
	print("R %s %.3f s %.0f ops/s %.1f MB/s\n", s, t, ops/t, bytes/1048576.0/t);
}
static char*
name(int i)
{
	static char b[4][128]; static int k;
	char *p = b[k++&3];
	snprint(p, 128, "%s/small/d%d/f%d", dir, i/Nf, i%Nf);
	return p;
}
static void
par(char *s, void (*f)(int, int), int np, long ops, vlong bytes)
{
	int i; vlong t0;
	phase(s);
	t0 = nsec();
	for(i = 0; i < np; i++)
		if(rfork(RFPROC|RFFDG) == 0){ f(i, np); exits(nil); }
	for(i = 0; i < np; i++) waitpid();
	res(s, t0, ops, bytes);
}
static void
fstat1(int k, int np)
{
	int i; Dir *d;
	for(i = k; i < Nd*Nf; i += np){ if((d = dirstat(name(i))) == nil) sysfatal("stat: %r"); free(d); }
}
static void
fread1(int k, int np)
{
	int i, fd; char b[8192];
	for(i = k; i < Nd*Nf; i += np){
		if((fd = open(name(i), OREAD)) < 0) sysfatal("open: %r");
		if(read(fd, b, 8192) != Fsz) sysfatal("short read: %r");
		close(fd);
	}
}
static void
fcreat1(int k, int np)
{
	int i, fd;
	for(i = k; i < Nd*Nf; i += np){
		if((fd = create(name(i), OWRITE, 0666)) < 0) sysfatal("create: %r");
		if(write(fd, obuf+i%64, Fsz) != Fsz) sysfatal("write: %r");
		close(fd);
	}
}
static void
seqr(char *s)
{
	int fd; long n; vlong t0, tot;
	char p[128];
	snprint(p, sizeof p, "%s/big", dir);
	fd = open(p, OREAD); phase(s); t0 = nsec(); tot = 0;
	while((n = read(fd, obuf, Io)) > 0) tot += n;
	res(s, t0, tot/Io, tot); close(fd);
}
void
main(int argc, char **argv)
{
	int i, j, fd; vlong t0; char p[256], *s;
	obuf = malloc(1024*1024); for(i=0;i<1024*1024;i++) obuf[i]=i*7+(i>>9);
	dir = argv[1];
	for(i = 2; i < argc; i++){
		s = argv[i];
		if(strcmp(s, "seqwrite") == 0){
			snprint(p, sizeof p, "%s/big", dir);
			if((fd = create(p, OWRITE, 0666)) < 0) sysfatal("%r");
			phase(s); t0 = nsec();
			for(j = 0; j < Big*32; j++){ obuf[0]=j; if(write(fd, obuf, Io) != Io) sysfatal("write %r"); }
			close(fd); res(s, t0, Big*32, Big*1048576LL);
		}else if(strncmp(s, "seqread", 7) == 0) seqr(s);
		else if(strcmp(s, "mkdirs") == 0){
			snprint(p, sizeof p, "%s/small", dir); close(create(p, OREAD, DMDIR|0777));
			for(j=0;j<Nd;j++){ snprint(p, sizeof p, "%s/small/d%d", dir, j); close(create(p, OREAD, DMDIR|0777)); }
		}else if(strcmp(s, "create") == 0) par(s, fcreat1, 1, Nd*Nf, (vlong)Nd*Nf*Fsz);
		else if(strncmp(s, "stat", 4) == 0) par(s, fstat1, s[strlen(s)-1]=='4'?4:1, Nd*Nf, 0);
		else if(strncmp(s, "read", 4) == 0) par(s, fread1, s[strlen(s)-1]=='4'?4:1, Nd*Nf, (vlong)Nd*Nf*Fsz);
		else if(strcmp(s, "rand8k") == 0){
			snprint(p, sizeof p, "%s/big", dir); fd = open(p, OREAD); srand(1); phase(s); t0 = nsec();
			for(j=0;j<10000;j++) if(pread(fd, obuf, 8192, (vlong)nrand(Big*128)*8192) != 8192) sysfatal("rand %r");
			close(fd); res(s, t0, 10000, 10000*8192LL);
		}else if(strcmp(s, "randw8k") == 0){
			snprint(p, sizeof p, "%s/big", dir); fd = open(p, OWRITE); srand(2); phase(s); t0 = nsec();
			for(j=0;j<5000;j++) if(pwrite(fd, obuf, 8192, (vlong)nrand(Big*128)*8192) != 8192) sysfatal("randw %r");
			close(fd); res(s, t0, 5000, 5000*8192LL);
		}else if(strcmp(s, "bigdir") == 0){
			snprint(p, sizeof p, "%s/bigdir", dir); close(create(p, OREAD, DMDIR|0777)); phase(s); t0 = nsec();
			for(j=0;j<Nbig;j++){ snprint(p, sizeof p, "%s/bigdir/file%d", dir, j); if((fd=create(p, OWRITE, 0666))<0) sysfatal("%r"); close(fd); }
			res(s, t0, Nbig, 0);
		}else if(strcmp(s, "byte") == 0){	/* round trip: 1 byte pread of one open file */
			fd = open(argc>i+1 && argv[i+1][0]=='/' ? argv[++i] : name(0), OREAD); if(fd<0) sysfatal("%r"); t0 = nsec();
			for(j=0;j<20000;j++) if(pread(fd, obuf, 1, 0) != 1) sysfatal("byte %r");
			res(s, t0, 20000, 0); close(fd);
		}else if(strcmp(s, "remove") == 0){
			phase(s); t0 = nsec(); for(j=0;j<Nd*Nf;j++) if(remove(name(j))<0) sysfatal("rm %r"); res(s, t0, Nd*Nf, 0);
		}else sysfatal("bad phase %s", s);
	}
	exits(nil);
}
