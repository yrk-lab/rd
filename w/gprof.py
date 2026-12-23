# add timing of each message, from a worker taking it to its answer, to gefs
import sys,re
d=sys.argv[1]
p=d+'/dat.h'; s=open(p).read()
s=s.replace("	int	sz;	/* the size of the message buf */","	uvlong	t0;\n	int	sz;	/* the size of the message buf */",1); open(p,'w').write(s)
p=d+'/fs.c'; s=open(p).read()
s=s.replace("	m->conn = c;\n	m->sz = sz;","	m->conn = c;\n	m->t0 = 0;\n	m->sz = sz;",1)
s=s.replace("		m = chrecv(ch);\n","		m = chrecv(ch);\n		if(m != nil) m->t0 = cycles0();\n",1)
s=s.replace("		if((m = chrecv(fs->wrchan)) == nil)\n			break;\n","		if((m = chrecv(fs->wrchan)) == nil)\n			break;\n		m->t0 = cycles0();\n",1)
s=s.replace("	c = m->conn;\n	qlock(&c->wrlk);","	if(m->t0 != 0){ tn[m->type]++; tt[m->type] += cycles0() - m->t0; }\n	c = m->conn;\n	qlock(&c->wrlk);",1)
s=s.replace('			fprint(2, "gefs: ending\\n");','			for(i = 0; i < nelem(tn); i++) if(tn[i]) fprint(2, "T %d n %lld avg %.2f us\\n", i, tn[i], (double)tt[i]/tn[i]/(_tos->cyclefreq/1e6));\n			fprint(2, "gefs: ending\\n");',1)
s=s.replace('#include "fns.h"\n','#include "fns.h"\n#include <tos.h>\nstatic vlong tn[256], tt[256];\nstatic uvlong cycles0(void){ uvlong t; cycles(&t); return t; }\n',1)
open(p,'w').write(s)
