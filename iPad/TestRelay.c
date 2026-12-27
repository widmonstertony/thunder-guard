// Parser regression tests, isolated from Mac network extensions.
#include "GuardRelay.c"
#include <assert.h>
static int hits[4];
static void tally(enum PGHit k,bool sample,const char *host,uint16_t port,const char *why) {
    (void)host;(void)sample;(void)port;(void)why;hits[k]++;
}
static void trial(int step,bool inbound,bool req) {
    int f[2];
    assert(!socketpair(AF_UNIX,SOCK_STREAM,0,f));
    uint8_t message[97]="\023BitTorrent protocol";
    uint8_t tail[]={0,0,0,0,0,0,0,4,20,0,'d','e',0,0,0,13,7,0,0,0,0,0,0,0,0,'t','e','s','t'};
    if(req)tail[16]=6;
    memcpy(message+68,tail,sizeof tail);
    Session s={.id=atomic_load(&generation),.report=tally};
    Side d={0};
    bool ok=true;
    int slot=(inbound!=req)?PGDownHit:PGUpHit;
    int before=hits[slot];
    for(size_t i=0;i<sizeof message && ok;i+=step)
        ok=filter(&s,&d,f[0],inbound,message+i,sizeof message-i<(size_t)step?sizeof message-i:(size_t)step);
    assert(!ok && hits[slot]==before+1);
    close(f[0]);
    unsigned char received[100];
    assert(recv(f[1],received,sizeof received,MSG_WAITALL)==80);
    assert(!memcmp(received,message,80));
    close(f[1]);
}
int main(void){
    for(int k=1;k<=97;k++)for(int dir=0;dir<2;dir++)for(int req=0;req<2;req++)trial(k,dir,req);
    assert(hits[PGDownHit]==194 && hits[PGUpHit]==194);
    puts("388 segmented/coalesced cases: zero file frame bytes delivered");
    return 0;
}
