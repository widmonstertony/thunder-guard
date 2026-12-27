#include "Loopback.h"
#include "PeerClassifier.h"
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <string.h>

// Two local endpoints. The filter gates delivery before writing to the sink.
// No third-party flows are observed, no peer addresses are used.
static bool pair(int fd[2]) {
    struct sockaddr_in addr = {.sin_family=AF_INET, .sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    socklen_t n = sizeof(addr);
    int l = socket(AF_INET, SOCK_STREAM, 0);
    fd[0] = fd[1] = -1;
    if (l < 0) return false;
    bool ok = !bind(l,(struct sockaddr*)&addr,n) && !getsockname(l,(struct sockaddr*)&addr,&n)
        && !listen(l,1) && (fd[0]=socket(AF_INET,SOCK_STREAM,0))>=0
        && !connect(fd[0],(struct sockaddr*)&addr,n) && (fd[1]=accept(l,NULL,NULL))>=0;
    close(l);
    struct timeval timeout = {1,0};
    for(int i=0;ok && i<2;i++) {
        ok = !setsockopt(fd[i],SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof timeout);
#ifdef SO_NOSIGPIPE
        int yes = 1;
        ok = ok && !setsockopt(fd[i],SOL_SOCKET,SO_NOSIGPIPE,&yes,sizeof yes);
#endif
    }
    if (!ok) for(int i=0;i<2;i++) if(fd[i]>=0) close(fd[i]);
    return ok;
}
static bool deliver(int out,int in,const uint8_t *data,size_t n) {
    uint8_t buf[80];
    return n<=sizeof buf && send(out,data,n,0)==(ssize_t)n
        && recv(in,buf,n,MSG_WAITALL)==(ssize_t)n && !memcmp(buf,data,n);
}
static bool check(bool inbound,bool block,bool request,bool *meta) {
    int fd[2];
    *meta=false;
    if(!pair(fd)) return false;
    int out=fd[inbound],in=fd[!inbound];
    PGStream stream={0};
    const uint8_t hs[68]="\023BitTorrent protocol";
    const uint8_t md[]={0,0,0,4,20,9,'d','e'};
    const uint8_t piece[]={0,0,0,13,7,0,0,0,0,0,0,0,0,'t','e','s','t'};
    const uint8_t req[]={0,0,0,13,6,0,0,0,0,0,0,0,0,0,0,0,4};
    const uint8_t *data=request?req:piece;
    *meta=pg_classify(&stream,inbound,0,hs,sizeof hs).action==PGPass
        && deliver(out,in,hs,sizeof hs)
        && pg_classify(&stream,inbound,sizeof hs,md,sizeof md).action==PGPass
        && deliver(out,in,md,sizeof md);
    PGAction a=block?pg_classify(&stream,inbound,stream.offset,data,sizeof piece).action:PGPass;
    bool delivered=a==PGPass && deliver(out,in,data,sizeof piece);
    uint8_t extra;
    bool eof=!shutdown(out,SHUT_WR) && recv(in,&extra,1,0)==0;
    close(fd[0]); close(fd[1]);
    return *meta && eof && (block ? (!delivered && a==((inbound!=request)?PGBlockDownload:PGBlockUpload)) : delivered);
}
PGChecks PGRunChecks(void) {
    PGChecks v={true,true,true,true};
    for (int dir=0;dir<2;dir++) for(int req=0;req<2;req++) {
        bool meta;
        v.control &= check(dir,false,req,&meta);
        v.metadata &= meta;
        bool hit=check(dir,true,req,&meta);
        v.metadata &= meta;
        if(dir!=req) v.download &= hit; else v.upload &= hit;
    }
    v.upload &= v.control && v.metadata;
    v.download &= v.control && v.metadata;
    return v;
}
