#include "GuardRelay.h"
#include "PeerClassifier.h"
#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>
#include <stdlib.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <unistd.h>
#include <time.h>
#include <fcntl.h>
#include <string.h>
#include <stdio.h>

#ifdef PG_APP_RULES
extern bool PGDecideForClient(int fd);
#endif
static atomic_uint generation, workers;
static atomic_bool running;
static _Atomic(time_t) qaUntil;
static int listener=-1;
static pthread_t server;
typedef struct {
    unsigned id;
    int client;
    bool strict, sample, filterBT;
    PGReport report;
    char addr[INET6_ADDRSTRLEN];
    uint16_t port;
} Session;
static time_t seconds(void){
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC,&t);
    return t.tv_sec;
}
static bool live(Session *s) {
    return atomic_load(&generation)==s->id && (!s->sample || seconds()<atomic_load(&qaUntil));
}
static void record(Session *s,enum PGHit type,const char *reason){
    if(live(s) && s->report)s->report(type,s->sample,s->addr,s->port,reason);
}
static void configure(int fd) {
    struct timeval t={6,0};
    int on=1;
    setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&on,sizeof on);
    setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof t);
    setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&t,sizeof t);
}
static bool ioAll(int fd,void *p,size_t n,bool writeData) {
    uint8_t *b=p;
    while(n) {
        ssize_t k=writeData?send(fd,b,n,0):recv(fd,b,n,0);
        if(k<0 && errno==EINTR)continue;
        if(k<=0)return false;
        b+=k;n-=k;
    }
    return true;
}
static bool publicIP(const struct sockaddr *sa) {
    if(sa->sa_family==AF_INET) {
        uint32_t x=ntohl(((const struct sockaddr_in *)sa)->sin_addr.s_addr);
        unsigned a=x>>24,b=(x>>16)&255;
        return a>0 && a<224 && a!=127 && a!=10 &&
            !(a==100 && b>=64 && b<=127) && !(a==169 && b==254) &&
            !(a==172 && b>=16 && b<=31) && !(a==192 && (b==168 || b==0)) &&
            !(a==198 && (b==18 || b==19 || b==51)) && (x>>8)!=0xcb0071;
    }
    if(sa->sa_family!=AF_INET6)return false;
    const uint8_t *p=((const struct sockaddr_in6 *)sa)->sin6_addr.s6_addr;
    return (p[0]&0xe0)==0x20 && !(p[0]==0x20 && p[1]==2) &&
        !(p[0]==0x20 && p[1]==1 && ((p[2]==0 && p[3]==0) || (p[2]==0xd && p[3]==0xb8)));
}
static int dial(Session *s,const char *host,int family) {
    char service[6];
    snprintf(service,sizeof service,"%u",s->port);
    struct addrinfo *list=NULL,hints={.ai_family=family,.ai_socktype=SOCK_STREAM,.ai_flags=AI_NUMERICSERV};
    if(getaddrinfo(host,service,&hints,&list))return -1;
    int peer=-1,tries=0;
    for(struct addrinfo *a=list;a && live(s) && tries<3;a=a->ai_next) {
        if(!publicIP(a->ai_addr) && !s->sample)continue;
        if(s->sample && (a->ai_family!=AF_INET ||
           ntohl(((struct sockaddr_in *)a->ai_addr)->sin_addr.s_addr)!=INADDR_LOOPBACK))continue;
        tries++;
        int fd=socket(a->ai_family,SOCK_STREAM,0);
        if(fd<0)continue;
        configure(fd);
        if(fcntl(fd,F_SETFL,O_NONBLOCK)<0){close(fd);continue;}
        int rc=connect(fd,a->ai_addr,a->ai_addrlen);
        if(rc<0 && errno==EINPROGRESS) {
            struct pollfd p={fd,POLLOUT,0};
            int error=0; socklen_t len=sizeof error;
            if(poll(&p,1,4500)>0 && !getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&len) && !error)rc=0;
        }
        if(rc==0 && live(s) && fcntl(fd,F_SETFL,0)==0) {
            getnameinfo(a->ai_addr,a->ai_addrlen,s->addr,sizeof s->addr,NULL,0,NI_NUMERICHOST);
            peer=fd;break;
        }
        close(fd);
    }
    freeaddrinfo(list);
    return peer;
}
// SOCKS5 CONNECT only. No BIND, UDP forwarding, LAN destinations or remote listener.
static int negotiate(Session *s) {
    uint8_t h[4],buf[256],answer[]={5,0},reply[10]={5,1,0,1};
    int c=s->client;
    if(!ioAll(c,h,2,false)||h[0]!=5||!h[1]||!ioAll(c,buf,h[1],false))return -1;
    if(!memchr(buf,0,h[1]))answer[1]=255;
    if(!ioAll(c,answer,2,true)||answer[1]||!ioAll(c,h,4,false)||h[0]!=5||h[2])return -1;
    int result=-1;
    if(h[1]!=1){reply[1]=7;goto finish;}
    char name[256];
    int family=AF_UNSPEC;
    if(h[3]==1 || h[3]==4){
        family=h[3]==1?AF_INET:AF_INET6;
        if(!ioAll(c,buf,h[3]==1?4:16,false)||!inet_ntop(family,buf,name,sizeof name))return -1;
    }else if(h[3]==3) {
        uint8_t n;
        if(!ioAll(c,&n,1,false)||!n||!ioAll(c,name,n,false))return -1;
        name[n]=0;
        if(strspn(name,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-")!=n)return -1;
    }else {reply[1]=8;goto finish;}
    if(!ioAll(c,buf,2,false))return -1;
    s->port=buf[0]*256u+buf[1];
    s->sample=(family==AF_INET && !strcmp(name,"127.0.0.1") && s->port==PG_QA_PORT);
    if(s->port && live(s))result=dial(s,name,family);
    reply[1]=result<0?2:0;
finish:
    if(!ioAll(c,reply,sizeof reply,true) && result>=0){close(result);return -1;}
    return result;
}

typedef struct { PGStream stream; uint8_t head[68]; size_t used,rest; bool plain; } Side;
// Hold a handshake or a frame header until classified. For allowed non-file
// frames stream the remaining bytes without buffering the entire message.
static bool filter(Session *s, Side *d, int sink, bool inbound, uint8_t *data,size_t n) {
    while(n && live(s)){
        if(d->plain)return ioAll(sink,data,n,true);
        if(d->rest){
            size_t k=n<d->rest?n:d->rest;
            if(!ioAll(sink,data,k,true))return false;
            d->rest-=k; data+=k;n-=k;continue;
        }
        size_t need=d->stream.identified?(d->used<4?4:5):68;
        size_t k=n<need-d->used?n:need-d->used;
        memcpy(d->head+d->used,data,k); d->used+=k; data+=k;n-=k;
        PGDecision v=pg_classify(&d->stream,inbound,d->stream.offset,d->head,d->used);
        if(v.action==PGBlockUpload || v.action==PGBlockDownload){
            record(s,v.action==PGBlockUpload?PGUpHit:PGDownHit,d->head[4]==6?"request":"piece");
            return false;
        }
        if(v.action==PGUnidentified){
            if(d->stream.identified || s->strict){
                record(s,PGOtherHit,d->stream.identified?"malformed":"unknown");return false;
            }
            d->plain=true;
        }else if(v.action==PGPeek) {
            if(!d->stream.identified || d->used<5)continue;
            if(v.count<=d->used || v.count>1048580)return false;
            d->rest=v.count-d->used;
            d->stream.offset+=v.count;
        }
        if(!ioAll(sink,d->head,d->used,true))return false;
        d->used=0;
    }
    return live(s);
}
static void relay(Session *s,int peer) {
    Side side[2]={0};
    side[0].plain=side[1].plain=!s->filterBT;
    struct pollfd sock[2]={{s->client,POLLIN,0},{peer,POLLIN,0}};
    time_t last=seconds();
    while(live(s) && seconds()-last<180 && (sock[0].fd>=0 || sock[1].fd>=0)){
        int n=poll(sock,2,400);
        if(n<0 && errno!=EINTR)return;
        if(n<=0)continue;
        for(int i=0;i<2;i++)if(sock[i].revents) {
            uint8_t bytes[16384];
            int out=i?s->client:peer;
            ssize_t k=recv(sock[i].fd,bytes,sizeof bytes,0);
            if(k<0 && errno==EINTR)continue;
            if(k<0)return;
            if(!k){shutdown(out,SHUT_WR);sock[i].fd=-1;continue;}
            last=seconds();
            if(!filter(s,&side[i],out,i,bytes,(size_t)k))return;
        }
    }
}
static void *worker(void *ctx) {
    Session *s=ctx;
    int peer=negotiate(s);
    if(peer>=0){
#ifdef PG_APP_RULES
        if(!s->sample && s->filterBT)s->filterBT=PGDecideForClient(s->client);
#endif
        record(s,PGAccepted,"connected");
        relay(s,peer);
        close(peer);
    }
    close(s->client);free(s);
    atomic_fetch_sub(&workers,1);
    return NULL;
}
static void *serve(void *ctx) {
    Session config=*(Session *)ctx;
    free(ctx);
    while(live(&config)) {
        struct pollfd p={listener,POLLIN,0};
        int rc=poll(&p,1,100);
        if(rc<0 && errno==EINTR)continue;
        if(rc<0 || (rc>0 && !(p.revents&POLLIN)))break;
        if(!rc)continue;
        int fd=accept(listener,NULL,NULL);
        if(fd<0)continue;
        if(atomic_load(&workers)>=32){close(fd);continue;}
        Session *s=malloc(sizeof(*s));
        if(!s){close(fd);continue;}
        *s=config;s->client=fd;fcntl(fd,F_SETFL,0);configure(fd);
        pthread_t t;
        atomic_fetch_add(&workers,1);
        if(!pthread_create(&t,NULL,worker,s))pthread_detach(t);
        else {atomic_fetch_sub(&workers,1);free(s);close(fd);}
    }
    atomic_store(&running,false);
    return NULL;
}
void PGStop(void) {
    if(listener<0)return;
    atomic_fetch_add(&generation,1);
    pthread_join(server,NULL);
    close(listener);listener=-1;
    atomic_store(&qaUntil,0);
}
int PGStart(bool strict,PGReport report) {
    return PGStartOn(PG_PORT,strict,true,report);
}
int PGStartOn(uint16_t port,bool strict,bool filterBT,PGReport report) {
    PGStop();
    struct sockaddr_in a={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK),.sin_port=htons(port)};
    int fd=socket(AF_INET,SOCK_STREAM,0);
    if(fd<0)return errno;
    int yes=1;
    setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&yes,sizeof yes);
    if(bind(fd,(struct sockaddr *)&a,sizeof a) || listen(fd,24) || fcntl(fd,F_SETFL,O_NONBLOCK)){
        int e=errno;close(fd);return e;
    }
    Session *s=calloc(1,sizeof(*s));
    if(!s){close(fd);return ENOMEM;}
    s->filterBT=filterBT;s->strict=strict;s->id=atomic_fetch_add(&generation,1)+1;s->report=report;
    listener=fd;
    atomic_store(&running,true);
    int e=pthread_create(&server,NULL,serve,s);
    if(e){atomic_store(&running,false);close(fd);listener=-1;free(s);}
    return e;
}
bool PGRunning(void){return atomic_load(&running);}
void PGTestWindow(unsigned n){atomic_store(&qaUntil,seconds()+(n>180?180:n));}
