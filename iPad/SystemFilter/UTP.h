#pragma once
#include "PeerClassifier.h"
#include <string.h>

// BEP 29. Keep only a partial handshake prefix or message header per direction.
// Never classify an IP, packet size, port or uTP alone as BitTorrent.
typedef struct {
    uint16_t connection, next;
    bool started, identified;
    uint8_t used, header[20];
    uint32_t skip;
} PGUTPStream;

// One socket may carry multiple peer streams. Keep bounded header state per
// direction. A stray packet must never evict an established BT handshake.
enum { PGUTPSlots = 8 };
typedef struct {
    PGUTPStream streams[PGUTPSlots];
    unsigned nextCandidate;
} PGUTPDirection;

static inline PGUTPStream *pg_utp_slot(PGUTPDirection *table, uint16_t id, uint8_t first) {
    PGUTPStream *unused=NULL;
    for(unsigned i=0;i<PGUTPSlots;i++){
        PGUTPStream *s=&table->streams[i];
        if(s->started && s->connection==id)return s;
        if(!s->started && !unused)unused=s;
    }
    if(first!=19)return NULL;
    if(unused)return unused;
    for(unsigned i=0;i<PGUTPSlots;i++){
        PGUTPStream *s=&table->streams[table->nextCandidate++ % PGUTPSlots];
        if(!s->identified){
            memset(s,0,sizeof(*s));
            return s;
        }
    }
    return NULL;
}

static inline PGAction pg_utp(PGUTPDirection *table, bool incoming, const uint8_t *p, size_t n) {
    if(n<20 || (p[0]!=1 && p[0]!=0x11))return PGPeek;
    bool fin=p[0]==0x11;
    uint16_t id=((uint16_t)p[2]<<8)|p[3], seq=((uint16_t)p[16]<<8)|p[17];
    unsigned ext=p[1];
    p+=20;n-=20;
    while(ext){
        if(n<2 || p[1]>n-2)return PGPeek;
        ext=p[0];
        size_t len=2u+p[1];
        p+=len;n-=len;
    }
    // Recycle only on an in-order FIN. A delayed FIN for an older stream
    // must not clear a fresh handshake on a reused connection ID.
    if(fin && !n){
        PGUTPStream *s=pg_utp_slot(table,id,0);
        if(s && s->next==seq)memset(s,0,sizeof(*s));
        return PGPeek;
    }
    if(!n)return PGPeek;
    PGUTPStream *s=pg_utp_slot(table,id,p[0]);
    if(!s)return PGPeek;
    if(s->started && s->next!=seq){
        if((uint16_t)(seq-s->next)>=32768)return PGPeek; // already inspected
        // Later packets may carry file bytes. Stop only a confirmed BT stream.
        if(s->identified)return PGUnidentified;
        memset(s,0,sizeof(*s));
    }
    s->started=true;s->connection=id;s->next=(uint16_t)(seq+1);
    while(n){
        if(s->skip){
            size_t k=n<s->skip?n:s->skip;
            s->skip-=k;p+=k;n-=k;
            continue;
        }
        if(!s->identified){
            static const uint8_t prefix[]="\023BitTorrent protocol";
            if(*p++!=prefix[s->used++]){
                memset(s,0,sizeof(*s));
                return PGPeek;
            }
            n--;
            if(s->used==sizeof(prefix)-1){
                s->identified=true;s->used=0;s->skip=48;
            }
            continue;
        }
        s->header[s->used++]=*p++;n--;
        if(s->used<4)continue;
        uint8_t *h=s->header;
        uint32_t len=((uint32_t)h[0]<<24)|((uint32_t)h[1]<<16)|((uint32_t)h[2]<<8)|h[3];
        if(!len){s->used=0;continue;}
        if(s->used<5)continue;
        if(h[4]==6 && len==13)return incoming?PGBlockUpload:PGBlockDownload;
        if(h[4]==7 && len>=10)return incoming?PGBlockDownload:PGBlockUpload;
        if(len>1024*1024)return PGUnidentified;
        s->used=0;s->skip=len-1;
    }
    if(fin)memset(s,0,sizeof(*s));
    return PGPeek;
}
