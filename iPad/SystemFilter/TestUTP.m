#import "../Direct/Route.h"
#include <assert.h>

static PGRouteDecision packetID(PGRoute *r,BOOL incoming,uint16_t cid,unsigned seq,const void *payload,size_t n) {
    uint8_t header[26]={1,1,cid>>8,cid&255};
    header[16]=seq>>8;header[17]=seq;header[21]=4;
    NSMutableData *bytes=[NSMutableData dataWithBytes:header length:sizeof header];
    [bytes appendBytes:payload length:n];
    return [r consume:bytes offset:0 incoming:incoming];
}
static PGRouteDecision packet(PGRoute *r,BOOL incoming,unsigned seq,const void *payload,size_t n) {
    return packetID(r,incoming,0xc05,seq,payload,n);
}
static PGRoute *make(NSString *app){
    return [[PGRoute alloc]initWithDatagramSource:app rules:@{@"A":@YES}];
}
int main(void) {
    @autoreleasepool {
        unsigned char data[97]="\023BitTorrent protocol";
        unsigned char tail[]={0,0,0,0,0,0,0,4,20,0,'d','e',0,0,0,13,7,0,0,0,0,0,0,0,0,0,0,0,4};
        unsigned total=0;
        for(int in=0;in<2;in++)for(int kind=6;kind<=7;kind++)for(int split=1;split<=96;split++){
            tail[16]=kind;
            memcpy(data+68,tail,sizeof tail);
            PGRoute *r=make(@"A"),*unselected=make(@"B");
            assert(packet(unselected,in,0,data,sizeof data).action==PGPass);
            PGRouteDecision first=packet(r,in,65535,data,split);
            PGAction expected=in==(kind==7)?PGBlockDownload:PGBlockUpload;
            if(split<85){
                assert(first.action==PGPeek && first.peek==PGDatagramPeek && first.pass==26u+split);
                assert(packet(r,in,65535,data,split).action==PGPeek);
                assert(packet(r,!in,10,data,80).action==PGPeek);
            }
            PGRouteDecision end=packet(r,in,0,data+split,sizeof(data)-split);
            assert(end.action==expected && end.pass==0);
            total++;
        }
        // A second µTP handshake on the same UDP flow must not replace the
        // first stream just before its request or piece arrives.
        for(int in=0;in<2;in++)for(int kind=6;kind<=7;kind++)for(int target=0;target<8;target++){
            PGRoute *multi=make(@"A");
            data[84]=kind;
            for(int i=0;i<8;i++){
                assert(packetID(multi,in,i,7,data,14).action==PGPeek);
            }
            for(int i=7;i>=0;i--){
                assert(packetID(multi,in,i,8,data+14,66).action==PGPeek);
            }
            assert(packetID(multi,in,91,7,"ordinary",8).action==PGPeek);
            assert(packetID(multi,in,92,7,data,1).action==PGPeek);
            PGRouteDecision d=packetID(multi,in,target,9,data+80,17);
            assert(d.action==(in==(kind==7)?PGBlockDownload:PGBlockUpload) && d.pass==0);
        }
        PGRoute *r=make(@"A");
        for(int i=0;i<32;i++){
            assert(packetID(r,NO,i,5,data,80).action==PGPeek);
            const uint8_t fin[20]={0x11,0,0,i,[17]=6};
            assert([r consume:[NSData dataWithBytes:fin length:sizeof fin] offset:0 incoming:NO].action==PGPeek);
        }
        assert(packetID(r,NO,32,5,data,80).action==PGPeek);
        const uint8_t oldFin[20]={0x11,0,0,32,[17]=4};
        assert([r consume:[NSData dataWithBytes:oldFin length:sizeof oldFin] offset:0 incoming:NO].action==PGPeek);
        assert(packetID(r,NO,32,6,data+80,17).action==PGBlockUpload);
        r=make(@"A");
        const uint8_t dns[36]={1,0,1,0,0,1,0,0,0,0,0,0,3,'w','w','w',7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1};
        const uint8_t quic[40]={0xc3,0,0,0,1};
        const uint8_t malformed[23]={1,1,[21]=80};
        for(NSData *sample in @[[NSData dataWithBytes:dns length:sizeof dns],[NSData dataWithBytes:quic length:sizeof quic],[NSData dataWithBytes:malformed length:sizeof malformed],[@"d1:ad2:id20:abcdefgh123456789012ee" dataUsingEncoding:NSUTF8StringEncoding]]){
            PGRouteDecision ret=[r consume:sample offset:0 incoming:NO];
            assert(ret.action==PGPeek && ret.peek==PGDatagramPeek && ret.pass==sample.length);
        }
        assert(packet(r,NO,100,data,80).action==PGPeek);
        assert(packet(r,NO,102,data+80,17).action==PGUnidentified);
        printf("PASS: %u uTP split cases, 32 multiplexed, retransmit, wrap, gap, metadata, DNS, DHT and QUIC samples\n",total);
    }
}
