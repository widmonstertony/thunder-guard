#import "Route.h"
#include <assert.h>
static PGRoute *make(NSString *source,NSDictionary *rules,BOOL tcp) {
    return [[PGRoute alloc]initWithSystemSource:source tcp:tcp rules:rules];
}
int main(void) {
    @autoreleasepool {
        NSString *first=@"qa.guard.one",*second=@"qa.guard.two";
        NSMutableDictionary *selected=[@{first:@YES,second:@NO} mutableCopy];
        assert(!make(nil,selected,YES).filtered);
        assert(!make(first,selected,NO).filtered);
        assert(!make([first stringByAppendingString:@".helper"],selected,YES).filtered);
        assert(!make(second,selected,YES).filtered);
        PGRoute *snapshot=make(first,selected,YES);
        selected[first]=@NO;
        assert(snapshot.filtered && !make(first,selected,YES).filtered);
        selected[first]=@YES;
        unsigned char bytes[93]="\023BitTorrent protocol";
        const unsigned char md[]={0,0,0,4,20,0,'d','e',0,0,0,13,7,0,0,0,0,0,0,0,0,0,0,0,4};
        memcpy(bytes+68,md,sizeof md);
        unsigned tests=0;
        for(int direction=0;direction<2;direction++)for(int type=6;type<=7;type++){
            bytes[80]=type;
            for(int split=1;split<=92;split++){
                NSData *prefix=[NSData dataWithBytes:bytes length:split];
                NSData *suffix=[NSData dataWithBytes:bytes+split length:sizeof(bytes)-split];
                PGRoute *one=make(first,selected,YES);
                PGRoute *two=make(second,selected,YES);
                PGRouteDecision left=[one consume:prefix offset:0 incoming:direction];
                assert(left.pass<=76);
                assert([two consume:prefix offset:0 incoming:direction].pass==prefix.length);
                assert([two consume:suffix offset:split incoming:direction].pass==suffix.length);
                PGRouteDecision decision=[one consume:suffix offset:split incoming:direction];
                assert(decision.pass==0);
                assert(decision.action==((direction==(type==7))?PGBlockDownload:PGBlockUpload));
                tests++;
            }
        }
        printf("PASS: %u interleaved routing cases, identity, transport and rule changes\n",tests);
    }
}
