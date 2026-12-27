#import "Inspect.h"
#import "Policy.h"
#include <assert.h>
static NSData *bytes(const void *p,size_t n){return [NSData dataWithBytes:p length:n];}
static PGAction inspect(NSString *source,NSDictionary *rules,int incoming,int kind,int split,BOOL repeated){
    if(!PGSelected(rules,source))return PGPass;
    Inspect *guard=[Inspect new];
    unsigned char data[93]="\023BitTorrent protocol";
    unsigned char tail[]={0,0,0,4,20,0,'d','e',0,0,0,13,7,0,0,0,0,0,0,0,0,0,0,0,4};
    tail[12]=kind;
    memcpy(data+68,tail,sizeof tail);
    Result first=[guard feed:bytes(data,split) at:0 incoming:incoming];
    if(first.action!=PGPeek)return first.action;
    int start=repeated?(int)first.passed:split;
    return [guard feed:bytes(data+start,sizeof data-start) at:start incoming:incoming].action;
}
int main(void) {
    @autoreleasepool {
        NSDictionary *rules=@{@"app.one":@YES,@"app.two":@NO};
        assert(!PGSelected(rules,nil));
        assert(!PGSelected(rules,@"app.one.helper"));
        int total=0;
        for(int in=0;in<2;in++)for(int kind=6;kind<=7;kind++)for(int n=1;n<93;n++)for(int r=0;r<2;r++){
            PGAction expected=(in==(kind==7))?PGBlockDownload:PGBlockUpload;
            assert(inspect(@"app.one",rules,in,kind,n,r)==expected);
            assert(inspect(@"app.two",rules,in,kind,n,r)==PGPass);
            assert(inspect(@"app.one",@{},in,kind,n,r)==PGPass);
            total++;
        }
        Inspect *web=[Inspect new];
        assert([web feed:bytes("GET / HTTP/1.1",14) at:0 incoming:NO].action==PGPass);
        unsigned char tls[]={22,3,1};
        assert([[Inspect new] feed:bytes(tls,3) at:0 incoming:YES].action==PGPass);
        unsigned char hs[68]="\023BitTorrent protocol";
        Inspect *combined=[Inspect new];
        for(int d=0;d<2;d++){
            assert([combined feed:bytes(hs,68) at:0 incoming:d].passed==68);
            unsigned char meta[]={0,0,0,4,20,0,'d','e'};
            assert([combined feed:bytes(meta,8) at:68 incoming:d].passed==8);
        }
        puts("PASS: exact app selection, unselected controls, HTTP/TLS prefixes, two-way metadata");
        printf("PASS: %d split and replayed variants for upload/download\n",total);
    }
}
