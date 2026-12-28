#import "Route.h"
#include "../SystemFilter/UTP.h"
#import "../SystemFilter/Inspect.h"
#import "../SystemFilter/Policy.h"

@implementation PGRoute {
    Inspect *inspector;
    PGAction terminal;
    BOOL done,datagram;
    PGUTPDirection udp[2];
}
- (instancetype)initWithSystemSource:(NSString *)source tcp:(BOOL)tcp rules:(NSDictionary *)rules {
    if(!(self=[super init]))return nil;
    _source=[source copy];
    _filtered=tcp && PGSelected(rules,_source);
    if(_filtered)inspector=[Inspect new];
    return self;
}
- (instancetype)initWithDatagramSource:(NSString *)source rules:(NSDictionary *)rules {
    if(!(self=[super init]))return nil;
    _source=[source copy];
    _filtered=PGSelected(rules,_source);
    datagram=YES;
    return self;
}
+ (instancetype)forCurrentApplicationWithRules:(NSDictionary *)rules {
    return [[self alloc] initWithSystemSource:NSBundle.mainBundle.bundleIdentifier tcp:YES rules:rules];
}
- (PGRouteDecision)consume:(NSData *)data offset:(NSUInteger)offset incoming:(BOOL)incoming {
    @synchronized(self){
        if(!_filtered)return (PGRouteDecision){PGPass,data.length,0};
        if(done)return (PGRouteDecision){terminal,terminal==PGPass?data.length:0,0};
        if(datagram){
            PGAction action=pg_utp(&udp[incoming],incoming,data.bytes,data.length);
            if(action==PGPeek)return (PGRouteDecision){PGPeek,data.length,PGDatagramPeek};
            terminal=action;done=YES;
            return (PGRouteDecision){action,0,0};
        }
        Result r=[inspector feed:data at:offset incoming:incoming];
        if(r.action!=PGPeek) {
            terminal=r.action;
            done=YES;
            inspector=nil;
        }
        return (PGRouteDecision){r.action,r.action==PGPass?data.length:r.passed,r.peek};
    }
}
@end
