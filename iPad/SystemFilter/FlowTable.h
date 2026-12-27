#import "../Direct/Route.h"

// The framework can present different ObjC objects for the same socket.
// The identifier is stable until the flow-closed report, including half-close.
@interface PGFlowTable : NSObject
- (void)attach:(PGRoute *)route to:(NSUUID *)identifier;
- (PGRoute *)routeFor:(NSUUID *)identifier;
- (void)close:(NSUUID *)identifier;
@end
@implementation PGFlowTable {
    NSMutableDictionary<NSUUID *,PGRoute *> *active;
}
- (instancetype)init {
    if ((self=[super init])) active=[NSMutableDictionary dictionary];
    return self;
}
- (void)attach:(PGRoute *)route to:(NSUUID *)identifier {
    if(identifier && route.filtered) @synchronized(self){active[identifier]=route;}
}
- (PGRoute *)routeFor:(NSUUID *)identifier {
    if(!identifier)return nil;
    @synchronized(self){return active[identifier];}
}
- (void)close:(NSUUID *)identifier {
    if(identifier) @synchronized(self){[active removeObjectForKey:identifier];}
}
@end
