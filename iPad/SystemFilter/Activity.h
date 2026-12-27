#import <Foundation/Foundation.h>

// Aggregate only system reports. Never persist hosts, URLs or packet contents.
typedef NS_ENUM(NSUInteger,PGEvent) { PGObserved, PGInspected, PGRejected };
@interface PGActivity : NSObject
@property(nonatomic,readonly) NSMutableDictionary *apps;
- (instancetype)initWithSnapshot:(NSDictionary *)snapshot;
- (BOOL)note:(PGEvent)event source:(NSString *)source flow:(NSUUID *)identifier time:(NSDate *)time;
@end
@implementation PGActivity {
    NSMutableOrderedSet *recent;
}
- (instancetype)initWithSnapshot:(NSDictionary *)snapshot {
    if((self=[super init])){
        _apps=[snapshot mutableCopy];
        recent=[NSMutableOrderedSet orderedSet];
    }
    return self;
}
- (BOOL)note:(PGEvent)event source:(NSString *)source flow:(NSUUID *)identifier time:(NSDate *)time {
    if(!source.length || !identifier || !time)return NO;
    NSArray *key=@[identifier,@(event)];
    if([recent containsObject:key])return NO;
    [recent addObject:key];
    if(recent.count>1024)[recent removeObjectAtIndex:0];
    NSMutableDictionary *info=[_apps[source] mutableCopy]?:[NSMutableDictionary dictionary];
    info[@"seen"]=time;
    if(event==PGRejected){
        info[@"drops"]=@([info[@"drops"] unsignedIntegerValue]+1);
        info[@"lastDrop"]=time;
    }else{
        info[@"connections"]=@([info[@"connections"] unsignedIntegerValue]+1);
        if(event==PGInspected){
            info[@"checked"]=@([info[@"checked"] unsignedIntegerValue]+1);
            info[@"lastCheck"]=time;
        }
    }
    _apps[source]=info;
    return YES;
}
@end
