#import <NetworkExtension/NetworkExtension.h>
#import "Policy.h"
#import "Activity.h"
#import "Locations.h"
static NSString *PGDestination(NEFilterFlow *flow){
    if(![flow isKindOfClass:NEFilterSocketFlow.class])return @"unknown";
    NEFilterSocketFlow *socket=(NEFilterSocketFlow *)flow;
    static NSData *v4,*v6;
    static dispatch_once_t once;
    dispatch_once(&once,^{
        NSBundle *bundle=NSBundle.mainBundle;
        NSURL *a=[bundle URLForResource:@"ip4ranges" withExtension:@"bin"];
        NSURL *b=[bundle URLForResource:@"ip6ranges" withExtension:@"bin"];
        if(a)v4=[NSData dataWithContentsOfURL:a options:NSDataReadingMappedIfSafe error:nil];
        if(b)v6=[NSData dataWithContentsOfURL:b options:NSDataReadingMappedIfSafe error:nil];
    });
    NWEndpoint *endpoint=socket.remoteEndpoint;
    NSString *host=[endpoint isKindOfClass:NWHostEndpoint.class]?[(NWHostEndpoint *)endpoint hostname]:nil;
    return PGRegion(host,v4,v6);
}
@interface GuardReports : NEFilterControlProvider
@end
@implementation GuardReports {
    PGActivity *activity;
    BOOL scheduled,dirty;
}
- (void)startFilterWithCompletionHandler:(void (^)(NSError *))completion {
    dispatch_async(dispatch_get_main_queue(),^{
        self->activity=[[PGActivity alloc] initWithSnapshot:PGRead(@"Events.plist")];
        NSURL *url=PGFile(@"Events.plist");
        NSError *error=nil;
        if(!url || ![self->activity.apps writeToURL:url error:&error]){
            completion(error?:[NSError errorWithDomain:@"GuardReports" code:1 userInfo:nil]);
            return;
        }
        completion(nil);
    });
}
- (void)flush {
    if(!dirty)return;
    NSURL *url=PGFile(@"Events.plist");
    if(url && [activity.apps writeToURL:url error:nil])dirty=NO;
}
- (void)stopFilterWithReason:(NEProviderStopReason)reason completionHandler:(void (^)(void))completion {
    (void)reason;
    dispatch_async(dispatch_get_main_queue(),^{
        [self flush];
        self->activity=nil;
        completion();
    });
}
- (void)handleNewFlow:(NEFilterFlow *)flow completionHandler:(void (^)(NEFilterControlVerdict *))completion {
    (void)flow;completion([NEFilterControlVerdict allowVerdictWithUpdateRules:NO]);
}
- (void)handleReport:(NEFilterReport *)report {
    PGEvent event;
    if(report.event==NEFilterReportEventDataDecision && report.action==NEFilterActionDrop)
        event=PGRejected;
    else if(report.event==NEFilterReportEventNewFlow && report.action==NEFilterActionFilterData)
        event=PGInspected;
    else if(report.event==NEFilterReportEventNewFlow && report.action==NEFilterActionAllow)
        event=PGObserved;
    else return;
    NSString *source=report.flow.sourceAppIdentifier;
    NSUUID *identifier=report.flow.identifier;
    NSDate *time=NSDate.date;
    NSString *region=PGDestination(report.flow);
    dispatch_async(dispatch_get_main_queue(),^{
        if(![self->activity note:event source:source flow:identifier time:time])return;
        PGRegionEvent(self->activity.apps[source],region,event==PGRejected,time);
        NSString *build=[NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleVersion"];
        if(build)self->activity.apps[source][@"reportBuild"]=build;
        if(build && event==PGInspected)self->activity.apps[source][@"checkBuild"]=build;
        self->dirty=YES;
        if(event==PGRejected)[self flush];
        if(self->dirty && !self->scheduled){
            self->scheduled=YES;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW,NSEC_PER_SEC),dispatch_get_main_queue(),^{
                self->scheduled=NO;
                [self flush];
            });
        }
    });
}
@end
