#import <NetworkExtension/NetworkExtension.h>
#import "FlowTable.h"
#import <netinet/in.h>
#import "Policy.h"
#import "../Direct/Route.h"

@interface GuardFilter : NEFilterDataProvider
@end
@implementation GuardFilter
{
    PGFlowTable *connections;
}
- (void)startFilterWithCompletionHandler:(void (^)(NSError *))completion {
    connections=[PGFlowTable new];
    if(!PGFile(@"Rules.plist")){
        completion([NSError errorWithDomain:@"GuardData" code:1 userInfo:@{NSLocalizedDescriptionKey:@"无法读取共享规则目录"}]);
        return;
    }
    completion(nil);
}
- (void)stopFilterWithReason:(NEProviderStopReason)reason completionHandler:(void (^)(void))completion {
    (void)reason;
    connections=nil;
    completion();
}
- (void)handleReport:(NEFilterReport *)report {
    if(report.event==NEFilterReportEventFlowClosed)[connections close:report.flow.identifier];
}
- (NEFilterNewFlowVerdict *)handleNewFlow:(NEFilterFlow *)flow {
    if(![flow isKindOfClass:NEFilterSocketFlow.class])return NEFilterNewFlowVerdict.allowVerdict;
    NEFilterSocketFlow *socket=(NEFilterSocketFlow *)flow;
    if(socket.socketFamily!=AF_INET && socket.socketFamily!=AF_INET6)return NEFilterNewFlowVerdict.allowVerdict;
    BOOL tcp=socket.socketProtocol==IPPROTO_TCP || (!socket.socketProtocol && socket.socketType==SOCK_STREAM);
    BOOL udp=socket.socketProtocol==IPPROTO_UDP || (!socket.socketProtocol && socket.socketType==SOCK_DGRAM);
    if(!tcp && !udp)return NEFilterNewFlowVerdict.allowVerdict;
    NEFilterNewFlowVerdict *v;
    NSDictionary *rules=PGRead(@"Rules.plist");
    PGRoute *route=udp?[[PGRoute alloc] initWithDatagramSource:flow.sourceAppIdentifier rules:rules]:
        [[PGRoute alloc] initWithSystemSource:flow.sourceAppIdentifier tcp:YES rules:rules];
    if(route.filtered){
        [connections attach:route to:flow.identifier];
        // uTP requires the datagram header AND payload, including the initial packet.
        NSUInteger peek=udp?PGDatagramPeek:1;
        v=[NEFilterNewFlowVerdict filterDataVerdictWithFilterInbound:YES peekInboundBytes:peek filterOutbound:YES peekOutboundBytes:peek];
    }else v=NEFilterNewFlowVerdict.allowVerdict;
    v.shouldReport=YES;
    return v;
}
- (NEFilterDataVerdict *)inspect:(NEFilterFlow *)flow offset:(NSUInteger)offset bytes:(NSData *)bytes incoming:(BOOL)incoming {
    PGRoute *pair=[connections routeFor:flow.identifier];
    if(!pair)return NEFilterDataVerdict.allowVerdict;
    PGRouteDecision result=[pair consume:bytes offset:offset incoming:incoming];
    if(result.action==PGPeek)
        return [NEFilterDataVerdict dataVerdictWithPassBytes:result.pass peekBytes:result.peek];
    [connections close:flow.identifier];
    if(result.action==PGPass)return NEFilterDataVerdict.allowVerdict;
    NEFilterDataVerdict *drop=NEFilterDataVerdict.dropVerdict;
    drop.shouldReport=YES;
    return drop;
}
- (NEFilterDataVerdict *)handleInboundDataFromFlow:(NEFilterFlow *)f readBytesStartOffset:(NSUInteger)o readBytes:(NSData *)b {
    return [self inspect:f offset:o bytes:b incoming:YES];
}
- (NEFilterDataVerdict *)handleOutboundDataFromFlow:(NEFilterFlow *)f readBytesStartOffset:(NSUInteger)o readBytes:(NSData *)b {
    return [self inspect:f offset:o bytes:b incoming:NO];
}
@end
