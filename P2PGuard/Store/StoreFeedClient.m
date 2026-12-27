#import "StoreFeedClient.h"
#import "StoreFeedProtocol.h"

@interface PGStoreFeedRequest : NSObject
@property NSXPCConnection *connection;
@property (copy) void (^completion)(NSData *, NSError *);
- (void)finish:(NSData *)data error:(NSError *)error;
@end

@implementation PGStoreFeedRequest
- (void)finish:(NSData *)data error:(NSError *)error {
    NSXPCConnection *connection;
    void (^completion)(NSData *, NSError *);
    @synchronized (self) {
        completion = _completion;
        if (!completion) return;
        _completion = nil;
        connection = _connection;
        _connection = nil;
    }
    [connection invalidate];
    completion(data, error);
}
@end

void PGReadStoreFeed(NSString *service, NSString *requirement, void (^completion)(NSData *, NSError *)) {
    PGStoreFeedRequest *request = [PGStoreFeedRequest new];
    request.completion = completion;
    NSXPCConnection *connection = [[NSXPCConnection alloc] initWithMachServiceName:service options:NSXPCConnectionPrivileged];
    request.connection = connection;
    [connection setCodeSigningRequirement:requirement];
    connection.remoteObjectInterface = [NSXPCInterface interfaceWithProtocol:@protocol(PGStoreFeed)];
    // Let the outstanding proxy report the specific XPC error, including
    // signature rejection. An invalidation callback can race that reply.
    [connection resume];
    // Use the Objective-C protocol directly. A Swift existential cast on the
    // NSXPC forwarding object can trap on macOS before the service is present.
    id<PGStoreFeed> proxy = [connection remoteObjectProxyWithErrorHandler:^(NSError *error) {
        [request finish:nil error:error];
    }];
    if (!proxy) {
        [request finish:nil error:[NSError errorWithDomain:NSCocoaErrorDomain code:NSXPCConnectionInvalid userInfo:nil]];
        return;
    }
    [proxy getSnapshotWithReply:^(NSData *data) { [request finish:data error:nil]; }];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC), dispatch_get_global_queue(QOS_CLASS_UTILITY, 0),
                   ^{
        [request finish:nil error:[NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorTimedOut userInfo:nil]];
    });
}
