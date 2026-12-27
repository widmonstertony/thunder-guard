#import "StoreFeed.h"
#import "StoreFeedProtocol.h"
#import "StoreFeedSigning.h"
#import <os/log.h>

typedef NS_ENUM(NSUInteger, PGBlockKind) { PGBlockUpload, PGBlockDownload, PGBlockOther };
static const NSUInteger PGBlockHistoryLimit = 500;
static const NSUInteger PGBlockSnapshotLimit = 250;
static const NSTimeInterval PGBlockLifetime = 600;

static PGBlockKind blockKind(NSDictionary *event) {
    if ([event[@"reason"] isEqual:@"bt-file"]) {
        if ([event[@"direction"] isEqual:@"upload"]) return PGBlockUpload;
        if ([event[@"direction"] isEqual:@"download"]) return PGBlockDownload;
    }
    return PGBlockOther;
}

@interface PGStoreFeedServer () <NSXPCListenerDelegate>
@property NSXPCListener *listener;
@property NSMutableDictionary<NSString *, NSDictionary *> *flows;
@property NSArray<NSMutableArray<NSDictionary *> *> *blocksByKind;
- (NSData *)snapshotForUser:(uid_t)user;
@end

@interface PGStoreFeedReader : NSObject <PGStoreFeed>
@property uid_t user;
@property (weak) PGStoreFeedServer *source;
@end

@implementation PGStoreFeedReader
- (void)getSnapshotWithReply:(void (^)(NSData *))reply {
    reply([self.source snapshotForUser:self.user] ?: NSData.data);
}
@end

@implementation PGStoreFeedServer
+ (instancetype)shared {
    static PGStoreFeedServer *server;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ server = [PGStoreFeedServer new]; [server reset]; });
    return server;
}
- (void)start {
    NSDictionary *info = NSBundle.mainBundle.infoDictionary;
    NSString *name = info[@"NetworkExtension"][@"NEMachServiceName"];
    NSString *team = info[@"PGSigningTeam"];
    NSString *client = info[@"PGClientIdentifier"];
    NSString *requirement = PGStorePeerRequirement(PGStorePeerHost, team, client);
    if (![name isKindOfClass:NSString.class] || !name.length || !requirement) {
        os_log_error(OS_LOG_DEFAULT, "P2PGUARD_STORE_FEED invalid listener configuration");
        return;
    }
    self.listener = [[NSXPCListener alloc] initWithMachServiceName:name];
    [self.listener setConnectionCodeSigningRequirement:requirement];
    self.listener.delegate = self;
    [self.listener resume];
}
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)connection {
    if (listener != self.listener || connection.effectiveUserIdentifier < 501 ||
        connection.effectiveUserIdentifier == (uid_t)-1) return NO;
    PGStoreFeedReader *reader = [PGStoreFeedReader new];
    reader.user = connection.effectiveUserIdentifier;
    reader.source = self;
    connection.exportedObject = reader;
    connection.exportedInterface = [NSXPCInterface interfaceWithProtocol:@protocol(PGStoreFeed)];
    [connection resume];
    return YES;
}
- (void)reset {
    @synchronized (self) {
        self.flows = [NSMutableDictionary new];
        self.blocksByKind = @[[NSMutableArray new], [NSMutableArray new], [NSMutableArray new]];
    }
}
- (void)recordFlow:(NSUUID *)flow forUser:(uid_t)user fields:(NSDictionary *)fields {
    [self recordFlow:flow forUser:user fields:fields measured:nil provisional:NO];
}
- (void)recordFlow:(NSUUID *)flow forUser:(uid_t)user fields:(NSDictionary *)fields
          measured:(NSArray<NSNumber *> *)measured provisional:(BOOL)provisional {
    if (!flow || user < 501 || user == (uid_t)-1) return;
    @synchronized (self) {
        NSString *key = [NSString stringWithFormat:@"%u:%@", user, flow.UUIDString];
        NSDictionary *prior = self.flows[key][@"row"];
        // A queued callback can update a recent measurement but cannot
        // recreate a flow after reset, expiry or eviction.
        if (provisional && !fields[@"id"] &&
            (!prior || NSProcessInfo.processInfo.systemUptime - [self.flows[key][@"seen"] doubleValue] > 18)) return;
        if (self.flows.count >= 1024 && !prior) {
            NSString *oldest = nil;
            double oldestTime = INFINITY;
            for (NSString *candidate in self.flows) {
                double t = [self.flows[candidate][@"seen"] doubleValue];
                if (t < oldestTime) { oldestTime = t; oldest = candidate; }
            }
            if (oldest) [self.flows removeObjectForKey:oldest];
        }
        // Counters are cumulative, independently per direction. A late report
        // after close can also lack the owner token of an exited process.
        NSMutableDictionary *row = [(prior ?: fields) mutableCopy];
        // Never include local socket tuples in the app-facing row.
        [row removeObjectForKey:@"_tuple"];
        [row removeObjectForKey:@"_meter"];
        if (fields[@"callbackTrace"]) row[@"callbackTrace"] = fields[@"callbackTrace"];
        // Compare independent cumulative sources, never add them. A provisional
        // callback has no system reading and must not simulate a zero report.
        NSArray *previous = self.flows[key][@"system"] ?: @[@0, @0];
        NSMutableArray *system = [previous mutableCopy];
        NSArray *directions = @[@"received", @"sent"];
        BOOL supplemented = NO;
        for (NSUInteger i = 0; i < directions.count; ++i) {
            NSString *direction = directions[i];
            long long before = [prior[direction] longLongValue];
            long long raw = [fields[direction] longLongValue];
            if (!provisional) {
                long long old = [previous[i] longLongValue];
                if (raw < old) row[@"counterRegressed"] = @YES;
                system[i] = @(MAX(old, raw));
            }
            long long count = MAX(before, [system[i] longLongValue]);
            count = MAX(count, [measured[i] longLongValue]);
            row[direction] = @(count);
            if (count > [system[i] longLongValue]) supplemented = YES;
        }
        if (supplemented) row[@"supplemented"] = @YES;
        else [row removeObjectForKey:@"supplemented"];

        // The diagnostic is numbers only. A random local tag links successive
        // snapshots without exposing a flow UUID, app, endpoint, UID or time.
        NSArray *last = [prior[@"trace"] lastObject];
        NSNumber *tag = last ? last[0] : @(arc4random());
        NSUInteger kind = provisional ? 2 : ([fields[@"closed"] boolValue] ? 1 : 0);
        NSArray *event = @[tag, @([last[1] unsignedLongLongValue] + 1), @(kind),
            provisional ? @(-1) : fields[@"received"], provisional ? @(-1) : fields[@"sent"],
            measured[0] ?: @(-1), measured[1] ?: @(-1),
            prior[@"received"] ?: @0, prior[@"sent"] ?: @0, row[@"received"], row[@"sent"]];
        NSMutableArray *trace = [prior[@"trace"] mutableCopy] ?: [NSMutableArray new];
        if (trace.count == 3) [trace removeObjectAtIndex:0];
        [trace addObject:event];
        row[@"trace"] = trace;
        // Always serialize a JSON Boolean. A late statistics report cannot reopen a flow.
        row[@"closed"] = ([prior[@"closed"] boolValue] || [fields[@"closed"] boolValue]) ? @YES : @NO;
        NSDictionary *old = self.flows[key];
        NSMutableDictionary *entry = [@{@"uid": @(user), @"system": system,
            @"seen": @(NSProcessInfo.processInfo.systemUptime), @"row": [row copy]} mutableCopy];
        NSArray *tuple = old[@"tuple"] ?: fields[@"_tuple"];
        if (tuple) entry[@"tuple"] = tuple;
        if (old[@"meter"] || fields[@"_meter"]) entry[@"meter"] = @YES;
        self.flows[key] = entry;
    }
}
- (void)recordBlock:(NSDictionary *)event forUser:(uid_t)user {
    if (user < 501 || user == (uid_t)-1) return;
    @synchronized (self) {
        NSMutableArray *history = self.blocksByKind[blockKind(event)];
        [history addObject:@{@"uid": @(user), @"row": event}];
        if (history.count > PGBlockHistoryLimit) [history removeObjectAtIndex:0];
    }
}
// Called under the snapshot lock after expiration and UID filtering.
// Only closed socket reports qualify. Use the peer's raw OS counters,
// never a synthesized value or a count copied from another paired row.
- (void)reconcileLoopback:(NSArray<NSString *> *)keys {
    NSMutableDictionary<NSArray *, NSString *> *unique = [NSMutableDictionary new];
    for (NSString *key in keys) {
        NSArray *tuple = self.flows[key][@"tuple"];
        if (tuple) unique[tuple] = unique[tuple] ? @"" : key;
    }
    for (NSString *key in keys) {
        NSDictionary *entry = self.flows[key], *row = entry[@"row"];
        NSArray *tuple = entry[@"tuple"];
        if (!entry[@"meter"] || !tuple || ![unique[tuple] isEqual:key] ||
            ![row[@"closed"] boolValue] || !row[@"startedAt"] || row[@"peerCounts"]) continue;
        NSString *other = unique[@[tuple[0], tuple[2], tuple[1]]];
        if (!other.length) continue;
        NSDictionary *peer = self.flows[other], *opposite = peer[@"row"];
        if (![opposite[@"closed"] boolValue] || !opposite[@"startedAt"] ||
            fabs([row[@"startedAt"] doubleValue] - [opposite[@"startedAt"] doubleValue]) > 1.0 ||
            fabs([entry[@"seen"] doubleValue] - [peer[@"seen"] doubleValue]) > 1.0) continue;
        NSArray *raw = peer[@"system"];
        long long down = [raw[1] longLongValue], up = [raw[0] longLongValue];
        // A matching reverse byte count corroborates the transfer. Never
        // estimate a tail from the window size or add two cumulative totals.
        if (up <= 0 || up != [row[@"sent"] longLongValue] || down > 256 * 1024 ||
            [row[@"received"] longLongValue] <= 0 || down <= [row[@"received"] longLongValue]) continue;
        NSMutableDictionary *merged = [row mutableCopy];
        merged[@"received"] = @(down);
        merged[@"peerCounts"] = @[raw[1], raw[0]];
        merged[@"supplemented"] = @YES;
        NSMutableDictionary *updated = [entry mutableCopy];
        updated[@"row"] = [merged copy];
        self.flows[key] = updated;
    }
}
- (NSData *)snapshotForUser:(uid_t)user {
    double sampledAt;
    double evidence = NSDate.date.timeIntervalSince1970 - PGBlockLifetime;
    NSMutableArray *flows = [NSMutableArray new];
    NSMutableArray *blocks = [NSMutableArray new];
    @synchronized (self) {
        sampledAt = NSProcessInfo.processInfo.systemUptime;
        double recent = sampledAt - 18.0;
        NSMutableArray *keys = [NSMutableArray new];
        for (NSString *key in self.flows.allKeys) {
            NSDictionary *entry = self.flows[key];
            if ([entry[@"seen"] doubleValue] < recent) [self.flows removeObjectForKey:key];
            else if ([entry[@"uid"] unsignedIntValue] == user) [keys addObject:key];
        }
        [self reconcileLoopback:keys];
        for (NSString *key in keys) [flows addObject:self.flows[key][@"row"]];
        // Keep the per-category limit on the feed too; a single limit here would
        // hide BT verdicts even though they are still in the provider's history.
        for (NSMutableArray *history in self.blocksByKind) {
            NSUInteger count = 0;
            for (NSDictionary *entry in history.reverseObjectEnumerator) {
                NSDictionary *event = entry[@"row"];
                if ([event[@"timestamp"] doubleValue] < evidence || [entry[@"uid"] unsignedIntValue] != user) continue;
                [blocks addObject:event];
                if (++count >= PGBlockSnapshotLimit) break;
            }
        }
    }
    [blocks sortUsingDescriptors:@[[NSSortDescriptor sortDescriptorWithKey:@"timestamp" ascending:NO]]];
    NSDictionary *snapshot = @{@"flows": flows, @"blocks": blocks, @"sampledAt": @(sampledAt)};
    NSData *data = [NSJSONSerialization dataWithJSONObject:snapshot options:0 error:NULL];
    if (data.length > 800000) {
        // Diagnostics must never push a valid traffic/block snapshot over the client limit.
        for (NSUInteger i = 0; i < flows.count; ++i) {
            NSMutableDictionary *row = [flows[i] mutableCopy];
            [row removeObjectForKey:@"trace"];
            [row removeObjectForKey:@"callbackTrace"];
            [row removeObjectForKey:@"supplemented"];
            flows[i] = row;
        }
        data = [NSJSONSerialization dataWithJSONObject:snapshot options:0 error:NULL];
    }
    return data ?: NSData.data;
}
@end
