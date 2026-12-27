#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>
#import <Network/Network.h>
#import <Security/Security.h>
#import <os/log.h>
#import <bsm/libbsm.h>
#import <libproc.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <netdb.h>
#import "EndpointPolicy.h"
#import "PeerClassifier.h"
#import "PeekWindow.h"
#import "../../Integration/ThunderPeerWire.h"
#if PG_STORE
#import "../Store/StoreFeed.h"

// Only for explicitly allowed, non-delegated TCP on the local machine.
// Keep every pass + peek inside a small absolute range per direction.
// A short write can close before the next peek takes effect. Request the
// bounded prefix up front, then subtract every pass from the same budget.
static const NSUInteger meterLimit = 256 * 1024;
static const NSUInteger meterCallbackLimit = 128;
@interface PGStoreMeter : NSObject
@property uid_t user;
@property NSDictionary *owner;
@property NSUInteger received, sent, callbacks, ended;
@property NSUInteger passedIn, passedOut;
@property NSMutableArray<NSArray<NSNumber *> *> *callbackTrace;
@property BOOL finished;
@end
@implementation PGStoreMeter
@end

typedef NS_ENUM(NSUInteger, PGCountEvent) {
    PGCountStart, PGCountPass, PGCountEOF, PGCountInvalid, PGCountLimit,
    PGCountStats, PGCountClose, PGCountTail
};

// QA loopback only. Keep a bounded numeric history in the owner-scoped
// snapshot. No identifiers, timestamps, endpoints, or application bytes.
static void traceMeter(PGStoreMeter *m, NSUInteger direction, NSUInteger offset, NSUInteger length,
                       NSUInteger pass, NSUInteger peek, PGCountEvent reason) {
    NSMutableArray *events = m.callbackTrace;
    if (!events) return;
    NSUInteger seq = [events.lastObject[0] unsignedIntegerValue] + 1;
    if (events.count >= 32) [events removeObjectAtIndex:0];
    [events addObject:@[@(seq), @(direction), offset <= meterLimit ? @(offset) : @(-1),
                        length <= meterLimit ? @(length) : @(-1), @(pass), @(peek),
                        @(reason), @(m.received), @(m.sent)]];
}

static NSData *userToken(NEFilterFlow *flow) {
    return flow.sourceProcessAuditToken.length == sizeof(audit_token_t) ? flow.sourceProcessAuditToken : flow.sourceAppAuditToken;
}

static uid_t flowUser(NEFilterFlow *flow) {
    for (NSData *data in @[flow.sourceProcessAuditToken ?: NSData.data, flow.sourceAppAuditToken ?: NSData.data]) {
        audit_token_t token;
        if (data.length != sizeof token) continue;
        [data getBytes:&token length:sizeof token];
        uid_t uid = audit_token_to_euid(token);
        if (uid >= 501 && uid != (uid_t)-1) return uid;
    }
    return (uid_t)-1;
}

static int processID(NEFilterFlow *flow) {
    NSData *data = userToken(flow);
    audit_token_t token;
    if (data.length != sizeof token) return 0;
    [data getBytes:&token length:sizeof token];
    return audit_token_to_pid(token);
}
#endif

static os_log_t auditLog;
static NSString *const appPrefix = @"/Thunder.app/Contents/";
static NSString *const thunderID = @"com.xunlei.Thunder";
static NSString *const guardPrefix = @"org.thunderguard.firewall.";
static const NSUInteger sessionLimit = 8192;
typedef NS_ENUM(NSUInteger, PGMode) { PGModeEndpoint, PGModeWeb, PGModePeer, PGModeDHT, PGModeBT, PGModeDone };

@interface PGSession : NSObject {
@public PGStream streams[2];
@public TGPeerSession metadata;
@public TGDHTRequest dht[8];
@public NSUInteger datagramOffsets[2];
@public NSUInteger nextDHT;
@public PGPeekWindow *windows[2];
}
@property (copy) NSString *path;
@property (copy) NSString *appID;
@property NSTimeInterval touched;
@property PGMode mode;
@property BOOL broadBT;
@property BOOL preserveByAddress;
@property BOOL rejected;
@property unsigned int endedDirections;
#if PG_STORE
@property uid_t reportingUser;
#endif
@end
@implementation PGSession
- (instancetype)init {
    if ((self = [super init])) {
        windows[0] = [PGPeekWindow new];
        windows[1] = [PGPeekWindow new];
    }
    return self;
}
@end

@interface PGFilterProvider : NEFilterDataProvider
@property NSMutableDictionary<NSUUID *, PGSession *> *sessions;
// Active inspection, sockets that have not delivered any bytes and already
// decided flows have different lifetimes. A late callback may only use a
// positive verdict for its own flow UUID, never a process-wide exception.
@property NSCache<NSUUID *, PGSession *> *awaitingData;
@property NSCache<NSUUID *, NSNumber *> *allowedFlows;
#if PG_STORE
@property NSCache<NSUUID *, NSDictionary *> *observedOwners;
// Do not evict a live pass decision. At capacity new flows use system reports alone.
@property NSMutableDictionary<NSUUID *, PGStoreMeter *> *meters;
// A terminal allow may never be followed by a close report. Only these
// finished counters may be evicted under memory pressure.
@property NSCache<NSUUID *, PGStoreMeter *> *finishedMeters;
// A close can race queued callbacks. Retain only a bounded numeric
// decision and counters, without endpoints or application identity.
@property NSCache<NSUUID *, PGStoreMeter *> *closedMeters;
#endif
@property NSCache<NSData *, NSString *> *paths;
@property NSCache<NSData *, NSString *> *identities;
@property NSCache<NSString *, NSDictionary *> *dns;
@property dispatch_semaphore_t dnsSlots;
@property NSTimeInterval nextReap;
@property NSTimeInterval evidenceWindow;
@property NSUInteger evidenceCount;
@end

static NSArray<NSString *> *knownCDNs(void) {
    return @[@"vod3429-aliyun04-vip-lixian.xunlei.com", @"vod3459-aliyun04-vip-lixian.xunlei.com",
             @"xfile2.a.88cdn.com"];
}

static NSString *normalizedAddress(NSString *raw) {
    NSString *host = [[raw componentsSeparatedByString:@"%"] firstObject];
    if (!host.length) return nil;
    struct in_addr v4;
    struct in6_addr v6;
    char buf[INET6_ADDRSTRLEN];
    if (inet_pton(AF_INET, host.UTF8String, &v4) == 1) return inet_ntop(AF_INET, &v4, buf, sizeof buf) ? @(buf) : nil;
    if (inet_pton(AF_INET6, host.UTF8String, &v6) != 1) return nil;
    if (IN6_IS_ADDR_V4MAPPED(&v6)) return inet_ntop(AF_INET, &v6.s6_addr[12], buf, sizeof buf) ? @(buf) : nil;
    return inet_ntop(AF_INET6, &v6, buf, sizeof buf) ? @(buf) : nil;
}

static void endpointFor(NEFilterSocketFlow *flow, NSString **host, NSString **port) {
    *host = nil;
    *port = nil;
    if (@available(macOS 15.0, *)) {
        nw_endpoint_t modern = flow.remoteFlowEndpoint;
        if (modern) {
            nw_endpoint_type_t type = nw_endpoint_get_type(modern);
            if (type == nw_endpoint_type_address) {
                const struct sockaddr *address = nw_endpoint_get_address(modern);
                char numeric[NI_MAXHOST];
                if (address && !getnameinfo(address, address->sa_len, numeric, sizeof numeric, NULL, 0, NI_NUMERICHOST))
                    *host = @(numeric);
            } else if (type == nw_endpoint_type_host) {
                const char *name = nw_endpoint_get_hostname(modern);
                if (name) *host = @(name);
            }
            if (*host) {
                uint16_t number = nw_endpoint_get_port(modern);
                if (number) *port = [@(number) stringValue];
                return;
            }
        }
    }
    NWEndpoint *endpoint = flow.remoteEndpoint;
    if ([endpoint isKindOfClass:NWHostEndpoint.class]) {
        *host = [(NWHostEndpoint *)endpoint hostname];
        *port = [(NWHostEndpoint *)endpoint port];
    }
}

static NEFilterSettings *settingsForSockets(void) {
    NSMutableArray<NEFilterRule *> *rules = [NSMutableArray new];
    // A wildcard rule explicitly excludes loopback. Ask for it separately, for
    // both directions, and still let the provider decide what to do.
    for (NSString *address in @[@"127.0.0.1", @"::1"]) {
        NWHostEndpoint *loopback = [NWHostEndpoint endpointWithHostname:address port:@"0"];
        NENetworkRule *rule = [[NENetworkRule alloc] initWithRemoteNetwork:loopback
            remotePrefix:[address isEqualToString:@"::1"] ? 128 : 8 localNetwork:nil localPrefix:0
            protocol:NENetworkRuleProtocolAny direction:NETrafficDirectionAny];
        [rules addObject:[[NEFilterRule alloc] initWithNetworkRule:rule action:NEFilterActionFilterData]];
    }
    return [[NEFilterSettings alloc] initWithRules:rules defaultAction:NEFilterActionFilterData];
}

@implementation PGFilterProvider
- (void)startFilterWithCompletionHandler:(void (^)(NSError *))done {
    self.sessions = [NSMutableDictionary new];
#if PG_STORE
    self.meters = [NSMutableDictionary new];
    self.finishedMeters = [NSCache new];
    self.finishedMeters.countLimit = 2048;
    self.closedMeters = [NSCache new];
    self.closedMeters.countLimit = 2048;
    self.observedOwners = [NSCache new];
    self.observedOwners.countLimit = 4096;
#endif
    self.paths = [NSCache new];
    self.paths.countLimit = 2048;
    self.identities = [NSCache new];
    self.identities.countLimit = 4096;
    self.dns = [NSCache new];
    self.dns.countLimit = 128;
    self.dnsSlots = dispatch_semaphore_create(3);
    [self applySettings:settingsForSockets()
       completionHandler:^(NSError *error) {
        if (error) os_log_error(auditLog, "P2PGUARD_START_ERROR %{public}@", error.localizedDescription);
        else {
            NSDictionary *policy = self.filterConfiguration.vendorConfiguration;
            os_log(auditLog, "P2PGUARD_READY ip=%d bt=%d global=%d",
                   [policy[@"blockThunderIP"] isEqual:@YES], [policy[@"blockThunderBT"] isEqual:@YES],
                   [policy[@"blockAllBT"] isEqual:@YES]);
        }
        done(error);
        if (!error) dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            for (NSString *name in knownCDNs()) [self addressesForName:name];
        });
    }];
}

- (void)stopFilterWithReason:(NEProviderStopReason)reason completionHandler:(void (^)(void))done {
#if PG_STORE
    @synchronized (self.meters) {
        [self.meters removeAllObjects];
        [self.finishedMeters removeAllObjects];
        [self.closedMeters removeAllObjects];
    }
    [self.observedOwners removeAllObjects];
    [[PGStoreFeedServer shared] reset];
#endif
    done();
}

- (NSString *)applicationID:(NSData *)token {
    if (token.length != sizeof(audit_token_t)) return nil;
    NSString *cached = [self.identities objectForKey:token];
    if (cached) return cached.length ? cached : nil;
    audit_token_t audit;
    [token getBytes:&audit length:sizeof audit];
    if (audit_token_to_pid(audit) <= 0) return nil;
    SecTaskRef task = SecTaskCreateWithAuditToken(kCFAllocatorDefault, audit);
    NSString *identifier = task ? CFBridgingRelease(SecTaskCopySigningIdentifier(task, NULL)) : nil;
    if (task) CFRelease(task);
    [self.identities setObject:identifier ?: @"" forKey:token];
    return identifier;
}

- (NSString *)processName:(NSData *)token {
    if (token.length != sizeof(audit_token_t)) return nil;
    audit_token_t audit;
    [token getBytes:&audit length:sizeof audit];
    pid_t pid = audit_token_to_pid(audit);
    char path[PROC_PIDPATHINFO_MAXSIZE] = {0};
    if (pid > 0 && proc_pidpath(pid, path, sizeof path) > 0) return [@(path) lastPathComponent];
    return nil;
}

- (NSString *)thunderPath:(NSData *)token {
    if (token.length != sizeof(audit_token_t)) return nil;
    NSString *cached = [self.paths objectForKey:token];
    if (cached) return cached.length ? cached : nil;
    audit_token_t audit;
    [token getBytes:&audit length:sizeof audit];
    char path[PROC_PIDPATHINFO_MAXSIZE] = {0};
    pid_t pid = audit_token_to_pid(audit);
    if (pid <= 0) return nil;
    NSString *p = proc_pidpath(pid, path, sizeof path) > 0 ? @(path) : nil;
    if (![p containsString:appPrefix] &&
        ![p isEqualToString:@"/Library/PrivilegedHelperTools/com.xunlei.Thunder.HelperTool"]) {
        // Resolve an audited caller even when the content-filter sandbox can't
        // read its executable path. Require Xunlei's signing team as well as ID.
        SecTaskRef task = SecTaskCreateWithAuditToken(kCFAllocatorDefault, audit);
        NSString *identifier = task ? CFBridgingRelease(SecTaskCopySigningIdentifier(task, NULL)) : nil;
        if (task) CFRelease(task);
        NSDictionary *known = @{
            @"com.xunlei.Thunder": @"Thunder",
            @"com.xunlei.DownloadService": @"DownloadService",
            @"com.xunlei.Thunder.ThunderHelper": @"ThunderHelper",
            @"com.xunlei.Thunder.HelperTool": @"ThunderHelper",
            @"com.xunlei.XLEmbeddedPlayer": @"XLEmbeddedPlayer",
        };
        NSString *name = identifier ? known[identifier] : nil;
        p = @"";
        if (name) {
            SecCodeRef guest = NULL;
            SecRequirementRef requirement = NULL;
            OSStatus status = SecCodeCopyGuestWithAttributes(NULL,
                (__bridge CFDictionaryRef)@{(__bridge NSString *)kSecGuestAttributeAudit: token}, kSecCSDefaultFlags, &guest);
            if (status == errSecSuccess && SecRequirementCreateWithString(
                    CFSTR("anchor apple generic and certificate leaf[subject.OU] = SXKSDVK696"),
                    kSecCSDefaultFlags, &requirement) == errSecSuccess &&
                SecCodeCheckValidity(guest, kSecCSDefaultFlags, requirement) == errSecSuccess) p = name;
            if (requirement) CFRelease(requirement);
            if (guest) CFRelease(guest);
        }
    }
    [self.paths setObject:p forKey:token];
    return p.length ? p : nil;
}

- (NSSet<NSString *> *)addressesForName:(NSString *)host {
    if (!host.length) return nil;
    NSString *key = host.lowercaseString;
    NSDictionary *entry = [self.dns objectForKey:key];
    if ([entry[@"until"] doubleValue] > NSProcessInfo.processInfo.systemUptime) return entry[@"addresses"];
    if (dispatch_semaphore_wait(self.dnsSlots, DISPATCH_TIME_NOW)) return nil;
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block NSSet<NSString *> *result;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        struct addrinfo hints = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM};
        struct addrinfo *addresses = NULL;
        NSMutableSet<NSString *> *matches = [NSMutableSet set];
        if (getaddrinfo(key.UTF8String, NULL, &hints, &addresses) == 0) {
            for (const struct addrinfo *row = addresses; row; row = row->ai_next) {
                char numeric[NI_MAXHOST];
                if (getnameinfo(row->ai_addr, row->ai_addrlen, numeric, sizeof numeric, NULL, 0, NI_NUMERICHOST) == 0) {
                    NSString *address = normalizedAddress(@(numeric));
                    if (address) [matches addObject:address];
                }
            }
            freeaddrinfo(addresses);
        }
        result = [matches copy];
        [self.dns setObject:@{@"addresses": result, @"until": @(NSProcessInfo.processInfo.systemUptime + (result.count ? 60 : 5))}
                      forKey:key];
        dispatch_semaphore_signal(self.dnsSlots);
        dispatch_semaphore_signal(done);
    });
    if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 350 * NSEC_PER_MSEC))) return nil;
    return result;
}

#if PG_STORE
// Keep the source application distinct from a process creating its socket.
// Resolve short-lived clients while their audit tokens are still live.
- (NSDictionary *)observedOwner:(NEFilterFlow *)flow {
    NSData *source = flow.sourceAppAuditToken;
    NSData *process = flow.sourceProcessAuditToken;
    BOOL known = source.length == sizeof(audit_token_t) && process.length == sizeof(audit_token_t);
    BOOL delegated = known && ![source isEqualToData:process];
    NSString *path = [self thunderPath:process] ?: [self thunderPath:source];
    NSString *app = path ? thunderID : [self applicationID:source];
    if (!app && !delegated) app = [self applicationID:process];
    NSString *name = [self processName:process] ?: path.lastPathComponent ?: app ?: @"未知进程";
    NSMutableDictionary *owner = [@{@"pid": @(processID(flow)), @"app": app ?: @"", @"name": name} mutableCopy];
    if (known) owner[@"isDelegated"] = @(delegated);
    return owner;
}

// Capture a loopback-only TCP tuple for an in-memory same-user join.
// The local port may be assigned after handleNewFlow. Retry at report time.
static NSArray *loopbackTuple(NEFilterSocketFlow *flow, NSString *host, NSString *port) {
    if (flow.socketProtocol != IPPROTO_TCP || flow.socketType != SOCK_STREAM ||
        !([host isEqual:@"127.0.0.1"] || [host isEqual:@"::1"]) || !port.intValue) return nil;
    NSString *local = nil;
    NSUInteger number = 0;
    if (@available(macOS 15.0, *)) {
        nw_endpoint_t ep = flow.localFlowEndpoint;
        if (ep && nw_endpoint_get_type(ep) == nw_endpoint_type_address) {
            const struct sockaddr *addr = nw_endpoint_get_address(ep);
            char ip[NI_MAXHOST];
            if (addr && !getnameinfo(addr, addr->sa_len, ip, sizeof ip, NULL, 0, NI_NUMERICHOST)) {
                local = normalizedAddress(@(ip));
                number = nw_endpoint_get_port(ep);
            }
        }
    }
    if (!local || !number) {
        NWHostEndpoint *ep = (NWHostEndpoint *)flow.localEndpoint;
        if ([ep isKindOfClass:NWHostEndpoint.class]) {
            local = normalizedAddress(ep.hostname);
            number = ep.port.integerValue;
        }
    }
    if (![local isEqual:host] || !number || number > 65535 || number == (NSUInteger)port.integerValue) return nil;
    return @[host, @(number), @(port.integerValue)];
}

- (NSDictionary *)observeFlow:(NEFilterFlow *)flow {
    if (!flow.identifier) return nil;
    NSMutableDictionary *owner = [[self observedOwner:flow] mutableCopy];
    owner[@"startedAt"] = @(NSProcessInfo.processInfo.systemUptime);
    NSString *host, *port;
    endpointFor((NEFilterSocketFlow *)flow, &host, &port);
    NSString *address = normalizedAddress(host);
    if (address.length && port.length) {
        owner[@"host"] = address;
        owner[@"port"] = port;
        NSArray *tuple = loopbackTuple((NEFilterSocketFlow *)flow, address, port);
        if (tuple) owner[@"_tuple"] = tuple;
    }
    [self.observedOwners setObject:owner forKey:flow.identifier];
    return owner;
}

- (void)publishFlow:(NEFilterSocketFlow *)flow report:(NEFilterReport *)report meter:(PGStoreMeter *)meter {
    uid_t user = flowUser(flow);
    if (meter && user != (uid_t)-1 && user != meter.user) return;
    if (meter) user = meter.user;
    if (user == (uid_t)-1) return;
    NSDictionary *owner = meter.owner ?: [self.observedOwners objectForKey:flow.identifier] ?: [self observedOwner:flow];
    NSMutableDictionary *row = [owner mutableCopy];
    if (!row[@"host"]) {
        NSString *host, *port;
        endpointFor(flow, &host, &port);
        NSString *address = normalizedAddress(host);
        if (!address.length || !port.length) return;
        row[@"host"] = address;
        row[@"port"] = port;
    }
    if (!row[@"_tuple"]) {
        NSArray *tuple = loopbackTuple(flow, row[@"host"], row[@"port"]);
        if (tuple) row[@"_tuple"] = tuple;
    }
    if (meter) row[@"_meter"] = @YES;
    row[@"id"] = flow.identifier.UUIDString;
    row[@"proto"] = flow.socketProtocol == IPPROTO_TCP ? @"TCP" : @"UDP";
    row[@"closed"] = (report ? report.event == NEFilterReportEventFlowClosed : meter.ended == 3) ? @YES : @NO;
    row[@"received"] = @(report.bytesInboundCount);
    row[@"sent"] = @(report.bytesOutboundCount);
    if (meter.callbackTrace) {
        if (report) traceMeter(meter, 0, 0, 0, 0, 0,
                               report.event == NEFilterReportEventFlowClosed ? PGCountClose : PGCountStats);
        row[@"callbackTrace"] = [meter.callbackTrace copy];
    }
    [[PGStoreFeedServer shared] recordFlow:flow.identifier forUser:user fields:row
        measured:meter ? @[@(meter.received), @(meter.sent)] : nil provisional:!report];
}

- (PGStoreMeter *)meterFor:(NSUUID *)identifier {
    if (!identifier) return nil;
    @synchronized (self.meters) {
        return self.meters[identifier] ?: [self.finishedMeters objectForKey:identifier];
    }
}

- (void)finishMeter:(PGStoreMeter *)meter identifier:(NSUUID *)identifier {
    meter.finished = YES;
    @synchronized (self.meters) {
        if (self.meters[identifier] != meter) return;
        [self.finishedMeters setObject:meter forKey:identifier];
        [self.meters removeObjectForKey:identifier];
    }
}

// Never infer a missing tail from the peek window or an expected payload.
// Only extend contiguous measured ranges. The feed rejects expired rows.
- (void)updateTail:(PGStoreMeter *)m identifier:(NSUUID *)identifier inbound:(BOOL)inbound
            offset:(NSUInteger)offset length:(NSUInteger)length {
    NSUInteger count = inbound ? m.received : m.sent;
    if (m.callbacks >= meterCallbackLimit || offset > count || offset >= meterLimit ||
        length > meterLimit - offset || offset + length <= count) return;
    m.callbacks++;
    if (inbound) m.received = offset + length;
    else m.sent = offset + length;
    traceMeter(m, inbound ? 1 : 2, offset, length, 0, 0, PGCountTail);
    NSDictionary *fields = m.callbackTrace ? @{@"callbackTrace": [m.callbackTrace copy]} : @{};
    [[PGStoreFeedServer shared] recordFlow:identifier forUser:m.user fields:fields
        measured:@[@(m.received), @(m.sent)] provisional:YES];
}

// The framework supplies absolute offsets. Replayed/overlapping ranges must
// not count twice. Pass immediately, including when observation is turned off.
- (NEFilterDataVerdict *)meterFlow:(NEFilterFlow *)flow inbound:(BOOL)inbound
                            offset:(NSUInteger)offset length:(NSUInteger)length eof:(BOOL)eof {
    PGStoreMeter *meter = [self meterFor:flow.identifier];
    if (!meter) {
        PGStoreMeter *closed = flow.identifier ? [self.closedMeters objectForKey:flow.identifier] : nil;
        if (!closed) return nil;
        @synchronized (closed) {
            if (!eof && length && [self.filterConfiguration.vendorConfiguration[@"observeLocalFlows"] isEqual:@YES]) {
                uid_t uid = flowUser(flow);
                if (uid == closed.user || uid == (uid_t)-1)
                    [self updateTail:closed identifier:flow.identifier inbound:inbound offset:offset length:length];
            }
        }
        return [NEFilterDataVerdict allowVerdict];
    }
    @synchronized (meter) {
        if (!eof && length && (meter.ended & (inbound ? 1u : 2u)) &&
            [self.filterConfiguration.vendorConfiguration[@"observeLocalFlows"] isEqual:@YES]) {
            [self updateTail:meter identifier:flow.identifier inbound:inbound offset:offset length:length];
            return [self reportData:[NEFilterDataVerdict allowVerdict]];
        }
        if (meter.finished) return [self reportData:[NEFilterDataVerdict allowVerdict]];
        if (![self.filterConfiguration.vendorConfiguration[@"observeLocalFlows"] isEqual:@YES]) {
            meter.received = meter.sent = 0;
            meter.callbackTrace = nil;
            [self finishMeter:meter identifier:flow.identifier];
            return [self reportData:[NEFilterDataVerdict allowVerdict]];
        }
        NSUInteger direction = inbound ? 1u : 2u;
        PGCountEvent reason = eof ? PGCountEOF : PGCountInvalid;
        if (eof) {
            meter.ended |= direction;
        } else {
            NSUInteger before = inbound ? meter.received : meter.sent;
            // Validate before subtraction or addition. Abandon accounting on
            // malformed ranges; observation must never deny or stall a stream.
            if (!(meter.ended & direction) && length > 0 && offset <= before &&
                offset < meterLimit && length <= meterLimit - offset) {
                NSUInteger end = MAX(before, offset + length);
                if (inbound) meter.received = end;
                else meter.sent = end;
                // Replayed ranges do not increase measured counts, but each
                // pass still consumes verdict budget. Bound both positions.
                NSUInteger passed = inbound ? meter.passedIn : meter.passedOut;
                reason = PGCountLimit;
                if (++meter.callbacks < meterCallbackLimit && length < meterLimit - passed && end < meterLimit) {
                    passed += length;
                    if (inbound) meter.passedIn = passed;
                    else meter.passedOut = passed;
                    NSUInteger peek = meterLimit - MAX(end, passed);
                    traceMeter(meter, direction, offset, length, length, peek, PGCountPass);
                    return [self reportData:[NEFilterDataVerdict dataVerdictWithPassBytes:length peekBytes:peek]];
                }
            }
        }
        traceMeter(meter, direction, offset, length, 0, 0, reason);
        [self publishFlow:(NEFilterSocketFlow *)flow report:nil meter:meter];
        // All bytes in this direction already passed at EOF. Keep the counts
        // available for a later report or a callback for the opposite half.
        if (!eof || meter.ended == 3) [self finishMeter:meter identifier:flow.identifier];
        return [self reportData:[NEFilterDataVerdict allowVerdict]];
    }
}
#endif

- (NEFilterNewFlowVerdict *)pass:(NEFilterFlow *)flow {
    NEFilterNewFlowVerdict *verdict = [NEFilterNewFlowVerdict allowVerdict];
#if PG_STORE
    NSDictionary *policy = self.filterConfiguration.vendorConfiguration;
    if ([flow isKindOfClass:NEFilterSocketFlow.class] &&
        ([(NEFilterSocketFlow *)flow socketProtocol] == IPPROTO_TCP || [(NEFilterSocketFlow *)flow socketProtocol] == IPPROTO_UDP) &&
        [policy[@"observeLocalFlows"] isEqual:@YES]) {
        NSDictionary *owner = [self observeFlow:flow];
        // The default and every off-machine destination retain allowVerdict.
        // Standalone observation is never a reason to inspect Internet traffic.
        NSString *host = owner[@"host"]; // normalized numeric address only
        NSString *app = owner[@"app"];
        NSDictionary *rules = policy[@"appBTOverrides"];
        uid_t user = flowUser(flow);
        if (([host isEqual:@"127.0.0.1"] || [host isEqual:@"::1"]) &&
            [rules isKindOfClass:NSDictionary.class] && app.length && [rules[app] isEqual:@"allow"] &&
            [owner[@"isDelegated"] isEqual:@NO] && ![app hasPrefix:guardPrefix] &&
            user != (uid_t)-1 && [(NEFilterSocketFlow *)flow socketProtocol] == IPPROTO_TCP &&
            [(NEFilterSocketFlow *)flow socketType] == SOCK_STREAM) {
            @synchronized (self.meters) {
                if (self.meters && self.meters.count < 2048) {
                    PGStoreMeter *meter = [PGStoreMeter new];
                    meter.user = user;
                    meter.owner = owner;
                    if ([app isEqual:@"org.thunderguard.qa.peer-app"]) {
                        meter.callbackTrace = [NSMutableArray new];
                        traceMeter(meter, 0, 0, 0, 0, meterLimit, PGCountStart);
                    }
                    self.meters[flow.identifier] = meter;
                    verdict = [NEFilterNewFlowVerdict filterDataVerdictWithFilterInbound:YES
                        peekInboundBytes:meterLimit filterOutbound:YES peekOutboundBytes:meterLimit];
                }
            }
        }
        verdict.shouldReport = YES;
        verdict.statisticsReportFrequency = NEFilterReportFrequencyMedium;
    }
#endif
    return verdict;
}

- (NEFilterNewFlowVerdict *)handleNewFlow:(NEFilterFlow *)flow {
#if PG_STORE
    if (flow.identifier) [self.closedMeters removeObjectForKey:flow.identifier];
#endif
    if (![flow isKindOfClass:NEFilterSocketFlow.class]) return [NEFilterNewFlowVerdict allowVerdict];
    NSDictionary *policy = self.filterConfiguration.vendorConfiguration;
    BOOL legacyBT = [policy[@"blockThunderBT"] isEqual:@YES];
    BOOL legacyIP = [policy[@"blockThunderIP"] isEqual:@YES];
    BOOL globalBT = [policy[@"blockAllBT"] isEqual:@YES];
    NSDictionary *overrides = [policy[@"appBTOverrides"] isKindOfClass:NSDictionary.class] ? policy[@"appBTOverrides"] : nil;
    if (!legacyBT && !legacyIP && !globalBT && !overrides.count) return [self pass:flow];
    NEFilterSocketFlow *socket = (NEFilterSocketFlow *)flow;
    BOOL tcp = socket.socketProtocol == IPPROTO_TCP && socket.socketType == SOCK_STREAM;
    BOOL udp = socket.socketProtocol == IPPROTO_UDP && socket.socketType == SOCK_DGRAM;
    if (!tcp && !udp) return [NEFilterNewFlowVerdict allowVerdict];
    NSString *p = [self thunderPath:flow.sourceProcessAuditToken] ?: [self thunderPath:flow.sourceAppAuditToken];
    NSString *app = p ? thunderID : ([self applicationID:flow.sourceAppAuditToken] ?: [self applicationID:flow.sourceProcessAuditToken]);
    if ([app hasPrefix:guardPrefix]) return [NEFilterNewFlowVerdict allowVerdict];
    NSString *override = app ? overrides[app] : nil;
    BOOL blockBT = [override isEqual:@"block"] || (![override isEqual:@"allow"] && (globalBT || (p && legacyBT)));
    BOOL blockIP = p != nil && legacyIP;
    if (!blockIP && (!blockBT || !tcp)) return [self pass:flow];
    NSString *host, *port;
    endpointFor(socket, &host, &port);
    // Prefer system-supplied names. The endpoint's numerical address alone
    // does not distinguish a raw peer from URLSession or curl's resolved CDN.
    BOOL named = blockIP && [self hasName:socket endpoint:host];
    p = p ?: [self processName:flow.sourceProcessAuditToken] ?: app ?: @"未知进程";
    [self noteObservation:p host:host named:[self hasName:socket endpoint:host] tcp:tcp blockIP:blockIP blockBT:blockBT];
    BOOL inspectIP = blockIP && !named;
    if (!inspectIP && (!blockBT || !tcp)) return [self pass:flow];
    PGSession *session = [PGSession new];
    session.path = p;
    session.appID = app;
    session.preserveByAddress = inspectIP;
    session.broadBT = blockBT;
    session.mode = inspectIP ? [self modeFor:socket host:host port:port] : PGModeBT;
    session.touched = NSProcessInfo.processInfo.systemUptime;
#if PG_STORE
    session.reportingUser = flowUser(flow);
#endif
    @synchronized (self.sessions) {
        if (!self.allowedFlows) {
            self.allowedFlows = [NSCache new];
            self.allowedFlows.countLimit = 65536;
            self.awaitingData = [NSCache new];
            self.awaitingData.countLimit = 16384;
        }
        [self.allowedFlows removeObjectForKey:flow.identifier];
        [self.awaitingData removeObjectForKey:flow.identifier];
        if (session.touched >= self.nextReap) {
            self.nextReap = session.touched + 30;
            for (NSUUID *key in self.sessions.allKeys) {
                PGSession *existing = self.sessions[key];
                if (existing.preserveByAddress && session.touched - existing.touched > 300)
                    [self.sessions removeObjectForKey:key];
            }
        }
        if (self.sessions.count >= sessionLimit) {
            // Unprotected apps already passed above. Never silently bypass
            // either opted-in rule when there is no room left to inspect.
            [self logFlow:flow session:session direction:@"connection" reason:@"inspection-capacity"];
            return [NEFilterNewFlowVerdict dropVerdict];
        }
        // A failed connect can deliver neither initial bytes nor a close
        // report. Keep its provisional policy separate from live parsers.
        [self.awaitingData setObject:session forKey:flow.identifier];
    }
    NEFilterNewFlowVerdict *verdict = [NEFilterNewFlowVerdict filterDataVerdictWithFilterInbound:YES peekInboundBytes:1
                                                                                filterOutbound:YES peekOutboundBytes:1];
    verdict.shouldReport = YES;
#if PG_STORE
    if ([policy[@"observeLocalFlows"] isEqual:@YES]) {
        [self observeFlow:flow];
        verdict.shouldReport = YES;
        verdict.statisticsReportFrequency = NEFilterReportFrequencyMedium;
    }
#endif
    return verdict;
}

- (void)handleReport:(NEFilterReport *)report {
#if PG_STORE
    NEFilterFlow *flow = report.flow;
    if ([self.filterConfiguration.vendorConfiguration[@"observeLocalFlows"] isEqual:@YES] &&
        (report.event == NEFilterReportEventFlowClosed || report.event == NEFilterReportEventStatistics) &&
        [flow isKindOfClass:NEFilterSocketFlow.class] && flow.identifier) {
        PGStoreMeter *meter = [self meterFor:flow.identifier];
        @synchronized (meter) {
            [self publishFlow:(NEFilterSocketFlow *)flow report:report meter:meter];
        }
    }
#endif
    if (report.event == NEFilterReportEventFlowClosed && report.flow.identifier) {
#if PG_STORE
        PGStoreMeter *closing = [self meterFor:report.flow.identifier];
        if (closing) @synchronized (closing) {
            @synchronized (self.meters) {
                closing.owner = nil;
                closing.ended = 3;
                closing.finished = YES;
                [self.closedMeters setObject:closing forKey:report.flow.identifier];
                [self.meters removeObjectForKey:report.flow.identifier];
                [self.finishedMeters removeObjectForKey:report.flow.identifier];
            }
        }
        [self.observedOwners removeObjectForKey:report.flow.identifier];
#endif
        @synchronized (self.sessions) {
            [self.sessions removeObjectForKey:report.flow.identifier];
            [self.awaitingData removeObjectForKey:report.flow.identifier];
            [self.allowedFlows removeObjectForKey:report.flow.identifier];
        }
    }
}

- (BOOL)hasName:(NEFilterSocketFlow *)flow endpoint:(NSString *)host {
    return pg_dns_name(flow.remoteHostname.UTF8String) || pg_dns_name(flow.URL.host.UTF8String) ||
           pg_dns_name(host.UTF8String);
}

- (PGMode)modeFor:(NEFilterSocketFlow *)flow host:(NSString *)host port:(NSString *)port {
    if (!host.length || !port.length) return PGModeEndpoint;
    if (flow.socketProtocol == IPPROTO_UDP) return PGModeDHT;
    if (flow.direction == NETrafficDirectionOutbound &&
        ([port isEqualToString:@"80"] || [port isEqualToString:@"443"])) return PGModeWeb;
    return PGModePeer;
}

- (void)noteObservation:(NSString *)path host:(NSString *)host named:(BOOL)named tcp:(BOOL)tcp
                blockIP:(BOOL)blockIP blockBT:(BOOL)blockBT {
    if (![self takeEvidenceSlot]) return;
    // No destination, URL or payload in routine diagnostics.
    os_log(auditLog, "P2PGUARD_FLOW build=%{public}@ process=%{public}@ endpoint=%{public}s transport=%{public}s ip=%d bt=%d",
           [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleVersion"], path.lastPathComponent,
           named ? "named" : host.length ? "address" : "pending",
           tcp ? "tcp" : "udp", blockIP, blockBT);
}

- (BOOL)takeEvidenceSlot {
    @synchronized (self) {
        NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
        if (now >= self.evidenceWindow) { self.evidenceWindow = now + 15; self.evidenceCount = 0; }
        if (self.evidenceCount >= 32) return NO;
        ++self.evidenceCount;
        return YES;
    }
}

- (void)logFlow:(NEFilterFlow *)flow session:(PGSession *)session direction:(NSString *)direction reason:(NSString *)reason {
    [self logFlow:flow session:session direction:direction reason:reason detail:nil];
}

- (void)logFlow:(NEFilterFlow *)flow session:(PGSession *)session direction:(NSString *)direction
         reason:(NSString *)reason detail:(NSString *)detail {
    NSString *host, *port;
    endpointFor((NEFilterSocketFlow *)flow, &host, &port);
    NSDictionary *event = @{@"app": session.appID ?: @"", @"process": session.path.lastPathComponent ?: @"",
        @"address":
#if PG_STORE
        normalizedAddress(host) ?: @"",
#else
        host ?: @"",
#endif
        @"port": port ?: @"",
        @"direction": direction, @"reason": reason, @"detail": detail ?: @"", @"timestamp": @(NSDate.date.timeIntervalSince1970)};
#if PG_STORE
    const uid_t uid = session.reportingUser != (uid_t)-1 ? session.reportingUser : flowUser(flow);
    [[PGStoreFeedServer shared] recordBlock:event forUser:uid];
    os_log_debug(auditLog, "P2PGUARD_STORE_DENY reason=%{public}@ direction=%{public}@ visible=%d",
                 reason, direction, uid != (uid_t)-1);
#else
    NSData *data = [NSJSONSerialization dataWithJSONObject:event options:0 error:NULL];
    if (data) os_log(auditLog, "P2PGUARD_BLOCK %{public}@", [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding]);
#endif
}

- (NEFilterDataVerdict *)rejectFlow:(NEFilterFlow *)flow session:(PGSession *)session direction:(NSString *)direction
                            reason:(NSString *)reason detail:(NSString *)detail {
    session.rejected = YES;
    @synchronized (self.sessions) {
        if (self.sessions[flow.identifier] == session) [self.sessions removeObjectForKey:flow.identifier];
    }
    [self logFlow:flow session:session direction:direction reason:reason detail:detail];
    return [NEFilterDataVerdict dropVerdict];
}

- (NEFilterDataVerdict *)inspectAddress:(NEFilterSocketFlow *)flow session:(PGSession *)session data:(NSData *)data final:(BOOL)final {
    NSString *hostName, *portString;
    endpointFor(flow, &hostName, &portString);
    unsigned port = (unsigned)portString.intValue;
    char host[254];
    PGNameResult name = pg_web_name(port, data.bytes, data.length, host);
    if (name.action == PGNameWait && !final) return [NEFilterDataVerdict dataVerdictWithPassBytes:0 peekBytes:name.required];
    NSString *ip = normalizedAddress(hostName);
    BOOL named = NO;
    if (name.action == PGNameFound) {
        // Keep known service names working during CDN DNS rotation. The
        // client still performs its normal certificate validation.
        named = pg_xunlei_service(host) || (ip && [[self addressesForName:@(host)] containsObject:ip]);
    } else if (port == 443 && ip && data.length && ((const uint8_t *)data.bytes)[0] == 22) {
        // For TLS without SNI, only reuse DNS evidence for known CDN names.
        NSDictionary *entry;
        for (NSString *cdn in knownCDNs()) {
            entry = [self.dns objectForKey:cdn];
            if ([entry[@"until"] doubleValue] > NSProcessInfo.processInfo.systemUptime && [entry[@"addresses"] containsObject:ip]) {
                named = YES;
                break;
            }
        }
    }
    session.mode = PGModeDone;
    if (named) return [NEFilterDataVerdict allowVerdict];
    return [self rejectFlow:flow session:session direction:@"connection" reason:@"direct-ip" detail:nil];
}

- (NEFilterDataVerdict *)inspectPeer:(NEFilterSocketFlow *)flow session:(PGSession *)session
                            inbound:(BOOL)incoming offset:(NSUInteger)offset data:(NSData *)data {
    if (session.mode == PGModeDHT) {
        BOOL allowed = NO;
        if (offset == session->datagramOffsets[incoming] && data.length <= NSUIntegerMax - offset) {
            TGDHTRequest request = {0};
            if (incoming) {
                for (unsigned i = 0; i < 8; ++i) {
                    if (tg_dht_reply(data.bytes, data.length, &session->dht[i])) {
                        session->dht[i].length = 0;
                        allowed = YES;
                        break;
                    }
                }
            } else if (tg_dht_query(data.bytes, data.length, &request)) {
                session->dht[session->nextDHT++ % 8] = request;
                allowed = YES;
            }
        }
        if (allowed) {
            session->datagramOffsets[incoming] += data.length;
            return [NEFilterDataVerdict dataVerdictWithPassBytes:data.length peekBytes:1];
        }
    } else {
        PGPeekWindow *window = session->windows[incoming];
        if (![window receive:data at:offset limit:2 * TG_MAX_FRAME]) {
            return [self rejectFlow:flow session:session direction:@"connection" reason:@"inspection-offset" detail:@"Incomplete stream"];
        }
        const NSUInteger previous = window.base;
        while (window.bytes.length) {
            const uint8_t *bytes = window.bytes.bytes;
            TGDecision decision = tg_peer_data(&session->metadata, incoming, window.base, bytes, window.bytes.length);
            if (decision.action == TGWait)
                return [NEFilterDataVerdict dataVerdictWithPassBytes:window.base - previous peekBytes:decision.count];
            if (decision.action == TGPass) {
                if (window.base && decision.count > 6 && bytes[4] == 20 && bytes[5] != 0 && [self takeEvidenceSlot])
                    os_log(auditLog, "P2PGUARD_METADATA process=%{public}@ direction=%{public}s",
                           session.path.lastPathComponent, incoming ? "inbound" : "outbound");
                [window consume:decision.count];
                continue;
            }
            if (decision.action == TGDropFile) {
                BOOL upload = bytes[4] == 7 ? !incoming : incoming;
                NSString *detail = bytes[4] == 7 ? @"piece" : bytes[4] == 6 ? @"request" : @"cancel";
                if (bytes[4] != 8)
                    return [self rejectFlow:flow session:session direction:upload ? @"upload" : @"download"
                                  reason:@"bt-file" detail:detail];
                return [self rejectFlow:flow session:session direction:@"connection" reason:@"bt-control" detail:detail];
            }
            return [self rejectFlow:flow session:session direction:@"connection" reason:@"direct-ip"
                          detail:window.base ? @"other-peer-message" : @"unrecognized-handshake"];
        }
        return [NEFilterDataVerdict dataVerdictWithPassBytes:window.base - previous peekBytes:1];
    }
    return [self rejectFlow:flow session:session direction:@"connection" reason:@"direct-ip" detail:nil];
}

- (NEFilterDataVerdict *)inspectStandardBT:(NEFilterFlow *)flow session:(PGSession *)session
                                 inbound:(BOOL)incoming offset:(NSUInteger)offset data:(NSData *)data {
    PGPeekWindow *window = session->windows[incoming];
    PGStream *stream = &session->streams[incoming];
    if (![window receive:data at:offset limit:2 * (1024 * 1024 + 4)]) {
        if (!stream->identified) {
            session.mode = PGModeDone;
            return [NEFilterDataVerdict allowVerdict];
        }
        return [self rejectFlow:flow session:session direction:@"connection" reason:@"inspection-offset" detail:nil];
    }
    const NSUInteger before = window.base;
    while (window.bytes.length) {
        const uint8_t *bytes = window.bytes.bytes;
        PGDecision decision = pg_classify(stream, incoming, window.base, bytes, window.bytes.length);
        switch (decision.action) {
            case PGPeek:
                return [NEFilterDataVerdict dataVerdictWithPassBytes:window.base - before peekBytes:decision.count];
            case PGPass:
                [window consume:decision.count];
                break;
            case PGUnidentified:
                if (!stream->identified) {
                    session.mode = PGModeDone;
                    return [NEFilterDataVerdict allowVerdict];
                }
                return [self rejectFlow:flow session:session direction:@"connection" reason:@"bt-control" detail:@"invalid-frame"];
            default:
                // Release preceding complete metadata before dropping a file
                // request or piece that arrived in the same read callback.
                if (window.base > before)
                    return [NEFilterDataVerdict dataVerdictWithPassBytes:window.base - before peekBytes:5];
                return [self rejectFlow:flow session:session direction:decision.action == PGBlockUpload ? @"upload" : @"download"
                              reason:@"bt-file" detail:bytes[4] == 7 ? @"piece" : @"request"];
        }
    }
    return [NEFilterDataVerdict dataVerdictWithPassBytes:window.base - before peekBytes:stream->identified ? 4 : 1];
}

- (void)finishInspection:(NEFilterFlow *)flow session:(PGSession *)session {
    if (session.mode != PGModeDone || session.rejected) return;
    @synchronized (self.sessions) {
        if (self.sessions[flow.identifier] != session) return;
        [self.allowedFlows setObject:@YES forKey:flow.identifier];
        [self.sessions removeObjectForKey:flow.identifier];
    }
}

- (NEFilterDataVerdict *)inspect:(NEFilterFlow *)flow inbound:(BOOL)incoming offset:(NSUInteger)offset data:(NSData *)data {
    PGSession *session;
    @synchronized (self.sessions) {
        if ([self.allowedFlows objectForKey:flow.identifier]) return [NEFilterDataVerdict allowVerdict];
        session = self.sessions[flow.identifier];
        if (!session) {
            session = [self.awaitingData objectForKey:flow.identifier];
            [self.awaitingData removeObjectForKey:flow.identifier];
            if (session && self.sessions.count >= sessionLimit) {
                [self logFlow:flow session:session direction:@"connection" reason:@"inspection-capacity"];
                return [NEFilterDataVerdict dropVerdict];
            }
            if (session) self.sessions[flow.identifier] = session;
        }
        session.touched = NSProcessInfo.processInfo.systemUptime;
    }
    if (!session) {
        // Only flows we asked to peek call this. Evicted sessions must not let
        // their original pending bytes through without a decision.
        return [NEFilterDataVerdict dropVerdict];
    }
    @synchronized (session) {
        NEFilterDataVerdict *verdict = [self inspectFlow:flow session:session inbound:incoming offset:offset data:data];
        [self finishInspection:flow session:session];
        return verdict;
    }
}
- (NEFilterDataVerdict *)inspectFlow:(NEFilterFlow *)flow session:(PGSession *)session
                             inbound:(BOOL)incoming offset:(NSUInteger)offset data:(NSData *)data {
    NEFilterSocketFlow *socket = (NEFilterSocketFlow *)flow;
    if (session.rejected) return [NEFilterDataVerdict dropVerdict];
    if (session.mode == PGModeEndpoint) {
        NSString *host, *port;
        endpointFor(socket, &host, &port);
        if ([self hasName:socket endpoint:host]) {
            session.mode = session.broadBT && socket.socketProtocol == IPPROTO_TCP ? PGModeBT : PGModeDone;
        } else {
            session.mode = [self modeFor:socket host:host port:port];
            if (session.mode == PGModeEndpoint)
                session.mode = socket.socketProtocol == IPPROTO_UDP ? PGModeDHT : PGModePeer;
        }
    }
    if (session.mode == PGModeWeb) {
        PGPeekWindow *window = session->windows[incoming];
        if (![window receive:data at:offset limit:2 * TG_MAX_FRAME]) {
            return [self rejectFlow:flow session:session direction:@"connection" reason:@"inspection-offset" detail:@"Incomplete web prefix"];
        }
        const uint8_t *bytes = window.bytes.bytes;
        // Peers can listen on web ports. Inspect both directions so a
        // handshake or file piece from the server can't bypass the check.
        if (window.bytes.length && bytes[0] == 19) session.mode = PGModePeer;
        else if (!incoming) return [self inspectAddress:socket session:session data:window.bytes final:NO];
        else {
            return [self rejectFlow:flow session:session direction:@"connection" reason:@"direct-ip" detail:nil];
        }
    }
    if (session.mode == PGModePeer || session.mode == PGModeDHT)
        return [self inspectPeer:socket session:session inbound:incoming offset:offset data:data];
    if (session.mode == PGModeBT)
        return [self inspectStandardBT:flow session:session inbound:incoming offset:offset data:data];
    return [NEFilterDataVerdict allowVerdict];
}
- (NEFilterDataVerdict *)handleInboundDataFromFlow:(NEFilterFlow *)flow readBytesStartOffset:(NSUInteger)offset readBytes:(NSData *)data {
#if PG_STORE
    NEFilterDataVerdict *measured = [self meterFlow:flow inbound:YES offset:offset length:data.length eof:NO];
    if (measured) return measured;
#endif
    return [self reportData:[self inspect:flow inbound:YES offset:offset data:data]];
}
- (NEFilterDataVerdict *)handleOutboundDataFromFlow:(NEFilterFlow *)flow readBytesStartOffset:(NSUInteger)offset readBytes:(NSData *)data {
#if PG_STORE
    NEFilterDataVerdict *measured = [self meterFlow:flow inbound:NO offset:offset length:data.length eof:NO];
    if (measured) return measured;
#endif
    return [self reportData:[self inspect:flow inbound:NO offset:offset data:data]];
}
- (NEFilterDataVerdict *)reportData:(NEFilterDataVerdict *)verdict {
#if PG_STORE
    if ([self.filterConfiguration.vendorConfiguration[@"observeLocalFlows"] isEqual:@YES]) {
        verdict.shouldReport = YES;
        verdict.statisticsReportFrequency = NEFilterReportFrequencyMedium;
    }
#endif
    return verdict;
}
- (NEFilterDataVerdict *)complete:(NEFilterFlow *)flow inbound:(BOOL)inbound {
#if PG_STORE
    NEFilterDataVerdict *measured = [self meterFlow:flow inbound:inbound offset:0 length:0 eof:YES];
    if (measured) return measured;
#endif
    PGSession *session;
    @synchronized (self.sessions) {
        if ([self.allowedFlows objectForKey:flow.identifier]) return [NEFilterDataVerdict allowVerdict];
        session = self.sessions[flow.identifier] ?: [self.awaitingData objectForKey:flow.identifier];
        session.endedDirections |= inbound ? 1u : 2u;
        if (session.endedDirections == 3u) {
            [self.sessions removeObjectForKey:flow.identifier];
            [self.awaitingData removeObjectForKey:flow.identifier];
        }
    }
    if (!session) return [NEFilterDataVerdict dropVerdict];
    @synchronized (session) {
        if (session.rejected) return [NEFilterDataVerdict dropVerdict];
        if (session.mode == PGModeWeb && !inbound) {
            NEFilterDataVerdict *verdict = [self inspectAddress:(NEFilterSocketFlow *)flow session:session data:NSData.data final:YES];
            [self finishInspection:flow session:session];
            return verdict;
        }
        if (session.preserveByAddress && session.mode != PGModeDone && session.mode != PGModeBT)
            return [NEFilterDataVerdict dropVerdict]; // Do not release any incomplete frame on EOF.
    }
    return [NEFilterDataVerdict allowVerdict];
}
- (NEFilterDataVerdict *)handleInboundDataCompleteForFlow:(NEFilterFlow *)flow { return [self complete:flow inbound:YES]; }
- (NEFilterDataVerdict *)handleOutboundDataCompleteForFlow:(NEFilterFlow *)flow { return [self complete:flow inbound:NO]; }
@end

int main(void) {
    @autoreleasepool {
        auditLog = os_log_create("org.thunderguard.firewall", "packet-evidence");
        [NEProvider startSystemExtensionMode];
#if PG_STORE
        [[PGStoreFeedServer shared] start];
#endif
    }
    dispatch_main();
}
