// Exercise the real Store report path without starting a system extension.
#import <objc/runtime.h>
#import <assert.h>
#define main store_provider_main
#include "../P2PGuard/Filter/Provider.m"
#undef main

@interface PGStoreFeedServer (Snapshot)
- (NSData *)snapshotForUser:(uid_t)user;
@end

@interface ObservationSocket : NSObject
@property NSUUID *identifier;
@property NSData *sourceAppAuditToken;
@property NSData *sourceProcessAuditToken;
@property NWHostEndpoint *remoteEndpoint;
@property NWHostEndpoint *localEndpoint;
@property nw_endpoint_t localFlowEndpoint;
@property nw_endpoint_t remoteFlowEndpoint;
@property int socketProtocol;
@property int socketType;
@property NSString *remoteHostname;
@property NSURL *URL;
@end
@implementation ObservationSocket
- (BOOL)isKindOfClass:(Class)c { return c == NEFilterSocketFlow.class || [super isKindOfClass:c]; }
@end

@interface ObservationReport : NSObject
@property NEFilterFlow *flow;
@property NEFilterReportEvent event;
@property NSUInteger bytesInboundCount;
@property NSUInteger bytesOutboundCount;
@end
@implementation ObservationReport
@end

@interface ObservationProvider : PGFilterProvider
@property NEFilterProviderConfiguration *config;
@property NSString *client;
@end
@implementation ObservationProvider
- (NEFilterProviderConfiguration *)filterConfiguration { return self.config; }
- (NSString *)thunderPath:(NSData *)token { return nil; }
- (NSString *)applicationID:(NSData *)token { return self.client; }
- (NSString *)processName:(NSData *)token { return @"mDNSResponder"; }
@end

static NSData *token(uid_t uid, pid_t pid) {
    audit_token_t value = {0};
    value.val[1] = uid;
    value.val[5] = (unsigned int)pid;
    return [NSData dataWithBytes:&value length:sizeof value];
}
static NSArray *flows(uid_t uid) {
    NSData *snapshot = [[PGStoreFeedServer shared] snapshotForUser:uid];
    return [NSJSONSerialization JSONObjectWithData:snapshot options:0 error:NULL][@"flows"];
}

static void allowLocalMeter(ObservationProvider *provider) {
    provider.config.vendorConfiguration = @{@"observeLocalFlows": @YES,
        @"appBTOverrides": @{provider.client: @"allow"}};
}

static void checkDirect(ObservationProvider *provider, ObservationSocket *socket, BOOL reporting) {
    socket.identifier = NSUUID.UUID;
    NEFilterNewFlowVerdict *v = [provider handleNewFlow:(NEFilterFlow *)socket];
    NEFilterNewFlowVerdict *expected = [NEFilterNewFlowVerdict allowVerdict];
    if (reporting) {
        expected.shouldReport = YES;
        expected.statisticsReportFrequency = NEFilterReportFrequencyMedium;
    }
    assert([v.description isEqualToString:expected.description]);
    assert(![provider meterFor:socket.identifier]);
}

static void directTraffic(ObservationProvider *provider, ObservationSocket *s) {
    s.socketProtocol = IPPROTO_TCP;
    s.socketType = SOCK_STREAM;
    s.sourceProcessAuditToken = s.sourceAppAuditToken;
    provider.client = @"example.browser";
    for (NSString *host in @[@"192.0.2.1", @"2001:db8::1", @"10.0.0.2", @"example.test",
                              @"127.0.0.1", @"::1"]) {
        for (NSString *port in @[@"443", @"80", @"993", @"5223", @"54000"]) {
            s.remoteEndpoint = [NWHostEndpoint endpointWithHostname:host port:port];
            provider.config.vendorConfiguration = @{@"observeLocalFlows": @NO};
            checkDirect(provider, s, NO);
            provider.config.vendorConfiguration = @{@"observeLocalFlows": @YES};
            checkDirect(provider, s, YES);
            provider.config.vendorConfiguration = @{@"observeLocalFlows": @YES,
                @"appBTOverrides": @{@"example.other": @"allow"}};
            checkDirect(provider, s, YES);
            provider.config.vendorConfiguration = @{@"observeLocalFlows": @YES,
                @"appBTOverrides": @{@"example.other": @"block"}};
            checkDirect(provider, s, YES);
            if (![host isEqual:@"127.0.0.1"] && ![host isEqual:@"::1"]) {
                allowLocalMeter(provider);
                checkDirect(provider, s, YES);
            }
        }
    }
    allowLocalMeter(provider);
    s.remoteEndpoint = nil;
    checkDirect(provider, s, YES);
    s.remoteEndpoint = [NWHostEndpoint endpointWithHostname:@"127.0.0.1" port:@"53001"];
    s.sourceProcessAuditToken = token(501, 5001); // delegated
    checkDirect(provider, s, YES);
    s.sourceProcessAuditToken = nil; // incomplete attribution
    checkDirect(provider, s, YES);
    s.sourceProcessAuditToken = s.sourceAppAuditToken;
    s.socketProtocol = IPPROTO_UDP;
    s.socketType = SOCK_DGRAM;
    checkDirect(provider, s, YES);
    s.socketProtocol = IPPROTO_TCP;
    s.socketType = SOCK_STREAM;
    provider.config.vendorConfiguration = @{@"observeLocalFlows": @NO,
        @"appBTOverrides": @{provider.client: @"allow"}};
    checkDirect(provider, s, NO);
    assert(provider.meters.count == 0);
}

// Read the public verdict description from the system framework. Do not build
// the "expected" result with the same peek constant used by the provider.
static NSUInteger verdictBytes(NSObject *v, NSString *field) {
    NSString *prefix = [field stringByAppendingString:@" = "];
    for (NSString *line in [v.description componentsSeparatedByString:@"\n"]) {
        NSString *trimmed = [line stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        if ([trimmed hasPrefix:prefix]) return (NSUInteger)[[trimmed substringFromIndex:prefix.length] longLongValue];
    }
    abort();
}

static void checkPass(NEFilterDataVerdict *v, NSUInteger position, NSUInteger length) {
    assert(v.shouldReport && v.statisticsReportFrequency == NEFilterReportFrequencyMedium);
    NSUInteger pass = verdictBytes(v, @"passBytes"), peek = verdictBytes(v, @"peekBytes");
    assert(pass == length);
    NSUInteger end, next;
    assert(!__builtin_add_overflow(position, pass, &end));
    assert(!__builtin_add_overflow(end, peek, &next));
    assert(peek > 0 && next <= 262144);
}

static void checkAllowed(NEFilterDataVerdict *v) {
    NEFilterDataVerdict *allow = [NEFilterDataVerdict allowVerdict];
    allow.shouldReport = YES;
    allow.statisticsReportFrequency = NEFilterReportFrequencyMedium;
    assert([v.description isEqualToString:allow.description]);
}

static void offsetRegression(ObservationProvider *provider, ObservationSocket *s) {
    NEFilterFlow *flow = (NEFilterFlow *)s;
    s.socketProtocol = IPPROTO_TCP;
    s.socketType = SOCK_STREAM;
    s.sourceProcessAuditToken = s.sourceAppAuditToken;
    allowLocalMeter(provider);
    // Reproduce both observed outbound sizes, then advance independent directions.
    for (NSString *host in @[@"127.0.0.1", @"::1"]) {
        s.identifier = NSUUID.UUID;
        s.remoteEndpoint = [NWHostEndpoint endpointWithHostname:host port:@"53000"];
        [provider handleNewFlow:flow];
        assert([provider meterFor:s.identifier]);
        NSUInteger offset = 0;
        for (NSNumber *size in @[@1526, @231, @1, @16384]) {
            NSData *part = [NSMutableData dataWithLength:size.unsignedIntegerValue];
            checkPass([provider handleOutboundDataFromFlow:flow readBytesStartOffset:offset readBytes:part], offset, part.length);
            checkPass([provider handleInboundDataFromFlow:flow readBytesStartOffset:offset readBytes:part], offset, part.length);
            offset += part.length;
        }
        checkAllowed([provider handleOutboundDataCompleteForFlow:flow]);
        checkAllowed([provider handleInboundDataCompleteForFlow:flow]);
    }
    // Invalid ranges, gaps and empty data must release a previously allowed flow.
    for (NSArray *pair in @[@[@(NSUIntegerMax), @1], @[@1, @(NSUIntegerMax)], @[@0, @0], @[@4, @1]]) {
        s.identifier = NSUUID.UUID;
        [provider handleNewFlow:flow];
        NSData *first = [NSMutableData dataWithLength:1];
        checkPass([provider handleOutboundDataFromFlow:flow readBytesStartOffset:0 readBytes:first], 0, 1);
        checkAllowed([provider meterFlow:flow inbound:NO offset:[pair[0] unsignedIntegerValue]
                                 length:[pair[1] unsignedIntegerValue] eof:NO]);
        PGStoreMeter *m = [provider meterFor:s.identifier];
        assert(m.finished && m.sent == 1);
    }
    s.identifier = NSUUID.UUID;
    [provider handleNewFlow:flow];
    for (NSUInteger offset = 0; offset < 245760; offset += 16384)
        checkPass([provider meterFlow:flow inbound:YES offset:offset length:16384 eof:NO], offset, 16384);
    checkPass([provider meterFlow:flow inbound:YES offset:245760 length:16383 eof:NO], 245760, 16383);
    checkAllowed([provider meterFlow:flow inbound:YES offset:262143 length:1 eof:NO]);
    assert([provider meterFor:s.identifier].received == 262144);
    s.identifier = NSUUID.UUID;
    [provider handleNewFlow:flow];
    for (NSUInteger i = 0; i < 127; ++i)
        checkPass([provider meterFlow:flow inbound:NO offset:i length:1 eof:NO], i, 1);
    checkAllowed([provider meterFlow:flow inbound:NO offset:127 length:1 eof:NO]);
    assert([provider meterFor:s.identifier].sent == 128);
    // Replays spend the pass budget, but cannot fabricate additional bytes.
    s.identifier = NSUUID.UUID;
    [provider handleNewFlow:flow];
    for (NSUInteger i = 0; i < 15; ++i)
        checkPass([provider meterFlow:flow inbound:YES offset:0 length:16384 eof:NO], i * 16384, 16384);
    checkAllowed([provider meterFlow:flow inbound:YES offset:0 length:16384 eof:NO]);
    PGStoreMeter *m = [provider meterFor:s.identifier];
    assert(m.finished && m.received == 16384 && m.callbackTrace.count == 17);
    assert([m.callbackTrace.lastObject[6] intValue] == 4);
}

// Optional loopback mode uses real TCP writes and reads. The provider
// callbacks and system reports below are injected, not supplied by macOS.
static NSUInteger chunk(int tx, int rx, NSUInteger count) {
    if (tx < 0) return count;
    char sent[16384] = {42}, received[16384];
    assert(count <= sizeof sent);
    ssize_t n = send(tx, sent, count, 0);
    assert(n == (ssize_t)count);
    ssize_t got = recv(rx, received, count, MSG_WAITALL);
    assert(got == n && !memcmp(sent, received, count));
    return (NSUInteger)got;
}

static void meterBurst(ObservationProvider *provider, ObservationSocket *socketFlow, BOOL loopback) {
    NEFilterFlow *flow = (NEFilterFlow *)socketFlow;
    socketFlow.socketProtocol = IPPROTO_TCP;
    socketFlow.socketType = SOCK_STREAM;
    socketFlow.sourceProcessAuditToken = socketFlow.sourceAppAuditToken;
    allowLocalMeter(provider);
    // Reproduce the six observed cohort sizes, not a trace of the OS reports.
    const int zeroCounts[] = {1, 4, 2, 2, 3, 12};
    for (int group = 0; group < 6; ++group) {
        int listener = -1;
        struct sockaddr_in address = {.sin_len = sizeof(address), .sin_family = AF_INET,
                                      .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        if (loopback) {
            listener = socket(AF_INET, SOCK_STREAM, 0);
            assert(listener >= 0 && bind(listener, (struct sockaddr *)&address, sizeof(address)) == 0);
            socklen_t size = sizeof(address);
            assert(!getsockname(listener, (struct sockaddr *)&address, &size) && !listen(listener, 1));
        }
        NSString *port = [@(loopback ? ntohs(address.sin_port) : 53000 + group) stringValue];
        socketFlow.remoteEndpoint = [NWHostEndpoint endpointWithHostname:@"127.0.0.1" port:port];
        for (int i = 0; i < 24; ++i) {
            socketFlow.identifier = NSUUID.UUID;
            NEFilterNewFlowVerdict *verdict = [provider handleNewFlow:flow];
            assert(verdict.shouldReport);
            int client = -1, peer = -1;
            if (loopback) {
                client = socket(AF_INET, SOCK_STREAM, 0);
                assert(client >= 0 && !connect(client, (struct sockaddr *)&address, sizeof(address)));
                peer = accept(listener, NULL, NULL);
                assert(peer >= 0);
            }
            // Only issue callbacks when the provider actually requested data.
            NEFilterNewFlowVerdict *inspect = [NEFilterNewFlowVerdict filterDataVerdictWithFilterInbound:YES
                peekInboundBytes:262144 filterOutbound:YES peekOutboundBytes:262144];
            inspect.shouldReport = YES;
            inspect.statisticsReportFrequency = NEFilterReportFrequencyMedium;
            assert([inspect.description isEqualToString:verdict.description]);
            NSUInteger sent = chunk(client, peer, 16384);
            NSData *upload = [NSMutableData dataWithLength:sent];
            checkPass([provider handleOutboundDataFromFlow:flow readBytesStartOffset:0 readBytes:upload], 0, sent);
            if (i % 2) checkAllowed([provider handleOutboundDataCompleteForFlow:flow]);
            NSUInteger received = 0;
            for (int k = 0; k < 4; ++k) {
                NSUInteger n = chunk(peer, client, 16384);
                NSData *part = [NSMutableData dataWithLength:n];
                checkPass([provider handleInboundDataFromFlow:flow readBytesStartOffset:received readBytes:part], received, n);
                received += n;
            }
            if (loopback) { close(peer); close(client); }
            assert(sent == 16384 && received == 65536);
            if (i % 3) {
                assert([provider handleInboundDataCompleteForFlow:flow].shouldReport);
                if (!(i % 2)) assert([provider handleOutboundDataCompleteForFlow:flow].shouldReport);
            }
            ObservationReport *report = [ObservationReport new];
            report.event = NEFilterReportEventFlowClosed;
            report.flow = flow;
            if (i >= zeroCounts[group]) {
                report.bytesInboundCount = received;
                report.bytesOutboundCount = sent;
            }
            [provider handleReport:(NEFilterReport *)report];
        }
        if (loopback) close(listener);
    }
    [NSFileHandle.fileHandleWithStandardOutput writeData:[PGStoreFeedServer.shared snapshotForUser:501]];
}

// Model a send immediately followed by close. Deliver only the prefix
// covered by the initial verdict, without assuming a second data callback.
static void closeBurst(ObservationProvider *provider, ObservationSocket *s) {
    NEFilterFlow *flow = (NEFilterFlow *)s;
    s.socketProtocol = IPPROTO_TCP;
    s.socketType = SOCK_STREAM;
    s.sourceProcessAuditToken = s.sourceAppAuditToken;
    s.remoteEndpoint = [NWHostEndpoint endpointWithHostname:@"127.0.0.1" port:@"53000"];
    // Replay the measured 16 x 4024 prefix and two zero closes. The
    // real tail is unknown until an independent callback supplies it.
    allowLocalMeter(provider);
    [provider handleNewFlow:flow];
    [provider meterFlow:flow inbound:NO offset:0 length:16384 eof:NO];
    for (NSUInteger i = 0; i < 16; ++i)
        [provider meterFlow:flow inbound:YES offset:4024*i length:4024 eof:NO];
    [provider handleInboundDataCompleteForFlow:flow];
    ObservationReport *closed = [ObservationReport new];
    closed.flow = flow;
    closed.event = NEFilterReportEventFlowClosed;
    [provider handleReport:(NEFilterReport *)closed];
    [provider handleReport:(NEFilterReport *)closed];
    assert([flows(501).firstObject[@"received"] intValue] == 64384);
    [provider meterFlow:flow inbound:YES offset:64384 length:1152 eof:NO];
    [provider meterFlow:flow inbound:YES offset:64384 length:1152 eof:NO];
    assert([flows(501).firstObject[@"received"] intValue] == 65536);
    assert([flows(501).firstObject[@"closed"] boolValue]);
    assert([[[flows(501).firstObject[@"callbackTrace"] lastObject] objectAtIndex:6] intValue] == 7);
    [PGStoreFeedServer.shared reset];
    for (NSNumber *size in @[@65536, @16385, @99999, @262143, @16384]) {
        s.identifier = NSUUID.UUID;
        if (size.intValue == 16384) provider.client = @"example.other";
        allowLocalMeter(provider);
        NEFilterNewFlowVerdict *v = [provider handleNewFlow:flow];
        NSUInteger inWindow = verdictBytes(v, @"peekInboundBytes");
        NSUInteger outWindow = verdictBytes(v, @"peekOutboundBytes");
        assert(inWindow <= 262144 && outWindow <= 262144);
        NSUInteger sent = MIN(16384u, outWindow);
        NSUInteger received = MIN(size.unsignedIntegerValue, inWindow);
        checkPass([provider handleOutboundDataFromFlow:flow readBytesStartOffset:0
            readBytes:[NSMutableData dataWithLength:sent]], 0, sent);
        checkPass([provider handleInboundDataFromFlow:flow readBytesStartOffset:0
            readBytes:[NSMutableData dataWithLength:received]], 0, received);
        [provider handleInboundDataCompleteForFlow:flow];
        ObservationReport *report = [ObservationReport new];
        report.flow = flow;
        report.event = NEFilterReportEventFlowClosed;
        [provider handleReport:(NEFilterReport *)report];
        [provider handleReport:(NEFilterReport *)report];
        // A late half-close or data callback after a close report must not
        // turn an already allowed transfer into an unknown protected flow.
        NEFilterDataVerdict *allow = [NEFilterDataVerdict allowVerdict];
        assert([[provider handleOutboundDataCompleteForFlow:flow].description isEqual:allow.description]);
        assert([[provider handleInboundDataFromFlow:flow readBytesStartOffset:0
            readBytes:[NSData data]].description isEqual:allow.description]);
        NSDictionary *row = flows(501).firstObject;
        assert([row[@"received"] isEqual:size] && [row[@"sent"] intValue] == 16384);
        assert([row[@"closed"] boolValue] && [row[@"supplemented"] boolValue]);
        assert([row[@"trace"] count] == 3);
        NSArray *events = row[@"callbackTrace"];
        if (size.intValue == 16384) assert(!events);
        else {
            assert(events.count == 5);
            assert([events[0][1] intValue] == 0 && [events[0][5] unsignedIntegerValue] == inWindow);
            assert([events[1][1] intValue] == 2 && [events[1][3] intValue] == 16384);
            assert([events[2][1] intValue] == 1 && [events[2][3] isEqual:size]);
            assert([events[3][6] intValue] == 2 && [events[4][6] intValue] == 6);
            for (NSArray *event in events) {
                assert(event.count == 9);
                for (id field in event) assert([field isKindOfClass:NSNumber.class]);
            }
        }
        // No process-wide permission. A new protected decision must also
        // invalidate a cached result even if the test reuses a UUID.
        NSUUID *closedID = s.identifier;
        s.identifier = NSUUID.UUID;
        assert([[provider handleOutboundDataCompleteForFlow:flow].description
            isEqual:[NEFilterDataVerdict dropVerdict].description]);
        s.identifier = closedID;
        provider.config.vendorConfiguration = @{@"appBTOverrides": @{provider.client: @"block"}};
        [provider handleNewFlow:flow];
        assert(![provider.closedMeters objectForKey:closedID]);
        assert([provider.awaitingData objectForKey:closedID]);
        [PGStoreFeedServer.shared reset];
    }
}

// Reproduce the two endpoint reports from the short-flow failure. Only
// a real, unique reverse TCP tuple for the same user can supply a tail.
static void peerClose(ObservationProvider *p, ObservationSocket *s) {
    PGStoreFeedServer *server = PGStoreFeedServer.shared;
    for (int scenario = 0; scenario < 11; ++scenario) {
        [server reset];
        s.socketType = SOCK_STREAM;
        s.socketProtocol = IPPROTO_TCP;
        s.sourceProcessAuditToken = s.sourceAppAuditToken;
        s.identifier = NSUUID.UUID;
        NSString *host = scenario == 2 ? @"::1" : @"127.0.0.1";
        s.remoteEndpoint = [NWHostEndpoint endpointWithHostname:host port:@"51001"];
        s.localEndpoint = [NWHostEndpoint endpointWithHostname:host port:@"51002"];
        allowLocalMeter(p);
        NEFilterFlow *flow = (NEFilterFlow *)s;
        [p handleNewFlow:flow];
        [p meterFlow:flow inbound:NO offset:0 length:16384 eof:NO];
        [p meterFlow:flow inbound:YES offset:0 length:64384 eof:NO];
        [p handleInboundDataCompleteForFlow:flow];
        ObservationReport *r = [ObservationReport new];
        r.flow = flow;
        r.event = NEFilterReportEventFlowClosed;
        if (scenario != 1) [p handleReport:(NEFilterReport *)r];
        ObservationSocket *opposite = [ObservationSocket new];
        opposite.socketType = SOCK_STREAM;
        opposite.socketProtocol = scenario == 8 ? IPPROTO_UDP : IPPROTO_TCP;
        opposite.sourceProcessAuditToken = opposite.sourceAppAuditToken = token(scenario == 3 ? 502 : 501, 2123);
        opposite.remoteEndpoint = [NWHostEndpoint endpointWithHostname:host port:scenario == 4 ? @"51003" : @"51002"];
        opposite.localEndpoint = [NWHostEndpoint endpointWithHostname:scenario == 5 ? @"127.0.0.2" : host port:@"51001"];
        NSString *saved = p.client;
        p.client = @"other.listener";
        for (int j = 0; j < (scenario == 6 ? 2 : 1); ++j) {
            opposite.identifier = NSUUID.UUID;
            [p handleNewFlow:(NEFilterFlow *)opposite];
            ObservationReport *peer = [ObservationReport new];
            peer.flow = (NEFilterFlow *)opposite;
            peer.event = scenario == 7 ? NEFilterReportEventStatistics : NEFilterReportEventFlowClosed;
            peer.bytesInboundCount = scenario == 9 ? 135 : 16384;
            peer.bytesOutboundCount = scenario == 10 ? 300000 : (scenario == 2 ? 71234 : 65536);
            [p handleReport:(NEFilterReport *)peer];
        }
        p.client = saved;
        [p handleReport:(NEFilterReport *)r];
        for (int poll = 0; poll < 2; ++poll) {
            NSDictionary *client = nil;
            for (NSDictionary *row in flows(501)) {
                assert(!row[@"_tuple"] && !row[@"_meter"]);
                if ([row[@"id"] isEqual:s.identifier.UUIDString]) client = row;
            }
            assert(client && [client[@"sent"] intValue] == 16384);
            int expected = scenario == 2 ? 71234 : (scenario < 2 ? 65536 : 64384);
            assert([client[@"received"] intValue] == expected);
            assert((client[@"peerCounts"] != nil) == (scenario < 3));
            assert([client[@"callbackTrace"] lastObject] && [[client[@"callbackTrace"] lastObject][7] intValue] == 64384);
        }
    }
}

static void meterEdges(ObservationProvider *provider, ObservationSocket *s) {
    NEFilterFlow *flow = (NEFilterFlow *)s;
    s.socketProtocol = IPPROTO_TCP;
    s.socketType = SOCK_STREAM;
    s.sourceProcessAuditToken = s.sourceAppAuditToken;
    ObservationReport *report = [ObservationReport new];
    report.flow = flow;
    report.event = NEFilterReportEventFlowClosed;
    allowLocalMeter(provider);
    [provider handleNewFlow:flow];
    assert(provider.meters.count == 1);
    [provider handleReport:(NEFilterReport *)report];
    assert(!provider.meters.count);
    NSDictionary *empty = flows(501).firstObject;
    assert([empty[@"received"] intValue] == 0 && [empty[@"sent"] intValue] == 0 && !empty[@"supplemented"]);
    [PGStoreFeedServer.shared reset];

    s.identifier = NSUUID.UUID;
    [provider handleNewFlow:flow];
    NSData *part = [NSMutableData dataWithLength:100];
    for (NSNumber *offset in @[@0, @0, @80])
        [provider handleInboundDataFromFlow:flow readBytesStartOffset:offset.unsignedIntegerValue readBytes:part];
    [provider handleOutboundDataFromFlow:flow readBytesStartOffset:0 readBytes:part];
    [provider handleOutboundDataCompleteForFlow:flow];
    assert([flows(501).firstObject[@"received"] intValue] == 180);
    assert([flows(501).firstObject[@"sent"] intValue] == 100);
    [provider handleInboundDataCompleteForFlow:flow];
    assert([flows(501).firstObject[@"closed"] boolValue]); // absent system close
    assert(!provider.meters.count);
    report.bytesOutboundCount = 200;
    [provider handleReport:(NEFilterReport *)report];
    NSDictionary *row = flows(501).firstObject;
    assert([row[@"received"] intValue] == 180 && [row[@"sent"] intValue] == 200 && [row[@"supplemented"] boolValue]);
    report.event = NEFilterReportEventStatistics;
    report.bytesInboundCount = 250;
    report.bytesOutboundCount = 0;
    [provider handleReport:(NEFilterReport *)report];
    row = flows(501).firstObject;
    assert([row[@"received"] intValue] == 250 && [row[@"sent"] intValue] == 200 && !row[@"supplemented"]);
    assert([row[@"closed"] boolValue] && [row[@"counterRegressed"] boolValue]);
    assert([row[@"trace"] count] == 3 && [row[@"trace"][2][1] intValue] == 4);
    [PGStoreFeedServer.shared reset];

    s.identifier = NSUUID.UUID;
    [provider handleNewFlow:flow];
    [provider handleInboundDataFromFlow:flow readBytesStartOffset:0 readBytes:part];
    provider.config.vendorConfiguration = @{@"observeLocalFlows": @NO};
    assert(![provider handleOutboundDataFromFlow:flow readBytesStartOffset:0 readBytes:part].shouldReport);
    report.event = NEFilterReportEventFlowClosed;
    [provider handleReport:(NEFilterReport *)report];
    assert(!provider.meters.count && !flows(501).count);
    s.identifier = NSUUID.UUID;
    assert(![provider handleNewFlow:flow].shouldReport && !provider.meters.count);

    provider.config.vendorConfiguration = @{@"observeLocalFlows": @YES, @"appBTOverrides": @{provider.client: @"block"}};
    provider.evidenceCount = 32;
    provider.evidenceWindow = NSProcessInfo.processInfo.systemUptime + 10;
    s.identifier = NSUUID.UUID;
    [provider handleNewFlow:flow];
    assert(!provider.meters.count && [provider.awaitingData objectForKey:s.identifier]);
    allowLocalMeter(provider);
    s.identifier = NSUUID.UUID;
    [provider handleNewFlow:flow];
    [provider handleOutboundDataFromFlow:flow readBytesStartOffset:0 readBytes:[NSMutableData dataWithLength:262144]];
    assert(!provider.meters.count && [provider meterFor:s.identifier].finished && [flows(501).firstObject[@"sent"] intValue] == 262144);
    [PGStoreFeedServer.shared reset];
    // Greater than capacity, without a single OS close. Terminal passes
    // must not consume active slots or prevent the next short-flow measurement.
    for (int i = 0; i < 2050; ++i) {
        @autoreleasepool {
            s.identifier = NSUUID.UUID;
            [provider handleNewFlow:flow];
            assert(provider.meters.count == 1);
            [provider handleInboundDataCompleteForFlow:flow];
            [provider handleOutboundDataCompleteForFlow:flow];
            assert(!provider.meters.count);
            if (i % 500 == 0) [PGStoreFeedServer.shared reset];
        }
    }
    for (int i = 0; i < 2050; ++i) {
        s.identifier = NSUUID.UUID;
        [provider handleNewFlow:flow];
    }
    assert(provider.meters.count == 2048 && !provider.meters[s.identifier]);
    checkDirect(provider, s, YES);
    s.remoteEndpoint = [NWHostEndpoint endpointWithHostname:@"192.0.2.1" port:@"443"];
    checkDirect(provider, s, YES);
}

int main(int argc, const char **argv) {
    @autoreleasepool {
        ObservationProvider *provider = class_createInstance(ObservationProvider.class, 0);
        provider.meters = [NSMutableDictionary new];
        provider.finishedMeters = [NSCache new];
        provider.finishedMeters.countLimit = 2048;
        provider.closedMeters = [NSCache new];
        provider.closedMeters.countLimit = 2048;
        provider.sessions = [NSMutableDictionary new];
        provider.observedOwners = [NSCache new];
        provider.config = [NEFilterProviderConfiguration new];
        provider.config.vendorConfiguration = @{@"observeLocalFlows": @YES};
        provider.client = @"org.thunderguard.qa.peer-app";
        ObservationSocket *socket = [ObservationSocket new];
        socket.identifier = NSUUID.UUID;
        socket.remoteEndpoint = [NWHostEndpoint endpointWithHostname:@"127.0.0.1" port:@"53"];
        socket.socketProtocol = IPPROTO_UDP;
        socket.sourceProcessAuditToken = token(65, 264);
        NEFilterFlow *flow = (NEFilterFlow *)socket;
        assert(![provider observedOwner:flow][@"isDelegated"]);
        socket.sourceAppAuditToken = socket.sourceProcessAuditToken;
        assert([[provider observedOwner:flow][@"isDelegated"] isEqual:@NO]);
        socket.sourceAppAuditToken = token(501, 27219);
        if (argc == 2 && !strcmp(argv[1], "--direct")) {
            directTraffic(provider, socket);
            return 0;
        }
        if (argc == 2 && !strcmp(argv[1], "--offsets")) {
            offsetRegression(provider, socket);
            return 0;
        }
        if (argc == 2 && !strcmp(argv[1], "--peer-close")) {
            peerClose(provider, socket);
            return 0;
        }
        if (argc == 2 && !strcmp(argv[1], "--close-burst")) {
            closeBurst(provider, socket);
            return 0;
        }
        if (argc == 2 && !strcmp(argv[1], "--edges")) {
            meterEdges(provider, socket);
            return 0;
        }
        if (argc == 2 && (!strcmp(argv[1], "--meter") || !strcmp(argv[1], "--loopback"))) {
            meterBurst(provider, socket, !strcmp(argv[1], "--loopback"));
            return 0;
        }
        BOOL mixed = argc == 2 && !strcmp(argv[1], "--mixed");
        if (mixed || (argc == 2 && !strcmp(argv[1], "--burst"))) {
            socket.socketProtocol = IPPROTO_TCP;
            socket.sourceProcessAuditToken = socket.sourceAppAuditToken;
            socket.remoteEndpoint = [NWHostEndpoint endpointWithHostname:@"127.0.0.1" port:@"63242"];
            for (int i = 0; i < 24; ++i) {
                socket.identifier = NSUUID.UUID;
                NEFilterNewFlowVerdict *v = [provider handleNewFlow:flow];
                assert(v.shouldReport && v.statisticsReportFrequency == NEFilterReportFrequencyMedium);
                ObservationReport *r = [ObservationReport new];
                r.flow = flow;
                r.bytesInboundCount = 65536;
                r.bytesOutboundCount = 16384;
                // 21 close-only, 3 with a zero close after nonzero statistics.
                if (i % 8 == 0) {
                    r.event = NEFilterReportEventStatistics;
                    [provider handleReport:(NEFilterReport *)r];
                    r.bytesInboundCount = r.bytesOutboundCount = 0;
                }
                r.event = NEFilterReportEventFlowClosed;
                [provider handleReport:(NEFilterReport *)r];
            }
            if (mixed) {
                // Keep a TCP socket active alongside the completed burst.
                socket.identifier = NSUUID.UUID;
                socket.remoteEndpoint = [NWHostEndpoint endpointWithHostname:@"127.0.0.1" port:@"63243"];
                assert([provider handleNewFlow:flow].shouldReport);
                ObservationReport *active = [ObservationReport new];
                active.flow = flow;
                active.event = NEFilterReportEventStatistics;
                active.bytesInboundCount = 4096;
                active.bytesOutboundCount = 1024;
                [provider handleReport:(NEFilterReport *)active];
                for (NSString *direction in @[@"upload", @"download"]) {
                    [PGStoreFeedServer.shared recordBlock:@{
                        @"app": provider.client, @"process": @"TonTonPeerProbe", @"address": @"127.0.0.1",
                        @"port": @"63244", @"direction": direction, @"reason": @"bt-file",
                        @"detail": @"piece", @"timestamp": @(NSDate.date.timeIntervalSince1970)
                    } forUser:501];
                }
            }
            [NSFileHandle.fileHandleWithStandardOutput writeData:[[PGStoreFeedServer shared] snapshotForUser:501]];
            return 0;
        }
        assert([provider handleNewFlow:flow].shouldReport);
        provider.client = nil; // short-lived app exited before statistics arrived
        ObservationReport *report = [ObservationReport new];
        report.flow = flow;
        report.event = NEFilterReportEventStatistics;
        report.bytesInboundCount = 100;
        [provider handleReport:(NEFilterReport *)report];
        NSDictionary *first = flows(501).firstObject;
        assert([first[@"app"] isEqual:@"org.thunderguard.qa.peer-app"]);
        assert([first[@"name"] isEqual:@"mDNSResponder"]);
        assert([first[@"pid"] intValue] == 264 && [first[@"isDelegated"] isEqual:@YES]);
        assert([first[@"startedAt"] doubleValue] > 0 && flows(502).count == 0);
        report.event = NEFilterReportEventFlowClosed;
        report.bytesInboundCount = 230;
        [provider handleReport:(NEFilterReport *)report];
        assert(flows(501).count == 1 && [flows(501).firstObject[@"received"] intValue] == 230);
        assert(![provider.observedOwners objectForKey:socket.identifier]);
        // A delayed statistics report after close can lack the source identity.
        // Preserve the close and both independent byte maxima.
        report.event = NEFilterReportEventStatistics;
        report.bytesInboundCount = 0;
        report.bytesOutboundCount = 87;
        [provider handleReport:(NEFilterReport *)report];
        assert(flows(501).firstObject[@"closed"] == (__bridge id)kCFBooleanTrue);
        report.event = NEFilterReportEventFlowClosed;
        report.bytesInboundCount = 0;
        report.bytesOutboundCount = 0;
        [provider handleReport:(NEFilterReport *)report];
        NSDictionary *merged = flows(501).firstObject;
        assert([merged[@"received"] intValue] == 230 && [merged[@"sent"] intValue] == 87);
        assert([merged[@"app"] isEqual:first[@"app"]] && [merged[@"startedAt"] isEqual:first[@"startedAt"]]);
        assert([merged[@"closed"] boolValue] && [merged[@"counterRegressed"] boolValue]);
        // Even an identical flow UUID may not mix counters between users.
        PGStoreFeedServer *server = PGStoreFeedServer.shared;
        [server recordFlow:socket.identifier forUser:502 fields:@{@"received": @1, @"sent": @2}];
        assert([flows(502).firstObject[@"received"] intValue] == 1);
        assert([flows(501).firstObject isEqual:merged]);
        provider.config.vendorConfiguration = @{@"observeLocalFlows": @NO};
        socket.identifier = NSUUID.UUID;
        [provider handleNewFlow:flow];
        assert(![provider.observedOwners objectForKey:socket.identifier]);
        [provider handleReport:(NEFilterReport *)report];
        assert(flows(501).count == 1);
        [NSFileHandle.fileHandleWithStandardOutput writeData:[[PGStoreFeedServer shared] snapshotForUser:501]];
    }
    return 0;
}
