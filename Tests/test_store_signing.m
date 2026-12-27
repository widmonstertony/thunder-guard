#import "../P2PGuard/Store/StoreFeedSigning.h"
#import <Security/Security.h>
#include <assert.h>

static SecRequirementRef compile(NSString *text) {
    SecRequirementRef requirement = NULL;
    assert(text && SecRequirementCreateWithString((__bridge CFStringRef)text, 0, &requirement) == errSecSuccess);
    return requirement;
}

static OSStatus check(SecCodeRef code, NSString *text) {
    SecRequirementRef requirement = compile(text);
    OSStatus result = SecCodeCheckValidity(code, 0, requirement);
    CFRelease(requirement);
    return result;
}

// Optional live check against existing TestFlight processes. Never launches them.
int main(int argc, const char **argv) {
    @autoreleasepool {
        assert(argc == 1 || argc == 4);
        NSString *team = argc == 4 ? @(argv[1]) : @"TESTTEAM01";
        NSArray *ids = @[@"org.thunderguard.firewall.store", @"org.thunderguard.firewall.store.filter"];
        for (PGStorePeer peer = PGStorePeerHost; peer <= PGStorePeerFilter; ++peer) {
            NSString *identifier = ids[peer];
            PGStorePeer opposite = peer == PGStorePeerHost ? PGStorePeerFilter : PGStorePeerHost;
            NSString *text = PGStorePeerRequirement(peer, team, identifier);
            CFRelease(compile(text));
            assert([text containsString:@"anchor apple generic"]);
            assert([text containsString:@"1.2.840.113635.100.6.1.25.1] exists"]);
            assert([text containsString:@"1.2.840.113635.100.6.1.9] exists"]);
            assert([text containsString:@"com.apple.developer.team-identifier"]);
            assert([text containsString:@"com.apple.application-identifier"]);
#if DEBUG
            assert([text containsString:@"subject.OU"]);
#else
            assert(![text containsString:@"subject.OU"]);
            assert(![text containsString:@"1.2.840.113635.100.6.1.12]"]);
#endif
            assert(!PGStorePeerRequirement(opposite, team, identifier));
            assert(!PGStorePeerRequirement(peer, team, nil));
            assert(!PGStorePeerRequirement(peer, nil, identifier));
            assert(!PGStorePeerRequirement(peer, team, [identifier stringByAppendingString:@"\" or true"]));
            for (NSString *bad in @[@"", @"TEAM", @"1234567890X", @"testteam01", @"123456789\""])
                assert(!PGStorePeerRequirement(peer, bad, identifier));

            if (argc == 4) {
                SecCodeRef code = NULL;
                NSDictionary *attrs = @{(__bridge NSString *)kSecGuestAttributePid: @(atoi(argv[peer + 2]))};
                assert(SecCodeCopyGuestWithAttributes(NULL, (__bridge CFDictionaryRef)attrs, 0, &code) == 0);
                NSString *old = [NSString stringWithFormat:
                    @"anchor apple generic and identifier \"%@\" and certificate leaf[subject.OU] = %@", identifier, team];
                OSStatus valid = check(code, text);
                OSStatus wrongTeam = check(code, PGStorePeerRequirement(peer, @"OTHERTEAM0", identifier));
                OSStatus wrongRole = check(code, PGStorePeerRequirement(opposite, team, ids[opposite]));
                NSString *wrongApp = [text stringByReplacingOccurrencesOfString:
                    [team stringByAppendingFormat:@".%@", identifier] withString:@"OTHERTEAM0.invalid.app"];
                NSString *wrongEntitlement = [text stringByReplacingOccurrencesOfString:
                    [NSString stringWithFormat:@"= \"%@\"", team] withString:@"= \"OTHERTEAM0\""];
                assert(check(code, wrongApp) == errSecCSReqFailed);
                assert(check(code, wrongEntitlement) == errSecCSReqFailed);
                printf("%s old=%d new=%d wrongTeam=%d wrongRole=%d\n", identifier.UTF8String,
                       (int)check(code, old), (int)valid, (int)wrongTeam, (int)wrongRole);
                assert(valid == 0 && wrongTeam == errSecCSReqFailed && wrongRole == errSecCSReqFailed);
                CFRelease(code);
            }
        }
    }
    return 0;
}
