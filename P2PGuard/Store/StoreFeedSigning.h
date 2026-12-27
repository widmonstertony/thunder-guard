#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, PGStorePeer) { PGStorePeerHost, PGStorePeerFilter };

// Apple re-signs TestFlight builds. Its leaf OU identifies the distribution
// channel, so bind the team and exact peer to the signed entitlements instead.
static inline NSString *_Nullable PGStorePeerRequirement(PGStorePeer peer, NSString *_Nullable team,
                                                          NSString *_Nullable identifier) {
    if (![team isKindOfClass:NSString.class] || team.length != 10 ||
        [team rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:
            @"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"].invertedSet].location != NSNotFound ||
        ![identifier isKindOfClass:NSString.class] ||
        ![identifier isEqualToString:(peer == PGStorePeerFilter ? @"org.thunderguard.firewall.store.filter"
                                                              : @"org.thunderguard.firewall.store")]) return nil;

    NSString *channels = @"certificate leaf[field.1.2.840.113635.100.6.1.25.1] exists "
                          "or certificate leaf[field.1.2.840.113635.100.6.1.9] exists";
#if DEBUG
    channels = [channels stringByAppendingFormat:
        @" or (certificate 1[field.1.2.840.113635.100.6.2.1] exists "
         "and certificate leaf[field.1.2.840.113635.100.6.1.12] exists "
         "and certificate leaf[subject.OU] = \"%@\")", team];
#endif
    return [NSString stringWithFormat:
        @"anchor apple generic and identifier \"%@\" "
         "and entitlement[\"com.apple.developer.team-identifier\"] = \"%@\" "
         "and entitlement[\"com.apple.application-identifier\"] = \"%@.%@\" "
         "and (%@)", identifier, team, team, identifier, channels];
}

NS_ASSUME_NONNULL_END
