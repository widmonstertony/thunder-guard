#import <Foundation/Foundation.h>
#include "PeerClassifier.h"

// One full UDP datagram. Never add an unbounded peek to a nonzero pass.
enum { PGDatagramPeek = 65535 };
typedef struct { PGAction action; NSUInteger pass, peek; } PGRouteDecision;
// The caller must supply the source from the OS, never from network data.
// A route is immutable for the lifetime of a socket flow.
@interface PGRoute : NSObject
@property(nonatomic,readonly) BOOL filtered;
@property(nonatomic,readonly,copy) NSString *source;
- (instancetype)initWithSystemSource:(NSString *)source tcp:(BOOL)tcp rules:(NSDictionary *)rules;
- (instancetype)initWithDatagramSource:(NSString *)source rules:(NSDictionary *)rules;
+ (instancetype)forCurrentApplicationWithRules:(NSDictionary *)rules;
- (PGRouteDecision)consume:(NSData *)data offset:(NSUInteger)offset incoming:(BOOL)incoming;
@end
