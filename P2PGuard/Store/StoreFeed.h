#import <Foundation/Foundation.h>

@interface PGStoreFeedServer : NSObject
+ (instancetype)shared;
- (void)start;
- (void)reset;
- (void)recordFlow:(NSUUID *)flow forUser:(uid_t)user fields:(NSDictionary *)fields;
- (void)recordFlow:(NSUUID *)flow forUser:(uid_t)user fields:(NSDictionary *)fields
          measured:(NSArray<NSNumber *> *)measured provisional:(BOOL)provisional;
- (void)recordBlock:(NSDictionary *)event forUser:(uid_t)user;
@end
