#import <UIKit/UIKit.h>
NS_ASSUME_NONNULL_BEGIN
NSArray<NSDictionary<NSString *,NSString *> *> *PGApplicationCatalog(void);
UIImage * _Nullable PGApplicationImage(NSString *bundleID);
UIViewController *PGToolsPanel(void);
NSArray<NSNumber *> *PGInterfaceBytes(void);
NS_ASSUME_NONNULL_END
