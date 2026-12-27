#import "DashboardBridge.h"
#import <objc/message.h>

// iOS / iPadOS community build. Ask the system for display metadata. No bundle files,
// data containers, app documents, remote icon services or private entitlements.
static id value(id obj, NSString *property) {
    SEL sel=NSSelectorFromString(property);
    if(![obj respondsToSelector:sel])return nil;
    return ((id(*)(id,SEL))objc_msgSend)(obj,sel);
}
static NSString *str(id obj,NSString *property) {
    id answer=value(obj,property);
    return [answer isKindOfClass:NSString.class]?answer:nil;
}
NSArray *PGApplicationCatalog(void){
    NSMutableArray *items=[NSMutableArray array];
    @try{
        id workspace=value(NSClassFromString(@"LSApplicationWorkspace"),@"defaultWorkspace");
        NSArray *list=value(workspace,@"allInstalledApplications");
        if(![list isKindOfClass:NSArray.class])return @[];
        for(id proxy in list) @autoreleasepool {
            @try{
                NSString *bid=str(proxy,@"bundleIdentifier");
                if(!bid.length || [bid isEqual:NSBundle.mainBundle.bundleIdentifier])continue;
                NSString *name=str(proxy,@"localizedName");
                if(!name.length)continue;
                NSString *kind=str(proxy,@"applicationType");
                NSString *team=str(proxy,@"teamID")?:@"";
                [items addObject:@{@"bundle":bid,@"name":name,@"team":team,@"kind":kind?:@""}];
            }@catch(NSException *exception){continue;}
        }
    }@catch(NSException *exception){return @[];}
    return items;
}

UIImage *PGApplicationImage(NSString *bundleID) {
    if(!bundleID.length)return nil;
    @try{
        Class cls=UIImage.class;
        SEL icon=NSSelectorFromString(@"_applicationIconImageForBundleIdentifier:format:scale:");
        if([cls respondsToSelector:icon]){
            id result=((id(*)(id,SEL,NSString *,NSInteger,CGFloat))objc_msgSend)(cls,icon,bundleID,0,UIScreen.mainScreen.scale);
            if([result isKindOfClass:UIImage.class] && [(UIImage *)result size].width>0)return result;
        }
    }@catch(NSException *exception){return nil;}
    return nil;
}
