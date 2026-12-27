// Local IPC. The only operation is showing/hiding the existing speed label.
// The receiver owns its preferences. Only consume fresh, same-user requests.
#import <Foundation/Foundation.h>
#import <unistd.h>
#import <sys/stat.h>
#define PGDisplayMessage "com.tony.netstatus/guard-display"
static NSString *const PGDisplayPath=@"/var/jb/var/mobile/Library/Caches/TonyNetStatus-display.plist";

static inline BOOL PGSendDisplay(BOOL enabled) {
    NSDictionary *request=@{@"enabled":@(enabled), @"time":@(NSDate.date.timeIntervalSince1970)};
    NSData *data=[NSPropertyListSerialization dataWithPropertyList:request format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil];
    NSString *temp=[PGDisplayPath stringByAppendingFormat:@".%@",NSUUID.UUID.UUIDString];
    if(!data || ![NSFileManager.defaultManager createFileAtPath:temp contents:data attributes:@{NSFilePosixPermissions:@0600}])return NO;
    if(rename(temp.fileSystemRepresentation,PGDisplayPath.fileSystemRepresentation)!=0){
        unlink(temp.fileSystemRepresentation); return NO;
    }
    CFNotificationCenterPostNotification(CFNotificationCenterGetDarwinNotifyCenter(),CFSTR(PGDisplayMessage),NULL,NULL,true);
    return YES;
}

static inline NSNumber *PGReadDisplay(void) {
    struct stat st;
    if(lstat(PGDisplayPath.fileSystemRepresentation,&st) || !S_ISREG(st.st_mode) ||
       st.st_uid!=getuid() || (st.st_mode&0077) || st.st_size>512)return nil;
    NSDictionary *request=[NSDictionary dictionaryWithContentsOfURL:[NSURL fileURLWithPath:PGDisplayPath] error:nil];
    NSNumber *value=request[@"enabled"],*time=request[@"time"];
    if(![value isKindOfClass:NSNumber.class] || ![time isKindOfClass:NSNumber.class] ||
       CFGetTypeID((__bridge CFTypeRef)value)!=CFBooleanGetTypeID() ||
       !(fabs(NSDate.date.timeIntervalSince1970-time.doubleValue)<12))return nil;
    return value;
}
