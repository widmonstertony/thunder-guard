#import <Foundation/Foundation.h>
#include "DisplayRequest.h"
static NSString *const statePath=@"/var/jb/var/mobile/Library/Caches/TonyNetStatus-state.plist";
static NSDictionary *displayState(void){
    return [NSDictionary dictionaryWithContentsOfURL:[NSURL fileURLWithPath:statePath] error:nil];
}
static BOOL updateDisplay(BOOL value) {
    if(![displayState()[@"guard_display_v1"] boolValue])return NO;
    return PGSendDisplay(value);
}
static BOOL awaitDisplay(BOOL value){
    NSTimeInterval start=NSDate.date.timeIntervalSince1970;
    BOOL sent=updateDisplay(value);
    for(int i=0;i<34;i++) {
        [NSThread sleepForTimeInterval:.25];
        NSDictionary *state=displayState();
        if([state[@"updated_at"] doubleValue]>start && state[@"enabled"] &&
           [state[@"enabled"] boolValue]==value) return YES;
    }
    printf("No acknowledgement for %d (sent=%d)\n",value,sent);
    return NO;
}
static int checkDisplay(void){
    NSDictionary *s=displayState();
    if(![s[@"guard_display_v1"] boolValue] || ![s[@"enabled"] boolValue] || fabs([s[@"updated_at"] doubleValue]-NSDate.date.timeIntervalSince1970)>15)return 2;
    BOOL off=awaitDisplay(NO);
    BOOL on=awaitDisplay(YES);
    printf("display disabled=%d restored=%d\n",off,on);
    return !(off && on);
}
