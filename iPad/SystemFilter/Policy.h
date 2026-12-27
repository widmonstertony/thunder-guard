#import <Foundation/Foundation.h>
static inline NSURL *PGFile(NSString *name){
    NSURL *root=[NSFileManager.defaultManager containerURLForSecurityApplicationGroupIdentifier:@"group.org.thunderguard.ipad.system"];
    return [root URLByAppendingPathComponent:name];
}
static inline NSDictionary *PGRead(NSString *file){
    NSURL *u=PGFile(file);
    return u?([NSDictionary dictionaryWithContentsOfURL:u error:nil]?:@{}):@{};
}
static inline BOOL PGSelected(NSDictionary *rules,NSString *source){
    return source.length>0 && [rules[source] isEqual:@YES];
}
