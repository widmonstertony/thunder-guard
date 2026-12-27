#import "Activity.h"
#import "FlowTable.h"
#include <assert.h>

int main(void){
    @autoreleasepool {
        NSString *source=@"A",*other=@"B";
        PGFlowTable *table=[PGFlowTable new];
        PGActivity *activity=[[PGActivity alloc] initWithSnapshot:@{}];
        NSDictionary *rules=@{source:@YES};
        NSDate *time=NSDate.date;
        assert(![activity note:PGRejected source:nil flow:NSUUID.UUID time:time]);
        for(unsigned i=0;i<2048;i++){
            NSUUID *a=NSUUID.UUID,*b=NSUUID.UUID;
            NSUUID *copy=[[NSUUID alloc] initWithUUIDString:a.UUIDString];
            PGRoute *one=[[PGRoute alloc] initWithSystemSource:source tcp:YES rules:rules];
            PGRoute *two=[[PGRoute alloc] initWithSystemSource:other tcp:YES rules:rules];
            [table attach:one to:a];[table attach:two to:b];
            assert([table routeFor:copy]==one);
            assert(![table routeFor:b]);
            assert([activity note:PGInspected source:source flow:a time:time]);
            assert([activity note:PGObserved source:other flow:b time:time]);
            assert([activity note:PGRejected source:source flow:copy time:time]);
            assert(![activity note:PGRejected source:source flow:a time:time]);
            [table close:copy];
            assert(![table routeFor:a]);
        }
        PGActivity *restored=[[PGActivity alloc] initWithSnapshot:[activity.apps copy]];
        assert([restored.apps[source][@"drops"] intValue]==2048);
        assert([restored.apps[source][@"checked"] intValue]==2048);
        assert([restored.apps[other][@"connections"] intValue]==2048);
        assert(!restored.apps[other][@"drops"] && !restored.apps[other][@"checked"]);
        puts("PASS: 2048 paired lifecycle, source isolation, duplicate-report and snapshot cases");
    }
}
