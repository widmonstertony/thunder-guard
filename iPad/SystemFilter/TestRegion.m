#import "Locations.h"
#include <assert.h>
int main(void){
    @autoreleasepool{
        NSData *v4=[NSData dataWithContentsOfFile:@"SystemFilter/Generated/ip4ranges.bin"];
        NSData *v6=[NSData dataWithContentsOfFile:@"SystemFilter/Generated/ip6ranges.bin"];
        assert(v4.length && v6.length);
        for(NSString *host in @[@"192.168.0.1",@"::ffff:10.0.0.1",@"[::1]",@"fe80::1%en0"])
            assert([PGRegion(host,v4,v6) isEqual:@"local"]);
        for(NSString *host in @[@"invalid",@"203.0.113.4",@"2001:db8::5",@""])
            assert([PGRegion(host,v4,v6) isEqual:@"unknown"]);
        assert([PGRegion(@"8.8.8.8",v4,v6) isEqual:@"US"]);
        assert(![PGRegion(@"2001:4860:4860::8888",v4,v6) isEqual:@"unknown"]);
        NSMutableDictionary *a=[NSMutableDictionary new];
        PGRegionEvent(a,@"US",NO,NSDate.date);
        PGRegionEvent(a,@"US",YES,NSDate.date);
        PGRegionEvent(a,@"local",NO,NSDate.date);
        assert([a[@"regions"][@"US"][@"observed"] intValue]==1);
        assert([a[@"regions"][@"US"][@"blocked"] intValue]==1);
        assert([a[@"regions"][@"local"][@"blocked"] intValue]==0);
        for(int i=0;i<55;i++)PGRegionEvent(a,@(i).stringValue,NO,NSDate.date);
        assert([a[@"regions"] count]==48);
        puts("PASS: IPv4, IPv6, local, unknown, regional counts and retention");
    }
}
