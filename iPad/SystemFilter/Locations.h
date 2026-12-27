#pragma once
#import <Foundation/Foundation.h>
#include <arpa/inet.h>

// Only a country/region code crosses the lookup boundary. No raw endpoint is saved.
static inline NSString *PGRegion(NSString *host, NSData *v4, NSData *v6){
    if(!host.length)return @"unknown";
    if([host hasPrefix:@"["] && [host hasSuffix:@"]"])host=[host substringWithRange:NSMakeRange(1,host.length-2)];
    host=[host componentsSeparatedByString:@"%"].firstObject;
    uint8_t ip[16]={0};
    size_t n=4;
    if(inet_pton(AF_INET,host.UTF8String,ip)!=1){
        if(inet_pton(AF_INET6,host.UTF8String,ip)!=1)return @"unknown";
        static const uint8_t mapped[12]={0,0,0,0,0,0,0,0,0,0,255,255};
        if(!memcmp(ip,mapped,12))memmove(ip,ip+12,4);else n=16;
    }
    if(n==4){
        uint8_t a=ip[0],b=ip[1];
        if(!a || a==10 || a==127 || a>=224 || (a==169 && b==254) || (a==172 && b>=16 && b<=31) ||
           (a==192 && b==168) || (a==100 && b>=64 && b<=127))return @"local";
        if((a==192 && b==0 && ip[2]==2)||(a==198 && b==51 && ip[2]==100)||(a==203 && b==0 && ip[2]==113))return @"unknown";
    }else{
        struct in6_addr addr;memcpy(&addr,ip,sizeof addr);
        if((ip[0]&254)==252 || IN6_IS_ADDR_LOOPBACK(&addr) || IN6_IS_ADDR_LINKLOCAL(&addr) ||
              IN6_IS_ADDR_MULTICAST(&addr) || IN6_IS_ADDR_UNSPECIFIED(&addr))return @"local";
        if(!memcmp(ip,"\x20\x01\x0d\xb8",4))return @"unknown";
    }
    NSData *ranges=n==4?v4:v6;
    const uint8_t *data=ranges.bytes;
    size_t width=2*n+2;
    if(!data || ranges.length%width)return @"unknown";
    size_t lo=0,hi=ranges.length/width;
    while(lo<hi){
        size_t mid=lo+(hi-lo)/2;
        const uint8_t *row=data+width*mid;
        if(memcmp(ip,row,n)<0)hi=mid;
        else if(memcmp(ip,row+n,n)>0)lo=mid+1;
        else {
            NSString *cc=[[NSString alloc] initWithBytes:row+2*n length:2 encoding:NSASCIIStringEncoding];
            return cc.length==2 && ![cc isEqualToString:@"ZZ"]?cc:@"unknown";
        }
    }
    return @"unknown";
}
static inline void PGRegionEvent(NSMutableDictionary *info, NSString *code, BOOL blocked, NSDate *time){
    NSMutableDictionary *regions=[info[@"regions"] mutableCopy]?:[NSMutableDictionary new];
    NSMutableDictionary *item=[regions[code] mutableCopy]?:[NSMutableDictionary new];
    NSString *key=blocked?@"blocked":@"observed";
    item[key]=@([item[key] unsignedLongLongValue]+1);
    item[@"last"]=time;
    if(blocked)item[@"lastBlock"]=time;
    regions[code]=item;
    if(regions.count>48){
        NSString *oldest=nil;
        for(NSString *other in regions){
            if([other isEqual:code])continue;
            if(!oldest || [regions[other][@"last"] compare:regions[oldest][@"last"]]==NSOrderedAscending)oldest=other;
        }
        if(oldest)[regions removeObjectForKey:oldest];
    }
    info[@"regions"]=regions;
}
