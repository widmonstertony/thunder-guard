// Rootless iOS local firewall. No proxy, injection, traffic export or packet logs.
// XNU 8796 NECP session and CFIL message ABI. Local, user-selected app PIDs only.
#import "../../Direct/Route.h"
#import "../../SystemFilter/Locations.h"
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <unistd.h>
#include <dlfcn.h>
#include <poll.h>
#include <signal.h>
#include <errno.h>
#if __has_include(<sys/kern_control.h>) && __has_include(<sys/sys_domain.h>)
#include <sys/sys_domain.h>
#include <sys/kern_control.h>
#else
#define SYSPROTO_CONTROL 2
struct ctl_info { uint32_t ctl_id; char ctl_name[96]; };
#define CTLIOCGINFO _IOWR('N', 3, struct ctl_info)
struct sockaddr_ctl { uint8_t sc_len,sc_family; uint16_t ss_sysaddr;
    uint32_t sc_id,sc_unit,sc_reserved[5]; };
#endif
#define ROOT @"/var/jb/var/lib/tonton-p2pguard/"
#define QAID @"org.thunderguard.qa.direct"
typedef struct { uint32_t size,version,kind,op; uint64_t sid; } Header;
typedef struct { Header hdr; uint64_t inPass,inPeek,outPass,outPeek; uint32_t stats; } Reply;
_Static_assert(sizeof(Reply)==64,"unexpected CFIL layout");
static int ctl=-1,session=-1;
static int (*openSession)(int);
static int (*action)(int,uint32_t,void*,size_t,void*,size_t);
static int (*listpids)(void*,int);
static int (*pidpath)(int,void*,uint32_t);
static uint32_t const unit=1u<<26;
static NSMutableDictionary *flows,*events,*paths;
static NSDictionary *owners,*selection;
static NSData *v4,*v6;
static volatile sig_atomic_t stopping;
static NSString *fault;
static BOOL dirty;
static void stop(int sig){(void)sig;stopping=1;}
static BOOL connectFilter(void){
    struct ctl_info i={.ctl_name="com.apple.content-filter"};
    ctl=socket(PF_SYSTEM,SOCK_DGRAM,SYSPROTO_CONTROL);
    if(ctl<0 || ioctl(ctl,CTLIOCGINFO,&i))return NO;
    struct sockaddr_ctl sa={.sc_len=sizeof(sa),.sc_family=AF_SYSTEM,.ss_sysaddr=2,.sc_id=i.ctl_id};
    uint32_t preserve=1;
    return connect(ctl,(void*)&sa,sizeof(sa))==0 &&
        setsockopt(ctl,SYSPROTO_CONTROL,1,&unit,sizeof(unit))==0 &&
        setsockopt(ctl,SYSPROTO_CONTROL,3,&preserve,sizeof(preserve))==0;
}
static NSDictionary *readRules(void){
    int fd=open("/var/jb/var/lib/tonton-p2pguard/request/Rules.plist",O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if(fd<0)return @{};
    struct stat s;uint8_t buf[16384];ssize_t n=-1;
    if(!fstat(fd,&s) && S_ISREG(s.st_mode) && s.st_uid==501 && s.st_nlink==1 && s.st_size>0 && s.st_size<=(off_t)sizeof buf)
        n=read(fd,buf,s.st_size);
    close(fd);
    if(n<=0 || n!=s.st_size)return @{};
    id d=[NSPropertyListSerialization propertyListWithData:[NSData dataWithBytes:buf length:n] options:0 format:NULL error:nil];
    if(![d isKindOfClass:NSDictionary.class] || [d count]>65)return @{};
    for(NSString *k in d)if(![k isKindOfClass:NSString.class] || !k.length || k.length>255 || ![d[k] isKindOfClass:NSNumber.class])return @{};
    return d;
}
static NSString *executable(pid_t pid){
    char path[4096]={0};
    if(pid<=1 || pidpath(pid,path,sizeof path)<=0)return nil;
    return [NSString stringWithUTF8String:path];
}
static NSString *identity(NSString *exe){
    if(!exe.length)return nil;
#ifdef PG_DIRECT_QA
    if([exe.lastPathComponent isEqual:@"pg-fixture-client"] &&
       [exe isEqual:[@"/var/jb/usr/libexec/pg-fixture-client" stringByResolvingSymlinksInPath]])return QAID;
#endif
    NSString *dir=exe.stringByDeletingLastPathComponent;
    if(![dir.pathExtension isEqual:@"app"] ||
       !([dir hasPrefix:@"/private/var/containers/Bundle/Application/"] ||
         [dir hasPrefix:@"/var/containers/Bundle/Application/"]))return nil;
    if(![[NSUUID alloc]initWithUUIDString:dir.stringByDeletingLastPathComponent.lastPathComponent])return nil;
    NSDictionary *info=[NSDictionary dictionaryWithContentsOfURL:[NSURL fileURLWithPath:[dir stringByAppendingPathComponent:@"Info.plist"]] error:nil];
    NSString *bid=info[@"CFBundleIdentifier"];
    if(![bid isKindOfClass:NSString.class] || [bid hasPrefix:@"com.apple."] || [bid isEqual:@"org.thunderguard.ipad"] ||
       ![info[@"CFBundleExecutable"] isEqual:exe.lastPathComponent])return nil;
    return bid;
}
static NSDictionary *targets(void){
    if(![selection[@"_enabled"] boolValue] || selection.count<=1){[paths removeAllObjects];return @{};}
    pid_t pids[4096];
    int count=listpids(pids,sizeof pids);
    if(count<0 || count>=4096){fault=@"无法匹配应用进程";return @{};}
    NSMutableDictionary *found=[NSMutableDictionary new], *live=[NSMutableDictionary new];
    for(int i=0;i<count;i++){
        NSNumber *key=@(pids[i]);
        // Cache a negative match for the PID lifetime, never the path or name of unrelated apps.
        if(paths[key]==NSNull.null){live[key]=NSNull.null;continue;}
        NSString *exe=executable(pids[i]);
        NSString *bid=exe?identity(exe):nil;
        if(bid && [selection[bid] boolValue]){
            live[key]=exe;found[key]=bid;
        }else if(exe)live[key]=NSNull.null;
    }
    paths=live;
    return found;
}
static BOOL replacePolicies(NSDictionary *next){
    int tmp=openSession(0);
    if(tmp<0)return NO;
    for(NSNumber *num in next){
        pid_t pid=num.intValue;
        // Every policy requires a positive PID. Never install a default rule.
        // TCP must attach at connect time, before the local address exists.
        // Exclude delegated platform flows such as the system web renderer.
        // Keep previously established connections when changing the selection.
        for(int idx=0;idx<2;idx++){
            uint8_t policy[]={2,4,0,0,0,1,0,0,0, 3,6,0,0,0,6,0,0,0,0,0,
                              3,4,0,0,0,19,0,0,0, 3,2,0,0,0,32,1, 4,5,0,0,0,5,0,0,0,0};
            policy[5]=idx+1;
            policy[27]=idx?IPPROTO_UDP:IPPROTO_TCP;
            uint32_t ident=0,result=unit|0x20000000u;
            memcpy(policy+16,&pid,4);memcpy(policy+42,&result,4);
            if(pid<=1 || ![selection[next[num]] boolValue] ||
               action(tmp,1,policy,sizeof policy,&ident,4)!=0 || !ident){close(tmp);return NO;}
        }
    }
    if(action(tmp,4,NULL,0,NULL,0)){close(tmp);return NO;}
    if(session>=0)close(session);
    session=tmp;owners=next;
    return YES;
}
@interface PGConnection:NSObject
@property(nonatomic,strong) PGRoute *route;
@property(nonatomic,copy) NSString *source,*country;
@property(nonatomic) uint64_t incoming,outgoing;
@property(nonatomic) BOOL udp;
@end
@implementation PGConnection
@end
static void note(PGConnection *f,PGAction verdict){
    NSMutableDictionary *d=[events[f.source] mutableCopy]?:[NSMutableDictionary new];
    NSDate *now=NSDate.date;
    d[@"seen"]=now;d[@"reportBuild"]=@"24";
    BOOL block=verdict!=PGPeek;
    if(block){
        NSString *key=verdict==PGBlockUpload?@"up":verdict==PGBlockDownload?@"down":@"other";
        d[key]=@([d[key] unsignedLongLongValue]+1);
        d[@"drops"]=@([d[@"drops"] unsignedLongLongValue]+1);d[@"lastDrop"]=now;
    }else{
        d[@"connections"]=d[@"checked"]=@([d[@"checked"] unsignedLongLongValue]+1);
        d[@"lastCheck"]=now;d[@"checkBuild"]=@"24";
    }
    PGRegionEvent(d,f.country,block,now);
    events[f.source]=d;dirty=YES;
}
static NSString *country(const uint8_t *address){
    char text[INET6_ADDRSTRLEN];
    int af=address[1];
    if(af!=AF_INET && af!=AF_INET6)return @"unknown";
    if(!inet_ntop(af,address+(af==AF_INET?4:8),text,sizeof text))return @"unknown";
    return PGRegion([NSString stringWithUTF8String:text],v4,v6);
}
static BOOL allow(uint64_t sid){
    Reply r={{sizeof(r),1,2,16,sid},UINT64_MAX,UINT64_MAX,UINT64_MAX,UINT64_MAX,0};
    return send(ctl,&r,sizeof r,0)==sizeof r;
}
static BOOL process(void){
    static uint8_t buffer[131072];
    ssize_t n=recv(ctl,buffer,sizeof buffer,0);
    if(n<0 && (errno==EINTR || errno==EAGAIN))return YES;
    if(n<(ssize_t)sizeof(Header))return NO;
    Header h;memcpy(&h,buffer,sizeof h);
    if(h.size!=n || h.version!=1 || h.kind!=1)return NO;
    NSNumber *sid=@(h.sid);
    PGConnection *f=flows[sid];
    Reply r={{sizeof(r),1,2,16,h.sid},0,0,0,0,0};
    PGAction result=PGPeek;
    if(h.op==2){[flows removeObjectForKey:sid];return YES;}
    if(h.op==1){
        if(n<140 || flows.count>=2048)return allow(h.sid);
        pid_t pid,effective;int type;memcpy(&pid,buffer+40,4);memcpy(&effective,buffer+44,4);memcpy(&type,buffer+28,4);
        NSString *bid=owners[@(pid)];
        if(!bid || (effective>0 && pid!=effective) || ![selection[bid] boolValue] ||
           ![executable(pid) isEqual:paths[@(pid)]] || (type!=SOCK_STREAM && type!=SOCK_DGRAM))return allow(h.sid);
        f=[PGConnection new];f.source=bid;f.udp=type==SOCK_DGRAM;
        f.country=country(buffer+(buffer[136]?108:80));
        f.route=f.udp?[[PGRoute alloc]initWithDatagramSource:bid rules:selection]:
            [[PGRoute alloc]initWithSystemSource:bid tcp:YES rules:selection];
        if(!f.route.filtered)return allow(h.sid);
        flows[sid]=f;
    }else if(h.op==3 || h.op==4){
        if(!f || n<136)return allow(h.sid);
        BOOL incoming=h.op==4;
        uint64_t start,end;memcpy(&start,buffer+80,8);memcpy(&end,buffer+88,8);
        if(end<start || end-start!=(uint64_t)n-136){[flows removeObjectForKey:sid];return allow(h.sid);}
        NSData *bytes=[NSData dataWithBytesNoCopy:buffer+136 length:end-start freeWhenDone:NO];
        PGRouteDecision d=[f.route consume:bytes offset:start incoming:incoming];
        if(d.action==PGPass){[flows removeObjectForKey:sid];return allow(h.sid);}
        if(d.action==PGPeek){
            if(incoming)f.incoming+=d.pass;else f.outgoing+=d.pass;
        }else{r.hdr.op=17;result=d.action;[flows removeObjectForKey:sid];}
    }else return YES;
    r.inPass=f.incoming;r.outPass=f.outgoing;
    r.inPeek=f.incoming+65535;r.outPeek=f.outgoing+65535;
    if(send(ctl,&r,sizeof r,0)!=sizeof r)return NO;
    if(h.op==1 || result!=PGPeek)note(f,result);
    return YES;
}
static void syncRules(void){
    NSDictionary *next=readRules();
    if(![next isEqual:selection]){
        selection=next;[paths removeAllObjects];dirty=YES;
        for(NSNumber *key in flows.allKeys){
            PGConnection *f=flows[key];
            if(![selection[@"_enabled"] boolValue] || ![selection[f.source] boolValue]){
                allow(key.unsignedLongLongValue);[flows removeObjectForKey:key];
            }
        }
    }
    NSDictionary *matches=targets();
    if(session<0 || ![matches isEqual:owners]){
        if(!replacePolicies(matches)){fault=@"无法应用所选进程规则";return;}
        dirty=YES;
    }
}
static void save(void){
    if(dirty){
        [events writeToURL:[NSURL fileURLWithPath:ROOT @"Events.plist"] error:nil];dirty=NO;
    }
    NSDictionary *state=@{@"date":NSDate.date,@"rules":selection?:@{},@"problem":fault?:@"",@"active":owners.allValues?:@[],@"version":@"24"};
    [state writeToURL:[NSURL fileURLWithPath:ROOT @"State.plist"] error:nil];
}
int main(void){@autoreleasepool{
    signal(SIGTERM,stop);signal(SIGINT,stop);signal(SIGPIPE,SIG_IGN);umask(0027);
    paths=[NSMutableDictionary new];flows=[NSMutableDictionary new];owners=@{};
    events=[[NSDictionary dictionaryWithContentsOfURL:[NSURL fileURLWithPath:ROOT @"Events.plist"] error:nil] mutableCopy]?:[NSMutableDictionary new];
    v4=[NSData dataWithContentsOfFile:@"/var/jb/usr/share/tonton-p2pguard/ip4ranges.bin" options:NSDataReadingMappedIfSafe error:nil];
    v6=[NSData dataWithContentsOfFile:@"/var/jb/usr/share/tonton-p2pguard/ip6ranges.bin" options:NSDataReadingMappedIfSafe error:nil];
    openSession=dlsym(RTLD_DEFAULT,"necp_session_open");action=dlsym(RTLD_DEFAULT,"necp_session_action");
    listpids=dlsym(RTLD_DEFAULT,"proc_listallpids");pidpath=dlsym(RTLD_DEFAULT,"proc_pidpath");
    if(!action || !openSession || !listpids || !pidpath || !connectFilter())fault=@"设备未开放过滤服务";
    NSTimeInterval scan=0,write=0;
    while(!stopping && !fault)@autoreleasepool{
        NSTimeInterval now=NSProcessInfo.processInfo.systemUptime;
        if(now>=scan){syncRules();scan=now+(selection.count>1 && [selection[@"_enabled"] boolValue]?0.25:1);}
        if(now>=write || dirty){if(now>=write || now+1.6>=write){save();write=now+2;}}
        struct pollfd fd={ctl,POLLIN,0};
        int rc=poll(&fd,1,MAX(1,(int)((scan-now)*1000)));
        if(rc>0 && (!(fd.revents&POLLIN) || !process()))fault=@"过滤服务中断";
    }
    if(session>=0)close(session);
    if(ctl>=0)close(ctl);
    if(!fault)fault=@"后台服务已停止";save();
    return 0;
}}
