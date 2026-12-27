#import "Check.h"
#import "Route.h"
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

// Actual loopback TCP. For inbound traffic, classify only after recv,
// before delivering into the receiving application. No proxy or public peers.
static BOOL delivery(PGRoute *route,int fd[2],BOOL incoming,const uint8_t *content,
                     size_t size,size_t offset,PGAction expected){
    uint8_t received[96]={0};
    if(size>sizeof received)return NO;
    int from=fd[incoming],to=fd[!incoming];
    if(incoming && (send(from,content,size,0)!=(ssize_t)size ||
        recv(to,received,size,MSG_WAITALL)!=(ssize_t)size))return NO;
    const uint8_t *p=incoming?received:content;
    PGRouteDecision result=[route consume:[NSData dataWithBytes:p length:size] offset:offset incoming:incoming];
    if(expected==PGPass){
        if(result.pass!=size || (result.action!=PGPass && result.action!=PGPeek))return NO;
        if(!incoming && (send(from,content,size,0)!=(ssize_t)size ||
            recv(to,received,size,MSG_WAITALL)!=(ssize_t)size))return NO;
        return !memcmp(received,content,size);
    }
    if(result.action!=expected || result.pass!=0)return NO;
    if(shutdown(from,SHUT_WR))return NO;
    uint8_t extra;
    return recv(to,&extra,1,0)==0;
}
static BOOL run(NSDictionary *rules,BOOL selected,BOOL incoming,int message){
    PGRoute *route=[PGRoute forCurrentApplicationWithRules:rules];
    if(!route.source.length || selected!=route.filtered)return NO;
    struct sockaddr_in a={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    socklen_t n=sizeof a;
    int l=socket(AF_INET,SOCK_STREAM,0),fd[2]={socket(AF_INET,SOCK_STREAM,0),-1};
    BOOL ok=l>=0 && fd[0]>=0 && !bind(l,(struct sockaddr *)&a,n) &&
        !getsockname(l,(struct sockaddr *)&a,&n) && !listen(l,1) &&
        !connect(fd[0],(struct sockaddr *)&a,n) && (fd[1]=accept(l,NULL,NULL))>=0;
    if(l>=0)close(l);
    for(int j=0;j<2 && ok;j++){
        struct timeval t={1,0};int one=1;
        ok=!setsockopt(fd[j],SOL_SOCKET,SO_RCVTIMEO,&t,sizeof t) &&
           !setsockopt(fd[j],SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof one);
    }
    if(message==0){
        const uint8_t req[]="GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
        const uint8_t res[]="HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nTEST";
        ok=ok && delivery(route,fd,NO,req,sizeof(req)-1,0,PGPass) &&
                 delivery(route,fd,YES,res,sizeof(res)-1,0,PGPass);
    } else {
        uint8_t hs[68]="\023BitTorrent protocol";hs[25]=16;
        const uint8_t meta[]={0,0,0,4,20,0,'d','e'};
        for(int k=0;k<2 && ok;k++){
            ok=delivery(route,fd,k,hs,sizeof hs,0,PGPass) &&
                delivery(route,fd,k,meta,sizeof meta,68,PGPass);
        }
        uint8_t frame[]={0,0,0,13,7,0,0,0,0,0,0,0,0,0,0,0,4};
        frame[4]=message;
        PGAction expected=selected?((incoming==(message==7))?PGBlockDownload:PGBlockUpload):PGPass;
        ok=ok && delivery(route,fd,incoming,frame,sizeof frame,76,expected);
    }
    for(int i=0;i<2;i++)if(fd[i]>=0)close(fd[i]);
    return ok;
}
NSDictionary *PGCheckDirect(void){
    NSString *source=NSBundle.mainBundle.bundleIdentifier;
    if(!source.length)return @{@"ok":@NO,@"error":@"missing source identity"};
    BOOL other=YES,enabled=YES,removed=YES;
    NSDictionary *selected=@{source:@YES};
    for(int i=0;i<2;i++) for(int k=6;k<=7;k++){
        other &= run(@{[source stringByAppendingString:@".other"]:@YES},NO,i,k);
        enabled &= run(selected,YES,i,k);
        removed &= run(@{source:@NO},NO,i,k);
    }
    BOOL http=run(selected,YES,NO,0);
    return @{@"source":source,@"otherRule":@(other),@"selected":@(enabled),
             @"revoked":@(removed),@"HTTP":@(http),@"ok":@(other&&enabled&&removed&&http)};
}
