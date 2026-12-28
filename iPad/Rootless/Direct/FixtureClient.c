#include <arpa/inet.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdatomic.h>
#include <errno.h>
#include <signal.h>
#include "Fixture.h"
#include <stdio.h>
#include <stdbool.h>
#include <string.h>
static int sample(bool udp,int mode){
    int fd=socket(AF_INET,udp?SOCK_DGRAM:SOCK_STREAM,0);
    if(fd<0)return -1;
    struct timeval timeout={0,650000};
    setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof timeout);
    setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof timeout);
    struct sockaddr_in dst={.sin_family=AF_INET,.sin_len=sizeof(dst),.sin_port=htons(TEST_PORT)};
    inet_pton(AF_INET,udp?TEST_HOST:TEST_PHONE,&dst.sin_addr);
    int answer=-1;
    if(connect(fd,(void*)&dst,sizeof dst))goto done;
    uint8_t hello[96]={1},body[37]={1},response[128]={0};
    int off=udp?20:0;
    hello[3]=body[3]=25;hello[17]=1;body[17]=2;
    memcpy(hello+off,"\023BitTorrent protocol",20);
    hello[off+27]=mode;
    memcpy(hello+off+28,TEST_NONCE,16);
    memcpy(hello+off+68,"\0\0\0\4\024\0de",8);
    memcpy(body+off,"\0\0\0\15\7\0\0\0\0\0\0\0\0TEST",17);
    if(!mode){
        const char http[]="GET /" TEST_NONCE " HTTP/1.0\r\n\r\n";
        send(fd,http,sizeof(http)-1,0);
        answer=recv(fd,response,sizeof response,0)==2 && !memcmp(response,"OK",2);
    }else{
        if(send(fd,hello,off+76,0)!=off+76)goto done;
        if(recv(fd,response,off+76,udp?0:MSG_WAITALL)!=off+76 || memcmp(hello,response,off+76))goto done;
        if(mode==1)send(fd,body,off+17,0);
        answer=recv(fd,response,sizeof response,0)>0;
    }
done:
    close(fd);usleep(60000);return answer;
}

int main(void){
    signal(SIGPIPE,SIG_IGN);alarm(14);sleep(2);
    for(int u=0;u<2;u++){
        for(int m=0;m<3;m++)printf("transport=%s sample=%d delivered=%d\n",u?"udp":"tcp",m,sample(u,m));
    }
}
