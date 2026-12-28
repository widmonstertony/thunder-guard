// Single-use test peer. Only accepts three loopback-on-Wi-Fi test connections
// from this phone. Never reads files or accepts commands.
#include <sys/socket.h>
#include <unistd.h>
#include <signal.h>
#include <string.h>
#include <arpa/inet.h>
#include <stdio.h>
#include "Fixture.h"
int main(void) {
    alarm(12);signal(SIGPIPE,SIG_IGN);
    int listener=socket(AF_INET,SOCK_STREAM,0);
    int reuse=1;
    if(listener<0 || setsockopt(listener,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof(reuse)))return 1;
    struct sockaddr_in local={.sin_len=sizeof local,.sin_family=AF_INET,.sin_port=htons(TEST_PORT)};
    inet_pton(AF_INET,TEST_PHONE,&local.sin_addr);
    if(listener<0 || bind(listener,(void*)&local,sizeof local) || listen(listener,3))return 1;
    for(int k=0;k<3;k++){
        struct sockaddr_in remote={0};socklen_t l=sizeof remote;
        int fd=accept(listener,(void*)&remote,&l);
        if(fd<0 || remote.sin_addr.s_addr!=local.sin_addr.s_addr)return 2;
        struct timeval tv={1,0};setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv);
        unsigned char data[76]={0};
        const char http[]="GET /" TEST_NONCE " HTTP/1.0\r\n\r\n";
        const unsigned char piece[]="\0\0\0\15\7\0\0\0\0\0\0\0\0TEST";
        int expected=k==0?sizeof(http)-1:76;
        if(recv(fd,data,expected,MSG_WAITALL)==expected){
            if(k==0 && !memcmp(data,http,expected))send(fd,"OK",2,0);
            if(k>0 && !memcmp(data+28,TEST_NONCE,16) && data[27]==k){
                send(fd,data,76,0);
                if(k==1){
                    ssize_t n=recv(fd,data,17,0);printf("PG24 TCP upload delivered=%ld\n",(long)n);
                    if(n>0)send(fd,"ack",3,0);
                }else{
                    usleep(60000);
                    printf("PG24 TCP download sent=%ld\n",(long)send(fd,piece,17,0));
                }
            }
        }
        close(fd);
    }
    return 0;
}
