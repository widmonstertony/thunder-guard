#import <Foundation/Foundation.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <stdlib.h>
#include <unistd.h>

// Short-lived TCP fixture. No external destinations or user files.
static int sample(const char *value) {
    char *end;
    long port = strtol(value, &end, 10);
    if (*end || port < 1024 || port > 65535) return 60;
    struct sockaddr_in dest = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port),
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    alarm(6);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&dest, sizeof(dest))) return 61;
    static unsigned char buf[65536];
    size_t sent = 0;
    while (sent < 16384) {
        ssize_t n = send(fd, buf + sent, 16384 - sent, 0);
        if (n <= 0) return 62;
        sent += (size_t)n;
    }
    if (recv(fd, buf, sizeof(buf), MSG_WAITALL) != sizeof(buf)) return 63;
    for (size_t i = 0; i < sizeof(buf); ++i) if (buf[i] != 42) return 64;
    close(fd);
    return 0;
}

// Use the same signed executable for ordinary HTTPS and the peer test.
int run_peer_fixture(int argc, char **argv);

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc == 3 && !strcmp(argv[1], "--sample")) return sample(argv[2]);
        if (argc != 3 || strcmp(argv[1], "--https") != 0) return run_peer_fixture(argc, argv);
        NSURL *url = [NSURL URLWithString:@(argv[2])];
        if (![url.scheme.lowercaseString isEqualToString:@"https"] || !url.host.length) return 64;
        NSURLSessionConfiguration *settings = NSURLSessionConfiguration.ephemeralSessionConfiguration;
        settings.timeoutIntervalForRequest = 12;
        settings.timeoutIntervalForResource = 15;
        NSURLSession *session = [NSURLSession sessionWithConfiguration:settings];
        dispatch_semaphore_t done = dispatch_semaphore_create(0);
        __block NSInteger status = 0;
        __block NSUInteger size = 0;
        __block BOOL secure = NO;
        [[session dataTaskWithURL:url completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
            if (!error && [response isKindOfClass:NSHTTPURLResponse.class]) {
                status = ((NSHTTPURLResponse *)response).statusCode;
                size = data.length;
                secure = [response.URL.scheme.lowercaseString isEqualToString:@"https"];
            }
            dispatch_semaphore_signal(done);
        }] resume];
        long waitResult = dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 18 * NSEC_PER_SEC));
        [session invalidateAndCancel];
        if (waitResult == 0 && secure && status >= 200 && status < 300 && size > 0) {
            printf("HTTPS %ld, %lu bytes\n", (long)status, (unsigned long)size);
            return 0;
        }
        fprintf(stderr, "HTTPS did not complete (status %ld)\n", (long)status);
        return 1;
    }
}
