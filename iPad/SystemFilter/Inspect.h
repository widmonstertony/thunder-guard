#import "PeekWindow.h"
#include "PeerClassifier.h"
typedef struct { PGAction action; NSUInteger passed, peek; } Result;
@interface Inspect : NSObject
- (Result)feed:(NSData *)data at:(NSUInteger)offset incoming:(BOOL)incoming;
@end
@implementation Inspect {
    PGStream stream[2];
    PGPeekWindow *window[2];
    BOOL identified;
}
- (instancetype)init{
    if((self=[super init])){window[0]=[PGPeekWindow new];window[1]=[PGPeekWindow new];}
    return self;
}
- (Result)feed:(NSData *)data at:(NSUInteger)offset incoming:(BOOL)incoming {
    PGPeekWindow *w=window[incoming];
    if(![w receive:data at:offset limit:2*1024*1024])return (Result){identified?PGUnidentified:PGPass,0,0};
    NSUInteger previous=w.base;
    while(w.bytes.length) {
        PGDecision v=pg_classify(&stream[incoming],incoming,w.base,w.bytes.bytes,w.bytes.length);
        if(v.action==PGUnidentified)return (Result){identified?PGUnidentified:PGPass,0,0};
        if(v.action==PGBlockUpload || v.action==PGBlockDownload)return (Result){v.action,0,0};
        if(v.action==PGPeek)return (Result){PGPeek,w.base-previous,v.count};
        identified=YES;
        [w consume:v.count];
    }
    return (Result){PGPeek,w.base-previous,1};
}
@end
