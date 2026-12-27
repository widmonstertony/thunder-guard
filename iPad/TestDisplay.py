"""Local request tests only. No access to real device settings."""
import tempfile, subprocess
from pathlib import Path
root=Path(__file__).resolve().parent
with tempfile.TemporaryDirectory() as folder:
    d=Path(folder)
    header=(root/'DisplayRequest.h').read_text()
    header=header.replace('/var/jb/var/mobile/Library/Caches/TonyNetStatus-display.plist',str(d/'test.plist'))
    header=header.replace('CFNotificationCenterPostNotification(CFNotificationCenterGetDarwinNotifyCenter(),CFSTR(PGDisplayMessage),NULL,NULL,true);','')
    (d/'DisplayRequest.h').write_text(header)
    (d/'test.m').write_text('''
#include "DisplayRequest.h"
#include <assert.h>
int main(void) {
    @autoreleasepool {
        assert(PGReadDisplay()==nil);
        assert(PGSendDisplay(NO));
        assert([PGReadDisplay() isEqual:@NO]);
        assert(PGSendDisplay(YES));
        assert([PGReadDisplay() isEqual:@YES]);
        chmod(PGDisplayPath.fileSystemRepresentation,0644);
        assert(PGReadDisplay()==nil);
        assert(PGSendDisplay(NO));
        NSDictionary *old=@{@"enabled":@YES,@"time":@0};
        [old writeToURL:[NSURL fileURLWithPath:PGDisplayPath] error:nil];
        chmod(PGDisplayPath.fileSystemRepresentation,0600);
        assert(PGReadDisplay()==nil);
        NSDictionary *bad=@{@"enabled":@"true",@"time":@(NSDate.date.timeIntervalSince1970)};
        [bad writeToURL:[NSURL fileURLWithPath:PGDisplayPath] error:nil];
        chmod(PGDisplayPath.fileSystemRepresentation,0600);
        assert(PGReadDisplay()==nil);
    }
    return 0;
}
''')
    subprocess.run(['xcrun','clang','-Wall','-Werror','-fobjc-arc','-framework','Foundation',str(d/'test.m'),'-o',str(d/'test')],check=True)
    subprocess.run([str(d/'test')],check=True)
    print('PASS: missing, off, on, permissions, expired, malformed')
