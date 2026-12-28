"""Build a local, non-published rootless app + firewall candidate."""
import subprocess as sp, plistlib, io, gzip, hashlib, tarfile, sys
from pathlib import Path
base=Path(__file__).resolve().parent
out=base.parents[2]/'Build/P2PGuard/Local-37/iPad/Direct24'
app=out/'ui/Build/Products/Release-iphoneos/GuardSystem.app'
qa=sys.argv[1:]==['--qa']
if not qa and sys.argv[1:]:raise ValueError('unknown arguments')
appdir='var/jb/Applications/TonTonP2PGuard.app'
job='var/jb/Library/LaunchDaemons/org.thunderguard.ipad.direct.plist'
guard='var/jb/usr/libexec/tonton-direct'
version='0.6.2-24.1~qa1' if qa else '0.6.2-24.1'
data={}
def verify(exe):
    sp.run(['codesign','--verify','--strict',exe],check=True)
    if sp.check_output(['codesign','-d','--entitlements','-',exe],stderr=sp.PIPE):
        raise ValueError('Unexpected entitlements')
verify(app)
verify(out/'guard')
assert plistlib.loads((app/'Info.plist').read_bytes())['CFBundleVersion']=='24'
if qa != (b'pg-fixture-client' in (out/'guard').read_bytes()):raise ValueError('Rebuild the correct firewall target')
if not qa and b'org.thunderguard.qa.direct' in (app/'GuardSystem').read_bytes():raise ValueError('Rebuild without QA')
if (app/'PlugIns').exists():raise ValueError('Unexpected embedded extension')
for f in app.rglob('*'):
    if not f.is_file():continue
    assert not f.is_symlink() and f.suffix!='.mobileprovision' and 'PlugIns' not in f.parts
    data[appdir+'/'+str(f.relative_to(app))]=(f.read_bytes(),0o755 if f.name=='GuardSystem' else 0o644)
for name in ['ip4ranges.bin','ip6ranges.bin','Geography-NOTICE.txt']:
    data['var/jb/usr/share/tonton-p2pguard/'+name]=((base.parents[1]/'SystemFilter/Generated'/name).read_bytes(),0o644)
data[guard]=((out/'guard').read_bytes(),0o755)
data[job]=(plistlib.dumps(dict(Label='org.thunderguard.ipad.direct',UserName='root',GroupName='mobile',
        ProgramArguments=['/'+guard],RunAtLoad=True,KeepAlive=True,ThrottleInterval=30,ProcessType='Background',Umask=0o027)),0o644)
if qa:
    for name in ['pg-fixture-client','pg-peer']:
        verify(out/name)
        data['var/jb/usr/libexec/'+name]=((out/name).read_bytes(),0o755)
control=f"""Package: com.tony.p2pguard
Version: {version}
Name: TonTon P2PGuard{' Candidate' if qa else ''}
Author: Tony Tan
Homepage: https://github.com/widmonstertony/thunder-guard
Depiction: https://widmonstertony.github.io/tonyrepo/depictions/p2pguard.html
Icon: https://widmonstertony.github.io/tonyrepo/depictions/p2pguard.png
Architecture: iphoneos-arm64
Maintainer: TonTon
Rootless: true
Section: Networking
Depends: firmware (>= 16.1), firmware (<< 17.0) | firmware (= 17.7.11), uikittools, launchctl
Description: Local per-app BT firewall. Installs one app and a privileged background filter service. No proxy. Select apps after installation. Recognizes plaintext BT over TCP and uTP. Encrypted traffic may pass.{' Private QA only.' if qa else ''}
"""
pre=f"""#!/bin/sh
set -eu
old=$(/var/jb/usr/bin/uicache -i org.thunderguard.ipad 2>/dev/null | sed -n 's/^Path: //p')
[ -z "$old" ] || [ "$old" = "/{appdir}" ] || [ "$old" -ef "/{appdir}" ] || exit 1
"""
post=f"""#!/bin/sh
set -eu
dir=/var/jb/var/lib/tonton-p2pguard
if [ ! -e "$dir" ]; then
 mkdir -m 750 "$dir"
 chown root:mobile "$dir"
fi
[ -d "$dir" ] && [ ! -L "$dir" ] && [ "$(stat -c %u "$dir")" = 0 ] || exit 1
if [ ! -e "$dir/request" ]; then
 mkdir -m 700 "$dir/request"
 chown mobile:mobile "$dir/request"
fi
[ -d "$dir/request" ] && [ ! -L "$dir/request" ] || exit 1
/var/jb/usr/bin/uicache -p /{appdir}
launchctl load /{job}
echo "P2PGuard 24 service requested"
"""
remove=f"""#!/bin/sh
launchctl unload /{job} >/dev/null 2>&1 || true
if [ "$1" = remove ]; then /var/jb/usr/bin/uicache -u /{appdir}; fi
exit 0
"""
scripts={name:(s.encode(),0o644 if name=='control' else 0o755) for name,s in [('control',control),('preinst',pre),('postinst',post),('prerm',remove)]}
def archive(files):
    buf=io.BytesIO()
    with tarfile.open(fileobj=buf,mode='w',format=tarfile.GNU_FORMAT) as tar:
        if files is data:
            # dpkg does not synthesize missing parent entries on clean installs.
            owned=(appdir, 'var/jb/usr/share/tonton-p2pguard')
            dirs={str(d) for name in files for d in Path(name).parents
                  if any(str(d)==root or str(d).startswith(root+'/') for root in owned)}
            for name in sorted(dirs):
                directory=tarfile.TarInfo('./'+name+'/')
                directory.type=tarfile.DIRTYPE
                directory.mode=0o755
                tar.addfile(directory)
        for name,(blob,mode) in sorted(files.items()):
            assert b'PRIVATE KEY-----' not in blob and b'get-task-allow' not in blob and b'/Users/' not in blob
            item=tarfile.TarInfo('./'+name);item.mode=mode;item.size=len(blob)
            tar.addfile(item,io.BytesIO(blob))
    return gzip.compress(buf.getvalue(),mtime=0)
dest=out/('guard-qa.deb' if qa else 'guard.deb')
with dest.open('wb') as f:
    f.write(b'!<arch>\n')
    for name,blob in [('debian-binary',b'2.0\n'),('control.tar.gz',archive(scripts)),('data.tar.gz',archive(data))]:
        f.write(f'{name:<16}{0:<12}{0:<6}{0:<6}{"100644":<8}{len(blob):<10}`\n'.encode()+blob)
        if len(blob)%2:f.write(b'\n')
print(dest,hashlib.sha256(dest.read_bytes()).hexdigest())
