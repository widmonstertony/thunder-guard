"""Check the public package without installing it or running its scripts."""
import hashlib, io, plistlib, subprocess, tarfile
from pathlib import Path, PurePosixPath

def check(path):
    def read(part):
        dirs={PurePosixPath(s) for s in ('.','var/jb/Applications','var/jb/usr/libexec','var/jb/usr/share','var/jb/Library/LaunchDaemons')}
        files={}
        raw=subprocess.check_output(['ar','p',path,part+'.tar.gz'])
        with tarfile.open(fileobj=io.BytesIO(raw)) as stream:
            for item in stream:
                name=PurePosixPath(item.name)
                assert '..' not in name.parts and name.parent in dirs, item.name
                assert name not in dirs and str(name) not in files
                assert not (item.mode & 0o7022)
                if item.isdir():
                    dirs.add(name)
                    continue
                assert item.isfile()
                data=stream.extractfile(item).read()
                for marker in (b'get-task-allow',b'PRIVATE KEY-----',b'/Users/',b'org.thunderguard.qa.direct',b'pg-fixture-client'):
                    assert marker not in data
                files[str(name)]=data
        return files
    ctl=read('control')
    assert set(ctl)=={'control','preinst','postinst','prerm'}
    for name in ('preinst','postinst','prerm'):
        subprocess.run(['/bin/sh','-n'],input=ctl[name],check=True)
    assert b'Version: 0.6.2-24.1\n' in ctl['control']
    assert b'Depends: firmware (>= 16.1), firmware (<< 17.0) | firmware (= 17.7.11), uikittools, launchctl\n' in ctl['control']
    data=read('data')
    root='var/jb/Applications/TonTonP2PGuard.app/'
    app=plistlib.loads(data[root+'Info.plist'])
    assert app['CFBundleIdentifier']=='org.thunderguard.ipad'
    assert app['CFBundleVersion']=='24' and sorted(app['UIDeviceFamily'])==[1,2]
    assert root+'BlueMarble.jpg' in data and root+'coast.json' in data
    jobs=[k for k in data if k.startswith('var/jb/Library/LaunchDaemons/')]
    assert len(jobs)==1
    exe='var/jb/usr/libexec/tonton-direct'
    assert plistlib.loads(data[jobs[0]])['ProgramArguments']==['/'+exe]
    assert [k for k in data if k.startswith('var/jb/usr/libexec/')]==[exe]
    assert not any('PlugIns/' in k or '.mobileprovision' in k for k in data)
    print('PASS: clean install paths, scripts, iPhone/iPad, single service, maps, no QA or debug permissions')
    print(hashlib.sha256(path.read_bytes()).hexdigest())

if __name__=='__main__':
    check(Path(__file__).resolve().parents[3]/'Build/P2PGuard/Local-37/iPad/Direct24/guard.deb')
