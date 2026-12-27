"""Preflight development export. Do not log UDIDs, certificates or profile bodies."""
import datetime, os, plistlib, subprocess, sys
from pathlib import Path

def output(*cmd):
    return subprocess.check_output(cmd,stderr=subprocess.DEVNULL)

def require(value, message):
    if not value:
        sys.exit(message)

def main():
    app=Path(sys.argv[1])
    team=os.environ['DEVELOPMENT_TEAM']
    device=os.environ['PG_DEVICE']
    base='org.thunderguard.ipad'
    expected={base,base+'.filter',base+'.reports'}
    group='group.org.thunderguard.ipad.system'
    components=[app,*sorted((app/'PlugIns').glob('*.appex'))]
    require(len(components)==3,'Missing or unexpected extensions')
    for item in components:
        info=plistlib.loads((item/'Info.plist').read_bytes())
        name=info['CFBundleIdentifier']
        require(name in expected,'Unexpected bundle identity')
        expected.remove(name)
        require((item/'embedded.mobileprovision').is_file(),name+' missing profile')
        profile=plistlib.loads(output('security','cms','-D','-i',item/'embedded.mobileprovision'))
        require(team in profile['TeamIdentifier'],name+' wrong team')
        require(device in profile.get('ProvisionedDevices',[]),name+' wrong device')
        exp=profile['ExpirationDate'].replace(tzinfo=datetime.timezone.utc)
        require(exp>datetime.datetime.now(datetime.timezone.utc),name+' expired')
        output('codesign','--verify','--strict',item)
        signed=plistlib.loads(output('codesign','-d','--entitlements','-',item))
        for e in [profile['Entitlements'],signed]:
            require(e.get('get-task-allow') is True,name+' missing development signing')
            require(e.get('application-identifier','').endswith('.'+name),name+' mismatched ID')
            require(group in e.get('com.apple.security.application-groups',[]),name+' missing shared app group')
            require('content-filter-provider' in e.get('com.apple.developer.networking.networkextension',[]),name+' missing NE permission')
        print(name,'verified until',exp.date())
    require(not expected,'Incomplete package')
if __name__=='__main__':main()
