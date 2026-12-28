"""Private synthetic test helpers, with no policy APIs. Never bundle for distribution."""
from pathlib import Path
from ipaddress import IPv4Address,IPv4Network
import secrets,subprocess as sp,sys
here=Path(__file__).resolve().parent
out=here.parents[2]/'Build/P2PGuard/Local-37/iPad/Direct24'
out.mkdir(parents=True,exist_ok=True)
if len(sys.argv)!=3:raise SystemExit('Use the phone and paired Mac Wi-Fi IPv4 addresses, in that order.')
phone,mac=map(IPv4Address,sys.argv[1:])
ranges=[IPv4Network(net) for net in ('192.168.0.0/16','172.16.0.0/12','10.0.0.0/8')]
if phone==mac or not any(phone in n and mac in n for n in ranges):raise ValueError('Expected a private LAN pair')
(out/'Fixture.h').write_text(f'''#define TEST_HOST "{mac}"
#define TEST_PORT 59147
#define TEST_NONCE "{secrets.token_hex(8)}"
#define TEST_PHONE "{phone}"
''')
for source,name,identifier in [('LocalPeer.c','pg-peer','org.thunderguard.testpeer'),('FixtureClient.c','pg-fixture-client','org.thunderguard.qa.direct')]:
    exe=out/name
    sp.run(['xcrun','--sdk','iphoneos','clang','-target','arm64-apple-ios16.1','-Wall','-Wextra','-Werror','-Os','-I',str(out),here/source,'-o',exe],check=True)
    sp.run(['codesign','--force','--sign','-','--identifier',identifier,exe],check=True)
    sp.run(['codesign','--verify','--strict',exe],check=True)
