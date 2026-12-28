from pathlib import Path
import shutil,subprocess
base=Path(__file__).resolve().parent
assets=base/'Generated'
assets.mkdir(exist_ok=True)
for name in ['Counters.inc','RouteMessages.h']:
    shutil.copy2(base/'Counters'/name,assets/name)
for px in (120,152,167,180):
    subprocess.run(['sips','-z',str(px),str(px),str(base.parents[1]/'Assets/ThunderGuard-1024.png'),'--out',str(assets/f'Icon{px}.png')],check=True,stdout=subprocess.DEVNULL)

# Reuse Mac's offline geography. Bundle only representative coordinates,
# and the attributed DB-IP range tables. MapKit provides the basemap.
geo=base.parents[1]/'Build/Geography'
resources=geo/'Resources'
if not (resources/'ip6ranges.bin').exists():
    geo.mkdir(parents=True,exist_ok=True)
    for name in ['dbip-country-lite-2026-11.csv.gz','ne_110m_admin_0_countries.geojson']:
        if not (geo/name).exists():
            shutil.copy2(base/'Geography'/name,geo/name)
    subprocess.run(['python3',base.parents[1]/'P2PGuard/prepare_geography.py'],check=True)
for name in ['ip4ranges.bin','ip6ranges.bin','map-centers.json','Geography-NOTICE.txt']:
    shutil.copy2(resources/name,assets/name)

# Local fallback when the satellite tiles are unavailable.
shutil.copy2(base/"Geography/ne_110m_admin_0_countries.geojson",assets/"ne_110m_admin_0_countries.geojson")

# Ship a small independent polygon fallback and check the JPEG before packaging.
import json,hashlib
if hashlib.sha256((base/'Geography/BlueMarble.jpg').read_bytes()).hexdigest() != '7acddb6e39d63b434edfaf4094901439fa4edf5539addc8ddf5be89d5215dbac':
    raise SystemExit("Offline imagery missing or altered")
rings=[]
for item in json.loads((base/'Geography/ne_110m_admin_0_countries.geojson').read_text())['features']:
    g=item['geometry']
    for poly in (g['coordinates'] if g['type']=='MultiPolygon' else [g['coordinates']]):
        rings.append([[round(x,3),round(y,3)] for x,y in poly[0]])
if len(rings)<170:
    raise SystemExit("Missing offline vectors")
(assets/'coast.json').write_text(json.dumps(rings,separators=(',',':')))
