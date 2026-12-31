"""Block an incomplete English catalog without translating session data."""
import re,json,sys,subprocess
from pathlib import Path
ui=Path('desktop/ui')
def unique(items):
    result={}
    for key,value in items:
        assert key not in result,key
        result[key]=value
    return result
catalog=json.loads((ui/'english.js').read_text('utf8').split(' = ',1)[1].strip()[:-1],object_pairs_hook=unique)
template=(ui/'index.html').read_text('utf8')
labels=re.findall(r'>([^<>]*)<',template)+re.findall(r'(?:title|placeholder|aria-label)="(.*?)"',template)
for f in ui.glob('*.js'):
    if f.name!='english.js':
        labels.extend(re.findall(r"T\('((?:\\.|[^'\\\n])*)'\)",f.read_text('utf8')))
def chinese(s):
    return re.search('[一-鿿]',s)
keys={k.strip() for k in labels if chinese(k)}-{'Language / 語言','繁中'}
assert not keys-catalog.keys(),sorted(keys-catalog.keys())
for k in keys:
    assert catalog[k].strip() and not chinese(catalog[k]),k
print(len(keys),'distinct static UI labels. All have English catalog entries.')
for prefix in [[],['--db']]:
    def flags(option):
        result=subprocess.check_output([sys.argv[1],*prefix,option],timeout=5).decode('utf8')
        assert bool(chinese(result))==(option=='--help-zh-HK')
        return set(re.findall(r'--[A-Za-z][A-Za-z-]+',result))
    assert flags('--help')-{'--help'}<=flags('--help-zh-HK')
print('PASS main and history help in English and zh-HK')
