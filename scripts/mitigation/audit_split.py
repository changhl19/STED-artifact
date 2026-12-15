"""Verify frozen-panel disjointness offline, without any outcome labels."""
import hashlib,json,re
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
def main():
    paths={'knowledge':ROOT/'data/mitigation/knowledge_base/final_train_data.json',
        **{p:ROOT/'data/mitigation'/f'revision_{p}_panel'/f'{p}_panel_manifest.json' for p in ('security','function')}}
    rows={k:json.loads(v.read_text(encoding='utf-8')) for k,v in paths.items()}
    result={'counts':{k:len(v) for k,v in rows.items()},'overlap':{}}
    for normalized in (False,True):
        hashes={k:{hashlib.sha256((re.sub(r'\s+','',r['source_code']) if normalized else r['source_code']).encode()).hexdigest() for r in records} for k,records in rows.items()}
        for a,b in [('knowledge','security'),('knowledge','function'),('security','function')]:
            n=len(hashes[a]&hashes[b])
            result['overlap'][a+'/'+b+('/whitespace_normalized' if normalized else '/exact')]=n
            if n:raise ValueError('Frozen split overlap detected')
    print(json.dumps(result,indent=2))
    return result

if __name__=='__main__':main()
