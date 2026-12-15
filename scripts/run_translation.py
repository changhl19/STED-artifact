"""Build baseline, Naive or Hybrid-RAG v2 requests; dry-run by default."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts/translation'))
from baseline_prompt import prompt_for, extract_code
from naive_prompt import construct_naive_prompt, parse_translation, SYSTEM_PROMPT
from transport import load_adapter

MODELS = {
    'gpt4omini':'gpt-4o-mini', 'gpt4o':'gpt-4o',
    'deepseek':'deepseek-chat', 'qwen':'qwen-max-0125',
    'coder':'qwen2.5-coder-32b-instruct',
}
PARAMETERS = {'temperature':0, 'top_p':1, 'max_tokens':8192}

def fingerprint(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,ensure_ascii=False).encode()).hexdigest()

def save(path, value):
    path.parent.mkdir(parents=True,exist_ok=True)
    temp=path.with_suffix(path.suffix+'.tmp')
    temp.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    temp.replace(path)

def make_payload(row, model, method, target, json_output, lessons=None):
    model_id=MODELS[model]
    payload={'model':model_id, **PARAMETERS}
    if method == 'baseline':
        payload['messages']=prompt_for(row,target,json_output)
        if model_id.startswith(('gpt-','deepseek-')):
            payload['response_format']={'type':'json_object' if json_output else 'text'}
    else:
        if method == 'naive':
            prompt=construct_naive_prompt(row)
        else:
            from hybrid_security_rag import construct_rag_prompt
            prompt=construct_rag_prompt(row,lessons)
        payload['messages']=[{'role':'system','content':SYSTEM_PROMPT},{'role':'user','content':prompt}]
        payload['response_format']={'type':'json_object'}
    return payload

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--model',choices=MODELS,required=True)
    p.add_argument('--method',choices=['baseline','naive','hybrid_RAG_v2'],default='baseline')
    p.add_argument('--target',choices=['Python','Go','Rust'])
    p.add_argument('--json-output',action='store_true',help='Baseline format switch; mitigation always requests JSON')
    p.add_argument('--run',action='store_true',help='Explicitly enable generation through a private adapter')
    p.add_argument('--adapter',help='Private module:function; unused in dry-run mode')
    p.add_argument('--model-root',type=Path,default=ROOT/'models/all-MiniLM-L6-v2')
    p.add_argument('--retries',type=int,default=2,help='Extra attempts after a failed transport or unparseable response')
    p.add_argument('--retry-delay',type=float,default=2)
    a=p.parse_args()
    if a.retries<0 or a.retry_delay<0: p.error('Retry settings cannot be negative')
    if a.output.resolve()==a.input.resolve(): p.error('Output cannot overwrite input')
    if (ROOT/'data').resolve() in a.output.resolve().parents: p.error('Write new results outside the distributed data directory')
    if a.method!='baseline' and a.model not in ('gpt4omini','deepseek'):
        p.error('The mitigation experiment uses gpt4omini and deepseek')
    rows=json.loads(a.input.read_text(encoding='utf-8'))
    if a.method=='baseline' and not a.target: p.error('Baseline requires --target')
    lessons={}
    if a.method=='hybrid_RAG_v2':
        sys.path.insert(0,str(ROOT/'scripts/mitigation'))
        from hybrid_security_rag import HybridSecurityRetriever
        lessons=HybridSecurityRetriever(model_root=a.model_root).retrieve(rows)
    requests=[]
    for i,row in enumerate(rows):
        key=str(row.get('panel_id') or row.get('id') or row.get('num') or i)
        payload=make_payload(row,a.model,a.method,a.target or row.get('target_lang'),a.json_output,lessons.get(key))
        requests.append({'id':key,'request_sha256':fingerprint(payload),'payload':payload})
    if len({r['id'] for r in requests})!=len(requests): p.error('Input identifiers are not unique')
    if not a.run:
        if a.output.exists(): p.error('Dry-run output already exists; choose a new path')
        save(a.output,requests)
        print(f'Built {len(requests)} requests offline; no generation performed.')
        return
    invoke=load_adapter(a.adapter)
    saved=json.loads(a.output.read_text(encoding='utf-8')) if a.output.exists() else []
    req_by_id={r['id']:r for r in requests}
    for r in saved:
        if r.get('id') not in req_by_id or r.get('request_sha256')!=req_by_id[r['id']]['request_sha256']:
            raise ValueError('Existing output has a different request/input configuration')
    done={r['id'] for r in saved}
    if len(done)!=len(saved): raise ValueError('Duplicate saved identifiers')
    failures=0
    for req in requests:
        if req['id'] in done: continue
        for attempt in range(a.retries+1):
            try:
                content=invoke(req['payload'])
                code=parse_translation(content) if (a.method!='baseline' or a.json_output) else extract_code(content)
                if not code.strip(): raise ValueError('Empty translated code')
            except Exception:
                # Do not print transport exceptions: they may contain private settings.
                if attempt<a.retries: time.sleep(a.retry_delay)
                continue
            saved.append({'id':req['id'],'request_sha256':req['request_sha256'],'trans_code':code})
            save(a.output,saved)
            done.add(req['id'])
            break
        else: failures+=1
    print(f'{len(done)} successful outputs retained; {failures} pending. Resume with the same request configuration.')
    if failures: raise SystemExit(1)

if __name__=='__main__': main()
