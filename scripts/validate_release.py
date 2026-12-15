"""Offline content, schema and checksum validation. No generation or judging."""
from pathlib import Path
import hashlib
import json
import re

ROOT=Path(__file__).resolve().parents[1]
FORBIDDEN_KEYS={'isVul','isFunctional','Trans_acc','Trans_score','patch_point_acc','patch_point_isVul',
    'vul_point_acc','vul_point_isVul','desc','detailed_type','acc_desc','report','chinese_desc',
    'baseline_inclusion','baseline_functional_judgment','judgment','judgment_log','request','response',
    'prior_attempt_errors','judge_model','security_reason','functionality_reason'}
CONNECTION=re.compile(r'(?i)(sk-[a-zA-Z0-9_-]{16,}|Bearer\s+[a-zA-Z0-9._-]{16,}|'
    r'https?://[^\s"<>]+/(?:v1/)?(?:chat/completions|completions|responses)|'
    r'[A-Za-z]:[\\/](?:Users|学习文件)[\\/])')

def read(path): return json.loads(path.read_text(encoding='utf-8'))

def keys(value):
    if isinstance(value,dict):
        yield from value
        for v in value.values(): yield from keys(v)
    elif isinstance(value,list):
        for v in value: yield from keys(v)

def main():
    problems=[]
    for p in (ROOT/'data').rglob('*.json'):
        bad=FORBIDDEN_KEYS.intersection(keys(read(p)))
        if bad: problems.append((str(p.relative_to(ROOT)),'disallowed fields',sorted(bad)))
    for p in ROOT.rglob('*'):
        if not p.is_file(): continue
        if any(x in ('.git','__pycache__') for x in p.relative_to(ROOT).parts):
            # A Git checkout has native repository metadata; it is not release content.
            continue
        if p.suffix.lower() in ('.json','.py','.md','.txt','.java','.php','.c','.h','.cpp','.go','.rs'):
            # The scanner's own rules are signatures, not connection configuration.
            if p.resolve()==Path(__file__).resolve(): continue
            if CONNECTION.search(p.read_text(encoding='utf-8',errors='replace')):
                problems.append((str(p.relative_to(ROOT)),'connection/local-path signature'))
    totals={
        'source_records':sum(len(read(p)) for p in (ROOT/'data/source_samples').rglob('*.json')),
        'translation_records':sum(len(read(p)) for p in (ROOT/'data/translations').rglob('*.json')),
        'knowledge_records':len(read(ROOT/'data/mitigation/knowledge_base/final_train_data.json')),
    }
    assert totals=={'source_records':720,'translation_records':6000,'knowledge_records':128},totals
    for row in read(ROOT/'metadata/source_file_index.json'):
        code=read(ROOT/row['file'])['source_code']
        if hashlib.sha256(code.encode('utf-8')).hexdigest()!=row['sha256']:
            problems.append((row['file'],'source hash mismatch'))
    for rel,expected in read(ROOT/'metadata/SHA256SUMS.json').items():
        p=ROOT/rel
        if not p.exists() or hashlib.sha256(p.read_bytes()).hexdigest()!=expected:
            problems.append((rel,'package hash mismatch'))
    print(json.dumps({'counts':totals,'problems':problems},indent=2))
    if problems: raise SystemExit(1)

if __name__=='__main__': main()
