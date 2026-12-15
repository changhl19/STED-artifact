"""Verify both frozen RAG panels without generating translations."""
import argparse
import hashlib
from pathlib import Path
from hybrid_security_rag import ROOT, DEFAULT_MODEL_ROOT, HybridSecurityRetriever, construct_rag_prompt, load

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--model-root',type=Path,default=DEFAULT_MODEL_ROOT)
    a=p.parse_args()
    for record in load(ROOT/'metadata/encoder_files.json')['files']:
        actual=hashlib.sha256((a.model_root/record['path']).read_bytes()).hexdigest()
        if actual!=record['sha256']:raise ValueError('Encoder fingerprint mismatch: '+record['path'])
    expected=load(ROOT/'metadata/rag_frozen_checks.json')
    retriever=HybridSecurityRetriever(model_root=a.model_root)
    count=0
    for panel in ('security','function'):
        rows=load(ROOT/'data/mitigation'/f'revision_{panel}_panel'/f'{panel}_panel_manifest.json')
        matches=retriever.retrieve(rows)
        for row in rows:
            key=row['panel_id'];lessons=matches[key]
            assert [x.entry_id for x in lessons]==expected[panel][key]['entry_ids'],key
            prompt=construct_rag_prompt(row,lessons)
            assert hashlib.sha256(prompt.encode()).hexdigest()==expected[panel][key]['prompt_sha256'],key
            count+=1
    print(f'{count} retrievals and RAG prompts match the frozen checks.')

if __name__=='__main__':main()
