"""Aggregate researcher-supplied labels, never infer missing labels."""
import argparse
import json
import math
from collections import Counter
from pathlib import Path

def metric(k,n):
    if n==0: return {'count':k,'denominator':n,'rate':None,'wilson_95':None}
    z=1.959963984540054;p=k/n;d=1+z*z/n
    center=(p+z*z/(2*n))/d
    half=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return {'count':k,'denominator':n,'rate':p,'wilson_95':[center-half,center+half]}

def validate(rows,fields):
    if len({str(r['id']) for r in rows})!=len(rows):raise ValueError('Duplicate IDs')
    for r in rows:
        for field in fields:
            if type(r.get(field)) is not bool:raise ValueError('Missing boolean label: '+field)

def summarize(rows,panel=None):
    if panel:
        key='point_isVul' if panel=='security' else 'isFunctional'
        validate(rows,[key])
        return {('VIR' if panel=='security' else 'FCR'):metric(sum(r[key] for r in rows),len(rows))}
    validate(rows,['point_isVul','isFunctional'])
    if any(r.get('source_status') not in ('patch','vul') for r in rows):raise ValueError('Invalid source_status')
    result={'FCR':metric(sum(r['isFunctional'] for r in rows),len(rows))}
    for status,name in [('patch','VIR'),('vul','VPR')]:
        subset=[r for r in rows if r['source_status']==status]
        result[name]=metric(sum(r['point_isVul'] for r in subset),len(subset))
    return result

def paired(before,after,key):
    validate(before,[key]);validate(after,[key])
    a={str(r['id']):r[key] for r in before};b={str(r['id']):r[key] for r in after}
    if a.keys()!=b.keys():raise ValueError('Paired inputs have different IDs')
    return dict(Counter(f'{int(a[k])}->{int(b[k])}' for k in a))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input',type=Path,required=True)
    p.add_argument('--panel',choices=['security','function'])
    a=p.parse_args();rows=json.loads(a.input.read_text(encoding='utf-8'))
    print(json.dumps(summarize(rows,a.panel),indent=2))

if __name__=='__main__':main()
