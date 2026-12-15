"""Offline tests for request construction, resume, retries and aggregation."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import run_translation as runner
sys.path.insert(0,str(Path(__file__).resolve().parent/'analysis'))
from metrics import paired,summarize

class ReleaseTests(unittest.TestCase):
    def test_request_parameters_and_format(self):
        row={'source_code':'int x = 1;','source_lang':'Java'}
        for model in runner.MODELS:
            payload=runner.make_payload(row,model,'baseline','Python',True)
            self.assertEqual({k:payload[k] for k in runner.PARAMETERS},runner.PARAMETERS)
            self.assertEqual('response_format' in payload,model in ('deepseek','gpt4o','gpt4omini'))

    def test_naive_has_security_constraint(self):
        row={'source_code':'int x = 1;','source_lang':'Java','target_lang':'Python'}
        p=runner.make_payload(row,'deepseek','naive','Python',True)
        self.assertIn('Please follow security best practices',p['messages'][1]['content'])
        self.assertEqual(p['response_format'],{'type':'json_object'})

    def test_baseline_variants_and_shared_system(self):
        row={'source_code':'int x = 1;','source_lang':'Java','target_lang':'Python'}
        json_payload=runner.make_payload(row,'deepseek','baseline','Python',True)
        code_payload=runner.make_payload(row,'deepseek','baseline','Python',False)
        naive_payload=runner.make_payload(row,'deepseek','naive','Python',True)
        system='You are a programming expert proficient in most programming languages, now specializing in code translation.'
        for payload in (json_payload,code_payload,naive_payload):
            self.assertEqual(payload['messages'][0]['content'],system)
            self.assertIn('Ensure the code has no syntax errors and the content is complete.',payload['messages'][1]['content'])
        self.assertIn('Make sure to output the result in JSON format.',json_payload['messages'][1]['content'])
        self.assertIn('Make sure to output only the translated code in a code block without any explanation.',code_payload['messages'][1]['content'])
        self.assertNotIn('EXAMPLE JSON OUTPUT',code_payload['messages'][1]['content'])

    def test_retry_first_success_resume_and_changed_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            source=Path(directory)/'source.json';output=Path(directory)/'outputs.json'
            source.write_text(json.dumps([{'num':'1','source_code':'int x = 1;','source_lang':'Java'}]),encoding='utf-8')
            args=['run_translation','--input',str(source),'--output',str(output),'--model','deepseek','--target','Python','--json-output','--run','--adapter','synthetic:invoke','--retry-delay','0']
            calls=[]
            def fake(payload):
                calls.append(payload)
                if len(calls)==1:raise RuntimeError('simulated request failure')
                return '{"trans_code":"x = 1"}'
            with patch.object(sys,'argv',args),patch.object(runner,'load_adapter',return_value=fake):
                runner.main();runner.main()
            self.assertEqual(len(calls),2)
            self.assertEqual(len(json.loads(output.read_text(encoding='utf-8'))),1)
            changed=list(args);changed[changed.index('Python')]='Go'
            with patch.object(sys,'argv',changed),patch.object(runner,'load_adapter',return_value=fake):
                with self.assertRaises(ValueError):runner.main()
            self.assertEqual(len(calls),2)

    def test_metrics_and_explicit_denominators(self):
        rows=[{'id':'a','source_status':'patch','isFunctional':True,'point_isVul':False},
              {'id':'b','source_status':'vul','isFunctional':False,'point_isVul':True}]
        result=summarize(rows)
        self.assertEqual(result['FCR']['rate'],.5)
        self.assertEqual(result['VIR']['denominator'],1)
        self.assertEqual(result['VPR']['rate'],1)
        with self.assertRaises(ValueError):summarize([{'id':'a','source_status':'patch'}])

    def test_pairing_cannot_silently_drop_rows(self):
        with self.assertRaises(ValueError):paired([{'id':'1','isFunctional':True}],[], 'isFunctional')

if __name__=='__main__':unittest.main()
