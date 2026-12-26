import unittest, json, copy, tempfile, subprocess, sys
from pathlib import Path
from monitor import assess, delta, load_scope, safe_cell
ROOT=Path(__file__).resolve().parents[1]
class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.s=json.loads((ROOT/'examples/current.json').read_text())
        self.scope=load_scope(ROOT/'examples/scope.csv')
        self.rows={x['id']:x for x in assess(self.s,self.scope)}
    def test_sms_only(self):
        self.assertEqual(self.rows['u01']['retirement'],'Potential SMS/voice-only exposure')
        self.assertTrue(self.rows['u01']['notify'])
    def test_mfa_not_phishing_resistant(self):
        self.assertEqual(self.rows['u02']['state'],'No tracked passwordless registration')
        self.assertTrue(self.rows['u02']['notify'])
    def test_method_overlap(self):
        self.assertEqual((self.rows['u03']['passkey'],self.rows['u03']['whfb']),('Yes','Yes'))
        self.assertFalse(self.rows['u03']['notify'])
    def test_passwordless_phone_not_phishing_resistant(self):
        self.assertIn('not phishing-resistant',self.rows['u04']['state'])
        self.assertEqual(self.rows['u04']['passkey'],'No')
    def test_waves_and_provider(self):
        self.assertEqual(self.rows['u05']['deadline'],'2027-07-01')
        self.assertEqual(self.rows['u06']['retirement'],'Customer telecom declared - verify')
        self.assertEqual(self.rows['u07']['deadline'],'Verify applicable wave')
    def test_unknown_stale_disabled(self):
        for k in ['u07','u08','u09']:
            self.assertEqual(self.rows[k]['passkey'],'Unknown')
            self.assertFalse(self.rows[k]['notify'])
    def test_unmapped_and_certificate(self):
        for k in ['u11','u12']:
            self.assertFalse(self.rows[k]['notify'])
            self.assertIn('Review',self.rows[k]['state'])
    def test_no_usage_claim_on_failure(self):
        self.s['usage']['complete']=False
        self.assertTrue(all(r['observed']=='Not collected / incomplete' for r in assess(self.s)))
    def test_no_signin_not_nonuse(self):
        self.s['usage']['users']=[]
        self.assertTrue(all(r['observed']=='No recent successful interactive sign-in' for r in assess(self.s)))
    def test_incomplete_and_duplicate_fail_closed(self):
        self.s['complete']=False
        with self.assertRaises(ValueError): assess(self.s)
        self.s['complete']=True; self.s['users'].append(self.s['users'][0])
        with self.assertRaises(ValueError): assess(self.s)
    def test_delta(self):
        p=json.loads((ROOT/'examples/previous.json').read_text())
        result=delta(self.s,p,list(self.rows.values()),assess(p,self.scope))
        self.assertEqual(result['newly_registered'],1)
        p['tenant']='other'
        with self.assertRaises(ValueError): delta(self.s,p,list(self.rows.values()),assess(p))
    def test_csv_formula_injection(self):
        for x in ['=1+2',' @cmd','+1','-1','\tfoo']:
            self.assertTrue(safe_cell(x).startswith("'"))
    def test_cli_and_html_escape(self):
        self.s['users'][0]['userPrincipalName']='</script><img src=x>'
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'in.json';path.write_text(json.dumps(self.s))
            out=Path(temp)/'out'
            subprocess.run([sys.executable,str(ROOT/'monitor.py'),str(path),'--scope',str(ROOT/'examples/scope.csv'),'--output',str(out)],check=True)
            page=(out/'dashboard.html').read_text()
            self.assertNotIn('</script><img src=x>',page)
            self.assertIn('\\u003c/script\\u003e',page)
            self.assertTrue((out/'enrollment-review.csv').exists())
if __name__=='__main__': unittest.main()
