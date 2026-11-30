"""Offline negative authorization tests; no GitHub state changes."""
from pathlib import Path
import sys, unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from tag_candidate import verify_release_gate
class Gate(unittest.TestCase):
    def test_proof(self):
        sha="a"*40
        def review(state="approved",env="svalinn-binary-packaging",who="reviewer",kind="User"):
            return dict(environments=[{"name":env}],state=state,user={"type":kind,"login":who})
        def check(**overrides):
            vals=dict(tag="v1.23.0",sha=sha,branch=dict(name="main",protected=True,commit=dict(sha=sha)),tagged=dict(sha=sha),reviews=[review()],actor="owner")
            return verify_release_gate(**(vals|overrides))
        self.assertTrue(check())
        for patch in [dict(tag="v01.0.1"),dict(tag="v1"),dict(tag="v1.0.0/../"),dict(sha="a"*7),dict(branch=dict(name="main",protected=False,commit=dict(sha=sha))),dict(branch=dict(name="main",protected=True,commit=dict(sha="b"*40))),dict(tagged=dict(sha="b"*40)),dict(reviews=[]),dict(reviews=[review(who="OWNER")]),dict(reviews=[review(kind="Bot")]),dict(reviews=[review(env="svalinn-staging")]),dict(reviews=[review(),review(state="rejected")])]:
            with self.subTest(case=patch):self.assertFalse(check(**patch))
if __name__=="__main__":unittest.main()
