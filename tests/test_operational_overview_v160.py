from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[1]
APP=ROOT/'app'
class Overview(unittest.TestCase):
    def test_functional_tabs_and_aliases(self):
        html=(APP/'index.html').read_text()
        for key,label in [('command','Overview'),('defense','Defense'),('health','Infrastructure'),('services','Services'),('intel','Intelligence'),('investigate','Investigations'),('jimmy','Jimmy')]:
            self.assertIn(key+":'"+label+"'",html)
        self.assertIn("traffic:'intel'",html)
        self.assertIn("overview:'command'",html)
        self.assertIn("tabs.services.append(patchPanel)",html)
        self.assertIn("defense:['section.grid.hero']",html)
    def test_shared_sample_no_extra_fetch(self):
        s=(APP/'netsec-overview.js').read_text()
        for event in ('netsec:status','netsec:health','netsec:patch','netsec:tab'):
            self.assertIn(event,s)
        self.assertNotIn('fetch(',s)
        self.assertNotIn('innerHTML',s)
        self.assertIn("cov.backup==='ready'",s)
        self.assertIn("h.severity||'unknown'",s)
    def test_asset_and_detail_routing(self):
        self.assertIn("'/netsec-overview.js'",(APP/'app.py').read_text())
        self.assertIn('hub-tab-defense',(APP/'netsec-firewall-hub.js').read_text())
        self.assertIn('hub-tab-investigate',(APP/'netsec-host-security-hub.js').read_text())
        health=(APP/'netsec-server-health.js').read_text()
        self.assertIn('detailVisible()',health)
        self.assertIn("window.dispatchEvent(new CustomEvent('netsec:health'",health)
if __name__=='__main__':unittest.main()
