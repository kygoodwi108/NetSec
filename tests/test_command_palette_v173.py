import re
import unittest
from pathlib import Path

APP=Path(__file__).resolve().parents[1]/'app'

class CommandPalette(unittest.TestCase):
    def test_legacy_blue_removed_from_ui_styles(self):
        html=(APP/'index.html').read_text()
        css=html.split('<style>',1)[1].split('</style>',1)[0]
        for name in ('mobile.css','command-centre.css','offline.html','manifest.webmanifest'):
            css+='\n'+(APP/name).read_text()
        for color in re.findall(r'#[0-9a-fA-F]{6}(?:[0-9a-fA-F]{2})?\b',css):
            r,g,b=(int(color[i:i+2],16) for i in (1,3,5))
            self.assertFalse(b>r+8 and b>g+5,color)

    def test_semantic_status_colors_preserved(self):
        css=(APP/'command-centre.css').read_text()
        for token in ('--green:#9ac291','--amber:#e3bd75','--red:#e99891'):
            self.assertIn(token,css)
