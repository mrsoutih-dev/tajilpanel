import tempfile
import unittest
from pathlib import Path
from websiteFunctions.project_inventory import discover


class DiscoveryTests(unittest.TestCase):
    def test_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for name in ('Known', 'external', 'empty'):
                (root / name).mkdir()
            for name in ('Known', 'external'):
                (root / name / 'package.json').touch()
            (root / 'link').symlink_to(root / 'external')
            found, skipped = discover({'known'}, [(str(root), 'Project')])
            self.assertEqual(found, [('external', 'Project', str(root))])
            self.assertEqual(skipped, [])
            (root / 'website.conf').touch()
            self.assertEqual(discover(set(), [(str(root), 'Nginx')])[0],
                             [('website', 'Nginx', str(root))])
