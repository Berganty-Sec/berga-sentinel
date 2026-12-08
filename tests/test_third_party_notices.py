"""The third-party inventory must list every package the Ubuntu package ships."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


class ThirdPartyNoticesTests(unittest.TestCase):
    def test_every_locked_server_dependency_is_listed_with_its_version(self):
        lock = (ROOT / 'requirements' / 'linux-py312.lock.txt').read_text(encoding='utf-8')
        locked = {name.lower(): version for name, version in re.findall(r'(?m)^([A-Za-z0-9_.-]+)==(\S+)', lock)}
        notices = (ROOT / 'docs' / 'THIRD_PARTY_NOTICES.md').read_text(encoding='utf-8')
        listed = {name: (version, licence) for name, version, licence in
                  re.findall(r'(?m)^\| ([a-z0-9_.-]+) \| ([^|\s]+) \| ([^|]+?) \|$', notices)}
        self.assertEqual(set(listed), set(locked))
        for name, version in locked.items():
            self.assertEqual(listed[name][0], version, name)
            self.assertNotEqual(listed[name][1], '?', name)


if __name__ == '__main__':
    unittest.main()
