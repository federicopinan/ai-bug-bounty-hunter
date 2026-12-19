import json
import subprocess
import sys
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'hunt_skill_map.py'


def run(*args):
    return subprocess.run([sys.executable, '-B', str(SCRIPT), *args], capture_output=True, text=True)


class SkillMapCLI(unittest.TestCase):
    def test_known_case_and_separate_technology(self):
        result = run('XSS', '--technology', 'REACT')
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data['class']['suggested'], ['hunt-xss', 'hunt-dom'])
        self.assertEqual(data['technology']['suggested'], ['hunt-dom'])
        self.assertIn('advisory only', data['warning'].lower())
        self.assertIn('authorization not assessed', data['warning'].lower())

    def test_unknown_and_missing(self):
        data = json.loads(run('not-a-class', '--technology', 'no-tech').stdout)
        self.assertEqual(data['class']['status'], 'unmapped')
        self.assertEqual(data['technology']['status'], 'unmapped')
        data = json.loads(run('sqli').stdout)
        self.assertEqual(data['class']['suggested'], ['hunt-sqli'])
        self.assertEqual(data['class']['status'], 'mapped-but-unavailable')
        self.assertEqual(data['class']['available'], [])

    def test_malformed_input(self):
        for args in [(), ('',), ('sqli', '--technology', ''), ('sqli', '--bad')]:
            with self.subTest(args=args):
                result = run(*args)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, '')

    def test_symlink_escape_and_present_path(self):
        # Exercise the public CLI in a subprocess with a simulated workspace filesystem.
        bootstrap = '''
import pathlib, runpy, sys
original_resolve = pathlib.Path.resolve
original_is_file = pathlib.Path.is_file
def resolve(self, *args, **kwargs):
    s = str(self)
    if s.endswith('/hunt-xss/SKILL.md'): return pathlib.Path('/outside/SKILL.md')
    if s.endswith('/hunt-dom/SKILL.md'): return self
    return original_resolve(self, *args, **kwargs)
def is_file(self):
    if str(self).endswith('/hunt-dom/SKILL.md'): return True
    return original_is_file(self)
pathlib.Path.resolve = resolve
pathlib.Path.is_file = is_file
sys.argv = [sys.argv[1], 'xss']
runpy.run_path(sys.argv[0], run_name='__main__')
'''
        result = subprocess.run([sys.executable, '-B', '-c', bootstrap, str(SCRIPT)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(len(data['class']['available']), 1)
        self.assertTrue(data['class']['available'][0].endswith('.claude/skills/hunt-dom/SKILL.md'))
        self.assertNotIn('hunt-xss', str(data['class']['available']))

    def test_script_does_not_modify_files(self):
        before = SCRIPT.read_bytes()
        run('sqli')
        self.assertEqual(SCRIPT.read_bytes(), before)


if __name__ == '__main__':
    unittest.main()
