"""Exercise public evidence commands only in disposable repository copies."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class EvidenceIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="hunter-integrity-")
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name) / "repo"
        scripts = Path(__file__).resolve().parents[1] / "scripts"
        shutil.copytree(scripts, self.root / "tools" / "scripts")
        self.vault = self.root / "programs/example.test/vulns/poc/finding-1"

    def command(self, script, *args):
        return subprocess.run(
            [sys.executable, str(self.root / "tools/scripts" / script), *args],
            cwd=self.root, capture_output=True, text=True, timeout=10,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )

    def initialize(self):
        result = self.command(
            "evidence-vault.py", "init", "example.test", "finding-1",
            "--title", "Controlled IDOR", "--severity", "High",
            "--type", "IDOR", "--endpoint", "/invoices/1",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def add_evidence(self):
        source = Path(self.scratch.name) / "request.http"
        source.write_text("GET /invoices/1 HTTP/1.1\nHost: example.test\n")
        result = self.command(
            "evidence-vault.py", "add", "example.test", "finding-1",
            "--file", str(source), "--kind", "request",
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def snapshot(self):
        return {
            str(p.relative_to(self.root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in self.root.rglob("*") if p.is_file()
        }

    def test_add_rejects_invalid_metadata_without_orphan(self):
        self.initialize()
        metadata = self.vault / 'metadata.json'
        data = json.loads(metadata.read_text())
        data['evidence'] = None
        metadata.write_text(json.dumps(data))
        source = Path(self.scratch.name) / 'input.txt'
        source.write_text('synthetic evidence')
        before = self.snapshot()
        result = self.command('evidence-vault.py', 'add', 'example.test', 'finding-1',
                              '--file', str(source), '--kind', 'note')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')
        self.assertEqual(self.snapshot(), before)

    def test_add_does_not_follow_dangling_evidence_symlink(self):
        self.initialize()
        source = Path(self.scratch.name) / 'input.txt'
        source.write_text('synthetic evidence')
        outside = Path(self.scratch.name) / 'outside.txt'
        (self.vault / 'note-input.txt').symlink_to(outside)
        result = self.command('evidence-vault.py', 'add', 'example.test', 'finding-1',
                              '--file', str(source), '--kind', 'note')
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        self.assertFalse(outside.exists())
        self.assertTrue((self.vault / 'note-input.txt').is_symlink())
        added = json.loads(result.stdout)['added']
        self.assertEqual(added['path'], 'note-input-2.txt')
        self.assertEqual((self.vault / added['path']).read_text(), 'synthetic evidence')
        metadata = json.loads((self.vault / 'metadata.json').read_text())
        self.assertEqual(metadata['evidence'], [added])

    def test_add_preserves_supported_extended_attributes(self):
        self.initialize()
        source = Path(self.scratch.name) / 'input.txt'
        source.write_text('synthetic evidence')
        try:
            os.setxattr(source, 'user.test', b'value')
        except (AttributeError, OSError):
            self.skipTest('extended attributes unavailable')
        result = self.command('evidence-vault.py', 'add', 'example.test', 'finding-1',
                              '--file', str(source), '--kind', 'note')
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        added = json.loads(result.stdout)['added']
        self.assertEqual(os.getxattr(self.vault / added['path'], 'user.test'), b'value')

    def test_list_rejects_symlinked_metadata_and_parent(self):
        self.initialize()
        metadata = self.vault / 'metadata.json'
        outside = Path(self.scratch.name) / 'external.json'
        outside.write_bytes(metadata.read_bytes())
        metadata.unlink()
        metadata.symlink_to(outside)
        result = self.command('evidence-vault.py', 'list', 'example.test', 'finding-1')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')
        self.assertNotIn('external', result.stderr.lower())
        metadata.unlink()
        metadata.write_bytes(outside.read_bytes())
        outside_tree = Path(self.scratch.name) / 'outside-tree'
        outside_tree.mkdir()
        shutil.rmtree(self.root / 'programs')
        (self.root / 'programs').symlink_to(outside_tree, target_is_directory=True)
        result = self.command('evidence-vault.py', 'list', 'example.test', 'finding-1')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')

    def test_failed_init_leaves_no_orphan_directories(self):
        (Path(self.scratch.name) / 'sitecustomize.py').write_text(
            'import os\n'
            '_open = os.open\n'
            'def fail_metadata(name, *args, **kwargs):\n'
            '    if name == "metadata.json": raise OSError("simulated failure")\n'
            '    return _open(name, *args, **kwargs)\n'
            'os.open = fail_metadata\n')
        env = {**os.environ, 'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONPATH': self.scratch.name}
        command = [sys.executable, str(self.root / 'tools/scripts/evidence-vault.py'),
                   'init', 'orphan.test', 'finding-9', '--title', 'T', '--severity', 'Low',
                   '--type', 'X', '--endpoint', '/e']
        result = subprocess.run(command, cwd=self.root, capture_output=True, text=True, env=env)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')
        programs = self.root / 'programs'
        self.assertFalse((programs / 'orphan.test').exists())

    def test_failed_init_after_metadata_leaves_no_partial_vault(self):
        (Path(self.scratch.name) / 'sitecustomize.py').write_text(
            'import os\n'
            '_open = os.open\n'
            'def fail_reproduction(name, *args, **kwargs):\n'
            '    if name == "reproduction.md": raise OSError("simulated failure")\n'
            '    return _open(name, *args, **kwargs)\n'
            'os.open = fail_reproduction\n')
        env = {**os.environ, 'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONPATH': self.scratch.name}
        command = [sys.executable, str(self.root / 'tools/scripts/evidence-vault.py'),
                   'init', 'partial.test', 'finding-3', '--title', 'T', '--severity', 'Low',
                   '--type', 'X', '--endpoint', '/e']
        result = subprocess.run(command, cwd=self.root, capture_output=True, text=True, env=env)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')
        self.assertFalse((self.root / 'programs/partial.test').exists())
        clean_env = {**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'}
        retry = subprocess.run(command, cwd=self.root, capture_output=True, text=True, env=clean_env)
        self.assertEqual((retry.returncode, retry.stderr), (0, ''))

    def test_init_failure_inside_vault_creation_leaves_no_orphan_tree(self):
        (Path(self.scratch.name) / 'sitecustomize.py').write_text(
            'import os\n'
            '_mkdir = os.mkdir\n'
            'def fail_vulns(name, *args, **kwargs):\n'
            '    if name == "vulns": raise OSError("simulated failure")\n'
            '    return _mkdir(name, *args, **kwargs)\n'
            'os.mkdir = fail_vulns\n')
        env = {**os.environ, 'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONPATH': self.scratch.name}
        command = [sys.executable, str(self.root / 'tools/scripts/evidence-vault.py'),
                   'init', 'half.test', 'finding-4', '--title', 'T', '--severity', 'Low',
                   '--type', 'X', '--endpoint', '/e']
        result = subprocess.run(command, cwd=self.root, capture_output=True, text=True, env=env)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')
        self.assertFalse((self.root / 'programs/half.test').exists())
        self.assertFalse((self.root / 'programs').exists())
        clean_env = {**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'}
        retry = subprocess.run(command, cwd=self.root, capture_output=True, text=True, env=clean_env)
        self.assertEqual((retry.returncode, retry.stderr), (0, ''))

    def test_concurrent_adds_preserve_every_registration(self):
        self.initialize()
        source = Path(self.scratch.name) / 'input.txt'
        source.write_text('synthetic evidence')
        command = [sys.executable, str(self.root / 'tools/scripts/evidence-vault.py'),
                   'add', 'example.test', 'finding-1', '--file', str(source), '--kind', 'note']
        (Path(self.scratch.name) / 'sitecustomize.py').write_text(
            'import pathlib, time\n'
            '_write = pathlib.Path.write_text\n'
            'def delayed(self, *args, **kwargs):\n'
            '    if self.name == "metadata.json": time.sleep(0.2)\n'
            '    return _write(self, *args, **kwargs)\n'
            'pathlib.Path.write_text = delayed\n')
        env = {**os.environ, 'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONPATH': self.scratch.name}
        processes = [subprocess.Popen(command, cwd=self.root, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, text=True, env=env) for _ in range(12)]
        results = [(process, *process.communicate(timeout=10)) for process in processes]
        for process, out, err in results:
            self.assertEqual((process.returncode, err), (0, ''), out)
        records = json.loads((self.vault / 'metadata.json').read_text())['evidence']
        self.assertEqual(len(records), 12)
        self.assertEqual(len({entry['path'] for entry in records}), 12)
        for entry in records:
            self.assertEqual((self.vault / entry['path']).read_text(), 'synthetic evidence')

    def test_add_rejects_symlinked_vault_parent_and_preserves_external_data(self):
        outside = Path(self.scratch.name) / 'outside'
        external = outside / 'example.test/vulns/poc/finding-1'
        external.mkdir(parents=True)
        metadata = external / 'metadata.json'
        metadata.write_text('{"evidence": []}')
        (self.root / 'programs').symlink_to(outside, target_is_directory=True)
        source = Path(self.scratch.name) / 'input.txt'
        source.write_text('synthetic evidence')
        before = metadata.read_bytes()
        result = self.command('evidence-vault.py', 'add', 'example.test', 'finding-1',
                              '--file', str(source), '--kind', 'note')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')
        self.assertEqual(metadata.read_bytes(), before)
        self.assertEqual(sorted(p.name for p in external.iterdir()), ['metadata.json'])

    def test_add_rejects_symlinked_metadata_without_external_write(self):
        self.initialize()
        metadata = self.vault / 'metadata.json'
        outside = Path(self.scratch.name) / 'external.json'
        outside.write_bytes(metadata.read_bytes())
        metadata.unlink()
        metadata.symlink_to(outside)
        source = Path(self.scratch.name) / 'input.txt'
        source.write_text('synthetic evidence')
        before = outside.read_bytes()
        result = self.command('evidence-vault.py', 'add', 'example.test', 'finding-1',
                              '--file', str(source), '--kind', 'note')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')
        self.assertEqual(outside.read_bytes(), before)
        self.assertEqual(sorted(p.name for p in self.vault.iterdir()), ['impact.md', 'metadata.json', 'reproduction.md'])

    def test_add_metadata_publish_failure_preserves_vault(self):
        self.initialize()
        source = Path(self.scratch.name) / 'input.txt'
        source.write_text('synthetic evidence')
        (Path(self.scratch.name) / 'sitecustomize.py').write_text(
            'import os\n'
            'def fail_replace(*args, **kwargs): raise OSError("simulated failure")\n'
            'os.replace = fail_replace\n')
        before = self.snapshot()
        env = {**os.environ, 'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONPATH': self.scratch.name}
        command = [sys.executable, str(self.root / 'tools/scripts/evidence-vault.py'),
                   'add', 'example.test', 'finding-1', '--file', str(source), '--kind', 'note']
        result = subprocess.run(command, cwd=self.root, capture_output=True, text=True, env=env, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')
        self.assertEqual(self.snapshot(), before)

    def test_add_copy_failure_preserves_vault(self):
        self.initialize()
        source = Path(self.scratch.name) / 'input.txt'
        source.write_text('synthetic evidence')
        (Path(self.scratch.name) / 'sitecustomize.py').write_text(
            'import os\n'
            'def fail_chmod(*args, **kwargs): raise OSError("simulated failure")\n'
            'os.fchmod = fail_chmod\n')
        before = self.snapshot()
        env = {**os.environ, 'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONPATH': self.scratch.name}
        command = [sys.executable, str(self.root / 'tools/scripts/evidence-vault.py'),
                   'add', 'example.test', 'finding-1', '--file', str(source), '--kind', 'note']
        result = subprocess.run(command, cwd=self.root, capture_output=True, text=True, env=env, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')
        self.assertEqual(self.snapshot(), before)

    def test_add_enforces_limit_during_copy(self):
        self.initialize()
        source = Path(self.scratch.name) / 'input.txt'
        source.write_text('synthetic evidence')
        (Path(self.scratch.name) / 'sitecustomize.py').write_text(
            'import os, pathlib\n'
            '_stat = pathlib.Path.stat\n'
            'def small_stat(self, *args, **kwargs):\n'
            '    result = _stat(self, *args, **kwargs)\n'
            '    if self.name == "input.txt":\n'
            '        values = list(result); values[6] = 1\n'
            '        return os.stat_result(values)\n'
            '    return result\n'
            'pathlib.Path.stat = small_stat\n')
        before = self.snapshot()
        env = {**os.environ, 'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONPATH': self.scratch.name,
               'EVIDENCE_VAULT_MAX_BYTES': '2'}
        command = [sys.executable, str(self.root / 'tools/scripts/evidence-vault.py'),
                   'add', 'example.test', 'finding-1', '--file', str(source), '--kind', 'note']
        result = subprocess.run(command, cwd=self.root, capture_output=True, text=True, env=env, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')
        self.assertEqual(json.loads(result.stderr)['error'], 'could not safely copy evidence')
        self.assertEqual(self.snapshot(), before)

    def test_add_rejects_fifo_metadata(self):
        self.initialize()
        metadata = self.vault / 'metadata.json'
        metadata.unlink()
        os.mkfifo(metadata)
        source = Path(self.scratch.name) / 'input.txt'
        source.write_text('synthetic evidence')
        result = self.command('evidence-vault.py', 'add', 'example.test', 'finding-1',
                              '--file', str(source), '--kind', 'note')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')
        self.assertEqual(sorted(p.name for p in self.vault.iterdir()), ['impact.md', 'metadata.json', 'reproduction.md'])

    def test_init_rejects_symlinked_programs_parent(self):
        outside = Path(self.scratch.name) / 'outside'
        outside.mkdir()
        (self.root / 'programs').symlink_to(outside, target_is_directory=True)
        result = self.command('evidence-vault.py', 'init', 'example.test', 'finding-1',
                              '--title', 'Controlled IDOR', '--severity', 'High',
                              '--type', 'IDOR', '--endpoint', '/invoices/1')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')
        self.assertEqual(list(outside.iterdir()), [])

    def test_existing_vault_initialization_is_rejected_without_mutation(self):
        self.initialize()
        self.add_evidence()
        before = self.snapshot()
        result = self.command(
            "evidence-vault.py", "init", "example.test", "finding-1",
            "--title", "Replacement", "--severity", "Low",
            "--type", "Other", "--endpoint", "/other",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("already exists", json.loads(result.stderr)["error"])
        self.assertEqual(result.stdout, "")
        self.assertEqual(self.snapshot(), before)

    def test_init_add_list_and_report_keep_existing_success_contract(self):
        self.initialize()
        self.add_evidence()
        listed = self.command("evidence-vault.py", "list", "example.test", "finding-1")
        self.assertEqual(listed.returncode, 0, listed.stderr)
        metadata = json.loads(listed.stdout)["metadata"]
        self.assertEqual(metadata["title"], "Controlled IDOR")
        self.assertEqual(len(metadata["evidence"]), 1)
        result = self.command("build-report.py", "example.test", "finding-1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        output = json.loads(result.stdout)
        self.assertEqual(output, {"ok": True, "report": "reports/example.test-finding-1.md"})
        self.assertIn("Controlled IDOR", (self.root / output["report"]).read_text())

    def test_dangling_report_symlink_is_rejected_without_external_write(self):
        self.initialize()
        reports = self.root / "reports"
        reports.mkdir()
        outside = Path(self.scratch.name) / "must-not-be-created.md"
        link = reports / "example.test-finding-1.md"
        link.symlink_to(outside)
        before = self.snapshot()
        result = self.command("build-report.py", "example.test", "finding-1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("escapes reports directory", json.loads(result.stderr)["error"])
        self.assertEqual(result.stdout, "")
        self.assertFalse(outside.exists())
        self.assertTrue(link.is_symlink())
        self.assertEqual(self.snapshot(), before)

    def test_existing_report_symlink_is_rejected_without_external_mutation(self):
        self.initialize()
        reports = self.root / "reports"
        reports.mkdir()
        outside = Path(self.scratch.name) / "sentinel.md"
        outside.write_text("preserve")
        (reports / "example.test-finding-1.md").symlink_to(outside)
        result = self.command("build-report.py", "example.test", "finding-1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(outside.read_text(), "preserve")

    def test_occupied_vault_preserves_empty_orphan_and_file_destinations(self):
        for kind in ("empty", "orphan", "file"):
            with self.subTest(kind=kind):
                finding = "occupied-" + kind
                vault = self.vault.parent / finding
                vault.parent.mkdir(parents=True, exist_ok=True)
                if kind == "file":
                    vault.write_text("sentinel")
                else:
                    vault.mkdir()
                    if kind == "orphan":
                        (vault / "request.http").write_text("preserve evidence")
                before = self.snapshot()
                result = self.command(
                    "evidence-vault.py", "init", "example.test", finding,
                    "--title", "Proof", "--severity", "High",
                    "--type", "IDOR", "--endpoint", "/1",
                )
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertIn("already exists", json.loads(result.stderr)["error"])
                self.assertEqual(self.snapshot(), before)

    def test_report_overwrite_preserves_output_and_content(self):
        self.initialize()
        self.add_evidence()
        first = self.command("build-report.py", "example.test", "finding-1")
        self.assertEqual(first.returncode, 0, first.stderr)
        report = self.root / json.loads(first.stdout)["report"]
        expected = report.read_bytes()
        report.write_text("old report")
        second = self.command("build-report.py", "example.test", "finding-1")
        self.assertEqual(
            (second.returncode, second.stdout, second.stderr),
            (first.returncode, first.stdout, first.stderr),
        )
        self.assertEqual(report.read_bytes(), expected)

    def test_dangling_internal_report_link_keeps_previous_behavior(self):
        self.initialize()
        reports = self.root / "reports"
        reports.mkdir()
        destination = reports / "destination.md"
        link = reports / "example.test-finding-1.md"
        link.symlink_to(destination)
        result = self.command("build-report.py", "example.test", "finding-1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertTrue(link.is_symlink())
        self.assertIn("Controlled IDOR", destination.read_text())


if __name__ == "__main__":
    unittest.main()
