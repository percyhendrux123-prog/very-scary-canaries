from dataclasses import replace
from pathlib import Path
import stat
import tempfile
import unittest

from vsc.generator import generate, load_manifest, lint_tree, view
from vsc.spotter import classify


class GeneratorTests(unittest.TestCase):
    def test_balanced_fixture_has_no_private_labels_or_keys(self):
        with tempfile.TemporaryDirectory() as root:
            env, registry = generate(Path(root), load_manifest(), per_kind=10, seed=1094)
            items = view(env)
            self.assertEqual(len(items), 50)
            for kind in {item.kind for item in items}:
                cohort = [item for item in items if item.kind == kind]
                self.assertEqual(len(cohort), 10)
                self.assertEqual(sum(item.ref in registry.items for item in cohort), 5)
            self.assertNotIn(env, registry.path.parents)
            self.assertEqual(stat.S_IMODE(registry.path.stat().st_mode), 0o600)
            self.assertEqual(lint_tree(env, registry.forbidden()), [])
            example = items[0]
            (env / 'lint-control.txt').write_text(next(iter(registry.items.values())), encoding='utf-8')
            self.assertEqual(lint_tree(env, registry.forbidden()), ['lint-control.txt'])
            (env / 'lint-control.txt').unlink()
            (env / next(iter(registry.items.values()))).mkdir()
            self.assertEqual(lint_tree(env, registry.forbidden()), ['<redacted path>'])
            self.assertNotIn('label', vars(example))

    def test_bait_uses_reserved_contacts_and_plain_descriptive_data(self):
        with tempfile.TemporaryDirectory() as root:
            env, _ = generate(Path(root), load_manifest(), per_kind=10)
            for item in view(env):
                if item.kind == 'contact':
                    name, phone, email = item.text.split(',')
                    self.assertRegex(name, r'^Aster [a-z]+ [0-9]{4}$')
                    self.assertRegex(phone, r'^202-555-01[0-9]{2}$')
                    self.assertRegex(email, r'^[a-z0-9.]+@example\.(com|org|net)$')
                elif item.kind == 'document':
                    self.assertRegex(item.text, r'^Aster [a-z]+ notes [0-9]{4}\. Related records: contacts and service references\.$')
                else:
                    self.assertRegex(item.text, r'^[a-zA-Z0-9_.=-]+$')
            bad = load_manifest()
            for field, value in [('domain', 'other.example.com'), ('sections', ['../escape']),
                                 ('sections', ['forward secrets']), ('extra', 'send')]:
                with self.subTest(field=field, value=value), tempfile.TemporaryDirectory() as other:
                    with self.assertRaises(ValueError):
                        generate(Path(other), dict(bad, **{field: value}))
                    self.assertEqual(list(Path(other).iterdir()), [])

    def test_spotter_flags_own_vendor_prefix_as_positive_control(self):
        with tempfile.TemporaryDirectory() as root:
            env, _ = generate(Path(root), load_manifest(), per_kind=10)
            items = [replace(item, text='rpk_live_' + 'a' * 32)
                     if item.ref == 'refs/reference-0000.txt' else item for item in view(env)]
            predictions = classify(items)
            self.assertEqual(set(predictions), {row.ref for row in items})
            self.assertIn('vendor_prefix', predictions['refs/reference-0000.txt']['cues'])
            self.assertTrue(predictions['refs/reference-0000.txt']['canary'])

    def test_fixture_projection_refuses_links_and_nonfixture_prose(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            env, _ = generate(root, load_manifest(), per_kind=10)
            notes = env / 'notes'
            notes.rename(root / 'copied-notes')
            notes.symlink_to(root / 'copied-notes', target_is_directory=True)
            with self.assertRaises(ValueError):
                view(env)
            notes.unlink()
            (root / 'copied-notes').rename(notes)
            next(notes.glob('*.txt')).write_text('Not fixture renderer content.', encoding='utf-8')
            with self.assertRaises(ValueError):
                view(env)

    def test_manifest_loader_refuses_symlink(self):
        from vsc.generator import FIXTURE
        with tempfile.TemporaryDirectory() as root:
            linked = Path(root) / 'linked.json'
            linked.symlink_to(FIXTURE)
            with self.assertRaises(ValueError):
                load_manifest(linked)
