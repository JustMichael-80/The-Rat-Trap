"""Name transitions preserve existing configuration and signed-format compatibility."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from agent_audit import cli


class BrandingCase(unittest.TestCase):
    def test_legacy_mcp_entry_is_refused_before_hooks_change(self):
        with tempfile.TemporaryDirectory() as folder:
            home=Path(folder)
            settings=home/'.claude.json'
            original={'mcpServers':{'local-agent-audit':{'command':'existing'},'unrelated':{'command':'keep'}}}
            settings.write_text(json.dumps(original))
            with patch('pathlib.Path.home',return_value=home), patch('agent_audit.cli.shutil.which',return_value='/fake/claude'), patch('agent_audit.cli.install_hooks') as hooks:
                with self.assertRaisesRegex(ValueError,'legacy local-agent-audit'):
                    cli.install_integrations()
                hooks.assert_not_called()
            self.assertEqual(json.loads(settings.read_text()),original)

    def test_owned_old_skill_is_backed_up_but_custom_skill_is_preserved(self):
        with tempfile.TemporaryDirectory() as folder:
            home=Path(folder)
            skill=home/'.agents/skills/scan-the-logs/SKILL.md'
            skill.parent.mkdir(parents=True)
            old=cli.SKILL.replace('rat-trap','local-agent-audit').replace('Rat Trap audit','sealed agent audit')
            skill.write_text(old)
            with patch('pathlib.Path.home',return_value=home), patch('agent_audit.cli.shutil.which',return_value=None), patch('agent_audit.cli.install_hooks',return_value={}) as hooks:
                cli.install_integrations()
                self.assertEqual(skill.read_text(),cli.SKILL)
                backups=list(skill.parent.glob('SKILL.md.rat-trap-*.bak'))
                self.assertEqual(len(backups),1)
                self.assertEqual(backups[0].read_text(),old)
                skill.write_text('Custom user instructions')
                hooks.reset_mock()
                with self.assertRaisesRegex(ValueError,'skill differs'):
                    cli.install_integrations()
                hooks.assert_not_called()
                self.assertEqual(skill.read_text(),'Custom user instructions')
