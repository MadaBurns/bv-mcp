# SPDX-License-Identifier: BUSL-1.1
import json
import os
import runpy
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch


class TenantScanTest(unittest.TestCase):
    def test_scripts_stream_json_and_propagate_http_errors(self):
        env = {
            "BV_TENANT_SCAN_BASE_URL": "https://example.test",
            "BV_TENANT_ID": "synthetic",
            "BV_WEB_INTERNAL_KEY": "synthetic",
            "BV_TENANT_DB_NAME": "synthetic",
            "BV_TEST_DOMAIN": "example.test",
        }
        for script, mode, concurrency in [
            ("run_rescan_prod", "queue", 25),
            ("run_sync_test", "sync", 1),
            ("run_test_msg", "queue", 1),
        ]:
            for status in (200, 500):
                with self.subTest(script=script, status=status):
                    def execute(cmd, **kwargs):
                        if cmd[0] == "npx":
                            return '[{"results":[{"domain":"example.test"}]}]'
                        self.assertEqual(cmd[0], "curl")
                        self.assertIn("--fail-with-body", cmd)
                        self.assertEqual(cmd[cmd.index("--data-binary") + 1], "@-")
                        self.assertEqual(json.loads(kwargs["input"]), {
                            "mode": mode, "concurrency": concurrency, "domains": ["example.test"],
                        })
                        if status == 500:
                            raise subprocess.CalledProcessError(22, cmd)
                        return "ok"

                    path = Path(__file__).with_name(script + ".py")
                    with patch.dict(os.environ, env), patch("subprocess.check_output", execute), \
                            patch("tempfile.NamedTemporaryFile", side_effect=AssertionError("disk payload")), \
                            patch("builtins.print") as printed:
                        if status == 500:
                            with self.assertRaisesRegex(SystemExit, "curl exit 22"):
                                runpy.run_path(str(path))
                        else:
                            runpy.run_path(str(path))
                            printed.assert_called_once_with("ok")


if __name__ == "__main__":
    unittest.main()
