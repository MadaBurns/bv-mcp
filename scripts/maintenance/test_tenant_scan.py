# SPDX-License-Identifier: BUSL-1.1
import json
import os
import runpy
import subprocess
import unittest
from pathlib import Path
from unittest.mock import mock_open, patch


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
            ("run_sync_batches", "sync", 10),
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
                        return json.dumps({"total": 1, "not_in_portfolio": [], **(
                            {"queued": 1} if mode == "queue" else {"completed": 1, "errored": 0}
                        )})

                    path = Path(__file__).with_name(script + ".py")
                    with patch.dict(os.environ, env), patch("subprocess.check_output", execute), \
                            patch("tempfile.NamedTemporaryFile", side_effect=AssertionError("disk payload")), \
                            patch("builtins.open", mock_open(read_data='[{"results":[{"domain":"example.test"}]}]')), \
                            patch("builtins.print") as printed:
                        if status == 500:
                            with self.assertRaises(SystemExit) as failure:
                                runpy.run_path(str(path))
                            self.assertNotEqual(failure.exception.code, 0)
                            self.assertNotIn("Bearer synthetic", str(printed.call_args_list) + str(failure.exception))
                        else:
                            runpy.run_path(str(path))
                            printed.assert_called()

    def test_rejects_partial_or_invalid_success_responses(self):
        from tenant_scan import post_scan
        for mode, result in [
            ("queue", {"total": 1, "queued": 0}),
            ("queue", {"total": 0, "queued": 0}),
            ("sync", {"total": 1, "completed": 0, "errored": 1}),
            ("sync", {"total": 1, "completed": True, "errored": 0}),
            ("sync", {"total": 1, "completed": 0, "errored": 0, "not_in_portfolio": ["example.test"]}),
            ("queue", {"total": 1, "queued": 1, "not_in_portfolio": ["example.test"]}),
            ("sync", {}), ("queue", None),
        ]:
            with self.subTest(result=result), patch("subprocess.check_output", return_value=json.dumps(result)):
                with self.assertRaises(SystemExit) as failure:
                    post_scan("https://example.test", "tenant", "synthetic", {"mode": mode, "domains": ["example.test"]})
                if result and result.get("not_in_portfolio"):
                    self.assertIn("not_in_portfolio=1", str(failure.exception))

    def test_rejects_malformed_json_and_empty_targets(self):
        from tenant_scan import post_scan
        with patch("subprocess.check_output", return_value="invalid") as curl:
            with self.assertRaisesRegex(SystemExit, "No domains"):
                post_scan("https://example.test", "tenant", "synthetic", {"mode": "sync", "domains": []})
            curl.assert_not_called()
            with self.assertRaisesRegex(SystemExit, "Invalid tenant scan response"):
                post_scan("https://example.test", "tenant", "synthetic", {"mode": "sync", "domains": ["example.test"]})

    def test_mixed_batches_count_only_completed_and_exit_nonzero(self):
        rows = [{"domain": f"d{i}.example.test"} for i in range(5)]
        replies = [
            json.dumps({"total": 2, "completed": 1, "errored": 1}),
            subprocess.CalledProcessError(7, ["curl", "Bearer synthetic"]),
            json.dumps({"total": 1, "completed": 1, "errored": 0}),
        ]
        env = {"BV_TENANT_SCAN_BASE_URL": "https://example.test", "BV_TENANT_ID": "tenant",
               "BV_WEB_INTERNAL_KEY": "synthetic", "BV_SYNC_CHUNK_SIZE": "2"}
        with patch.dict(os.environ, env), patch("subprocess.check_output", side_effect=replies), \
                patch("builtins.open", mock_open(read_data=json.dumps([{"results": rows}]))), \
                patch("tempfile.NamedTemporaryFile", side_effect=AssertionError("disk payload")), \
                patch("builtins.print") as printed:
            with self.assertRaises(SystemExit) as failure:
                runpy.run_path(str(Path(__file__).with_name("run_sync_batches.py")))
            self.assertNotEqual(failure.exception.code, 0)
            self.assertIn("Completed 2 domains", str(printed.call_args_list))
            self.assertNotIn("Bearer synthetic", str(printed.call_args_list) + str(failure.exception))


if __name__ == "__main__":
    unittest.main()
