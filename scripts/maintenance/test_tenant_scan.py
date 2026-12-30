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
            "BV_MCP_TENANT_KEY": "synthetic",
            "BV_TENANT_DB_NAME": "synthetic",
            "BV_TEST_DOMAIN": "example.com",
            "BV_RESCAN_LIMIT": "1",
            "BV_SYNC_LIMIT": "1",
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
                        if cmd[:2] == ["node", "-p"]:
                            self.assertEqual(cmd[2], "require.resolve('wrangler')")
                            self.assertEqual(kwargs["cwd"], Path(__file__).resolve().parents[2])
                            return "local wrangler/cli.js\n"
                        if cmd[0] == "node":
                            self.assertEqual(cmd[:4], ["node", "local wrangler/cli.js", "d1", "execute"])
                            self.assertIn("SELECT domain FROM domains LIMIT 1;", cmd)
                            return '[{"results":[{"domain":"example.com"}]}]'
                        self.assertEqual(cmd[0], "curl")
                        self.assertIn("--fail-with-body", cmd)
                        self.assertIn("Authorization: Bearer synthetic", cmd)
                        self.assertIn("X-Tenant: synthetic", cmd)
                        self.assertIn("X-Tenant-Scope: synthetic", cmd)
                        self.assertEqual(cmd[cmd.index("--data-binary") + 1], "@-")
                        self.assertEqual(json.loads(kwargs["input"]), {
                            "mode": mode, "concurrency": concurrency, "domains": ["example.com"],
                        })
                        if status == 500:
                            raise subprocess.CalledProcessError(22, cmd)
                        return json.dumps({"total": 1, "not_in_portfolio": [], **(
                            {"queued": 1} if mode == "queue" else {"completed": 1, "errored": 0}
                        )})

                    path = Path(__file__).with_name(script + ".py")
                    with patch.dict(os.environ, env), patch("subprocess.check_output", execute), \
                            patch("tempfile.NamedTemporaryFile", side_effect=AssertionError("disk payload")), \
                            patch("builtins.open", mock_open(read_data='[{"results":[{"domain":"example.com"},{"domain":"other.example.com"}]}]')), \
                            patch("builtins.print") as printed:
                        if status == 500:
                            with self.assertRaises(SystemExit) as failure:
                                runpy.run_path(str(path))
                            self.assertNotEqual(failure.exception.code, 0)
                            self.assertNotIn("Bearer synthetic", str(printed.call_args_list) + str(failure.exception))
                        else:
                            runpy.run_path(str(path))
                            printed.assert_called()

    def test_invalid_limits_and_missing_smoke_domains_stop_before_io(self):
        env = {"BV_TENANT_SCAN_BASE_URL": "https://example.test", "BV_TENANT_ID": "synthetic",
               "BV_MCP_TENANT_KEY": "synthetic", "BV_TENANT_DB_NAME": "synthetic"}
        for script, key, values in [
            ("run_rescan_prod", "BV_RESCAN_LIMIT", ["0", "-1", "abc", "10001"]),
            ("run_sync_batches", "BV_SYNC_LIMIT", ["0", "-1", "abc"]),
            ("run_sync_test", "BV_TEST_DOMAIN", [None, "  "]),
            ("run_test_msg", "BV_TEST_DOMAIN", [None, "  "]),
        ]:
            for value in values:
                config = env if value is None else {**env, key: value}
                with self.subTest(script=script, value=value), patch.dict(os.environ, config, clear=True), \
                        patch("subprocess.check_output") as call, patch("builtins.open") as opened:
                    with self.assertRaisesRegex(SystemExit, key):
                        runpy.run_path(str(Path(__file__).with_name(script + ".py")))
                    call.assert_not_called()
                    opened.assert_not_called()

    def test_canonical_targets_before_limit_and_chunking(self):
        rows = [{"domain": domain} for domain in ["BÜCHER.example.com.", "xn--bcher-kva.example.com", "Example.COM"]]
        for size in (1, 2):
            env = {"BV_TENANT_SCAN_BASE_URL": "https://example.test", "BV_TENANT_ID": "synthetic",
                   "BV_MCP_TENANT_KEY": "synthetic", "BV_SYNC_CHUNK_SIZE": str(size), "BV_SYNC_LIMIT": "2"}
            with patch.dict(os.environ, env), patch("builtins.print"), \
                    patch("builtins.open", mock_open(read_data=json.dumps([{"results": rows}]))), \
                    patch("subprocess.check_output", return_value=json.dumps({"total": size, "completed": size, "errored": 0})) as call:
                runpy.run_path(str(Path(__file__).with_name("run_sync_batches.py")))
                self.assertEqual([d for c in call.call_args_list for d in json.loads(c.kwargs["input"])["domains"]],
                                 ["bücher.example.com", "example.com"])

    def test_queue_canonical_count_and_request_bounds(self):
        from tenant_scan import post_scan
        with patch("subprocess.check_output", return_value='{"total":1,"queued":1}') as call:
            post_scan("", "synthetic", "", {"mode": "queue", "domains": ["Example.COM.", "example.com"]})
            self.assertEqual(json.loads(call.call_args.kwargs["input"])["domains"], ["example.com"])
            call.reset_mock()
            for count, length in [(10001, 1), (4000, 60)]:
                with self.assertRaisesRegex(SystemExit, "limit"):
                    post_scan("", "synthetic", "", {"mode": "queue", "domains": [f"{'a'*length}.{i}.example.com" for i in range(count)]})
                call.assert_not_called()

    def test_rejects_legacy_credential_before_dispatch(self):
        env = {"BV_TENANT_SCAN_BASE_URL": "https://example.test", "BV_TENANT_ID": "synthetic",
               "BV_WEB_INTERNAL_KEY": "legacy", "BV_TEST_DOMAIN": "example.com"}
        with patch.dict(os.environ, env, clear=True), patch("subprocess.check_output") as call:
            with self.assertRaisesRegex(SystemExit, "BV_MCP_TENANT_KEY"):
                runpy.run_path(str(Path(__file__).with_name("run_test_msg.py")))
            call.assert_not_called()

    def test_dispatch_files_checks_every_response(self):
        from tenant_scan import dispatch_files
        env = {"BV_TENANT_SCAN_BASE_URL": "https://example.test", "BV_TENANT_ID": "synthetic",
               "BV_MCP_TENANT_KEY": "synthetic"}
        body = '{"domains":["example.com","other.example.com"],"mode":"queue"}'
        ok = '{"total":2,"queued":2,"not_in_portfolio":[]}'
        with patch.dict(os.environ, env, clear=True), patch("builtins.open", mock_open(read_data=body)), patch("builtins.print"):
            for result in ['{"total":2,"queued":1}', 'invalid', '{"total":2,"queued":2,"not_in_portfolio":["example.com"]}']:
                with patch("subprocess.check_output", side_effect=[ok, result]) as call:
                    with self.assertRaises(SystemExit):
                        dispatch_files(["one", "two"])
                    self.assertEqual(call.call_count, 2)
            with patch("subprocess.check_output", return_value=ok) as call:
                dispatch_files(["one"])
                self.assertIn("X-Tenant-Scope: synthetic", call.call_args.args[0])

    def test_domain_canonicalisation_is_idempotent(self):
        from tenant_scan import unique_domains
        canonical = unique_domains(["example.com", "EXAMPLE\u3002COM", "example\uff0ecom", "example\uff61com"])
        self.assertEqual(canonical, ["example.com"])
        self.assertEqual(unique_domains(canonical), canonical)
        for invalid in ("example.com..", "example..com", "example.com.\u3002", "example.com\n"):
            with self.assertRaises(SystemExit):
                unique_domains([invalid])

    def test_empty_sync_batch_fails_without_dispatch(self):
        env = {"BV_TENANT_SCAN_BASE_URL": "https://example.test", "BV_TENANT_ID": "synthetic",
               "BV_MCP_TENANT_KEY": "synthetic"}
        with patch.dict(os.environ, env), patch("builtins.open", mock_open(read_data="[]")), \
                patch("subprocess.check_output") as call:
            with self.assertRaisesRegex(SystemExit, "No domains"):
                runpy.run_path(str(Path(__file__).with_name("run_sync_batches.py")))
            call.assert_not_called()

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
               "BV_MCP_TENANT_KEY": "synthetic", "BV_SYNC_CHUNK_SIZE": "2"}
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
