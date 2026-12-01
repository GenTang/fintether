#!/usr/bin/env python3
"""Supplemental fixture-only layout and repeated-header regression tests."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
spec=importlib.util.spec_from_file_location("owner_app_fixture",Path(__file__).with_name("test-standard-owner-app-local.py"))
fixture=importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
class FixtureContract(unittest.TestCase):
    def test_repeated_set_cookie_selects_exact_owner_and_login_not_last_header(self):
        headers=fixture.response_headers([("Set-Cookie","__Host-ft_owner=fixture-owner; Secure"),("Set-Cookie","__Host-ft_login=; Max-Age=0"),("Location","/owner")])
        self.assertEqual(fixture.scoped_cookie(headers,"__Host-ft_owner"),"__Host-ft_owner=fixture-owner")
        self.assertEqual(fixture.scoped_cookie(headers,"__Host-ft_login"),"__Host-ft_login=")
        self.assertEqual(headers["location"],"/owner")
        self.assertEqual(len(headers["set-cookie"]),2)
    def test_actual_production_data_dir_is_owner_config_database_and_audit_parent(self):
        with tempfile.TemporaryDirectory(prefix="aa9-owner-layout-") as temp:
            state,authdir=fixture.fixture_state(Path(temp))
            self.assertEqual(authdir,state,"production transport opens data_dir/owner.sqlite3, not data_dir/auth")
            for leaf in ("owner-apps.json","owner.sqlite3","owner-audit.jsonl"):
                self.assertEqual((authdir/leaf).parent,state)
            self.assertEqual(state.stat().st_mode & 0o777,0o700)
            self.assertEqual(state.stat().st_uid,os.geteuid())
if __name__=="__main__":unittest.main()
