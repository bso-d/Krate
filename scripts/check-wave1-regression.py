#!/usr/bin/env python3
"""Wave 1 (PR #74) regression guards, for `make identity-check` (scripts/check-wave1-regression.py).

Six guards keep the fixes that PR #74 made to the CLI start-up path, the staged configuration and
SSO recovery work, and Krate Studio from being reverted unnoticed. Each guard is the port of one
focused probe that proved those fixes during review:

  G1  CLI and Studio review findings (unittest, shipped Python): brokers follow the edition, the
      auth transition reports per-stage outcomes, a preset schedules and keeps the identity start,
      a reapply preserves the installed federation groups, trust mode and scopes, a stopped preset
      keeps the identity bootstrap pending, `identity up` acknowledges only identity-owned pending
      state, structured stdout is captured only for --json commands and is bounded, a stale
      workspace context is rejected, the local CA is enforced at plan time and stage 5 is kept.
  G2  Preset staging and recovery (unittest, shipped Python): staging and forward recovery under
      the CLI locks, the explicit MFA stance, the deployed cluster names of both editions, and
      discovery trust loaded from nested PEM and passwordless PKCS12 truststores.
  G3  Start-up abort and child cleanup (bash driver, shipped shell): a failed runtime preflight
      aborts `start` without a retry, an ordinary config apply does not start stopped monitoring,
      and a child process cleans up its own kcadm session and work directory while the parent's
      locks stay.
  G4  Identity bootstrap on a stopped cluster (bash driver, shipped shell): the skipped identity
      start is recorded as pending, and `start` completes the bootstrap before its runtime checks.
  G5  Studio SSO pipeline stages (structural): each stage follows its own outcome from the job
      result, with the skipped and uncompleted states.
  G6  Studio setup wizard reset (structural): the reset helper is in the scope shared by the modal
      and action setup, the workspace switch resets the wizard inside try/finally, and a reapply
      starts from the installed federation plan.

G1 to G4 execute the shipped code against fixtures built in temporary directories. G5 and G6 are
STRUCTURAL: `make check` runs on the Python standard library and Bash only, so these two guards read
the text of ui/static/app.js (and the matching lines of ui/krate_ui.py) and assert the shape of the
code. They do not run it.

Usage: python3 -B scripts/check-wave1-regression.py [--repo <root>] [--only G1,G3,...]

--repo defaults to the tree the script is installed in (<root>/scripts/); anywhere else it is required.

One line per guard is printed, `PASS G3 <name>` or `FAIL G3 <name>: <reason>`, with the details of
a failure on stderr. Exit status: 0 when every selected guard passed, 1 when a guard failed, 2 on a
usage or environment error. Nothing is written outside temporary directories, which are removed;
Docker and the network are not used (G2 serves a loopback TLS listener with a certificate made by
the local openssl, as scripts/check-studio-operator.py does).
"""
import argparse
import contextlib
from functools import partial
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.error import URLError
import urllib.request
from http.server import HTTPServer, SimpleHTTPRequestHandler

sys.dont_write_bytecode = True
CHILD_TIMEOUT_SECONDS = 180

# The tree under test and its shipped modules. Only the child process of G1 or G2 loads them.
CANDIDATE = Path()
OPERATIONS = ModuleType("operations_not_loaded")
IDENTITY = ModuleType("identity_not_loaded")
UI = ModuleType("krate_ui_not_loaded")


class GuardFailure(Exception):
    """A guard does not hold. `reason` goes on the FAIL line, `detail` to stderr."""

    def __init__(self, reason, detail=""):
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


def load_candidate(repo):
    """Load the shipped modules of the tree under test, never copied logic."""
    global CANDIDATE, OPERATIONS, IDENTITY, UI
    CANDIDATE = repo
    sys.path.insert(0, str(repo / "sso"))
    sys.path.insert(0, str(repo))
    operations_spec = importlib.util.spec_from_file_location("wave1_guard_operations", repo / "sso" / "operations.py")
    if operations_spec is None or operations_spec.loader is None:
        raise RuntimeError("Cannot load sso/operations.py")
    OPERATIONS = importlib.util.module_from_spec(operations_spec)
    operations_spec.loader.exec_module(OPERATIONS)
    IDENTITY = importlib.import_module("identity")
    UI = importlib.import_module("ui.krate_ui")


class FixtureCase(unittest.TestCase):
    """A test case with its own temporary directory `fixture`: made before each test, removed after it."""

    fixture_prefix = "krate-wave1-"
    fixture_removal_may_fail = False
    fixture = Path()

    def run(self, result=None):
        self.fixture = Path(tempfile.mkdtemp(prefix=self.fixture_prefix)).resolve()
        self.addCleanup(shutil.rmtree, self.fixture, ignore_errors=self.fixture_removal_may_fail)
        return super().run(result)


class DiscoveryDocumentHandler(SimpleHTTPRequestHandler):
    """The stand-in IdP of G2: serves its directory with the standard GET handler, as JSON, without a request log."""

    extensions_map = {"": "application/json"}

    def log_request(self, code="-", size="-"):
        pass


class CliAndStudioFindings(FixtureCase):
    """G1: the review findings on the CLI, the staged configuration work and the Studio job supervisor."""

    fixture_prefix = "krate-wave1-g1-"
    fixture_removal_may_fail = True

    def make_edition_dir(self, edition: str, project_name: str) -> Path:
        source = CANDIDATE / edition
        target = self.fixture / f"{edition}-install"
        target.mkdir()
        for fname in (".env.template", "docker-compose.yml"):
            shutil.copyfile(source / fname, target / fname)
        if edition == "epc":
            shutil.copyfile(source / "kafbat.yml", target / "kafbat.yml")
        monitoring = target / "monitoring"
        monitoring.mkdir()
        shutil.copyfile(CANDIDATE / "monitoring" / ".env.template", monitoring / ".env.template")
        shutil.copyfile(target / ".env.template", target / ".env")
        with open(target / ".env", "a", encoding="utf-8") as f:
            f.write(f"\nKRATE_PROJECT={project_name}\n")
        return target

    def test_finding1_broker_selection_follows_edition_not_project_suffix(self) -> None:
        # 1. KRaft installation with custom project name ending in '-epc' (e.g. 'legacy-epc')
        kraft_dir = self.make_edition_dir("kraft", "legacy-epc")
        ws_kraft = OPERATIONS.resolve_workspace(str(kraft_dir), edition="kraft", repo_dir="")
        self.assertEqual(ws_kraft["edition"], "kraft")
        self.assertEqual(ws_kraft["projects"]["cluster"], "legacy-epc")

        rc, plan_kraft = OPERATIONS.build_config_plan(
            ws_kraft,
            {"target": ".env", "entries": {"KAFKA_ADVERTISED_HOST": "broker.example.test"}},
        )
        self.assertEqual(rc, 0, plan_kraft)
        kraft_svcs = [s["service"] for s in plan_kraft["affected_services"]]
        self.assertEqual(
            kraft_svcs,
            ["kafka-92", "kafka-93", "kafka-94", "kafka-95"],
            f"KRaft project 'legacy-epc' must schedule all 4 brokers; got {kraft_svcs}",
        )

        # Also check _cmd_config_set pending_services on KRaft 'legacy-epc'
        out_set_kraft = io.StringIO()
        args_kraft = SimpleNamespace(identity_state="pristine", json=True)
        with patch.object(OPERATIONS, "_resolve_ws_from_args", return_value=ws_kraft), \
                patch("sys.stdin", io.StringIO("KAFKA_ADVERTISED_HOST=broker2.example.test\n")), \
                contextlib.redirect_stdout(out_set_kraft):
            rc_set = OPERATIONS._cmd_config_set(args_kraft)
        self.assertEqual(rc_set, 0)
        pending_kraft = [p["service"] for p in json.loads(out_set_kraft.getvalue())["pending_services"]]
        self.assertEqual(pending_kraft, ["kafka-92", "kafka-93", "kafka-94", "kafka-95"])

        # 2. Negative control: EPC installation with custom project name NOT ending in '-epc'
        epc_dir = self.make_edition_dir("epc", "custom-cluster")
        ws_epc = OPERATIONS.resolve_workspace(str(epc_dir), edition="epc", repo_dir="")
        self.assertEqual(ws_epc["edition"], "epc")
        self.assertEqual(ws_epc["projects"]["cluster"], "custom-cluster")

        rc_epc, plan_epc = OPERATIONS.build_config_plan(
            ws_epc,
            {"target": ".env", "entries": {"KAFKA_ADVERTISED_HOST": "broker.example.test"}},
        )
        self.assertEqual(rc_epc, 0, plan_epc)
        epc_svcs = [s["service"] for s in plan_epc["affected_services"]]
        self.assertEqual(
            epc_svcs,
            ["kafka-92", "kafka-93"],
            f"EPC project 'custom-cluster' must schedule only 2 brokers; got {epc_svcs}",
        )

        out_set_epc = io.StringIO()
        args_epc = SimpleNamespace(identity_state="pristine", json=True)
        with patch.object(OPERATIONS, "_resolve_ws_from_args", return_value=ws_epc), \
                patch("sys.stdin", io.StringIO("KAFKA_ADVERTISED_HOST=broker2.example.test\n")), \
                contextlib.redirect_stdout(out_set_epc):
            rc_set_epc = OPERATIONS._cmd_config_set(args_epc)
        self.assertEqual(rc_set_epc, 0)
        pending_epc = [p["service"] for p in json.loads(out_set_epc.getvalue())["pending_services"]]
        self.assertEqual(pending_epc, ["kafka-92", "kafka-93"])

    def test_finding2_auth_transition_finalize_emits_per_stage_outcomes(self) -> None:
        kraft_dir = self.make_edition_dir("kraft", "krate-kraft")
        ws = OPERATIONS.resolve_workspace(str(kraft_dir), edition="kraft", repo_dir="")

        def finalize(payload: dict) -> tuple:
            out = io.StringIO()
            args = SimpleNamespace(action="finalize", target_app=None, mode=None)
            with patch.object(OPERATIONS, "_resolve_ws_from_args", return_value=ws), \
                    patch("sys.stdin", io.StringIO(json.dumps(payload))), \
                    contextlib.redirect_stdout(out):
                rc = OPERATIONS._cmd_auth_transition_helper(args)
            return rc, json.loads(out.getvalue())

        # Case 1: Perses Modern Dashboards -> Emergency Local Fallback
        rc1, res1 = finalize({
            "state": "succeeded",
            "mode": "local",
            "target": "perses",
            "grafana_prep_action": "not_applicable",
            "targets": {
                "perses": {"status": "succeeded", "verified": True},
            },
            "recovery_required": False,
        })
        self.assertEqual(rc1, 0)
        self.assertEqual(
            res1.get("stages"),
            {
                "1": "skipped",
                "2": "skipped",
                "3": "skipped",
                "4": "succeeded",
                "5": "skipped",
            },
        )

        # Case 2: All Portals -> Standard Krate Realm
        rc2, res2 = finalize({
            "state": "succeeded",
            "mode": "realm",
            "target": "all",
            "grafana_prep_action": "monitor_realm_executed",
            "targets": {
                "kafbat": {"status": "succeeded", "verified": True},
                "grafana": {"status": "succeeded", "verified": True},
                "perses": {"status": "succeeded", "verified": True},
            },
            "recovery_required": False,
        })
        self.assertEqual(rc2, 0)
        self.assertEqual(
            res2.get("stages"),
            {
                "1": "succeeded",
                "2": "succeeded",
                "3": "succeeded",
                "4": "succeeded",
                "5": "succeeded",
            },
        )

        # Case 3: Failure at identity_up leaves stages 2..5 pending (uncompleted)
        rc3, res3 = finalize({
            "state": "recovery_required",
            "mode": "realm",
            "target": "all",
            "grafana_prep_action": "not_applicable",
            "failed_step": "identity_up",
            "error": "Keycloak identity stack failed to start",
            "targets": {
                "kafbat": {"status": "not_selected", "verified": False},
                "grafana": {"status": "not_selected", "verified": False},
                "perses": {"status": "not_selected", "verified": False},
            },
            "recovery_required": True,
        })
        self.assertEqual(rc3, 1)
        self.assertEqual(
            res3.get("stages"),
            {
                "1": "failed",
                "2": "pending",
                "3": "pending",
                "4": "pending",
                "5": "pending",
            },
        )

        # Case 4: Grafana already in realm mode (skipped_already_realm) fails at monitor_up ->
        # Stage 1 succeeded, Stage 2 skipped, Stage 3 skipped, Stage 4 failed, Stage 5 skipped
        rc4, res4 = finalize({
            "state": "recovery_required",
            "mode": "realm",
            "target": "grafana",
            "grafana_prep_action": "skipped_already_realm",
            "failed_step": "monitor_up",
            "error": "krate monitor up failed during monitoring reconciliation",
            "targets": {
                "grafana": {"status": "failed", "verified": False},
            },
            "recovery_required": True,
        })
        self.assertEqual(rc4, 1)
        self.assertEqual(
            res4.get("stages"),
            {
                "1": "succeeded",
                "2": "skipped",
                "3": "skipped",
                "4": "failed",
                "5": "skipped",
            },
        )

    @staticmethod
    def call_stage(ws: dict, request: dict, identity_state: str = "pristine") -> tuple:
        """`config-stage-apply` through the module's entry point, as sso/operations.sh runs it."""
        output = io.StringIO()
        argv = ["config-stage-apply", "--source-dir", ws["source_dir"], "--identity-state=" + identity_state]
        with patch.object(OPERATIONS, "_resolve_ws_from_args", return_value=ws), \
                patch("sys.stdin", io.StringIO(json.dumps(request))), \
                contextlib.redirect_stdout(output):
            rc = OPERATIONS.main(argv)
        return rc, json.loads(output.getvalue())

    @staticmethod
    def call_helper(ws: dict, action: str, **fields) -> tuple:
        """`config-exec-helper --action <action>` through the module's entry point; fields become its options."""
        output = io.StringIO()
        argv = ["config-exec-helper", "--source-dir", ws["source_dir"], "--action=" + action]
        for k, v in fields.items():
            argv.append("--{}={}".format(k.replace("_", "-"), v))
        with patch.object(OPERATIONS, "_resolve_ws_from_args", return_value=ws), \
                contextlib.redirect_stdout(output):
            rc = OPERATIONS.main(argv)
        return rc, output.getvalue()

    def test_round2_finding1_pristine_epc_preset_schedules_and_retains_identity_up(self) -> None:
        epc_dir = self.make_edition_dir("epc", "krate-epc")
        ws = OPERATIONS.resolve_workspace(str(epc_dir), edition="epc", repo_dir="")
        op_ctx = SimpleNamespace(effective_dir=str(epc_dir))
        entries = {
            "KAFKA_DATA_DIR": "/data",
            "KAFKA_LOG_RETENTION_HOURS": "168",
            "KAFKA_AUTO_CREATE_TOPICS_ENABLE": "false",
            "KAFKA_UI_AUTH_CONFIG": "runtime.yml",
            "KEYCLOAK_ENABLED": "true",
            "KEYCLOAK_PUBLIC_URL": "https://epc.example.test:8443/identity",
            "KAFKA_UI_FQDN": "epc.example.test",
            "KAFKA_UI_PASSWORD": "synthetic-ui-pass-111111111111",
            "KEYCLOAK_ADMIN_PASSWORD": "synthetic-kc-admin-222222222222",
            "KEYCLOAK_DB_PASSWORD": "synthetic-kc-db-333333333333",
            "KEYCLOAK_KAFBAT_CLIENT_SECRET": "synthetic-kafbat-444444444444",
            "KEYCLOAK_CLI_CLIENT_SECRET": "synthetic-cli-555555555555",
            "KEYCLOAK_IDP_WATCH_CLIENT_SECRET": "synthetic-watch-666666666666",
        }
        err, auth_preset = UI.KrateUIHandler._build_preset_auth_request("epc_production", entries, {}, op_ctx)
        self.assertIsNone(err)
        req = {
            "target": ".env",
            "mode": "entries",
            "action": "save",
            "entries": entries,
            "auth_preset": auth_preset,
        }
        rc, res = self.call_stage(ws, req, identity_state="pristine")
        self.assertEqual(rc, 0, res)
        step_names = [s["step"] for s in res["steps"]]
        self.assertIn("identity_up", step_names, f"Pristine EPC preset must schedule identity_up; got {step_names}")
        self.assertLess(step_names.index("write_.env"), step_names.index("render_auth"))
        self.assertLess(step_names.index("render_auth"), step_names.index("identity_up"))
        self.assertLess(step_names.index("identity_up"), step_names.index("reconcile_krate-epc_kafka-ui"))

        rec_file = epc_dir / "auth" / ".operation-recovery" / "current.json"
        rec_doc = json.loads(rec_file.read_text(encoding="utf-8"))
        self.assertIs(rec_doc.get("identity_up_required"), True)

        rc_w, work = self.call_helper(ws, "list-work")
        self.assertEqual(rc_w, 0)
        self.assertIn("IDENTITY_UP", work)
        self.assertLess(work.index("RENDER_AUTH"), work.index("IDENTITY_UP"))
        self.assertLess(work.index("IDENTITY_UP"), work.index("RECONCILE\tkrate-epc\tkafka-ui\tauth_transition"))

    def test_round2_finding2_and_finding3_preserve_source_ad_groups_and_system_trust(self) -> None:
        kraft_dir = self.make_edition_dir("kraft", "krate-kraft")
        env_path = kraft_dir / ".env"
        with open(env_path, "a", encoding="utf-8") as f:
            f.write(
                "\nKAFKA_UI_AUTH_CONFIG=runtime.yml"
                "\nKEYCLOAK_ENABLED=true"
                "\nKEYCLOAK_PUBLIC_URL=https://krate.example.test/identity"
                "\nKAFKA_UI_FQDN=krate.example.test"
                "\nKEYCLOAK_ADMIN_GROUP=KRATE_ADMINS"
                "\nKEYCLOAK_VIEWER_GROUP=KRATE_VIEWERS\n"
            )
        cur_env = OPERATIONS.parse_env_file(str(env_path))
        realm_path = kraft_dir / "auth" / "keycloak" / "krate-realm.json"
        realm_path.parent.mkdir(parents=True, exist_ok=True)
        realm_path.write_text(json.dumps(IDENTITY.realm(IDENTITY.settings(cur_env)), indent=2) + "\n", encoding="utf-8")

        # Empty truststores dir (mode 0755) + working external PingFederate plan with truststore="system"
        # and corporate source AD groups CORP_KAFKA_ADMINS / CORP_KAFKA_VIEWERS
        trust_dir = kraft_dir / "auth" / "keycloak" / "truststores"
        trust_dir.mkdir(parents=True, exist_ok=True)
        trust_dir.chmod(0o755)

        spec = importlib.util.spec_from_file_location("krate_dual", CANDIDATE / "sso" / "configure-dual.py")
        dual = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(dual)
        initial_site = {
            "issuer": "https://ping.example.internal",
            "public_url": "https://krate.example.test",
            "client_id": "corp-client",
            "admin_group": "CORP_KAFKA_ADMINS",
            "viewer_group": "CORP_KAFKA_VIEWERS",
            "groups_claim": "groups",
            "scopes": ["openid", "profile", "email"],
            "authorization_url": "https://ping.example.internal/as/authorization.oauth2",
            "token_url": "https://ping.example.internal/as/token.oauth2",
            "userinfo_url": "https://ping.example.internal/idp/userinfo.openid",
            "jwks_url": "https://ping.example.internal/pf/JWKS",
            "mfa_not_asserted": True,
            "idp_truststore": "system",
            "clusters": ["cluster-1-kraft"],
        }
        rendered_initial = dual.configs(initial_site, cur_env)
        idp_plan_path = kraft_dir / "auth" / "keycloak" / "pingfederate-idp.json"
        idp_plan_path.write_text(
            json.dumps(rendered_initial["keycloak/pingfederate-idp.json"], indent=2) + "\n",
            encoding="utf-8",
        )

        ws = OPERATIONS.resolve_workspace(str(kraft_dir), edition="kraft", repo_dir="")
        op_ctx = SimpleNamespace(effective_dir=str(kraft_dir))

        # 1. Reapply PingFederate without explicit source AD groups or idp_truststore:
        #    Must preserve CORP_KAFKA_ADMINS, CORP_KAFKA_VIEWERS, and truststore="system"
        entries_reapply = {
            "KAFKA_UI_AUTH_CONFIG": "runtime.yml",
            "KEYCLOAK_ENABLED": "true",
            "KEYCLOAK_PUBLIC_URL": "https://krate.example.test/identity",
            "KAFKA_UI_FQDN": "krate.example.test",
            "IDP_WATCH_ENABLED": "true",
        }
        overrides_reapply = {
            "idp_issuer": "https://ping.example.internal",
            "idp_client_id": "corp-client",
            "mfa_not_asserted": True,
        }
        err, preset_reapply = UI.KrateUIHandler._build_preset_auth_request(
            "ping_federate", entries_reapply, overrides_reapply, op_ctx
        )
        self.assertIsNone(err)
        self.assertEqual(preset_reapply["site"]["admin_group"], "CORP_KAFKA_ADMINS")
        self.assertEqual(preset_reapply["site"]["viewer_group"], "CORP_KAFKA_VIEWERS")
        self.assertEqual(preset_reapply["site"].get("idp_truststore"), "system")

        rc_stage, res_stage = self.call_stage(
            ws,
            {"target": ".env", "mode": "entries", "action": "save", "entries": entries_reapply, "auth_preset": preset_reapply},
            identity_state="existing",
        )
        self.assertEqual(rc_stage, 0, res_stage)
        rec_file = kraft_dir / "auth" / ".operation-recovery" / "current.json"
        staged_idp = json.loads(rec_file.read_text(encoding="utf-8"))["auth_artifacts"]["write"]["keycloak/pingfederate-idp.json"]
        self.assertEqual(staged_idp["truststore"], "system")
        mappers_by_target = {m["config"]["group"]: json.loads(m["config"]["claims"])[0]["value"] for m in staged_idp["identityProviderMappers"]}
        self.assertEqual(mappers_by_target["/KRATE_ADMINS"], "CORP_KAFKA_ADMINS")
        self.assertEqual(mappers_by_target["/KRATE_VIEWERS"], "CORP_KAFKA_VIEWERS")
        rec_file.unlink()

        # 2. Explicitly changing source AD groups on an existing realm succeeds without triggering realm group rename refusal
        overrides_new_ad = {
            "idp_issuer": "https://ping.example.internal",
            "idp_client_id": "corp-client",
            "idp_admin_group": "NEXT_CORP_ADMINS",
            "idp_viewer_group": "NEXT_CORP_VIEWERS",
            "mfa_not_asserted": True,
        }
        err2, preset_new_ad = UI.KrateUIHandler._build_preset_auth_request(
            "ping_federate", entries_reapply, overrides_new_ad, op_ctx
        )
        self.assertIsNone(err2)
        rc_stage2, res_stage2 = self.call_stage(
            ws,
            {"target": ".env", "mode": "entries", "action": "save", "entries": entries_reapply, "auth_preset": preset_new_ad},
            identity_state="existing",
        )
        self.assertEqual(rc_stage2, 0, res_stage2)
        staged_idp2 = json.loads(rec_file.read_text(encoding="utf-8"))["auth_artifacts"]["write"]["keycloak/pingfederate-idp.json"]
        mappers_by_target2 = {m["config"]["group"]: json.loads(m["config"]["claims"])[0]["value"] for m in staged_idp2["identityProviderMappers"]}
        self.assertEqual(mappers_by_target2["/KRATE_ADMINS"], "NEXT_CORP_ADMINS")
        self.assertEqual(mappers_by_target2["/KRATE_VIEWERS"], "NEXT_CORP_VIEWERS")
        rec_file.unlink()

        # 3. Explicitly requesting idp_truststore="local" with empty truststores directory fails validation BEFORE replacing working plan
        overrides_bad_local = {
            "idp_issuer": "https://ping.example.internal",
            "idp_client_id": "corp-client",
            "idp_truststore": "local",
            "mfa_not_asserted": True,
        }
        err3, preset_bad_local = UI.KrateUIHandler._build_preset_auth_request(
            "ping_federate", entries_reapply, overrides_bad_local, op_ctx
        )
        self.assertIsNone(err3)
        rc_stage3, res_stage3 = self.call_stage(
            ws,
            {"target": ".env", "mode": "entries", "action": "save", "entries": entries_reapply, "auth_preset": preset_bad_local},
            identity_state="existing",
        )
        self.assertNotEqual(rc_stage3, 0, "Empty truststores dir must be rejected when local truststore is requested for external IdP")
        self.assertEqual(res_stage3.get("error_code"), "validation_failed")
        self.assertFalse(rec_file.exists(), "Failed truststore validation must not stage a recovery record")
        self.assertEqual(
            json.loads(idp_plan_path.read_text(encoding="utf-8"))["truststore"],
            "system",
            "Working on-disk plan must not be replaced when candidate fails trust validation",
        )

    def test_review_6179231234_threads_workspace_sync_unchanged_realm_and_https_port_fallback(self) -> None:
        # 1. Thread r4792036774: runtime preset with existing unchanged realm still schedules IDENTITY_UP
        kraft_dir = self.make_edition_dir("kraft", "krate-kraft")
        env_path = kraft_dir / ".env"
        with open(env_path, "a", encoding="utf-8") as f:
            f.write(
                "\nKAFKA_UI_AUTH_CONFIG=local.yml"
                "\nKEYCLOAK_ENABLED=false"
                "\nKEYCLOAK_PUBLIC_URL=https://krate.example.test:8443/identity"
                "\nKAFKA_UI_FQDN=krate.example.test"
                "\nKAFKA_UI_HTTPS_PORT=8443\n"
            )
        cur_env = OPERATIONS.parse_env_file(str(env_path))
        realm_path = kraft_dir / "auth" / "keycloak" / "krate-realm.json"
        realm_path.parent.mkdir(parents=True, exist_ok=True)
        # Write prior realm identical to candidate desired_realm
        realm_path.write_text(json.dumps(IDENTITY.realm(IDENTITY.settings(cur_env)), indent=2) + "\n", encoding="utf-8")

        ws = OPERATIONS.resolve_workspace(str(kraft_dir), edition="kraft", repo_dir="")
        op_ctx = SimpleNamespace(effective_dir=str(kraft_dir), config_revision=ws["config_revision"])
        entries = {
            "KAFKA_UI_AUTH_CONFIG": "runtime.yml",
            "KEYCLOAK_ENABLED": "true",
            "KEYCLOAK_PUBLIC_URL": "https://krate.example.test:8443/identity",
            "KAFKA_UI_FQDN": "krate.example.test",
        }
        err, auth_preset = UI.KrateUIHandler._build_preset_auth_request("keycloak_local", entries, {}, op_ctx)
        self.assertIsNone(err)
        rc, res = self.call_stage(
            ws,
            {"target": ".env", "mode": "entries", "action": "save", "entries": entries, "auth_preset": auth_preset},
            identity_state="existing",
        )
        self.assertEqual(rc, 0, res)
        rec_file = kraft_dir / "auth" / ".operation-recovery" / "current.json"
        staged = json.loads(rec_file.read_text(encoding="utf-8"))
        self.assertIs(
            staged.get("identity_up_required"),
            True,
            "Stopped identity stack with unchanged realm plan must still schedule IDENTITY_UP",
        )
        rc_w, work = self.call_helper(ws, "list-work")
        self.assertEqual(rc_w, 0)
        self.assertIn("IDENTITY_UP", work)
        self.assertLess(work.index("RENDER_AUTH"), work.index("IDENTITY_UP"))
        self.assertLess(work.index("IDENTITY_UP"), work.index("RECONCILE"))
        rec_file.unlink()

        # 2. Thread r4792036830: preset omitting HTTPS-port override falls back to existing KAFKA_UI_HTTPS_PORT
        captured_apply = {}
        sent = []
        handler = UI.KrateUIHandler.__new__(UI.KrateUIHandler)
        handler.path = "/api/v1/presets/apply"
        handler._validate_host = lambda: True
        handler._is_authenticated = lambda: True
        handler._validate_csrf = lambda: True
        handler._read_json_body = lambda: {
            "preset_id": "keycloak_local",
            "overrides": {"fqdn": "krate.example.test"},
        }
        handler._send_json = lambda status, payload: sent.append((status, payload))
        ws_mgr = UI.WorkspaceManager(str(kraft_dir))
        sup = UI.JobSupervisor(ws_mgr)
        handler.workspace_mgr = ws_mgr
        handler.job_supervisor = sup
        handler.data_collector = SimpleNamespace(
            get_config=lambda context=None: {"env": dict(cur_env)},
            get_host_info=lambda context=None: {"fqdn": "krate.example.test", "primary_ip": "10.0.0.5"},
            run_config_operation=lambda op, req, context=None, timeout=900: (
                captured_apply.update(req) or (0, {"state": "succeeded"})
            ),
        )
        handler.do_POST()
        self.assertEqual(sent[0][0], 200, sent)
        self.assertEqual(
            captured_apply["entries"]["KEYCLOAK_PUBLIC_URL"],
            "https://krate.example.test:8443/identity",
            "Omitting HTTPS port override must preserve existing KAFKA_UI_HTTPS_PORT=8443 in KEYCLOAK_PUBLIC_URL",
        )

        # 3. Thread r4792036552: workspace switch is blocked while sync mutation slot is reserved
        epc_dir = self.make_edition_dir("epc", "krate-epc")
        acquired, slot_id = sup.acquire_sync_mutation("config-apply")
        self.assertTrue(acquired)
        try:
            with self.assertRaises(UI.WorkspaceSwitchConflictError):
                ws_mgr.switch_workspace(str(epc_dir))
        finally:
            sup.release_mutation_job(slot_id)
        switched = ws_mgr.switch_workspace(str(epc_dir))
        self.assertEqual(switched["edition"], "epc")

    def test_round3_finding2_preserve_installed_pingfederate_scopes_on_reapply(self) -> None:
        kraft_dir = self.make_edition_dir("kraft", "krate-kraft")
        env_path = kraft_dir / ".env"
        with open(env_path, "a", encoding="utf-8") as f:
            f.write(
                "\nKAFKA_UI_AUTH_CONFIG=runtime.yml"
                "\nKEYCLOAK_ENABLED=true"
                "\nKEYCLOAK_PUBLIC_URL=https://krate.example.test/identity"
                "\nKAFKA_UI_FQDN=krate.example.test\n"
            )
        cur_env = OPERATIONS.parse_env_file(str(env_path))
        realm_path = kraft_dir / "auth" / "keycloak" / "krate-realm.json"
        realm_path.parent.mkdir(parents=True, exist_ok=True)
        realm_path.write_text(json.dumps(IDENTITY.realm(IDENTITY.settings(cur_env)), indent=2) + "\n", encoding="utf-8")

        spec = importlib.util.spec_from_file_location("krate_dual_r3", CANDIDATE / "sso" / "configure-dual.py")
        dual = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(dual)
        initial_site = {
            "issuer": "https://ping.example.internal",
            "public_url": "https://krate.example.test",
            "client_id": "corp-client",
            "admin_group": "CORP_KAFKA_ADMINS",
            "viewer_group": "CORP_KAFKA_VIEWERS",
            "groups_claim": "groups",
            "scopes": ["openid", "profile", "email", "groups"],
            "authorization_url": "https://ping.example.internal/as/authorization.oauth2",
            "token_url": "https://ping.example.internal/as/token.oauth2",
            "userinfo_url": "https://ping.example.internal/idp/userinfo.openid",
            "jwks_url": "https://ping.example.internal/pf/JWKS",
            "mfa_not_asserted": True,
            "idp_truststore": "system",
            "clusters": ["cluster-1-kraft"],
        }
        rendered_initial = dual.configs(initial_site, cur_env)
        idp_plan_path = kraft_dir / "auth" / "keycloak" / "pingfederate-idp.json"
        idp_plan_path.write_text(
            json.dumps(rendered_initial["keycloak/pingfederate-idp.json"], indent=2) + "\n",
            encoding="utf-8",
        )

        ws = OPERATIONS.resolve_workspace(str(kraft_dir), edition="kraft", repo_dir="")
        op_ctx = SimpleNamespace(effective_dir=str(kraft_dir))
        entries = {
            "KAFKA_UI_AUTH_CONFIG": "runtime.yml",
            "KEYCLOAK_ENABLED": "true",
            "KEYCLOAK_PUBLIC_URL": "https://krate.example.test/identity",
            "KAFKA_UI_FQDN": "krate.example.test",
            "IDP_WATCH_ENABLED": "true",
        }

        # 1. Reapply without explicit scopes override preserves ["openid", "profile", "email", "groups"]
        err, preset = UI.KrateUIHandler._build_preset_auth_request(
            "ping_federate",
            entries,
            {"idp_issuer": "https://ping.example.internal", "idp_client_id": "corp-client", "mfa_not_asserted": True},
            op_ctx,
        )
        self.assertIsNone(err)
        self.assertEqual(preset["site"]["scopes"], ["openid", "profile", "email", "groups"])

        rc, res = self.call_stage(
            ws,
            {"target": ".env", "mode": "entries", "action": "save", "entries": entries, "auth_preset": preset},
            identity_state="existing",
        )
        self.assertEqual(rc, 0, res)
        rec_file = kraft_dir / "auth" / ".operation-recovery" / "current.json"
        staged_idp = json.loads(rec_file.read_text(encoding="utf-8"))["auth_artifacts"]["write"]["keycloak/pingfederate-idp.json"]
        self.assertEqual(
            staged_idp["identityProviders"][0]["config"]["defaultScope"],
            "openid profile email groups",
        )
        rec_file.unlink()

        # 2. Explicit valid scopes override updates defaultScope
        err2, preset2 = UI.KrateUIHandler._build_preset_auth_request(
            "ping_federate",
            entries,
            {
                "idp_issuer": "https://ping.example.internal",
                "idp_client_id": "corp-client",
                "scopes": ["openid", "profile", "custom:scope"],
                "mfa_not_asserted": True,
            },
            op_ctx,
        )
        self.assertIsNone(err2)
        self.assertEqual(preset2["site"]["scopes"], ["openid", "profile", "custom:scope"])

        # 3. Invalid explicit scopes (missing openid or containing offline_access) are rejected
        err_no_openid, _ = UI.KrateUIHandler._build_preset_auth_request(
            "ping_federate",
            entries,
            {"idp_issuer": "https://ping.example.internal", "scopes": ["profile", "email"], "mfa_not_asserted": True},
            op_ctx,
        )
        self.assertIsNotNone(err_no_openid)
        err_offline, _ = UI.KrateUIHandler._build_preset_auth_request(
            "ping_federate",
            entries,
            {"idp_issuer": "https://ping.example.internal", "scopes": ["openid", "offline_access"], "mfa_not_asserted": True},
            op_ctx,
        )
        self.assertIsNotNone(err_offline)

    def test_round4_stopped_epc_preset_keeps_identity_bootstrap_pending_on_finalize(self) -> None:
        epc_dir = self.make_edition_dir("epc", "krate-epc")
        ws = OPERATIONS.resolve_workspace(str(epc_dir), edition="epc", repo_dir="")
        op_ctx = SimpleNamespace(effective_dir=str(epc_dir))
        entries = {
            "KAFKA_DATA_DIR": "/data",
            "KAFKA_LOG_RETENTION_HOURS": "168",
            "KAFKA_AUTO_CREATE_TOPICS_ENABLE": "false",
            "KAFKA_UI_AUTH_CONFIG": "runtime.yml",
            "KEYCLOAK_ENABLED": "true",
            "KEYCLOAK_PUBLIC_URL": "https://epc.example.test:8443/identity",
            "KAFKA_UI_FQDN": "epc.example.test",
            "KAFKA_UI_PASSWORD": "synthetic-ui-pass-111111111111",
            "KEYCLOAK_ADMIN_PASSWORD": "synthetic-kc-admin-222222222222",
            "KEYCLOAK_DB_PASSWORD": "synthetic-kc-db-333333333333",
            "KEYCLOAK_KAFBAT_CLIENT_SECRET": "synthetic-kafbat-444444444444",
            "KEYCLOAK_CLI_CLIENT_SECRET": "synthetic-cli-555555555555",
            "KEYCLOAK_IDP_WATCH_CLIENT_SECRET": "synthetic-watch-666666666666",
        }
        err, auth_preset = UI.KrateUIHandler._build_preset_auth_request("epc_production", entries, {}, op_ctx)
        self.assertIsNone(err)
        rc, _ = self.call_stage(
            ws,
            {"target": ".env", "mode": "entries", "action": "save", "entries": entries, "auth_preset": auth_preset},
            identity_state="pristine",
        )
        self.assertEqual(rc, 0)

        # Simulate execution on a stopped EPC cluster: write-files and render-auth succeed,
        # identity_up is skipped and marked 'pending', reconcile steps succeed as no-ops, then finalize runs.
        self.assertEqual(self.call_helper(ws, "write-files")[0], 0)
        self.assertEqual(self.call_helper(ws, "render-auth")[0], 0)
        self.assertEqual(self.call_helper(ws, "step", step="render_auth", status="succeeded")[0], 0)
        self.assertEqual(self.call_helper(ws, "step", step="identity_up", status="pending")[0], 0)

        rc_fin, fin_raw = self.call_helper(ws, "finalize")
        self.assertEqual(rc_fin, 0)
        fin_doc = json.loads(fin_raw)
        id_steps = [s for s in fin_doc["steps"] if s["step"] == "identity_up"]
        self.assertEqual(len(id_steps), 1)
        self.assertEqual(
            id_steps[0]["status"],
            "pending",
            "Finalization must not report skipped identity_up as succeeded on a stopped pristine cluster",
        )
        self.assertIs(fin_doc.get("identity_bootstrap_pending"), True)
        self.assertTrue(
            any(p.get("reason") == "identity_bootstrap_pending" for p in fin_doc.get("pending_services", [])),
            f"Finalization must retain identity_bootstrap_pending in pending_services; got {fin_doc.get('pending_services')}",
        )
        ws_after = OPERATIONS.resolve_workspace(str(epc_dir), edition="epc", repo_dir="")
        self.assertTrue(
            any(p.get("reason") == "identity_bootstrap_pending" for p in ws_after.get("pending_services", [])),
            "Workspace resolution must expose pending identity bootstrap until start/identity up completes it",
        )

    def test_round5_finding1_identity_up_preserves_unrelated_pending_broker_and_ui_config(self) -> None:
        epc_dir = self.make_edition_dir("epc", "krate-epc")
        ws = OPERATIONS.resolve_workspace(str(epc_dir), edition="epc", repo_dir="")

        # Establish initial applied baseline (KAFKA_LOG_RETENTION_HOURS=168, KAFKA_UI_HTTPS_PORT=8443)
        env_path = epc_dir / ".env"
        env_text = env_path.read_text(encoding="utf-8")
        if "KAFKA_LOG_RETENTION_HOURS=" not in env_text:
            env_text += "KAFKA_LOG_RETENTION_HOURS=168\n"
        if "KEYCLOAK_SESSION_IDLE_MINUTES=" not in env_text:
            env_text += "KEYCLOAK_SESSION_IDLE_MINUTES=15\n"
        env_path.write_text(env_text, encoding="utf-8")
        OPERATIONS._cmd_config_clear_pending(
            argparse.Namespace(
                source_dir=ws["source_dir"],
                install_dir=ws["install_dir"],
                edition=ws["edition"],
                repo_dir=ws.get("repo_dir", ""),
                is_package="false",
                scope="all",
            )
        )

        # Operator saves KAFKA_LOG_RETENTION_HOURS=24 (broker key) and KEYCLOAK_SESSION_IDLE_MINUTES=30 (identity-only key)
        for kv in ("KAFKA_LOG_RETENTION_HOURS=24", "KEYCLOAK_SESSION_IDLE_MINUTES=30"):
            with patch("sys.stdin", io.StringIO(kv + "\n")), contextlib.redirect_stdout(io.StringIO()):
                rc_set = OPERATIONS._cmd_config_set(
                    argparse.Namespace(
                        source_dir=ws["source_dir"],
                        install_dir=ws["install_dir"],
                        edition=ws["edition"],
                        repo_dir=ws.get("repo_dir", ""),
                        is_package="false",
                        identity_state="existing",
                        json=False,
                    )
                )
            self.assertEqual(rc_set, 0)

        # Extract the exact --scope argument passed by cmd_identity in sso/operations.sh
        ops_sh_raw = (CANDIDATE / "sso" / "operations.sh").read_text(encoding="utf-8")
        m_fn = OPERATIONS.re.search(r"\ncmd_identity\(\)\s*\{(.*?)\n\}\n", ops_sh_raw, OPERATIONS.re.DOTALL)
        cmd_identity_body = (m_fn.group(1) if m_fn else "").replace("\\\n", " ")
        m_scope = OPERATIONS.re.search(r"config-clear-pending[^\n]*?--scope\s+(\S+)", cmd_identity_body)
        self.assertIsNotNone(m_scope, "cmd_identity must invoke config-clear-pending --scope <scope>")
        identity_scope = m_scope.group(1)

        clear_ns = argparse.Namespace(
            source_dir=ws["source_dir"],
            install_dir=ws["install_dir"],
            edition=ws["edition"],
            repo_dir=ws.get("repo_dir", ""),
            is_package="false",
            scope=identity_scope,
        )
        self.assertEqual(OPERATIONS._cmd_config_clear_pending(clear_ns), 0)

        # Verify: identity-only key is acknowledged, while broker key KAFKA_LOG_RETENTION_HOURS=24
        # and pending broker services (kafka-92, kafka-93) remain pending for the next config apply!
        ws_after_id = OPERATIONS.resolve_workspace(str(epc_dir), edition="epc", repo_dir="")
        pending_svcs = [p["service"] for p in ws_after_id.get("pending_services", [])]
        self.assertIn("kafka-92", pending_svcs)
        self.assertIn("kafka-93", pending_svcs)
        self.assertNotIn("keycloak", pending_svcs)

        rc_plan, plan = OPERATIONS.build_config_plan(
            ws_after_id,
            {"target": ".env", "mode": "entries", "action": "apply", "entries": OPERATIONS.parse_env_file(str(env_path))},
            identity_state="existing",
        )
        self.assertEqual(rc_plan, 0)
        self.assertIsNotNone(plan)
        self.assertEqual(plan["state"], "planned", "Subsequent config apply must not become a noop for pending broker retention change")
        change_keys = [c["key"] for c in plan["changes"]]
        self.assertIn("KAFKA_LOG_RETENTION_HOURS", change_keys)
        self.assertNotIn("KEYCLOAK_SESSION_IDLE_MINUTES", change_keys)

    def test_round5_finding2_bound_structured_stdout_capture_for_log_jobs(self) -> None:
        sup = UI.JobSupervisor()
        # 1. Non-JSON follow-log job must NOT capture stdout into job.result even if stdout looks like JSON
        log_job = sup.start_job(
            action="logs",
            cmd=[sys.executable, "-c", 'print(\'{"stages": {"1": "succeeded"}}\')'],
            cwd=str(CANDIDATE),
            is_mutation=False,
        )
        log_job._done_event.wait(timeout=5.0)
        self.assertEqual(log_job.status, "succeeded")
        self.assertIsNone(log_job.result, "Non-JSON log job must not accumulate or parse structured stdout")

        # 2. JSON command within byte cap populates job.result
        json_job = sup.start_job(
            action="auth_transition",
            cmd=[sys.executable, "-c", 'import sys; print(\'{"state": "succeeded", "stages": {"1": "succeeded"}}\')', "--json"],
            cwd=str(CANDIDATE),
            is_mutation=False,
        )
        json_job._done_event.wait(timeout=5.0)
        self.assertEqual(json_job.status, "succeeded")
        self.assertIsNotNone(json_job.result)
        self.assertEqual(json_job.result.get("state"), "succeeded")

        # 3. JSON command exceeding MAX_STRUCTURED_STDOUT_BYTES drops structured capture without unbounded growth
        oversized_job = sup.start_job(
            action="auth_transition",
            cmd=[
                sys.executable,
                "-c",
                'print("{" + "\\"pad\\": \\"" + ("x" * 300000) + "\\"" + "}")',
                "--json",
            ],
            cwd=str(CANDIDATE),
            is_mutation=False,
        )
        oversized_job._done_event.wait(timeout=5.0)
        self.assertEqual(oversized_job.status, "succeeded")
        self.assertIsNone(oversized_job.result, "Oversized stdout exceeding byte cap must be dropped")

    def test_structured_stdout_is_captured_only_for_json_commands(self) -> None:
        """2b2184c: stdout becomes job.result only for a `--json` command that is neither a followed stream nor a log action."""
        sup = UI.JobSupervisor()
        printer = [sys.executable, "-c", 'print(\'{"state": "succeeded"}\')']
        cases = (
            ("auth_transition", [], False, "a command without --json"),
            ("auth_transition", ["--json"], True, "a --json command"),
            ("auth_transition", ["--json", "-f"], False, "a --json command followed with -f"),
            ("auth_transition", ["--json", "--follow"], False, "a --json command followed with --follow"),
            ("logs", ["--json"], False, "the logs action"),
            ("service_logs", ["--json"], False, "the service_logs action"),
            ("monitor_logs", ["--json"], False, "the monitor_logs action"),
        )
        for action, flags, captured, label in cases:
            with self.subTest(case=label):
                job = sup.start_job(action=action, cmd=printer + flags, cwd=str(CANDIDATE), is_mutation=False)
                job._done_event.wait(timeout=5.0)
                self.assertEqual(job.status, "succeeded")
                if captured:
                    self.assertEqual(job.result, {"state": "succeeded"}, "structured stdout of %s must become job.result" % label)
                else:
                    self.assertIsNone(job.result, "stdout of %s must not be parsed into job.result" % label)

    def test_review_6184838069_threads_1_2_and_3(self) -> None:
        # 1. start_job and register_custom_job reject stale OperationContext
        #    before reserving _mutation_lock when workspace switches after get_context().
        kraft_dir = self.make_edition_dir("kraft", "krate-kraft")
        epc_dir = self.make_edition_dir("epc", "krate-epc")
        ws_mgr = UI.WorkspaceManager(str(kraft_dir))
        sup = UI.JobSupervisor(ws_mgr)

        stale_ctx = ws_mgr.get_context()
        self.assertEqual(stale_ctx.edition, "kraft")
        ws_mgr.switch_workspace(str(epc_dir))
        self.assertEqual(ws_mgr.get_context().edition, "epc")

        with self.assertRaises(RuntimeError) as ctx_err:
            sup.start_job(
                action="start",
                cmd=[sys.executable, "-c", "pass"],
                cwd=str(kraft_dir),
                is_mutation=True,
                context=stale_ctx,
            )
        self.assertIn("Active workspace changed", str(ctx_err.exception))
        self.assertIsNone(sup.get_active_mutation_job_id(), "Rejected stale-context start_job must not leak mutation slot")

        custom_stale_job = UI.Job("custom-stale-1", "custom_mut", is_mutation=True, context=stale_ctx)
        with self.assertRaises(RuntimeError) as reg_err:
            sup.register_custom_job(custom_stale_job, is_mutation=True)
        self.assertIn("Active workspace changed", str(reg_err.exception))
        self.assertIsNone(sup.get_active_mutation_job_id(), "Rejected stale-context register_custom_job must not leak mutation slot")

        # 2. First-time PingFederate preset with external IdP,
        #    default local truststore, and no auth/keycloak/truststores directory is rejected during planning.
        fresh_kraft = kraft_dir
        ws_fresh = OPERATIONS.resolve_workspace(str(fresh_kraft), edition="kraft", repo_dir="")
        op_ctx_fresh = SimpleNamespace(effective_dir=str(fresh_kraft))
        entries_pf = {
            "KAFKA_UI_AUTH_CONFIG": "runtime.yml",
            "KEYCLOAK_ENABLED": "true",
            "KEYCLOAK_PUBLIC_URL": "https://krate.example.test/identity",
            "KAFKA_UI_FQDN": "krate.example.test",
            "IDP_WATCH_ENABLED": "true",
        }
        err_pf, preset_pf = UI.KrateUIHandler._build_preset_auth_request(
            "ping_federate",
            entries_pf,
            {
                "idp_issuer": "https://ping.example.internal",
                "idp_client_id": "corp-client",
                "mfa_not_asserted": True,
            },
            op_ctx_fresh,
        )
        self.assertIsNone(err_pf)
        rc_pf, plan_pf = OPERATIONS.build_config_plan(
            ws_fresh,
            {"target": ".env", "mode": "entries", "action": "save", "entries": entries_pf, "auth_preset": preset_pf},
            identity_state="pristine",
        )
        self.assertNotEqual(
            rc_pf,
            0,
            "First-time external PingFederate preset defaulting to local trust without truststores dir must fail planning",
        )
        self.assertEqual(plan_pf.get("error_code"), "validation_failed")
        self.assertIn("truststore", plan_pf.get("error", "").lower())
        self.assertFalse((fresh_kraft / "auth" / "keycloak" / "pingfederate-idp.json").exists())

        # 3. compute_auth_transition_stages preserves Stage 5 ("succeeded")
        #    when Kafbat applied and verified successfully even if a later monitoring step fails.
        stages_after_later_mon_fail = OPERATIONS.compute_auth_transition_stages({
            "state": "recovery_required",
            "mode": "realm",
            "target": "all",
            "grafana_prep_action": "monitor_realm_executed",
            "failed_step": "monitor_up",
            "error": "krate monitor up failed",
            "targets": {
                "kafbat": {"status": "succeeded", "verified": True},
                "grafana": {"status": "failed", "verified": False},
                "perses": {"status": "failed", "verified": False},
            },
        })
        self.assertEqual(
            stages_after_later_mon_fail,
            {
                "1": "succeeded",
                "2": "succeeded",
                "3": "succeeded",
                "4": "failed",
                "5": "succeeded",
            },
            "Stage 5 must remain 'succeeded' when Kafbat apply+probe succeeded before a later monitoring failure",
        )


class PresetStagingAndDiscovery(FixtureCase):
    """G2: preset staging and recovery under the CLI locks, the MFA stance, cluster names and discovery trust."""

    fixture_prefix = "krate-wave1-g2-"

    def edition(self, edition="kraft", make_env=False, name=None):
        """An installed-style edition with real shipped templates and cluster config."""
        source = CANDIDATE / edition
        target = self.fixture / (name or edition)
        target.mkdir()
        for template in (".env.template", "docker-compose.yml"):
            shutil.copyfile(source / template, target / template)
        if edition == "epc":
            shutil.copyfile(source / "kafbat.yml", target / "kafbat.yml")
        monitoring = target / "monitoring"
        monitoring.mkdir()
        shutil.copyfile(CANDIDATE / "monitoring" / ".env.template", monitoring / ".env.template")
        if make_env:
            shutil.copyfile(target / ".env.template", target / ".env")
            trust = target / "auth" / "keycloak" / "truststores"
            trust.mkdir(parents=True, exist_ok=True)
            trust.chmod(0o755)
            ca_file = trust / "probe-ca.pem"
            ca_file.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
            ca_file.chmod(0o644)
        return target

    @staticmethod
    def workspace(edition_dir, edition="kraft"):
        return OPERATIONS.resolve_workspace(str(edition_dir), edition=edition, repo_dir="")

    @staticmethod
    def call_stage(ws, request, identity_state="pristine"):
        """`config-stage-apply` through the module's entry point, as sso/operations.sh runs it."""
        output = io.StringIO()
        argv = ["config-stage-apply", "--source-dir", ws["source_dir"], "--identity-state=" + identity_state]
        with patch.object(OPERATIONS, "_resolve_ws_from_args", return_value=ws), \
                patch("sys.stdin", io.StringIO(json.dumps(request))), contextlib.redirect_stdout(output):
            rc = OPERATIONS.main(argv)
        return rc, json.loads(output.getvalue())

    @staticmethod
    def call_helper(ws, action, **fields):
        """`config-exec-helper --action <action>` through the module's entry point; fields become its options."""
        output = io.StringIO()
        argv = ["config-exec-helper", "--source-dir", ws["source_dir"], "--action=" + action]
        for key, value in fields.items():
            argv.append("--{}={}".format(key.replace("_", "-"), value))
        with patch.object(OPERATIONS, "_resolve_ws_from_args", return_value=ws), \
                contextlib.redirect_stdout(output):
            rc = OPERATIONS.main(argv)
        return rc, output.getvalue()

    @staticmethod
    def ping_site():
        site = json.loads((CANDIDATE / "sso" / "dual-example.json").read_text())
        site.update({
            "issuer": "https://ping.example.internal",
            "public_url": "https://krate.example.test",
            "client_id": "probe-client",
            "mfa_claim_name": "acr",
            "mfa_claim_value": "otp",
        })
        return site

    @staticmethod
    def ping_request(site):
        return {
            "target": ".env", "mode": "entries", "action": "save",
            "entries": {
                "KAFKA_UI_AUTH_CONFIG": "runtime.yml",
                "KEYCLOAK_ENABLED": "true",
                "KEYCLOAK_PUBLIC_URL": "https://krate.example.test/identity",
                "KAFKA_UI_FQDN": "krate.example.test",
            },
            "auth_preset": {"mode": "ping_federate", "site": site},
        }

    @staticmethod
    def write_prior_realm(edition_dir, env):
        realm = edition_dir / "auth" / "keycloak" / "krate-realm.json"
        realm.parent.mkdir(parents=True, exist_ok=True)
        realm.write_text(json.dumps(IDENTITY.realm(IDENTITY.settings(env)), indent=2) + "\n")
        return realm

    def test_precommit_stale_revision_keeps_old_files(self):
        """A stale request must reject before .env, plans or recovery are touched."""
        edition_dir = self.edition(make_env=True)
        old_env = (edition_dir / ".env").read_bytes()
        old_plan = edition_dir / "auth" / "keycloak" / "pingfederate-idp.json"
        old_plan.parent.mkdir(parents=True, exist_ok=True)
        old_plan.write_text('{"old":true}\n')
        ws = self.workspace(edition_dir)
        request = self.ping_request(self.ping_site())
        request["expected_revision"] = "incorrect-revision"
        rc, result = self.call_stage(ws, request)
        self.assertNotEqual(rc, 0)
        self.assertEqual(result.get("error_code"), "stale_revision")
        self.assertEqual((edition_dir / ".env").read_bytes(), old_env)
        self.assertEqual(old_plan.read_text(), '{"old":true}\n')
        self.assertFalse((edition_dir / "auth" / ".operation-recovery" / "current.json").exists())

    def test_secret_collision_rejects_before_staging_auth(self):
        """A preset may not stage auth plans when configured credentials collide."""
        edition_dir = self.edition(make_env=True)
        env_file = edition_dir / ".env"
        original_env = env_file.read_bytes()
        old_plan = edition_dir / "auth" / "keycloak" / "pingfederate-idp.json"
        old_plan.parent.mkdir(parents=True, exist_ok=True)
        old_plan.write_text('{"prior":true}\n')
        request = self.ping_request(self.ping_site())
        duplicate = "synthetic-collision-6f6e48c58d98b770"
        request["entries"].update({
            "KAFKA_UI_PASSWORD": duplicate,
            "KEYCLOAK_ADMIN_PASSWORD": duplicate,
        })
        ws = self.workspace(edition_dir)
        rc, result = self.call_stage(ws, request)
        self.assertNotEqual(rc, 0)
        self.assertEqual(result.get("error_code"), "validation_failed", result)
        self.assertIn("must not reuse", result.get("error", ""))
        self.assertEqual(env_file.read_bytes(), original_env)
        self.assertEqual(old_plan.read_text(), '{"prior":true}\n')
        self.assertFalse((edition_dir / "auth" / ".operation-recovery" / "current.json").exists())
        self.assertFalse((edition_dir / "auth" / "ui" / "runtime.yml").exists())

    def test_existing_realm_public_url_refresh_precedes_auth_reconcile(self):
        """An existing realm URL change refreshes identity before UI auth apply."""
        edition_dir = self.edition(make_env=True)
        env_file = edition_dir / ".env"
        original = env_file.read_text()
        env_file.write_text(original + "\nKEYCLOAK_PUBLIC_URL=https://old.example.test/identity\n")
        prior_env = OPERATIONS.parse_env_file(str(env_file))
        self.write_prior_realm(edition_dir, prior_env)
        ws = self.workspace(edition_dir)
        rc, result = self.call_stage(ws, self.ping_request(self.ping_site()),
                                     identity_state="existing")
        self.assertEqual(rc, 0, result)
        recovery = edition_dir / "auth" / ".operation-recovery" / "current.json"
        staged = json.loads(recovery.read_text())
        self.assertIs(staged["identity_up_required"], True)
        rc, work = self.call_helper(ws, "list-work")
        self.assertEqual(rc, 0)
        self.assertIn("WRITE_FILES\t.env", work)
        self.assertIn("RENDER_AUTH", work)
        self.assertIn("IDENTITY_UP", work)
        self.assertIn("RECONCILE", work)
        self.assertLess(work.index("WRITE_FILES"), work.index("RENDER_AUTH"))
        self.assertLess(work.index("RENDER_AUTH"), work.index("IDENTITY_UP"))
        self.assertLess(work.index("IDENTITY_UP"), work.index("RECONCILE"))
        self.assertEqual(env_file.read_text(),
                         original + "\nKEYCLOAK_PUBLIC_URL=https://old.example.test/identity\n")

    def test_existing_realm_pending_url_or_session_drift_refreshes_identity(self):
        """A prior config set still needs identity up when .env is already desired."""
        drift_cases = (
            ("public_url", "KEYCLOAK_PUBLIC_URL", "https://old.example.test/identity", None),
            ("session_idle", "KEYCLOAK_SESSION_IDLE_MINUTES", "15", "37"),
        )
        for name, key, old_value, new_value in drift_cases:
            with self.subTest(name=name):
                edition_dir = self.edition(make_env=True, name=f"pending-{name}")
                env_file = edition_dir / ".env"
                request = self.ping_request(self.ping_site())
                if new_value is not None:
                    request["entries"][key] = new_value
                current = OPERATIONS.parse_env_file(str(env_file))
                current.update(request["entries"])
                with env_file.open("a") as stream:
                    for entry_key, entry_value in request["entries"].items():
                        stream.write(f"{entry_key}={entry_value}\n")
                self.assertEqual(OPERATIONS.parse_env_file(str(env_file))[key],
                                 request["entries"][key])
                prior = dict(current)
                prior[key] = old_value
                self.write_prior_realm(edition_dir, prior)
                unchanged_env = env_file.read_bytes()
                ws = self.workspace(edition_dir)
                rc, result = self.call_stage(ws, request, identity_state="existing")
                self.assertEqual(rc, 0, result)
                recovery = edition_dir / "auth" / ".operation-recovery" / "current.json"
                staged = json.loads(recovery.read_text())
                self.assertIs(staged["identity_up_required"], True)
                rc, work = self.call_helper(ws, "list-work")
                self.assertEqual(rc, 0)
                self.assertNotIn("WRITE_FILES", work)
                self.assertIn("RENDER_AUTH", work)
                self.assertIn("IDENTITY_UP", work)
                self.assertIn("RECONCILE", work)
                self.assertLess(work.index("RENDER_AUTH"), work.index("IDENTITY_UP"))
                self.assertLess(work.index("IDENTITY_UP"), work.index("RECONCILE"))
                self.assertEqual(env_file.read_bytes(), unchanged_env)

    def test_existing_realm_group_rename_refuses_before_staging(self):
        """Current/candidate or prior-realm group drift must refuse staging."""
        for source in ("candidate", "prior_realm"):
            with self.subTest(source=source):
                edition_dir = self.edition(make_env=True, name=f"group-{source}")
                env_file = edition_dir / ".env"
                prior_env = OPERATIONS.parse_env_file(str(env_file))
                self.write_prior_realm(edition_dir, prior_env)
                if source == "prior_realm":
                    with env_file.open("a") as stream:
                        stream.write("KEYCLOAK_ADMIN_GROUP=KRATE_OWNERS\n")
                original_env = env_file.read_bytes()
                site = self.ping_site()
                site["admin_group"] = "KRATE_OWNERS"
                request = self.ping_request(site)
                request["entries"]["KEYCLOAK_ADMIN_GROUP"] = "KRATE_OWNERS"
                if source == "prior_realm":
                    self.assertEqual(OPERATIONS.parse_env_file(str(env_file))["KEYCLOAK_ADMIN_GROUP"],
                                     request["entries"]["KEYCLOAK_ADMIN_GROUP"])
                ws = self.workspace(edition_dir)
                rc, result = self.call_stage(ws, request, identity_state="existing")
                self.assertNotEqual(rc, 0)
                self.assertEqual(result.get("error_code"), "validation_failed", result)
                self.assertIn("cannot rename its groups", result.get("error", ""))
                self.assertEqual(env_file.read_bytes(), original_env)
                self.assertFalse((edition_dir / "auth" / ".operation-recovery" / "current.json").exists())
                self.assertFalse((edition_dir / "auth" / "keycloak" / "pingfederate-idp.json").exists())

    def test_standalone_recovery_ignores_unapplied_realm_group_drift(self):
        """Local UI recovery must not require an unused Keycloak realm to match .env."""
        edition_dir = self.edition(make_env=True)
        env_file = edition_dir / ".env"
        self.write_prior_realm(edition_dir, OPERATIONS.parse_env_file(str(env_file)))
        with env_file.open("a") as stream:
            stream.write("KEYCLOAK_ADMIN_GROUP=KRATE_OWNERS\n")
        ws = self.workspace(edition_dir)
        request = {
            "target": ".env", "mode": "entries", "action": "save",
            "entries": {"KAFKA_UI_AUTH_CONFIG": "local.yml", "KEYCLOAK_ENABLED": "false",
                        "KAFKA_UI_PASSWORD": "synthetic-local-password-0f3a9c1d7e"},
            "auth_preset": {"mode": "standalone"},
        }
        rc, result = self.call_stage(ws, request, identity_state="existing")
        self.assertEqual(rc, 0, result)
        staged = json.loads((edition_dir / "auth" / ".operation-recovery" / "current.json").read_text())
        self.assertIs(staged["identity_up_required"], False)
        self.assertEqual(staged["auth_artifacts"]["write"], {})
        self.assertEqual(set(staged["auth_artifacts"]["remove"]), set(OPERATIONS.AUTH_ARTIFACTS))

    def test_forward_recovery_retains_generated_ping_plan(self):
        """A committed .env and unfinished service work keep the new auth plan."""
        edition_dir = self.edition(make_env=True)
        ws = self.workspace(edition_dir)
        rc, result = self.call_stage(ws, self.ping_request(self.ping_site()))
        self.assertEqual(rc, 0, result)
        self.assertEqual(result["state"], "applying")
        recovery = edition_dir / "auth" / ".operation-recovery" / "current.json"
        staged = json.loads(recovery.read_text())
        planned = staged.get("auth_artifacts")
        self.assertIsInstance(planned, dict, "recovery must retain rendered plans")
        self.assertIn("keycloak/pingfederate-idp.json", planned["write"])

        rc, work = self.call_helper(ws, "list-work")
        self.assertEqual(rc, 0)
        self.assertIn("WRITE_FILES\t.env", work)
        self.assertIn("RENDER_AUTH", work)
        self.assertLess(work.index("WRITE_FILES"), work.index("RENDER_AUTH"))
        rc, _ = self.call_helper(ws, "render-auth")
        self.assertNotEqual(rc, 0, "auth artifacts must wait for the .env write")

        rc, _ = self.call_helper(ws, "write-files")
        self.assertEqual(rc, 0)
        rc, _ = self.call_helper(ws, "step", step="render_auth", status="failed",
                                 error="injected pre-render interruption")
        self.assertEqual(rc, 0)
        rc, work = self.call_helper(ws, "list-work")
        self.assertEqual(rc, 0)
        self.assertIn("RENDER_AUTH", work, "recovery must be able to render from its durable plan")

        rc, _ = self.call_helper(ws, "render-auth")
        self.assertEqual(rc, 0)
        rc, _ = self.call_helper(ws, "step", step="render_auth", status="succeeded")
        self.assertEqual(rc, 0)
        rc, failure = self.call_helper(ws, "step", step="reconcile_krate-kraft_kafka-ui",
                                       status="failed", error="injected service failure")
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(failure)["state"], "recovery_required")
        self.assertIn("KAFKA_UI_FQDN=krate.example.test", (edition_dir / ".env").read_text())
        plan = json.loads((edition_dir / "auth" / "keycloak" / "pingfederate-idp.json").read_text())
        self.assertEqual(plan["identityProviders"][0]["config"]["issuer"],
                         "https://ping.example.internal")
        self.assertEqual(plan["identityProviders"][0]["config"]["claimFilterName"], "acr")
        self.assertEqual(json.loads(recovery.read_text())["auth_artifacts"], planned)
        rc, work = self.call_helper(ws, "list-work")
        self.assertEqual(rc, 0)
        self.assertNotIn("RENDER_AUTH", work)
        self.assertIn("RECONCILE", work)

    def test_fresh_standalone_uses_template_without_keycloak_plan(self):
        """Local mode creates .env via config apply and never renders Keycloak."""
        edition_dir = self.edition(make_env=False)
        ws = self.workspace(edition_dir)
        request = {
            "target": ".env", "mode": "entries", "action": "save",
            "entries": {"KAFKA_UI_AUTH_CONFIG": "local.yml", "KEYCLOAK_ENABLED": "false",
                        "KAFKA_UI_PASSWORD": "synthetic-local-password-0f3a9c1d7e"},
            "auth_preset": {"mode": "standalone"},
        }
        rc, result = self.call_stage(ws, request)
        self.assertEqual(rc, 0, result)
        self.assertFalse((edition_dir / ".env").exists(), "planning must not publish a partial .env")
        staged = json.loads((edition_dir / "auth" / ".operation-recovery" / "current.json").read_text())
        self.assertEqual(staged["auth_artifacts"]["write"], {})
        self.assertEqual(set(staged["auth_artifacts"]["remove"]), set(OPERATIONS.AUTH_ARTIFACTS))
        rc, _ = self.call_helper(ws, "write-files")
        self.assertEqual(rc, 0)
        rc, _ = self.call_helper(ws, "render-auth")
        self.assertEqual(rc, 0)
        self.assertTrue((edition_dir / ".env").exists())
        self.assertFalse((edition_dir / "auth" / "ui" / "runtime.yml").exists())
        self.assertFalse((edition_dir / "auth" / "keycloak" / "pingfederate-idp.json").exists())

    def test_mfa_request_is_explicit_and_reaches_rendered_plan(self):
        """Missing stance rejects; explicit opt-out and claim pair retain their meaning."""
        edition_dir = self.edition(make_env=True)
        op_ctx = SimpleNamespace(effective_dir=str(edition_dir))
        entries = {"KEYCLOAK_PUBLIC_URL": "https://krate.example.test/identity"}
        base = {"idp_issuer": "https://ping.example.internal"}
        builder = UI.KrateUIHandler._build_preset_auth_request
        err, _ = builder("ping_federate", entries, base, op_ctx)
        self.assertIn("MFA", err)
        err, _ = builder("ping_federate", entries,
                         dict(base, mfa_claim_name="acr"), op_ctx)
        self.assertIn("together", err)
        err, optout = builder("ping_federate", entries,
                              dict(base, mfa_not_asserted=True), op_ctx)
        self.assertIsNone(err)
        self.assertIs(optout["site"]["mfa_not_asserted"], True)
        self.assertNotIn("mfa_claim_name", optout["site"])
        err, asserted = builder("ping_federate", entries,
                                dict(base, mfa_claim_name="acr", mfa_claim_value="otp"), op_ctx)
        self.assertIsNone(err)
        self.assertEqual(asserted["site"]["mfa_claim_name"], "acr")
        self.assertEqual(asserted["site"]["mfa_claim_value"], "otp")

        env = OPERATIONS.parse_env_file(str(edition_dir / ".env.template"))
        env.update({"KAFKA_UI_AUTH_CONFIG": "runtime.yml", "KEYCLOAK_ENABLED": "true",
                    "KEYCLOAK_PUBLIC_URL": entries["KEYCLOAK_PUBLIC_URL"]})
        ws = self.workspace(edition_dir)
        for preset, expected in ((optout, "optout"), (asserted, "asserted")):
            artifacts = OPERATIONS._plan_auth_preset(ws, preset, env)
            plan = artifacts["write"]["keycloak/pingfederate-idp.json"]
            config = plan["identityProviders"][0]["config"]
            if expected == "optout":
                self.assertIs(plan["mfa_not_asserted"], True)
                self.assertNotIn("claimFilterName", config)
            else:
                self.assertEqual(config["claimFilterName"], "acr")
                self.assertEqual(config["claimFilterValue"], "otp")
                self.assertNotIn("mfa_not_asserted", plan)

    def test_mfa_stance_is_exactly_one_of_claim_pair_and_opt_out(self):
        """bb49bcb: a claim pair together with the opt-out is refused, and only the literal True is the opt-out."""
        edition_dir = self.edition(make_env=True)
        op_ctx = SimpleNamespace(effective_dir=str(edition_dir))
        entries = {"KEYCLOAK_PUBLIC_URL": "https://krate.example.test/identity"}
        base = {"idp_issuer": "https://ping.example.internal"}
        builder = UI.KrateUIHandler._build_preset_auth_request
        err, request = builder("ping_federate", entries,
                               dict(base, mfa_claim_name="acr", mfa_claim_value="otp", mfa_not_asserted=True), op_ctx)
        self.assertIsNone(request, "a claim pair together with mfa_not_asserted must not build a request")
        self.assertIn("either", str(err))
        for not_a_stance in ("true", "yes", 1, False):
            with self.subTest(mfa_not_asserted=not_a_stance):
                err, request = builder("ping_federate", entries, dict(base, mfa_not_asserted=not_a_stance), op_ctx)
                self.assertIsNone(request, "only mfa_not_asserted=True is the opt-out; %r must be refused" % (not_a_stance,))
                self.assertIn("explicit MFA stance", str(err))

    def test_unsupported_uppercase_preset_override_is_rejected(self):
        """Studio must route unrelated uppercase settings through config editor."""
        edition_dir = self.edition(make_env=True)
        sent = []
        mutations = []
        handler = UI.KrateUIHandler.__new__(UI.KrateUIHandler)
        handler.path = "/api/v1/presets/apply"
        handler._validate_host = lambda: True
        handler._is_authenticated = lambda: True
        handler._validate_csrf = lambda: True
        handler._read_json_body = lambda: {
            "preset_id": "standalone",
            "overrides": {"KAFKA_AUTH_MODE": "sasl_ssl"},
        }
        handler._send_json = lambda status, payload: sent.append((status, payload))
        handler.workspace_mgr = SimpleNamespace(get_context=lambda: SimpleNamespace(
            effective_dir=str(edition_dir), config_revision="current-revision"))
        handler.job_supervisor = SimpleNamespace(
            acquire_sync_mutation=lambda _name: (True, "probe-slot"),
            release_mutation_job=lambda slot: mutations.append(("released", slot)),
        )
        handler.data_collector = SimpleNamespace(
            get_config=lambda **_kwargs: {"env": {}},
            get_host_info=lambda **_kwargs: {"fqdn": "krate.example.test"},
            run_config_operation=lambda *_args, **_kwargs: mutations.append(("applied", None)),
        )
        UI.KrateUIHandler.do_POST(handler)
        self.assertEqual(len(sent), 1, sent)
        self.assertEqual(sent[0][0], 400)
        self.assertEqual(sent[0][1]["state"], "failed")
        self.assertEqual(sent[0][1]["error"], "Unsupported preset override: KAFKA_AUTH_MODE")
        self.assertEqual(mutations, [("released", "probe-slot")])

    def test_cluster_names_are_deployed_names_for_both_editions(self):
        """Role planning uses the names Kafbat actually deploys, including EPC override."""
        self.assertEqual(IDENTITY.ui_cluster_names(CANDIDATE / "kraft", {}), ["cluster-1-kraft"])
        self.assertEqual(IDENTITY.ui_cluster_names(CANDIDATE / "epc", {}), ["cluster-epc"])
        self.assertEqual(IDENTITY.ui_cluster_names(CANDIDATE / "epc",
                                                   {"KAFKA_UI_CLUSTER_NAME": "plant-b"}), ["plant-b"])
        for edition, expected, override in (("kraft", "cluster-1-kraft", {}),
                                            ("epc", "plant-b", {"KAFKA_UI_CLUSTER_NAME": "plant-b"})):
            edition_dir = self.edition(edition=edition, make_env=True)
            ws = self.workspace(edition_dir, edition=edition)
            env = OPERATIONS.parse_env_file(str(edition_dir / ".env.template"))
            env.update(override)
            env.update({"KAFKA_UI_AUTH_CONFIG": "runtime.yml", "KEYCLOAK_ENABLED": "true",
                        "KEYCLOAK_PUBLIC_URL": "https://krate.example.test/identity"})
            artifacts = OPERATIONS._plan_auth_preset(ws,
                                                     {"mode": "ping_federate", "site": self.ping_site()}, env)
            runtime = json.dumps(artifacts["write"]["ui/runtime.yml"])
            self.assertIn(expected, runtime)
            self.assertNotIn("epc-local", runtime)
            self.assertNotIn("epc-peer", runtime)
            self.assertNotIn("krate-kraft", runtime)

    def test_preset_request_has_no_unlocked_env_staging(self):
        """A concurrent acknowledged write survives; new Studio builds a pure request."""
        edition_dir = self.edition(make_env=True)
        env_file = edition_dir / ".env"
        before = env_file.read_bytes()
        if hasattr(UI.KrateUIHandler, "_stage_preset_auth_artifacts"):
            legacy_stage = UI.KrateUIHandler._stage_preset_auth_artifacts
            # On the exact old head, the renderer runs after Studio writes a
            # temporary candidate .env and before it restores a byte snapshot.
            # Model a successful concurrent CLI write at precisely that seam.
            fake_cli = edition_dir / "krate"
            fake_cli.write_text("#!/bin/sh\nexit 0\n")
            fake_cli.chmod(0o755)
            op_ctx = SimpleNamespace(
                effective_dir=str(edition_dir), edition="kraft",
                cli_for_action=lambda _action: (str(fake_cli), str(edition_dir)),
                subprocess_env=lambda: dict(os.environ),
            )

            def acknowledged_update(command, **_kwargs):
                self.assertIn("KAFKA_UI_FQDN=krate.example.test", env_file.read_text())
                with env_file.open("a") as current:
                    current.write("KAFKA_LOG_RETENTION_HOURS=42\n")
                return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

            with patch.object(UI, "check_docker_socket_permission", return_value=(True, False)), \
                    patch.object(UI.subprocess, "run", side_effect=acknowledged_update):
                err, _, _ = legacy_stage(
                    "ping_federate",
                    {"KAFKA_UI_AUTH_CONFIG": "runtime.yml", "KEYCLOAK_ENABLED": "true",
                     "KEYCLOAK_PUBLIC_URL": "https://krate.example.test/identity",
                     "KAFKA_UI_FQDN": "krate.example.test"},
                    {"idp_issuer": "https://ping.example.internal"}, op_ctx)
            self.assertIsNone(err)
            self.assertIn("KAFKA_LOG_RETENTION_HOURS=42", env_file.read_text(),
                          "Studio must not erase an acknowledged concurrent CLI update")
            return

        op_ctx = SimpleNamespace(effective_dir=str(edition_dir))
        err, preset = UI.KrateUIHandler._build_preset_auth_request(
            "ping_federate", {"KEYCLOAK_PUBLIC_URL": "https://krate.example.test/identity"},
            {"idp_issuer": "https://ping.example.internal", "mfa_not_asserted": True}, op_ctx)
        self.assertIsNone(err)
        self.assertIn("site", preset)
        self.assertEqual(env_file.read_bytes(), before)
        self.assertEqual(list(edition_dir.glob(".krate-preset-site-*.json")), [])
        self.assertFalse((edition_dir / "auth" / "ui" / "runtime.yml").exists())

    def test_recursive_pem_and_passwordless_pkcs12_discovery(self):
        """Discovery accepts the deployment's nested CA formats with TLS checks on."""
        edition_dir = self.edition()
        trust = edition_dir / "auth" / "keycloak" / "truststores" / "company"
        trust.mkdir(parents=True)
        cert = self.fixture / "idp.crt"
        key = self.fixture / "idp.key"
        subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048",
                        "-nodes", "-days", "2", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost", "-keyout", str(key),
                        "-out", str(cert)], check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=15)

        webroot = self.fixture / "idp"
        (webroot / ".well-known").mkdir(parents=True)
        (webroot / ".well-known" / "openid-configuration").write_bytes(b'{"issuer":"https://localhost"}')
        server = HTTPServer(("127.0.0.1", 0), partial(DiscoveryDocumentHandler, directory=str(webroot)))
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(str(cert), str(key))
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        op_ctx = SimpleNamespace(effective_dir=str(edition_dir), source_dir=None, working_dir=None)
        url = "https://localhost:{}/.well-known/openid-configuration".format(server.server_port)

        def fetch(address, context):
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                                 urllib.request.HTTPSHandler(context=context))
            return opener.open(address, timeout=5)

        try:
            untrusted = UI.KrateUIHandler._build_discovery_ssl_context(op_ctx)
            self.assertEqual(untrusted.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(untrusted.check_hostname)
            with self.assertRaises(URLError) as untrusted_error:
                fetch(url, untrusted)
            self.assertIsInstance(untrusted_error.exception.reason, ssl.SSLError)

            nested = trust / "root.pem"
            shutil.copyfile(cert, nested)
            pem_ctx = UI.KrateUIHandler._build_discovery_ssl_context(op_ctx)
            with fetch(url, pem_ctx) as response:
                self.assertEqual(response.status, 200)
            nested.unlink()

            p12 = trust / "root.p12"
            subprocess.run(["openssl", "pkcs12", "-export", "-inkey", str(key),
                            "-in", str(cert), "-out", str(p12), "-passout", "pass:"],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=15)
            pkcs_ctx = UI.KrateUIHandler._build_discovery_ssl_context(op_ctx)
            self.assertEqual(pkcs_ctx.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(pkcs_ctx.check_hostname)
            with fetch(url, pkcs_ctx) as response:
                self.assertEqual(response.status, 200)
            wrong_host = "https://127.0.0.1:{}/.well-known/openid-configuration".format(server.server_port)
            with self.assertRaises(URLError) as wrong_host_error:
                fetch(wrong_host, pkcs_ctx)
            self.assertIsInstance(wrong_host_error.exception.reason, ssl.SSLError)
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=5)


STARTUP_AND_CLEANUP_DRIVER = r"""#!/usr/bin/env bash
# shellcheck disable=SC1090,SC1091,SC2016,SC2030,SC2031,SC2034,SC2329
set -euo pipefail
# Driver of guard G3 (scripts/check-wave1-regression.py). Arguments: repository root, empty fixture
# directory, Python interpreter.

repo_root="${1:?pass the path to the candidate repo root}"
fixture="${2:?pass an empty fixture directory}"
python_bin="${3:?pass the Python interpreter}"
failures=0

# --- Condition R3-1: compose_cmd under cmd_start (if ! compose_cmd up -d) must abort on preflight failure ---
for edition in kraft epc; do
  ed_fix="$fixture/$edition"
  mkdir -p "$ed_fix/auth/keycloak/db-tls" "$ed_fix/auth/ui" "$ed_fix/sso"
  touch "$ed_fix/.env" "$ed_fix/.env.template" "$ed_fix/docker-compose.yml"
  touch "$ed_fix/auth/keycloak/krate-realm.json" "$ed_fix/auth/keycloak/db-tls/ca.crt"
  cat > "$ed_fix/sso/preflight.py" <<'PY'
import sys
sys.stderr.write("Authentication preflight failed: viewer role reads message payloads but KAFKA_UI_VIEWER_MESSAGES is not true in .env\n")
sys.exit(1)
PY

  "$python_bin" - "$repo_root/$edition/krate" "$ed_fix/extracted.sh" <<'EXTRACT'
import re, sys
src = open(sys.argv[1], encoding="utf-8").read()
out = []
for fn in ("compose_cmd", "ensure_runtime_identity_bootstrapped", "cmd_start"):
    m = re.search(rf"(?m)^{fn}\(\) \{{\n.*?\n\}}$", src, re.DOTALL)
    assert m, f"Missing {fn} in {sys.argv[1]}"
    out.append(m.group(0))
open(sys.argv[2], "w", encoding="utf-8").write("\n\n".join(out) + "\n")
EXTRACT

  set +e
  run_out="$(
    set -euo pipefail
    SCRIPT_DIR="$ed_fix"
    ENV_FILE="$ed_fix/.env"
    ENV_TEMPLATE="$ed_fix/.env.template"
    COMPOSE_FILE="$ed_fix/docker-compose.yml"
    IDENTITY_IDP_PLAN="auth/keycloak/pingfederate-idp.json"
    COMPOSE_BIN=(fake_compose)
    source "$ed_fix/extracted.sh"
    info() { printf 'INFO:%s\n' "$*"; }
    warn() { printf 'WARN:%s\n' "$*"; }
    die() { printf 'DIE:%s\n' "$*" >&2; exit 1; }
    sync_image_pins() { :; }
    resolve_local_ui_image() { :; }
    identity_profile_enabled() { return 0; }
    require_sso_compose() { :; }
    identity_state() { printf 'existing\n'; }
    cluster_project() { printf 'krate-%s\n' "$edition"; }
    sso_dir() { printf '%s/sso\n' "$ed_fix"; }
    identity_lock_if_enabled() { :; }
    prepare() { :; }
    ensure_data_dirs() { :; }
    cmd_health() { :; }
    kafka_refresh_exporter() { :; }
    sleep() { printf 'SLEEP:%s\n' "$*"; }
    env_value() {
      case "$1" in
        KAFKA_UI_AUTH_CONFIG) printf 'runtime.yml\n' ;;
        IDP_WATCH_ENABLED) printf 'false\n' ;;
        *) printf '\n' ;;
      esac
    }
    if [[ "$edition" == "epc" ]]; then
      cat > "$ed_fix/storage-guard.sh" <<'SG'
#!/usr/bin/env bash
printf '/data\t00000000-0000-0000-0000-000000000000\n'
SG
      chmod +x "$ed_fix/storage-guard.sh"
    fi
    fake_compose() {
      for arg in "$@"; do
        if [[ "$arg" == "config" ]]; then
          printf '{"services":{}}\n'
          return 0
        fi
        if [[ "$arg" == "up" ]]; then
          touch "$ed_fix/compose-up-called"
          return 0
        fi
      done
      return 0
    }
    cmd_start 2>&1
  )"
  rc=$?
  set -e

  if [[ $rc -eq 0 ]]; then
    echo "FAIL ($edition): cmd_start succeeded despite preflight.py exit 1" >&2
    failures=$((failures + 1))
  fi
  if [[ -e "$ed_fix/compose-up-called" ]]; then
    echo "FAIL ($edition): compose up was executed after preflight.py failed" >&2
    failures=$((failures + 1))
  fi
  if [[ "$run_out" == *"Retrying cluster startup"* || "$run_out" == *"SLEEP:"* ]]; then
    echo "FAIL ($edition): preflight failure triggered startup retry sleep: $run_out" >&2
    failures=$((failures + 1))
  fi
done

# --- Condition R3-3: _reconcile_config_service must not start stopped monitoring during ordinary config_apply ---
mon_fix="$fixture/mon"
mkdir -p "$mon_fix/auth/.operation-recovery"
cat > "$mon_fix/krate" <<'CLI'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "monitor" && "${2:-}" == "up" ]]; then
  touch "$(dirname "$0")/monitor-up-called"
  exit 0
fi
exit 0
CLI
chmod 700 "$mon_fix/krate"

run_mon_reconcile() {
  local op_json="$1" ps_q_out="$2" ps_aq_out="$3"
  rm -f "$mon_fix/monitor-up-called"
  printf '%s\n' "$op_json" > "$mon_fix/auth/.operation-recovery/current.json"
  (
    set -euo pipefail
    SCRIPT_DIR="$mon_fix"
    KRATE_VARIANT="kraft"
    source "$repo_root/sso/operations.sh"
    docker() {
      if [[ "${1:-}" == "ps" && "${2:-}" == "-q" ]]; then
        [[ -n "$ps_q_out" ]] && printf '%s\n' "$ps_q_out"
        return 0
      fi
      if [[ "${1:-}" == "ps" && "${2:-}" == "-aq" ]]; then
        [[ -n "$ps_aq_out" ]] && printf '%s\n' "$ps_aq_out"
        return 0
      fi
      return 0
    }
    _reconcile_config_service "krate-kraft-monitoring" "grafana" "auth_transition"
  )
}

run_mon_reconcile '{"operation": "config_apply", "state": "applying"}' "" "exited-container-999"
if [[ -e "$mon_fix/monitor-up-called" ]]; then
  echo "FAIL: ordinary config_apply started stopped monitoring stack" >&2
  failures=$((failures + 1))
fi

run_mon_reconcile '{"operation": "auth_transition", "state": "recovery_required"}' "" ""
if [[ ! -e "$mon_fix/monitor-up-called" ]]; then
  echo "FAIL: auth_transition recovery did not resume krate monitor up" >&2
  failures=$((failures + 1))
fi

run_mon_reconcile '{"operation": "config_apply", "state": "applying"}' "running-grafana-123" "running-grafana-123"
if [[ ! -e "$mon_fix/monitor-up-called" ]]; then
  echo "FAIL: running monitoring stack was not reconciled on auth_transition config_apply" >&2
  failures=$((failures + 1))
fi

# --- Condition R6-4: child process reusing parent's identity lock cleans up its own kcadm session & tmpdir ---
lock_fix="$fixture/lock-child"
mkdir -p "$lock_fix/auth"
parent_work="$lock_fix/auth/.identity-work.parent"
mkdir -p "$parent_work"
logout_log="$lock_fix/kcadm-logout.log"

(
  set -euo pipefail
  SCRIPT_DIR="$lock_fix"
  KRATE_VARIANT="kraft"
  identity_lock_rename() { mv "$1" "$2" 2>/dev/null; }
  identity_lock_live() { kill -0 "$1" 2>/dev/null; }
  kcadm_login() {
    KCADM_CID="kc-container-1"
    KCADM_CONFIG="/tmp/kcadm-child-$$.config"
  }
  kcadm_logout() {
    if [[ -n "${KCADM_CONFIG:-}" ]]; then
      printf 'logout:%s:%s\n' "${KCADM_CID:-}" "$KCADM_CONFIG" >> "$logout_log"
      KCADM_CONFIG=""
      KCADM_CID=""
    fi
  }
  source "$repo_root/sso/operations.sh"
  operation_lock "parent-config-apply"
  identity_lock

  # Spawn a child bash process that inherits KRATE_OP_LOCK_PID, reuses the parent's identity_lock,
  # creates its own kcadm session and identity_tmpdir, and exits early before manual kcadm_logout.
  child_tmp_record="$lock_fix/child-tmpdir.txt"
  bash -c '
    set -euo pipefail
    SCRIPT_DIR="$1"
    repo_root="$2"
    logout_log="$3"
    child_tmp_record="$4"
    identity_lock_rename() { mv "$1" "$2" 2>/dev/null; }
    identity_lock_live() { kill -0 "$1" 2>/dev/null; }
    kcadm_login() {
      KCADM_CID="kc-container-1"
      KCADM_CONFIG="/tmp/kcadm-child-session.config"
    }
    kcadm_logout() {
      if [[ -n "${KCADM_CONFIG:-}" ]]; then
        printf "logout:%s:%s\n" "${KCADM_CID:-}" "$KCADM_CONFIG" >> "$logout_log"
        KCADM_CONFIG=""
        KCADM_CID=""
      fi
    }
    source "$repo_root/sso/operations.sh"
    identity_lock
    kcadm_login
    identity_tmpdir
    printf "%s\n" "$IDENTITY_TMPDIR" > "$child_tmp_record"
    exit 1
  ' _ "$lock_fix" "$repo_root" "$logout_log" "$child_tmp_record" || true

  child_tmp_path="$(cat "$child_tmp_record")"
  if [[ ! -f "$logout_log" ]] || ! grep -q "logout:kc-container-1:/tmp/kcadm-child-session.config" "$logout_log"; then
    echo "FAIL: child process did not clean up its own kcadm session on exit" >&2
    exit 1
  fi
  if [[ -d "$child_tmp_path" ]]; then
    echo "FAIL: child process did not remove its own IDENTITY_TMPDIR ($child_tmp_path)" >&2
    exit 1
  fi
  if [[ ! -d "$parent_work" ]]; then
    echo "FAIL: child identity_tmpdir swept the parent process active work directory" >&2
    exit 1
  fi
  if [[ ! -d "$lock_fix/auth/.operation.lock" || ! -d "$lock_fix/auth/.identity.lock" ]]; then
    echo "FAIL: child exit prematurely removed parent operation or identity lock" >&2
    exit 1
  fi
) || failures=$((failures + 1))

[[ $failures -eq 0 ]] || exit 1
echo "PASS: preflight failure aborts startup without retry, stopped monitoring is not started by ordinary config_apply, and child kcadm/tmpdir cleanup preserves parent locks"
"""

STOPPED_CLUSTER_DRIVER = r"""#!/usr/bin/env bash
# shellcheck disable=SC1090,SC1091,SC2030,SC2031,SC2034,SC2329
set -euo pipefail
# Driver of guard G4 (scripts/check-wave1-regression.py). Arguments: sso/operations.sh of the tree
# under test, empty fixture directory, Python interpreter.

ops_source="${1:?pass the absolute path to sso/operations.sh}"
fixture="${2:?pass an empty fixture directory}"
python_bin="${3:?pass the Python interpreter}"
SCRIPT_DIR="$fixture"
KRATE_TEST_LOG="$fixture/actions.log"
export KRATE_TEST_LOG

cat > "$SCRIPT_DIR/krate" <<'CLI'
#!/usr/bin/env bash
set -euo pipefail
[[ "${1:-}" == identity && "${2:-}" == up ]]
echo 'identity-up-invoked' >> "$KRATE_TEST_LOG"
exit 0
CLI
chmod 700 "$SCRIPT_DIR/krate"

# shellcheck disable=SC1090
source "$ops_source"
_ops_common_args() { :; }
identity_journal() { :; }
cluster_project() { printf 'krate-epc\n'; }
docker() {
  if [[ "${KRATE_TEST_CLUSTER_RUNNING:-0}" == "1" ]]; then
    printf 'running-container-123\n'
  fi
}
_ops_py() {
  local action="" step="" status="" prev=""
  for arg in "$@"; do
    case "$prev" in
      --action) action="$arg" ;;
      --step) step="$arg" ;;
      --status) status="$arg" ;;
    esac
    prev="$arg"
  done
  case "$action" in
    list-work) printf 'IDENTITY_UP\n' ;;
    step) printf 'step:%s:%s\n' "$step" "$status" >> "$KRATE_TEST_LOG" ;;
    finalize) echo 'finalize' >> "$KRATE_TEST_LOG"; printf '{"state":"succeeded"}\n' ;;
  esac
}

# 1. Deliberately stopped cluster: IDENTITY_UP must not start containers and must record pending (not succeeded)
: > "$KRATE_TEST_LOG"
export KRATE_TEST_CLUSTER_RUNNING=0
_execute_staged_config_work true > "$fixture/stopped.json"
stopped_expected=$'step:identity_up:applying\nstep:identity_up:pending\nfinalize'
[[ "$(cat "$KRATE_TEST_LOG")" == "$stopped_expected" ]] || {
  echo "FAIL: stopped cluster did not record identity_up as pending: $(cat "$KRATE_TEST_LOG")" >&2
  exit 1
}

# 2. Running cluster: IDENTITY_UP must invoke krate identity up
: > "$KRATE_TEST_LOG"
export KRATE_TEST_CLUSTER_RUNNING=1
_execute_staged_config_work true > "$fixture/running.json"
running_expected=$'step:identity_up:applying\nidentity-up-invoked\nstep:identity_up:succeeded\nfinalize'
[[ "$(cat "$KRATE_TEST_LOG")" == "$running_expected" ]] || {
  echo "FAIL: running cluster did not invoke krate identity up: $(cat "$KRATE_TEST_LOG")" >&2
  exit 1
}

# 3. Subsequent krate start on a stopped workspace with pristine identity & KAFKA_UI_AUTH_CONFIG=runtime.yml
#    must bootstrap identity (cmd_identity_up) before compose_cmd up -d performs runtime checks
repo_root="$(cd "$(dirname "$ops_source")/.." && pwd)"
for edition in kraft epc; do
  ed_fix="$fixture/start-$edition"
  mkdir -p "$ed_fix/auth/keycloak/db-tls" "$ed_fix/auth/ui" "$ed_fix/sso"
  touch "$ed_fix/.env" "$ed_fix/.env.template" "$ed_fix/docker-compose.yml"
  cat > "$ed_fix/auth/.config-applied.json" <<JSON
{"schema_version": 1, "pending_services": [{"project": "krate-$edition", "service": "keycloak", "reason": "identity_bootstrap_pending"}]}
JSON
  cat > "$ed_fix/sso/preflight.py" <<'PY'
import sys
sys.exit(0)
PY

  "$python_bin" - "$repo_root/$edition/krate" "$ed_fix/extracted.sh" <<'EXTRACT'
import re, sys
src = open(sys.argv[1], encoding="utf-8").read()
out = []
for fn in ("compose_cmd", "ensure_runtime_identity_bootstrapped", "cmd_start"):
    m = re.search(rf"(?m)^{fn}\(\) \{{\n.*?\n\}}$", src, re.DOTALL)
    if m:
        out.append(m.group(0))
open(sys.argv[2], "w", encoding="utf-8").write("\n\n".join(out) + "\n")
EXTRACT

  (
    set -euo pipefail
    SCRIPT_DIR="$ed_fix"
    ENV_FILE="$ed_fix/.env"
    ENV_TEMPLATE="$ed_fix/.env.template"
    COMPOSE_FILE="$ed_fix/docker-compose.yml"
    IDENTITY_IDP_PLAN="auth/keycloak/pingfederate-idp.json"
    COMPOSE_BIN=(fake_compose)
    # shellcheck disable=SC1090
    source "$ed_fix/extracted.sh"
    info() { :; }
    warn() { :; }
    die() { printf 'DIE:%s\n' "$*" >&2; exit 1; }
    sync_image_pins() { :; }
    resolve_local_ui_image() { :; }
    identity_profile_enabled() { return 0; }
    require_sso_compose() { :; }
    id_bootstrapped=false
    identity_state() {
      if $id_bootstrapped; then
        printf 'existing\n'
      else
        printf 'pristine\n'
      fi
    }
    cmd_identity_up() {
      id_bootstrapped=true
      touch "$ed_fix/auth/keycloak/krate-realm.json" "$ed_fix/auth/keycloak/db-tls/ca.crt"
      touch "$ed_fix/identity-up-ran"
    }
    _ops_common_args() { printf -- '--source-dir\n%s\n' "$ed_fix"; }
    _ops_py() {
      if [[ "${1:-}" == "config-clear-pending" ]]; then
        touch "$ed_fix/pending-cleared"
      fi
    }
    cluster_project() { printf 'krate-%s\n' "$edition"; }
    sso_dir() { printf '%s/sso\n' "$ed_fix"; }
    identity_lock_if_enabled() { :; }
    prepare() { :; }
    ensure_data_dirs() { :; }
    cmd_health() { :; }
    kafka_refresh_exporter() { :; }
    env_value() {
      case "$1" in
        KAFKA_UI_AUTH_CONFIG) printf 'runtime.yml\n' ;;
        KEYCLOAK_ENABLED) printf 'true\n' ;;
        IDP_WATCH_ENABLED) printf 'false\n' ;;
        *) printf '\n' ;;
      esac
    }
    if [[ "$edition" == "epc" ]]; then
      cat > "$ed_fix/storage-guard.sh" <<'SG'
#!/usr/bin/env bash
printf '/data\t00000000-0000-0000-0000-000000000000\n'
SG
      chmod +x "$ed_fix/storage-guard.sh"
    fi
    fake_compose() {
      for arg in "$@"; do
        if [[ "$arg" == "config" ]]; then
          printf '{"services":{}}\n'
          return 0
        fi
        if [[ "$arg" == "up" ]]; then
          touch "$ed_fix/compose-up-ran"
          return 0
        fi
      done
      return 0
    }
    cmd_start
  ) || {
    echo "FAIL ($edition): cmd_start failed after stopped runtime preset apply" >&2
    exit 1
  }
  [[ -e "$ed_fix/identity-up-ran" && -e "$ed_fix/compose-up-ran" && -e "$ed_fix/pending-cleared" ]] || {
    echo "FAIL ($edition): cmd_start did not bootstrap identity and clear pending state before compose_cmd up" >&2
    exit 1
  }
done

echo 'PASS: IDENTITY_UP stays pending on stopped clusters and cmd_start completes bootstrap before runtime checks'
"""


def child_environment():
    """The environment of every child: no inherited KRATE_* state (lock owners, test switches) and no bytecode."""
    environment = {key: value for key, value in os.environ.items() if not key.startswith("KRATE_")}
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    return environment


def run_shell_driver(guard_id, driver, subject):
    """Run one bash driver against the shipped shell code: <subject> <empty fixture directory> <python>."""
    with tempfile.TemporaryDirectory(prefix="krate-wave1-%s-" % guard_id.lower()) as scratch:
        base = Path(scratch).resolve()
        fixture = base / "fixture"
        fixture.mkdir()
        script = base / "driver.sh"
        script.write_text(driver, encoding="utf-8")
        command = ["bash", str(script), str(subject), str(fixture), sys.executable]
        try:
            child = subprocess.run(command, cwd=str(base), env=child_environment(), capture_output=True,
                                   text=True, timeout=CHILD_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired as expired:
            raise GuardFailure("the driver did not finish within %d s" % CHILD_TIMEOUT_SECONDS,
                               "%s\n%s" % (expired.stdout or "", expired.stderr or "")) from expired
    if child.returncode != 0:
        failures = [line.strip() for line in child.stderr.splitlines() if line.startswith("FAIL")]
        reason = "; ".join(failures) if failures else "the driver exited with status %d" % child.returncode
        raise GuardFailure(reason, child.stdout + child.stderr)
    if not child.stdout.rstrip().rpartition("\n")[2].startswith("PASS: "):
        raise GuardFailure("the driver ended without its PASS line", child.stdout + child.stderr)


def guard_startup_and_cleanup(repo):
    """G3: runtime preflight abort without retry, stopped monitoring left alone, child cleanup keeps parent locks."""
    run_shell_driver("G3", STARTUP_AND_CLEANUP_DRIVER, repo)


def guard_stopped_cluster(repo):
    """G4: identity_up stays pending on a stopped cluster and `start` finishes the bootstrap first."""
    run_shell_driver("G4", STOPPED_CLUSTER_DRIVER, repo / "sso" / "operations.sh")


# A `/` after one of these characters or keywords starts a regular expression literal, not a division.
REGEX_MAY_FOLLOW = "(,=:[!&|?{;+-*%<>~^"
REGEX_KEYWORDS = frozenset(("return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "do", "else"))
IDENTIFIER = r"[A-Za-z_$][\w$]*"


class AppSourceText:
    """The Studio front-end source in two masked views, each as long as the file, so positions are shared.

    `source` has the comments blanked. `structure` also has the content of strings, template text
    and regular expression literals blanked and the `${` `}` of template expressions removed, so a
    brace, parenthesis or identifier found in it is code.
    """

    def __init__(self, text, label):
        self.label = label
        self.text = text
        source = list(text)
        structure = list(text)
        length = len(text)
        position = depth = 0
        expression_depths = []
        previous = ""
        while position < length:
            char = text[position]
            if char in " \t\r\n":
                position += 1
            elif text.startswith("//", position) or text.startswith("/*", position):
                if text[position + 1] == "/":
                    end = text.find("\n", position)
                    end = length if end < 0 else end
                else:
                    end = text.find("*/", position + 2) + 2
                    if end < 2:
                        raise self.unreadable("a block comment is not closed")
                self.blank(source, position, end)
                self.blank(structure, position, end)
                position = end
            elif char in "\"'":
                end = self.string_end(position)
                self.blank(structure, position + 1, end - 1)
                position, previous = end, '"'
            elif char == "`" or (char == "}" and expression_depths and expression_depths[-1] == depth):
                if char == "}":
                    expression_depths.pop()
                    structure[position] = " "
                end, expression_follows = self.template_text_end(position + 1)
                self.blank(structure, position + 1, end - (0 if expression_follows else 1))
                if expression_follows:
                    expression_depths.append(depth)
                position, previous = end, "(" if expression_follows else '"'
            elif char == "/" and (previous == "" or previous in REGEX_MAY_FOLLOW) and self.regex_end(position) > 0:
                end = self.regex_end(position)
                self.blank(structure, position + 1, end - 1)
                position, previous = end, '"'
            elif char.isalnum() or char in "_$":
                end = position
                while end < length and (text[end].isalnum() or text[end] in "_$"):
                    end += 1
                previous = "(" if text[position:end] in REGEX_KEYWORDS else "a"
                position = end
            else:
                depth += {"{": 1, "}": -1}.get(char, 0)
                if depth < 0:
                    raise self.unreadable("a closing brace has no opening brace")
                position, previous = position + 1, char
        if depth or expression_depths:
            raise self.unreadable("the braces do not balance")
        self.source = "".join(source)
        self.structure = "".join(structure)

    def unreadable(self, problem):
        return GuardFailure("%s cannot be read structurally: %s" % (self.label, problem))

    @staticmethod
    def blank(view, start, end):
        for index in range(start, end):
            if view[index] != "\n":
                view[index] = " "

    def string_end(self, start):
        """The index after the closing quote of the string literal that opens at `start`."""
        index = start + 1
        while index < len(self.text) and self.text[index] != "\n":
            if self.text[index] == "\\":
                index += 2
            elif self.text[index] == self.text[start]:
                return index + 1
            else:
                index += 1
        raise self.unreadable("a string literal is not closed")

    def template_text_end(self, start):
        """(index after the template text that begins at `start`, whether it ended at `${` and not at the backtick)."""
        index = start
        while index < len(self.text):
            if self.text[index] == "\\":
                index += 2
            elif self.text[index] == "`":
                return index + 1, False
            elif self.text.startswith("${", index):
                return index + 2, True
            else:
                index += 1
        raise self.unreadable("a template literal is not closed")

    def regex_end(self, start):
        """The index after the regular expression literal that opens at `start`, or -1 when the slash is an operator."""
        index = start + 1
        in_class = False
        while index < len(self.text) and self.text[index] != "\n":
            char = self.text[index]
            if char == "\\":
                index += 1
            elif char == "[":
                in_class = True
            elif char == "]":
                in_class = False
            elif char == "/" and not in_class:
                return index + 1
            index += 1
        return -1

    def closing(self, opening):
        """The index of the bracket that closes the `{`, `(` or `[` at `opening`."""
        opener = self.structure[opening]
        closer = {"{": "}", "(": ")", "[": "]"}[opener]
        level = 0
        for index in range(opening, len(self.structure)):
            if self.structure[index] == opener:
                level += 1
            elif self.structure[index] == closer:
                level -= 1
                if level == 0:
                    return index
        raise self.unreadable("a bracket is not closed")

    def enclosing_blocks(self, position):
        """What opens each block that is open at `position`, outermost first: a function name, or '' for any other block."""
        opened = []
        for index in range(position):
            if self.structure[index] == "{":
                opened.append(index)
            elif self.structure[index] == "}":
                opened.pop()
        names = []
        for index in opened:
            start = max(self.structure.rfind(mark, 0, index) for mark in ";{}") + 1
            header = " ".join(self.structure[start:index].split())
            declared = re.match(r"(?:async )?function ?\*? ?(%s) ?\(" % IDENTIFIER, header)
            names.append(declared.group(1) if declared else "")
        return names

    def outer_function(self, name):
        """The body (start, end) of the function declared once in the scope shared by the whole application."""
        declared = [found.start() for found in re.finditer(r"\bfunction\s+%s\s*\(" % re.escape(name), self.structure)]
        if len(declared) != 1:
            raise GuardFailure("%s must declare function %s() exactly once, found %d declarations"
                               % (self.label, name, len(declared)))
        blocks = self.enclosing_blocks(declared[0])
        inside = [block for block in blocks if block]
        if len(blocks) != 1 or inside:
            raise GuardFailure(
                "%s: function %s() must be declared in the outer scope shared by setupModals() and setupActions(), "
                "found %s" % (self.label, name, "inside " + "() > ".join(inside) + "()" if inside
                              else "%d blocks deep" % len(blocks)))
        parameters = self.structure.index("(", declared[0])
        opening = self.closing(parameters) + 1
        while self.structure[opening] in " \n":
            opening += 1
        if self.structure[opening] != "{":
            raise self.unreadable("function %s() has no body" % name)
        return opening + 1, self.closing(opening)

    def listener_body(self, target, event, within):
        """The body (start, end) of the arrow function registered once as `target.addEventListener(event, ...)`."""
        pattern = r"(?<![\w$.])%s\??\.addEventListener\(\s*\"%s\"\s*,\s*(?:async\s+)?\(?[\w$\s,]*\)?\s*=>\s*\{" % (
            re.escape(target), re.escape(event))
        found = list(re.finditer(pattern, self.source[within[0]:within[1]]))
        if len(found) != 1:
            raise GuardFailure("%s must register exactly one arrow-function \"%s\" listener on %s here, found %d"
                               % (self.label, event, target, len(found)))
        opening = within[0] + found[0].end() - 1
        return opening + 1, self.closing(opening)

    def block_after(self, pattern, within):
        """The block (start, end) whose opening brace ends the one match of `pattern` in `within`, or None."""
        found = list(re.finditer(pattern, self.source[within[0]:within[1]]))
        if len(found) != 1:
            return None
        opening = within[0] + found[0].end() - 1
        return opening + 1, self.closing(opening)

    def depth_in(self, within, position):
        """How many blocks opened inside `within` are still open at `position`."""
        inner = self.structure[within[0]:position]
        return inner.count("{") - inner.count("}")

    def has(self, within, statement):
        """Whether the statement, written with single spaces, occurs in `within` (white space is flexible)."""
        return re.search(js_pattern(statement), self.source[within[0]:within[1]]) is not None

    def first(self, pattern, within):
        """The first match of the regular expression in the comment-free source of `within`, or None."""
        return re.search(pattern, self.source[within[0]:within[1]])

    def positions(self, pattern, within):
        """The absolute start positions of the code matches of the regular expression in `within`."""
        return [within[0] + found.start() for found in re.finditer(pattern, self.structure[within[0]:within[1]])]

    def conditions(self, within):
        """Every `if (...) {` and `else if (...) {` in `within` as (condition text, condition span, block span)."""
        found = []
        for keyword in re.finditer(r"\bif\s*\(", self.structure[within[0]:within[1]]):
            opening = within[0] + keyword.end() - 1
            closing = self.closing(opening)
            brace = closing + 1
            while self.structure[brace] in " \n":
                brace += 1
            if self.structure[brace] == "{":
                found.append((" ".join(self.source[opening + 1:closing].split()), (opening + 1, closing),
                              (brace + 1, self.closing(brace))))
        return found


def js_pattern(statement):
    """A regular expression for a front-end statement written with single spaces between its tokens."""
    words = statement.split()
    pieces = [re.escape(words[0])]
    for left, right in zip(words, words[1:]):
        both_words = re.match(r"[\w$]", left[-1]) and re.match(r"[\w$]", right[0])
        pieces.append((r"\s+" if both_words else r"\s*") + re.escape(right))
    return "".join(pieces)


def read_application(repo):
    return AppSourceText((repo / "ui" / "static" / "app.js").read_text(encoding="utf-8"), "ui/static/app.js")


def raise_unless_empty(problems):
    if problems:
        more = " (and %d more)" % (len(problems) - 1) if len(problems) > 1 else ""
        raise GuardFailure(problems[0] + more, "\n".join(problems))


def bound_name(app, within, statement):
    """The identifier that stands for NAME in the one statement of this shape in `within`, or None."""
    found = app.first(js_pattern(statement).replace("NAME", "(%s)" % IDENTIFIER, 1).replace("NAME", r"\1"), within)
    return found.group(1) if found else None


def guard_sso_pipeline_stages(repo):
    """G5 (structural): every pipeline stage follows its own outcome from the job result."""
    app = read_application(repo)
    update = app.outer_function("updateSsoPipelineStages")
    stream = app.outer_function("connectJobStream")
    otp_card = app.outer_function("showOtpRevealCard")
    problems = []
    if not update[0] < stream[0] < otp_card[0]:
        problems.append("updateSsoPipelineStages() and connectJobStream() must precede showOtpRevealCard()")
    if not re.search(r"\bfunction\s+updateSsoPipelineStages\s*\(\s*status\s*,\s*stageOutcomes\b", app.structure):
        problems.append("updateSsoPipelineStages must take (status, stageOutcomes)")

    # The badge follows the overall status of the command.
    for status, label, badge in (("running", "Orchestrating...", ""), ("succeeded", "Completed", "badge badge-success"),
                                 ("failed", "Failed", "badge badge-danger")):
        block = app.block_after(r"\bif\s*\(\s*status\s*===\s*\"%s\"\s*\)\s*\{" % status, update)
        if block is None or not app.has(block, 'dom.ssoPipelineStatus.textContent = "%s";' % label) or (
                badge and not app.has(block, 'dom.ssoPipelineStatus.className = "%s";' % badge)):
            problems.append("the pipeline badge must read \"%s\"%s when status is \"%s\""
                            % (label, " with class \"%s\"" % badge if badge else "", status))

    # The stages come from the per-stage outcomes, never from the overall status.
    loop = app.block_after(r"\bfor\s*\(\s*let\s+i\s*=\s*1\s*;\s*i\s*<=\s*5\s*;\s*i\+\+\s*\)\s*\{", update)
    if loop is None:
        raise GuardFailure("updateSsoPipelineStages must walk the five stages in one `for (let i = 1; i <= 5; i++)` loop")
    outcomes = bound_name(app, loop, "NAME[String(i)]")
    if outcomes is None:
        raise GuardFailure("updateSsoPipelineStages must read each stage outcome by its number, as outcomes[String(i)]")
    before_loop = (update[0], loop[0])
    for statement in ("let %s = null;", 'if (stageOutcomes && typeof stageOutcomes === "object") {',
                      "%s = stageOutcomes.stages;", "%s = stageOutcomes.result.stages;", "%s = stageOutcomes;"):
        if not app.has(before_loop, statement.replace("%s", outcomes)):
            problems.append("updateSsoPipelineStages must take the stage outcomes from stageOutcomes: missing `%s`"
                            % statement.replace("%s", outcomes))
    stage_status = bound_name(app, loop, 'const NAME = typeof rawOutcome === "string" ? rawOutcome.toLowerCase() : null;')
    stage_class = bound_name(app, loop, 'let NAME = "pipeline-stage";')
    stage_icon = bound_name(app, loop, 'let NAME = "\u25cb";')
    stage_element = bound_name(app, loop, "const NAME = document.getElementById(`sso-stage-${i}`);")
    icon_element = bound_name(app, loop, "const NAME = document.getElementById(`stage-icon-${i}`);")
    if None in (stage_status, stage_class, stage_icon, stage_element, icon_element):
        raise GuardFailure("updateSsoPipelineStages must derive a lower-case stage status from the outcome and default each "
                           "stage to class \"pipeline-stage\" with icon \u25cb on #sso-stage-N and #stage-icon-N")
    if not app.has(loop, "const rawOutcome = %s ? %s[String(i)] ??" % (outcomes, outcomes)):
        problems.append("the raw stage outcome must be null when no outcomes were supplied")
    if not app.has(loop, "%s.className = %s;" % (stage_element, stage_class)) or not app.has(
            loop, "%s.textContent = %s;" % (icon_element, stage_icon)):
        problems.append("each stage element must receive the computed class and icon")
    branches = app.conditions(loop)
    for outcome, css_class, icon in (("succeeded", "pipeline-stage completed", "\u2713"),
                                     ("failed", "pipeline-stage error", "\u2717"),
                                     ("skipped", "pipeline-stage skipped", "\u2014")):
        matching = [body for condition, _, body in branches
                    if re.search(js_pattern('%s === "%s"' % (stage_status, outcome)), condition)]
        if len(matching) != 1 or not app.has(matching[0], '%s = "%s";' % (stage_class, css_class)) or not app.has(
                matching[0], '%s = "%s";' % (stage_icon, icon)):
            problems.append("a stage whose outcome is \"%s\" must get class \"%s\" and icon %s" % (outcome, css_class, icon))
    active_condition = js_pattern('!%s && status === "running"' % outcomes)
    active = [body for condition, _, body in branches if re.search(active_condition, condition)]
    if len(active) != 1 or not app.has(active[0], '%s = "pipeline-stage active";' % stage_class) or not app.has(
            active[0], '%s = "\u22ef";' % stage_icon):
        problems.append("a stage is shown active (\u22ef) from the overall status only while no outcomes exist and the "
                        "status is \"running\"")
    for position in app.positions(r"(?<![\w$.])status(?![\w$])", loop):
        holders = [condition for condition, span, _ in branches if span[0] <= position < span[1]]
        if not holders or not re.search(active_condition, holders[0]):
            line = app.text.count("\n", 0, position) + 1
            problems.append("line %d: a stage must not follow the overall status (only `!%s && status === \"running\"` may "
                            "read it inside the stage loop)" % (line, outcomes))
    if any('"pending"' in condition for condition, _, _ in branches):
        problems.append("a \"pending\" stage outcome must keep the default, uncompleted look")

    # The job stream hands over the stages delivered with the finished job, not text collected from stdout.
    done = app.listener_body("source", "done", stream)
    calls = app.positions(r"\bupdateSsoPipelineStages\s*\(", stream)
    finished_status = r"(%s)\s*\?\s*\"succeeded\"\s*:\s*\"failed\"" % IDENTIFIER
    call = app.first(r"updateSsoPipelineStages\(\s*%s\s*,\s*(%s)\s*\)" % (finished_status, IDENTIFIER), done)
    if call is None:  # the same status bound to a local first: `const NAME = flag ? "succeeded" : "failed";`, then NAME
        named = app.first(r"updateSsoPipelineStages\(\s*(%s)\s*,\s*(%s)\s*\)" % (IDENTIFIER, IDENTIFIER), done)
        if named and app.first(r"\bconst\s+%s\s*=\s*%s\s*;" % (re.escape(named.group(1)), finished_status), done):
            call = named
    if len(calls) != 1 or call is None:
        raise GuardFailure("connectJobStream must call updateSsoPipelineStages exactly once, in its \"done\" listener, with "
                           "the status and the stage outcomes of the finished job")
    payload = bound_name(app, done, "const NAME = JSON.parse(event.data);")
    if payload is None:
        raise GuardFailure("the \"done\" listener of connectJobStream must parse the event data")
    for statement in ("let %s = null;" % call.group(2), '%s.status === "succeeded"' % payload,
                      'if (%s.stages && typeof %s.stages === "object") {' % (payload, payload),
                      "%s = %s.stages;" % (call.group(2), payload), "%s = %s.result.stages;" % (call.group(2), payload)):
        if not app.has(done, statement):
            problems.append("the \"done\" listener must pass on the stages of the job result: missing `%s`" % statement)
    action = bound_name(app, done, 'const NAME = state.activeJob?.action || "";')
    gates = [condition for condition, _, body in app.conditions(done) if body[0] <= done[0] + call.start() < body[1]]
    if action is None or not any('%s.startsWith("sso-orchestrate-")' % action in condition for condition in gates):
        problems.append("the \"done\" listener must update the pipeline for a finished job whose action starts with "
                        "\"sso-orchestrate-\"")
    if "stdoutLines" in app.source:
        problems.append("ui/static/app.js must not collect job stdout in stdoutLines to derive stage outcomes")
    message = app.block_after(r"\bsource\.onmessage\s*=\s*\(?[\w$\s]*\)?\s*=>\s*\{", stream)
    if message is None or "stages" in app.source[message[0]:message[1]]:
        problems.append("the message listener of connectJobStream must only print the line; stage outcomes come with "
                        "the \"done\" event")
    server = (repo / "ui" / "krate_ui.py").read_text(encoding="utf-8")
    if not re.search(r"done_payload = json\.dumps\(\{[^{}]*\"result\":\s*job\.result\b[^{}]*}\)", server):
        problems.append("ui/krate_ui.py must send the job result with the \"done\" event of the job stream")
    raise_unless_empty(problems)


def guard_setup_wizard_reset(repo):
    """G6 (structural): shared reset helper, workspace switch inside try/finally, reapply from the installed plan."""
    app = read_application(repo)
    reset = app.outer_function("resetSetupWizardInputs")
    modals = app.outer_function("setupModals")
    actions = app.outer_function("setupActions")
    problems = []
    if not reset[0] < modals[0]:
        problems.append("resetSetupWizardInputs() must be declared before setupModals()")
    if re.search(r"\b(?:const|let|var)\s+resetSetupWizardInputs\b", app.structure):
        problems.append("resetSetupWizardInputs must not be redefined as a variable")

    # What the reset clears, so that nothing of the previous workspace is left in the wizard.
    if not app.has(reset, "state.wizardDiscoveredIdp = null;"):
        problems.append("resetSetupWizardInputs must clear the cached discovery (state.wizardDiscoveredIdp = null)")
    for element in ("wizard-input-idp-issuer", "wizard-input-idp-client-id", "wizard-input-idp-mfa-claim-name",
                    "wizard-input-idp-mfa-claim-value"):
        variable = bound_name(app, reset, 'const NAME = document.getElementById("%s");' % element)
        emptied = variable is not None and app.first(  # `if (x) x.value = "";`, with or without braces around the statement
            r"\bif\s*\(\s*%s\s*\)\s*(\{\s*)?%s\.value\s*=\s*\"\"\s*;(?(1)\s*\})" % (re.escape(variable), re.escape(variable)), reset)
        if not emptied:
            problems.append("resetSetupWizardInputs must empty #%s" % element)
    if not app.first(r"document\.querySelectorAll\(\s*'input\[name=\"wizard-idp-mfa\"\]'\s*\)\s*\.forEach\(\s*\(?\s*(%s)\s*\)?"
                     r"\s*=>\s*\{\s*\1\.checked\s*=\s*false;?\s*\}\s*\)" % IDENTIFIER, reset):
        problems.append("resetSetupWizardInputs must uncheck every MFA stance radio")
    status_box = bound_name(app, reset, 'const NAME = document.getElementById("wizard-discovery-status");')
    if status_box is None or not app.has(reset, 'if (%s) %s.style.display = "none";' % (status_box, status_box)):
        problems.append("resetSetupWizardInputs must hide the discovery status box")

    # The workspace switch: pending flag, then try { reset ... } finally { flag cleared }.
    switch = app.listener_body("dom.selectWorkspace", "change", actions)
    pending = app.first(js_pattern("state.workspaceSwitchPending = true;"), switch)
    tries = [start for start in app.positions(r"\btry\s*\{", switch) if app.depth_in(switch, start) == 0]
    if pending is None or len(tries) != 1:
        raise GuardFailure("the workspace-switch listener must set state.workspaceSwitchPending = true and then run in one "
                           "try statement")
    try_block = (app.structure.index("{", tries[0]) + 1, app.closing(app.structure.index("{", tries[0])))
    if not switch[0] + pending.start() < tries[0]:
        problems.append("state.workspaceSwitchPending = true must be set before the try block of the workspace switch")
    finally_block = None
    for position in app.positions(r"\bfinally\s*\{", (try_block[1], switch[1])):
        if app.depth_in(switch, position) == 0:
            opening = app.structure.index("{", position)
            finally_block = (opening + 1, app.closing(opening))
            break
    if finally_block is None or not app.has(finally_block, "state.workspaceSwitchPending = false;"):
        problems.append("the workspace switch must clear state.workspaceSwitchPending in a finally block")
    resets = app.positions(r"\bresetSetupWizardInputs\s*\(\s*\)", switch)
    if not resets or not all(try_block[0] <= call < try_block[1] for call in resets):
        problems.append("the workspace switch must call resetSetupWizardInputs() inside its try block, so that a failing "
                        "reset cannot leave state.workspaceSwitchPending set")
    fetches = app.positions(r"\bapiFetch\s*\(", switch)
    if len(fetches) != 1 or not app.has((fetches[0], switch[1]), 'apiFetch("/api/v1/workspaces/switch", {') or not (
            try_block[0] <= fetches[0] < try_block[1]):
        problems.append("the workspace switch must post once to /api/v1/workspaces/switch inside its try block")

    # Opening the wizard: start clean, then fill from the installed federation plan before the realm groups in .env.
    opened = app.listener_body("dom.btnOpenSetupWizard", "click", modals)
    if not app.source[opened[0]:opened[1]].lstrip().startswith("resetSetupWizardInputs();"):
        problems.append("opening the setup wizard must call resetSetupWizardInputs() first")
    config = bound_name(app, opened, 'const NAME = await apiGet("/api/v1/config");')
    plan = bound_name(app, opened, "const NAME = %s?.idp_plan || null;" % config) if config else None
    current = bound_name(app, opened, "const NAME = %s?.env || {};" % config) if config else None
    if plan is None or current is None:
        raise GuardFailure("opening the setup wizard must read env and idp_plan from /api/v1/config")
    fields = {}
    for key, element in (("admin", "wizard-input-idp-admin-group"), ("viewer", "wizard-input-idp-viewer-group"),
                         ("trust", "wizard-select-idp-truststore"), ("issuer", "wizard-input-idp-issuer"),
                         ("client", "wizard-input-idp-client-id"), ("fqdn", "wizard-input-fqdn"),
                         ("https", "wizard-input-https-port"), ("http", "wizard-input-http-port")):
        fields[key] = bound_name(app, opened, 'const NAME = document.getElementById("%s");' % element) or "?"
    expected = (
        'if ({admin}) {admin}.value = {plan}?.admin_group || {env}.KEYCLOAK_ADMIN_GROUP || "KRATE_ADMINS";',
        'if ({viewer}) {viewer}.value = {plan}?.viewer_group || {env}.KEYCLOAK_VIEWER_GROUP || "KRATE_VIEWERS";',
        'if ({trust}) {trust}.value = {plan}?.idp_truststore || "local";',
        "if ({issuer} && {plan}?.issuer) {issuer}.value = {plan}.issuer;",
        "if ({client} && {plan}?.client_id) {client}.value = {plan}.client_id;",
        'if ({fqdn} && {env}["KAFKA_UI_FQDN"]) {fqdn}.value = {env}["KAFKA_UI_FQDN"];',
        'if ({https} && {env}["KAFKA_UI_HTTPS_PORT"]) {https}.value = {env}["KAFKA_UI_HTTPS_PORT"];',
        'if ({http} && {env}["KAFKA_UI_HTTP_PORT"]) {http}.value = {env}["KAFKA_UI_HTTP_PORT"];',
    )
    for template in expected:
        statement = template.format(plan=plan, env=current, **fields)
        if not app.has(opened, statement):
            problems.append("opening the setup wizard must fill the form from the installed plan first: missing `%s`"
                            % statement)
    claim_pair = "%s?.mfa_claim_name && %s?.mfa_claim_value" % (plan, plan)
    stance_blocks = [body for condition, _, body in app.conditions(opened)
                     if condition in (claim_pair, "%s?.mfa_not_asserted === true" % plan)]
    claim_blocks = [body for condition, _, body in app.conditions(opened) if condition == claim_pair]
    for element in ("wizard-input-idp-mfa-claim-name", "wizard-input-idp-mfa-claim-value"):
        variable = bound_name(app, opened, 'const NAME = document.getElementById("%s");' % element)
        writes = app.positions(r"\b%s\.value\s*=(?!=)" % re.escape(variable or "?"), opened)
        if len(claim_blocks) != 1 or not writes or not all(
                claim_blocks[0][0] <= write < claim_blocks[0][1] for write in writes):
            problems.append("opening the setup wizard must fill #%s only from an installed plan with the MFA claim pair"
                            % element)
    if app.positions(r"\bstate\.wizardDiscoveredIdp\s*=(?!=)", opened) or (
            "wizard-discovery-status" in app.source[opened[0]:opened[1]]):
        problems.append("opening the setup wizard must leave the cached discovery and its status box as the reset left "
                        "them")
    host = app.first(js_pattern('apiGet("/api/v1/host")'), opened)
    settings = app.first(js_pattern('apiGet("/api/v1/config")'), opened)
    if host is None or settings is None or not host.start() < settings.start():
        problems.append("opening the setup wizard must apply /api/v1/config after the host defaults, so the installed "
                        "values win")
    checked = app.positions(r"\.checked\s*=\s*true\b", opened)
    if len(stance_blocks) != 2 or len(checked) != 2 or not all(
            any(body[0] <= radio < body[1] for body in stance_blocks) for radio in checked):
        problems.append("opening the setup wizard must check an MFA stance radio only from the installed plan "
                        "(claim pair, or mfa_not_asserted === true)")

    # Applying: the source groups and the trust mode travel as idp_* overrides, never as the realm group keys.
    applied = app.listener_body("dom.btnWizardApply", "click", modals)
    for override, element in (("idp_admin_group", "wizard-input-idp-admin-group"),
                              ("idp_viewer_group", "wizard-input-idp-viewer-group"),
                              ("idp_truststore", "wizard-select-idp-truststore")):
        variable = bound_name(app, applied, 'const NAME = document.getElementById("%s")?.value.trim();' % element)
        if variable is None or not app.has(applied, "if (%s) overrides.%s = %s;" % (variable, override, variable)):
            problems.append("applying the setup wizard must send #%s as overrides.%s" % (element, override))
    posts = app.positions(r"\bapiPost\s*\(", applied)
    request = bound_name(app, applied, 'await apiPost("/api/v1/presets/apply", NAME);')
    if len(posts) != 1 or request is None or not app.first(
            r"const\s+%s\s*=\s*\{[^{}]*\boverrides\s*:\s*overrides\b[^{}]*\}" % re.escape(request or "?"), applied):
        problems.append("applying the setup wizard must post the overrides once to /api/v1/presets/apply")
    if re.search(r"KEYCLOAK_(?:ADMIN|VIEWER)_GROUP", app.source[applied[0]:applied[1]]):
        problems.append("applying the setup wizard must not submit a source AD group as KEYCLOAK_ADMIN_GROUP or "
                        "KEYCLOAK_VIEWER_GROUP")
    server = (repo / "ui" / "krate_ui.py").read_text(encoding="utf-8")
    if not re.search(r"\"idp_plan\":\s*idp_plan or None\b", server) or not re.search(
            r"idp_plan = \(\s*_krate_ops\.extract_installed_idp_site\(ctx\.effective_dir, env_values\)", server):
        problems.append("ui/krate_ui.py must serve the installed federation plan as idp_plan in /api/v1/config")
    raise_unless_empty(problems)


UNITTEST_CASES = {
    "G1": (CliAndStudioFindings, 11),
    "G2": (PresetStagingAndDiscovery, 14),
}


def run_unittest_case(repo, guard_id):
    """Child process of G1 and G2: load the shipped modules and run one ported test case class."""
    case, expected = UNITTEST_CASES[guard_id]
    load_candidate(repo)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(case)
    outcome = unittest.TextTestRunner(stream=sys.stderr, verbosity=2).run(suite)
    if outcome.testsRun != expected or outcome.skipped:
        print("%s: expected %d tests to run and none to be skipped, ran %d, skipped %d"
              % (guard_id, expected, outcome.testsRun, len(outcome.skipped)), file=sys.stderr)
        return 1
    return 0 if outcome.wasSuccessful() else 1


def run_unittest_guard(repo, guard_id):
    """Run one unittest guard in its own interpreter, so the shipped modules are loaded fresh and a hang is bounded."""
    command = [sys.executable, "-B", str(Path(__file__).resolve()), "--repo", str(repo), "--unittest-case", guard_id]
    with tempfile.TemporaryDirectory(prefix="krate-wave1-%s-cwd-" % guard_id.lower()) as scratch:
        try:
            child = subprocess.run(command, cwd=scratch, env=child_environment(), capture_output=True, text=True,
                                   timeout=CHILD_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired as expired:
            raise GuardFailure("the tests did not finish within %d s" % CHILD_TIMEOUT_SECONDS,
                               "%s\n%s" % (expired.stdout or "", expired.stderr or "")) from expired
    if child.returncode != 0:
        failed = re.findall(r"^(?:FAIL|ERROR): (\w+)", child.stderr, re.MULTILINE)
        reason = ", ".join(failed) if failed else "the tests exited with status %d" % child.returncode
        raise GuardFailure(reason, child.stdout + child.stderr)


def guard_cli_and_studio_findings(repo):
    """G1: the eleven cases of CliAndStudioFindings."""
    run_unittest_guard(repo, "G1")


def guard_preset_staging_and_discovery(repo):
    """G2: the fourteen cases of PresetStagingAndDiscovery."""
    run_unittest_guard(repo, "G2")


GUARDS = (
    ("G1", "CLI and Studio review findings", guard_cli_and_studio_findings),
    ("G2", "preset staging, recovery and discovery trust", guard_preset_staging_and_discovery),
    ("G3", "start-up abort and child cleanup", guard_startup_and_cleanup),
    ("G4", "identity bootstrap on a stopped cluster", guard_stopped_cluster),
    ("G5", "Studio SSO pipeline stages (structural)", guard_sso_pipeline_stages),
    ("G6", "Studio setup wizard reset (structural)", guard_setup_wizard_reset),
)
REQUIRED_FILES = ("kraft/krate", "epc/krate", "sso/operations.sh", "sso/operations.py", "sso/identity.py",
                  "ui/krate_ui.py", "ui/static/app.js")


def environment_error(selected):
    """Why the selected guards cannot run on this host, or None."""
    if sys.version_info < (3, 9):
        return "Python 3.9 or newer is required"
    if {"G3", "G4"} & set(selected):
        if shutil.which("bash") is None:
            return "bash is not on PATH (G3 and G4 run the shipped shell code)"
        version = subprocess.run(["bash", "-c", 'printf "%s.%s" "${BASH_VERSINFO[0]}" "${BASH_VERSINFO[1]}"'],
                                 capture_output=True, text=True, timeout=30)
        numbers = tuple(int(part) for part in version.stdout.split(".") if part.isdigit())
        if version.returncode != 0 or len(numbers) != 2 or numbers < (4, 4):
            return "bash 4.4 or newer is required on PATH, found %r" % version.stdout.strip()
    if "G2" in selected and shutil.which("openssl") is None:
        return "openssl is not on PATH (G2 makes a test certificate with it)"
    return None


def installed_root():
    """The tree this script belongs to when it is installed as <root>/scripts/<this file>, else None."""
    location = Path(__file__).resolve().parent
    return location.parent if location.name == "scripts" else None


def main(argv=None):
    parser = argparse.ArgumentParser(description="Wave 1 (PR #74) regression guards G1 to G6.")
    parser.add_argument("--repo", type=Path, default=installed_root(), required=installed_root() is None,
                        help="root of the Krate source tree to check (default, only when this script is in "
                             "<root>/scripts/: that root)")
    parser.add_argument("--only", default="", metavar="G1,G3,...", help="run only these guards")
    parser.add_argument("--unittest-case", choices=sorted(UNITTEST_CASES), help=argparse.SUPPRESS)
    options = parser.parse_args(argv)
    repo = options.repo.resolve()
    missing = [required for required in REQUIRED_FILES if not (repo / required).is_file()]
    if missing:
        parser.error("--repo must name a Krate source tree; missing: " + ", ".join(missing))
    if options.unittest_case:
        return run_unittest_case(repo, options.unittest_case)

    known = [entry[0] for entry in GUARDS]
    selected = [item.strip().upper() for item in options.only.split(",") if item.strip()] or known
    unknown = [item for item in selected if item not in known]
    if unknown:
        parser.error("unknown guard in --only: %s (known: %s)" % (", ".join(unknown), ", ".join(known)))
    problem = environment_error(selected)
    if problem:
        print("Wave 1 regression guards NOT RUN: " + problem, file=sys.stderr)
        return 2

    passed = failed = 0
    for guard_id, name, guard in GUARDS:
        if guard_id not in selected:
            continue
        try:
            guard(repo)
        except GuardFailure as failure:
            failed += 1
            print("FAIL %s %s: %s" % (guard_id, name, failure.reason), flush=True)
            if failure.detail:
                print("----- %s details -----\n%s" % (guard_id, failure.detail.rstrip()), file=sys.stderr, flush=True)
        except (OSError, ValueError, IndexError, subprocess.SubprocessError) as error:  # keep the other guards running
            failed += 1
            print("FAIL %s %s: %s: %s" % (guard_id, name, type(error).__name__, error), flush=True)
        else:
            passed += 1
            print("PASS %s %s" % (guard_id, name), flush=True)
    print("Wave 1 regression guards: %d passed, %d failed" % (passed, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
