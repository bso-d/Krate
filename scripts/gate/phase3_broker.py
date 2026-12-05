#!/usr/bin/env python3
"""Phase 3 acceptance gate: PingFederate brokering through the Krate realm, driven headlessly.

Runs against a running kraft fixture whose realm carries the applied identity-provider
plan (auth/keycloak/pingfederate-idp.json → provider `pingfederate`, the `krate
browser` flow, the `krate first broker login` flow) and against the stand-in IdP
started by scripts/gate/stub_idp.sh (users ping-viewer, ping-admin, ping-both,
ping-none; password in <stub-dir>/.user-pw). Every sign-in starts at Kafbat's
`/oauth2/authorization/keycloak`, follows the redirects through the realm to the
stand-in's login form, posts the credentials there and follows the way back to
Kafbat, recording each hop. Rows (CONTRACT.md, agent B):

  P5  ping-viewer → Kafbat viewer: topic create 403, topic list 200
  P6  ping-admin → topic create 200 (the topic is removed again)
  P7  ping-both → administrator (same permission set and create 200 as ping-admin)
  P8  ping-none → refused at Kafbat's login (/login?error), no role to map
  P9  revocation: ping-both loses APP-KAFKA-ADMINS in the stand-in → the next sign-in
      is a viewer (create 403); ping-admin loses it → refused at login (syncMode FORCE)
  P10 no Keycloak TOTP/profile page for SSO users: every realm hop of P5–P7 is a
      redirect, none is a required-action or review-profile page; the brokered users
      carry no required actions
  P11 break-glass: the default path answers 303 to the broker login; `kc_idp_hint=`
      (empty) shows the login form; the local user from `identity users add` is
      accepted there (next step: its required action); the hint-less path still
      goes to the IdP afterwards
  P12 an SSO identity whose username equals a local user: the first-broker-login
      flow (Create User If Unique, REQUIRED) answers an error page, the local user
      keeps no federated identity, no second user appears (D2)
  P13 Kafbat logout ends the Keycloak session (0 realm sessions); the next sign-in
      asks the IdP again (broker login hop), no cookie login
  P17 settings-only token-validation refusals (--nginx-image required): wrong issuer,
      wrong audience, a signature pinned to another realm's key, a 500 from the token
      endpoint, an expired token and a signing-key rollover each end the brokered
      sign-in in error 502 at the broker endpoint, exactly one more
      IDENTITY_PROVIDER_LOGIN_ERROR event, no realm user, and the Keycloak log window
      holding the variant's own error line; every mutation of the live
      identity-provider entry and the stand-in's realm/client/keys is restored and
      proven equal to a snapshot taken before the row started
  P19 enterprise IdP outage/recovery: pre-fallback probes (500 at the broker endpoint,
      front-channel connection refused, default path still 303), the watcher's fallback
      transition (bound 25.0s) with the local-form banner and provider enabled=False, a
      break-glass sign-in of a dedicated recovery administrator (with and without
      kc_idp_hint=), the recovery transition (bound 45.0s) and the watcher/secret
      invariants (journal deltas, PING_KEYCLOAK_CLIENT_SECRET hash unchanged, no restart)
  P20 deprovisioning survival (sso/guides/dual-login.md:761-763): an upstream
      disable/delete alone leaves an open Kafbat session answering 200 for the whole
      window; a realm cookie restarts a Kafbat login without the IdP; `krate identity
      users disable` ends a brokered sign-in with 400 Account is disabled
      (`user_disabled`), `krate identity users logout` ends the old session
  P21 e-mail collision at first broker login: a stand-in user whose e-mail matches a
      local user ends in error 409 at login-actions/first-broker-login ("already
      exists"), the local user's links/groups/enabled stay untouched, exactly one realm
      user holds the address; a different e-mail signs in normally
  --login-probe USER (no rows): one brokered sign-in of that stand-in user, printed
      as `LOGIN\t<kind>\t<evidence>` (status, landing path, page message, hops, the
      realm user's federated identities) for the runner's P16 (client secret rotation)
  --p18-base (no rows, recorded once by the runner as P18): OTP control and wrong-code
      probes at the stand-in, a bogus authorization code and IdP error callbacks
      (access_denied, server_error) at the realm's own broker endpoint; printed as
      `P18BASE\tPASS|FAIL\t<evidence>`

Reuses the Phase 2 helper's browser, kcadm (krate-cli service account) and
redaction (scripts/gate/phase2_kafbat.py). TLS is pinned on the fixture's
certs/server.crt and the stand-in's certificate; when either does not verify, every
row FAILs with the reason (no unverified fallback). Secrets: the stand-in passwords
come from 0600 files, the local user's password from the environment variable named
on the command line; nothing secret is printed. Output: one line per row on
stdout, `P<n>\\tPASS|FAIL|NOT_RUN\\t<evidence>`; progress on stderr. Exit 0 when no
row FAILed, 1 otherwise, 2 on a usage error.
"""
import argparse
import hashlib
import json
import os
import re
import secrets
import ssl
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)  # python3 -I does not add the script directory
import phase2_kafbat as p2  # noqa: E402
import phase3_realm as pr  # noqa: E402

REDACT = p2.REDACT
log = p2.log
evidence = p2.evidence
Outcome = p2.Outcome
fail = p2.fail
REALM = 'krate'
REGISTRATION = 'keycloak'
IDP_PATH = 'identity-provider/instances/pingfederate'  # P17's own name for the literal every row already repeats
_IDP_DEL = object()  # sentinel for Gate._idp_set: a config key mapped to this value is removed, not set
CASES = ['P%d' % i for i in range(5, 14)] + ['P17', 'P19', 'P20', 'P21'] + ['P%d' % i for i in range(22, 28)]
STUB_USERS = ('ping-viewer', 'ping-admin', 'ping-both', 'ping-none')
VIEWERS = 'APP-KAFKA-VIEWERS'
ADMINS = 'APP-KAFKA-ADMINS'
MAX_HOPS = 14
IDP_WATCH_JOURNAL = '/var/run/idp_watch/journal.log'
IDP_WATCH_STATE = '/var/run/idp_watch/state.json'


def short(url):
    """A hop for the evidence: path only, no query (codes, states and nonces stay out)."""
    parts = urllib.parse.urlsplit(url)
    return parts.path


class Gate:
    def __init__(self, args):
        self.args = args
        self.edition = os.path.abspath(args.edition_dir)
        self.base = args.base_url.rstrip('/')
        self.origin = urllib.parse.urlsplit(self.base)
        self.project = args.project
        self.realm_url = self.base + '/identity/realms/' + REALM
        self.callback = self.base + '/login/oauth2/code/' + REGISTRATION
        self.stub_dir = os.path.abspath(args.stub_dir)
        self.stub_base = 'https://localhost:%d' % args.stub_port
        self.stub_realm = self.stub_base + '/realms/pingstub'
        self.allowed_origins = {self.base, self.stub_base}
        self.only = set(args.only) if args.only else None
        self.results = {}
        self.env = {}
        self.cluster = None
        self.tls = None
        self.tls_mode = ''
        self.kc = None
        self.stub_pw = None
        self.local_pw = None
        self.hops = {}  # user label → list of (status, path) through the realm and back
        self.permissions = {}
        self.cleanup_topics = set()
        self._idp_kc = None
        self.run_id = secrets.token_hex(3)  # a fresh suffix per run so stand-in user names are new every time

    # ── plumbing shared with the Phase 2 helper's Browser ──
    def check_url(self, url):
        if not any(url == o or url.startswith(o + '/') or url.startswith(o + '?') for o in self.allowed_origins):
            raise RuntimeError('refusing a request outside the fixture: ' + urllib.parse.urlsplit(url).netloc)

    def wanted(self, case):
        return self.only is None or case in self.only

    def record(self, case, status, text):
        self.results[case] = (status, evidence(text))
        log('%s %s %s' % (case, status, re.sub(r'\s+', ' ', str(text))))

    def case(self, name, func):
        if not self.wanted(name) or name in self.results:
            return
        log('── %s' % name)
        try:
            status, text = func()
        except Outcome as outcome:
            status, text = outcome.status, outcome.text
        except Exception as error:  # a harness error is reported, never hidden
            status, text = 'FAIL', 'harness error %s: %s' % (type(error).__name__, error)
        self.record(name, status, text)

    def keycloak(self):
        if self.kc is None:
            fail('precondition: the krate-cli kcadm session is not open')
        return self.kc

    def idp_keycloak(self):
        """Kcadm session logged in as master admin to inspect or manage identity providers."""
        if self._idp_kc is None:
            admin_user = self.env.get('KEYCLOAK_ADMIN_USER', 'admin')
            admin_pw = self.env.get('KEYCLOAK_ADMIN_PASSWORD', '')
            if not admin_pw:
                admin_pw = os.environ.get('KC_CLI_PASSWORD', '')
            self._idp_kc = pr.Kcadm(self.project, admin_user, admin_pw)
        return self._idp_kc

    def stub(self, *args):
        """stub_idp.sh <action> for the stand-in; its secrets stay in the stub directory."""
        cmd = [self.args.stub_script, args[0], '--project', self.project, '--out', self.stub_dir]
        if self.args.stub_container:
            cmd += ['--container', self.args.stub_container]
        cmd += list(args[1:])
        rc, out, err = p2.run(cmd, timeout=180)
        if rc != 0:
            raise RuntimeError('stub_idp.sh %s failed (rc %s): %s' % (args[0], rc, (err or out).strip()[-160:]))
        return out.strip()

    def stop_stub_idp(self):
        """Stop stub IdP container to simulate an enterprise IdP network/service outage."""
        cid = self.args.stub_container or f"{self.project}-gate3-pingstub"
        rc, _, err = p2.docker('stop', '-t', '2', cid)
        if rc != 0:
            raise RuntimeError(f'docker stop {cid} failed (rc {rc}): {err}')

    def start_stub_idp(self):
        """Start stub IdP container to restore the enterprise IdP service."""
        cid = self.args.stub_container or f"{self.project}-gate3-pingstub"
        rc, _, err = p2.docker('start', cid)
        if rc != 0:
            raise RuntimeError(f'docker start {cid} failed (rc {rc}): {err}')

    # ── idp-watch and realm-event plumbing shared by P19/P20/P21: watcher state, journal counts,
    # last transition, provider flag and brokered-login events ──
    def _idp_watch_cid(self):
        return p2.service_container(self.project, 'idp-watch')

    def _idp_watch_state(self):
        """(state_dict_or_None, errors_or_empty) read from the idp-watch container's own state.json via docker
        exec (sso/idp_watch.py write_state_file/read_state_file). A missing container or a docker exec failure is
        a row failure (the caller asserts on this), never a silent None; the one EXPECTED read failure (a journal
        file that does not exist before the first transition, 'tail: can't open ...') belongs to
        _idp_watch_journal_counts below, not here."""
        cid = self._idp_watch_cid()
        if not cid:
            return None, 'no idp-watch container for project %s' % self.project
        rc, out, err = p2.docker('exec', cid, 'cat', IDP_WATCH_STATE)
        if rc != 0:
            return None, 'state.json unreadable (rc %s): %s' % (rc, err.strip()[-160:])
        try:
            return p2.json.loads(out), ''
        except ValueError as error:
            return None, 'state.json did not parse: %s' % error

    def _idp_watch_journal_counts(self):
        """(fallback_count, recovery_count, error) over the WHOLE journal.log (not a tail): a missing journal file
        (observed before the first transition ever made: 'tail: can't open ... No such file or directory') means
        counts 0/0 with no error; any OTHER docker-exec failure is returned as a non-empty error string for the
        caller to fail on."""
        cid = self._idp_watch_cid()
        if not cid:
            return 0, 0, 'no idp-watch container for project %s' % self.project
        rc, out, err = p2.docker('exec', cid, 'cat', IDP_WATCH_JOURNAL)
        if rc != 0:
            if 'No such file or directory' in (err or ''):
                return 0, 0, ''
            return 0, 0, 'journal.log unreadable (rc %s): %s' % (rc, err.strip()[-160:])
        lines = out.splitlines()
        fallback = sum(1 for line in lines if re.search(r'^\S+ idp-watch fallback ', line))
        recovery = sum(1 for line in lines if re.search(r'^\S+ idp-watch recovery ', line))
        return fallback, recovery, ''

    def _idp_watch_last_transition(self):
        """The float last_transition_ts (epoch seconds) from state.json, or None when unreadable or absent."""
        state, _err = self._idp_watch_state()
        if not state:
            return None
        value = state.get('last_transition_ts')
        return float(value) if isinstance(value, (int, float)) else None

    def _regime(self):
        """(kind, detail, banner): the realm's current authorize-path regime, the same two-hop HTTP probe P22
        makes (GET /oauth2/authorization/keycloak, then GET wherever it redirects). kind is 'broker-303' (still
        brokering to the IdP), 'local-form-200' (on the local fallback form) or 'other'. banner is True/False when
        kind is 'local-form-200' (whether #kc-idp-fallback-warning is in the body), else None. Never raises: a
        transport error is itself part of the observation during a timed window and is returned as ('other', ...)."""
        try:
            browser = p2.Browser(self, 'regime-%s' % secrets.token_hex(3))
            first = browser.request('GET', self.base + '/oauth2/authorization/' + REGISTRATION, headers={'Accept': 'text/html'})
            if first.status not in (302, 303) or not first.location:
                return 'other', '%s %s' % (first.status, short(first.location or '')), None
            second = browser.request('GET', first.location)
            if second.status in (302, 303) and short(second.location or '').endswith('/broker/pingfederate/login'):
                return 'broker-303', '%s -> %s' % (second.status, short(second.location)), None
            if second.status == 200 and 'kc-form-login' in second.text:
                return 'local-form-200', '%s kc-form-login' % second.status, 'id="kc-idp-fallback-warning"' in second.text
            return 'other', '%s %s' % (second.status, short(second.location or '')), None
        except Exception as error:  # a transport failure during a timed window IS the observation, not a crash
            return 'other', '%s: %s' % (type(error).__name__, str(getattr(error, 'reason', None) or error)[:160]), None

    @staticmethod
    def _container_facts(container):
        """(StartedAt, RestartCount) of a container from docker inspect. A missing container (None/empty) or a
        failed inspect raises RuntimeError instead of returning (None, None): an "unchanged" comparison built on
        a None baseline would pass vacuously (two unreadable readings always compare equal)."""
        if not container:
            raise RuntimeError('no container id given to _container_facts')
        rc, out, err = p2.docker('inspect', container)
        if rc != 0:
            raise RuntimeError('docker inspect %s failed (rc %s): %s' % (container, rc, (err or '').strip()[-160:]))
        row = p2.json.loads(out)[0]
        state = row.get('State') or {}
        return state.get('StartedAt'), row.get('RestartCount')

    def _env_secret_sha(self, key):
        """sha256 of an .env value, never the value itself (no secret in any evidence text). Re-reads the edition
        .env from disk on every call: self.env is loaded once in preflight(), so comparing self.env before/after a
        row that rotates the secret on disk would always compare the SAME cached string ("sha256 before == after"
        could never differ, hiding an actual rotation or its absence). The key must be present; its absence is a
        row failure, never silently reported as '(absent)' (which would also always compare equal before/after)."""
        env_path = os.path.join(self.edition, '.env')
        try:
            current_env = p2.read_env(env_path)
        except OSError as error:
            fail('cannot re-read %s to hash %s: %s' % (env_path, key, error))
        else:
            value = current_env.get(key)
            if not value:
                fail('%s is absent from %s' % (key, env_path))
            return hashlib.sha256(value.encode()).hexdigest()

    @staticmethod
    def _events_of_type(kcadm, event_type, since_ms, max_rows=50):
        """Events of exactly ONE type newer than since_ms, read with a single `-q type=` filter per kcadm call
        (kcadm keeps only the LAST of several -q type= filters on one call). A caller needing several types calls this
        once per type and merges the lists itself."""
        events = kcadm.get('events', 'max=%d' % max_rows, 'type=' + event_type) or []
        return [e for e in events if e.get('time', 0) >= since_ms]

    @staticmethod
    def _deadline_poll(bound, step_func, interval=1.0, first_delay=0.0, start=None):
        """Poll step_func() (no arguments, returns a truthy "found" value or None/False) on a monotonic deadline
        of `bound` seconds from `start` (monotonic(), taken now when `start` is None). Returns (result_or_None,
        elapsed_seconds): elapsed is measured at the START of the successful step (the step itself is not timed),
        so a caller comparing elapsed against its own bound never counts the step's own duration. `first_delay`
        lets a caller take its first sample before the usual interval (P20's O20 window: first poll at t+5s, then
        every 30s). `start` lets a caller anchor the deadline at a moment it already has (P19 anchors its fallback
        bound at t_stop_done and its recovery bound at t_start, the same anchors P22/P23 use) instead of the
        instant this call happens to run."""
        start = p2.time.monotonic() if start is None else start
        if first_delay:
            p2.time.sleep(first_delay)
        while True:
            result = step_func()
            elapsed = p2.time.monotonic() - start
            if result and elapsed <= bound:
                return result, elapsed
            if elapsed >= bound:
                return None, elapsed
            # a short sleep between poll iterations inside a deadline loop, not a fixed-duration readiness wait
            p2.time.sleep(min(interval, max(0.0, bound - elapsed)))

    @staticmethod
    def _optional_seconds(value):
        """'%.1fs' % value, or 'unavailable' when `value` is None (P19's fallback_since_stop/recovery_since_start:
        the watcher's last_transition_ts may be unreadable). A dedicated function, not an inline ternary: the
        isinstance check below makes the narrowing to float unambiguous for static analysis (PyStringFormat
        otherwise reports 'Unexpected type None | float' on '%.1f' % value even behind an `is not None` guard at
        the call site, since the union type is carried by the caller's own local variable declaration)."""
        if isinstance(value, (int, float)):
            return '%.1fs' % value
        return 'unavailable'

    def _probe_session(self, session, path='/api/clusters'):
        """HTTP status of a request carrying only the given Kafbat SESSION cookie (no jar); None session -> no
        Cookie header sent. Ported from phase2_kafbat.Gate.probe (that Gate is not this one, but the two share
        self.tls and self.base, which is all probe() touches)."""
        opener = urllib.request.build_opener(p2.NoRedirect, urllib.request.HTTPSHandler(context=self.tls))
        headers = {'Accept': 'application/json'}
        if session:
            headers['Cookie'] = 'SESSION=' + session
        return p2.open_request(opener, 'GET', self.base + path, None, headers, 60)

    @staticmethod
    def _restore(errors, label, func, *args, tolerate=None):
        """Run one restore step; append 'label: error' to `errors` instead of raising, so the rest of a finally
        block's restores still run even when one of them fails. `tolerate(error)`, when given, is called on a
        raised exception; a True return means the condition is not a restore failure at all (a
        `delete-user` of a name the stand-in never actually holds — stub_idp.sh's own "no stub user NAME" — is
        not a failure, only every OTHER delete-user error is) and nothing is appended to `errors`."""
        try:
            func(*args)
        except Exception as error:  # a restore failure is reported, never allowed to hide the others
            if tolerate is not None and tolerate(error):
                return
            errors.append('%s: %s' % (label, error))

    @staticmethod
    def _absent_stub_user(error):
        """True when `error` (raised by self.stub('delete-user', name)) is stub_idp.sh's own "no stub user NAME"
       : the name was never actually a stand-in user (add-user failed after creating the realm account but
        before the group assignment, or a caller registered the name for cleanup before the add-user call that
        made it even attempted), so a restore trying to delete it is not a restore failure. Any other delete-user
        error (a transport failure, a kcadm error unrelated to existence) still is."""
        return 'no stub user ' in str(error)

    def _restore_stub_user(self, errors, label, name):
        """Delete stand-in user `name` in a restore step, tolerating "no stub user NAME"."""
        self._restore(errors, label, self.stub, 'delete-user', name, tolerate=self._absent_stub_user)

    # the separator between the REASON (and, when present, 'restore failed: ...') and the narrative notes
    # that follow it. Never used inside the reason or inside a restore_errors entry, so splitting on it (as
    # _conclude_row does, to insert a restore failure after a body failure already carries its own reason) is
    # unambiguous.
    _NOTES_SEP = ' | '

    # the reason itself is capped well under the 300-character window the review requires, so a failed
    # restore spliced in right after it (by _conclude_row/_with_restore_failed) always still lands inside that
    # window too, regardless of how long a caller's own "last note" (many rows' reason IS their last notes.append)
    # happens to be.
    _REASON_MAX = 180

    @staticmethod
    def _fail_with(reason, notes=()):
        """Raise Outcome('FAIL', ...) with `reason` FIRST, so EVIDENCE_MAX's 800-character cut (which keeps the
        START of the text and drops the END) can never remove the failing assertion itself. `notes`, the
        row's running narrative, follows after `_NOTES_SEP`, for context when there IS room. Every row's `fail(...)`
        site funnels through this one helper (instead of building 'notes...; reason' by hand at ~40 call sites) so
        the shape is enforced exactly once. Never returns (fail() always raises)."""
        fail(Gate._join_reason(reason, notes))

    @staticmethod
    def _join_reason(reason, notes=(), restore_errors=()):
        """The shared text shape: REASON (cut to _REASON_MAX characters: many callers pass their last
        `notes` entry as the reason, which can itself run long, and a failed restore spliced in afterward must
        still land inside EVIDENCE_MAX's first 300 characters), then 'restore failed: ...' (when `restore_errors`
        is non-empty), then `_NOTES_SEP`-joined `notes` IN FULL (the cut reason is only a short pointer into the
        narrative; the notes list still carries the complete text, so nothing is actually lost — only reordered
        so EVIDENCE_MAX's 800-character cut removes the END of the notes, never the reason or a restore failure).
        Used directly by _fail_with (no restore_errors yet: the row's own body cannot know about a restore that
        only runs in the `finally` AFTER it raises) and by _conclude_row (which already has both)."""
        short_reason = reason if len(reason) <= Gate._REASON_MAX else reason[:Gate._REASON_MAX - 3] + '...'
        parts = [short_reason]
        if restore_errors:
            parts.append('restore failed: ' + '; '.join(restore_errors))
        text = '; '.join(parts)
        if notes:
            text += Gate._NOTES_SEP + Gate._NOTES_SEP.join(notes)
        return text

    @classmethod
    def _with_restore_failed(cls, text, restore_errors):
        """Insert 'restore failed: ...' right after the reason of an already-built `text` (reason, optionally
        followed by `_NOTES_SEP` + notes), so the result still names both the reason and every failed restore
        within the first 300 characters regardless of how long the notes that follow are. `text` with no
        `_NOTES_SEP` in it is itself the bare reason (for example a harness-error Outcome built directly as
        'harness error %s: %s', never routed through _fail_with/_join_reason) and is cut to _REASON_MAX the same
        way _join_reason cuts a fresh reason, so a long exception message can never crowd out the restore
        failure."""
        if not restore_errors:
            return text
        reason, sep, rest = text.partition(cls._NOTES_SEP)
        if len(reason) > cls._REASON_MAX:
            reason = reason[:cls._REASON_MAX - 3] + '...'
        reason += '; restore failed: ' + '; '.join(restore_errors)
        return reason + sep + rest

    @classmethod
    def _conclude_row(cls, failure, passed_text, restore_errors):
        """Shared tail for every row that restores state in a `finally` (P21/P20/P19/P17/p18_base):
        `failure` is the Outcome raised by the row's body (via `except Outcome as o: failure = o` or `except
        Exception as e: failure = Outcome('FAIL', 'harness error %s: %s' % (type(e).__name__, e))`), or None when
        the body reached its own `return 'PASS', text` and `passed_text` carries that text. `restore_errors` is the
        list every restore step in the row's `finally` appended to via self._restore. Never returns when there is
        anything to report as FAIL/error: it always raises Outcome or calls fail(), so a caller never needs an
        `else: return`.

          - body failed, restores clean: re-raise the body's own Outcome unchanged.
          - body failed, restores also failed: re-raise an Outcome of the same status with 'restore failed: ...'
            spliced in right after the body's own reason (before its notes, not after them, so EVIDENCE_MAX
            can never cut it off).
          - body passed, restores failed: fail() a new FAIL of 'restore failed: ...' followed by the passed text
            (the restore failure, being the actual reason for the FAIL, comes first).
          - body passed, restores clean: return ('PASS', passed_text) for the row to return directly.
        """
        if failure is not None:
            if restore_errors:
                raise Outcome(failure.status, cls._with_restore_failed(failure.text, restore_errors))
            raise failure
        if restore_errors:
            fail(cls._join_reason('restore failed: ' + '; '.join(restore_errors), (passed_text,)))
        return 'PASS', passed_text

    realm_follow = p2.Gate.realm_follow

    def _local_login(self, user, hint, label):
        """Kafbat -> the realm's own login form (optionally with the empty kc_idp_hint=, the break-glass path) ->
        enrolment/second factor -> callback -> Kafbat. The
        Phase 2 helper's own keycloak_login/realm_follow touch only self.realm_url and self.callback, which this
        Gate already carries, so they are called unbound (p2.Gate.keycloak_login(self, ...)) rather than
        reimplemented. Returns a dict: kind ok|kafbat-refused|refused|unexpected, browser, detail."""
        browser = p2.Browser(self, label)
        result = {'browser': browser, 'user': user}
        response = browser.request('GET', self.base + '/oauth2/authorization/' + REGISTRATION, headers={'Accept': 'text/html'})
        if response.status not in (302, 303) or not response.location.startswith(self.realm_url):
            result.update(kind='unexpected', detail='no redirect to the realm: %s %s' % (
                response.status, (response.location or '')[:80]))
            return result
        auth_url = response.location + ('&kc_idp_hint=' if hint else '')
        kind, detail = p2.Gate.keycloak_login(self, browser, user, auth_url)
        result.update(kind=kind, detail=detail)
        if kind == 'callback':
            response = browser.request('GET', detail, headers={'Accept': 'text/html'})
            if response.status in (302, 303) and 'error' in urllib.parse.urlsplit(response.location or '').query:
                result['kind'] = 'kafbat-refused'
            elif response.status in (302, 303):
                result['kind'] = 'ok'
            else:
                result['kind'] = 'unexpected'
                result['detail'] = 'callback answered %s' % response.status
        return result

    # ── setup ──
    def preflight(self):
        env_path = os.path.join(self.edition, '.env')
        if not os.path.isfile(env_path):
            return 'edition dir lacks .env: ' + self.edition
        self.env = p2.read_env(env_path)
        for key, value in self.env.items():
            if re.search(r'(_PASSWORD|_SECRET|_PASSPHRASE|_KEY)$', key):
                REDACT.add(value)
        if self.env.get('KAFKA_UI_AUTH_CONFIG') != 'runtime.yml':
            return 'KAFKA_UI_AUTH_CONFIG is %r, not runtime.yml' % self.env.get('KAFKA_UI_AUTH_CONFIG')
        if self.env.get('KEYCLOAK_CLI_CLIENT_SECRET', '') in ('', 'REPLACE_ME'):
            return 'KEYCLOAK_CLI_CLIENT_SECRET is not set in .env'
        plan = os.path.join(self.edition, 'auth', 'keycloak', 'pingfederate-idp.json')
        if not os.path.isfile(plan):
            return 'no identity-provider plan at ' + plan
        runtime_path = os.path.join(self.edition, 'auth', 'ui', 'runtime.yml')
        try:
            with open(runtime_path, encoding='utf-8') as handle:
                self.cluster = p2.json.load(handle)['rbac']['roles'][0]['clusters'][0]
        except (OSError, ValueError, KeyError, IndexError) as error:
            return 'cannot read the cluster name from auth/ui/runtime.yml: %s' % error
        for name in ('.user-pw', '.admin-pw', '.client-secret', 'stub.crt'):
            if not os.path.isfile(os.path.join(self.stub_dir, name)):
                return 'stub directory lacks %s (run stub_idp.sh up first)' % name
        with open(os.path.join(self.stub_dir, '.user-pw'), encoding='utf-8') as handle:
            self.stub_pw = handle.read().strip()
        for name in ('.admin-pw', '.client-secret'):
            with open(os.path.join(self.stub_dir, name), encoding='utf-8') as handle:
                REDACT.add(handle.read().strip())
        REDACT.add(self.stub_pw)
        if self.args.local_password_env:
            self.local_pw = os.environ.get(self.args.local_password_env, '')
            REDACT.add(self.local_pw)
        # TLS: the fixture's own certificate and the stand-in's are pinned; a certificate that does not
        # verify is a precondition failure of every row, never a silent fallback to no verification.
        cert = os.path.join(self.edition, 'certs', 'server.crt')
        stub_cert = os.path.join(self.stub_dir, 'stub.crt')
        self.tls_mode = 'pinned certs/server.crt and the stand-in certificate'
        url = ''
        try:
            self.tls = ssl.create_default_context(cafile=cert)
            self.tls.load_verify_locations(stub_cert)
            opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=self.tls))
            for url in (self.base + '/api/config/authentication', self.stub_realm):
                p2.open_request(opener, 'GET', url, timeout=15)
        except (OSError, ssl.SSLError) as error:
            reason = getattr(error, 'reason', error)
            return 'TLS pinned on certs/server.crt and the stand-in certificate failed for %s: %s' % (
                url, reason if isinstance(reason, ssl.SSLError) else error)
        log('TLS: ' + self.tls_mode)
        probe = p2.Browser(self, 'probe')
        response = probe.request('GET', self.base + '/api/config/authentication', headers={'Accept': 'application/json'})
        if response.status != 200:
            return 'GET /api/config/authentication answered %s' % response.status
        response = probe.request('GET', self.stub_realm)
        if response.status != 200:
            return 'the stand-in realm answered %s at %s' % (response.status, self.stub_realm)
        try:
            self.kc = p2.Kcadm(self.project, self.env['KEYCLOAK_CLI_CLIENT_SECRET'])
        except RuntimeError as error:
            return str(error)
        log('fixture: cluster %s, stand-in %s' % (self.cluster, self.stub_realm))
        return None

    # ── the brokered sign-in ──
    @staticmethod
    def follow(browser, url, trail, hops=MAX_HOPS):
        """GET through redirects, appending (status, path) per hop; returns the first non-redirect response and its URL."""
        for _ in range(hops):
            response = browser.request('GET', url, headers={'Accept': 'text/html'})
            trail.append((response.status, short(url)))
            if response.status in (301, 302, 303) and response.location:
                url = urllib.parse.urljoin(url, response.location)
                continue
            return response, url
        raise RuntimeError('more than %d redirects' % hops)

    def start_login(self, browser, trail):
        """Kafbat → realm → broker → the stand-in's login form (or wherever the chain stops)."""
        return self.follow(browser, self.base + '/oauth2/authorization/' + REGISTRATION, trail)

    def stub_form(self, response, url):
        if response.status != 200 or not url.startswith(self.stub_realm) or 'kc-form-login' not in response.text:
            fail('expected the stand-in login form, got %s at %s (%s)' % (response.status, short(url),
                                                                           p2.page_message(response.text)))
        action = p2.form_action(response.text)
        if not action:
            fail('the stand-in login form has no action URL')
        return action

    def brokered_login(self, user, label, browser=None, password=None):
        """Sign in through the stand-in; returns a dict with kind (ok|kafbat-refused|error|unexpected), hops, browser."""
        browser = browser or p2.Browser(self, label)
        trail = []
        response, url = self.start_login(browser, trail)
        action = self.stub_form(response, url)
        response = browser.form(action, {'username': user, 'password': password or self.stub_pw, 'credentialId': ''})
        if response.status != 302 or not response.location:
            return {'kind': 'unexpected', 'browser': browser, 'hops': trail,
                    'detail': 'the stand-in refused the credentials: %s %s' % (response.status, p2.page_message(response.text))}
        trail.append((response.status, 'stand-in:login-actions/authenticate'))
        response, url = self.follow(browser, urllib.parse.urljoin(action, str(response.location)), trail)
        result = {'browser': browser, 'hops': trail, 'status': response.status, 'landed': short(url),
                 'page': p2.page_message(response.text)}
        self.hops[label] = trail
        query = urllib.parse.urlsplit(url).query
        if url.startswith(self.base + '/login') and 'error' in query:
            result['kind'] = 'kafbat-refused'
        elif url.startswith(self.realm_url) and response.status != 200:
            result['kind'] = 'error'
        elif url.startswith(self.base) and response.status == 200 and browser.cookie('SESSION'):
            result['kind'] = 'ok'
        else:
            result['kind'] = 'unexpected'
            result['detail'] = 'landed %s %s' % (response.status, short(url))
        return result

    @staticmethod
    def hops_text(trail):
        return ' > '.join('%s %s' % (status, re.sub(r'^/identity/realms/krate/', 'realm:', path)
                                     .replace('/realms/pingstub/', 'stand-in:')) for status, path in trail)

    def signed_in(self, user, label):
        result = self.brokered_login(user, label)
        if result['kind'] != 'ok':
            fail('%s: %s %s; hops: %s' % (user, result['kind'], result.get('detail', result.get('page', '')),
                                           self.hops_text(result['hops'])))
        return result['browser']

    @staticmethod
    def permissions_of(browser):
        response = browser.api('GET', '/api/authorization')
        info = (response.json() or {}).get('userInfo') or {}
        perms = sorted({p['resource'] + ':' + ','.join(sorted(p.get('actions', []))) for p in info.get('permissions', [])})
        return perms

    def create_topic(self, browser, name):
        self.cleanup_topics.add(name)
        response = browser.api('POST', '/api/clusters/%s/topics' % self.cluster,
                               {'name': name, 'partitions': 1, 'replicationFactor': 1})
        deleted = None
        if response.status == 200:
            deleted = browser.api('DELETE', '/api/clusters/%s/topics/%s' % (self.cluster, name)).status
            if not 200 <= deleted < 300:  # Kafbat answers 200 on a successful topic delete (phase2_kafbat K5)
                fail('topic %s created (200) but the cleanup DELETE failed: %s' % (name, deleted))
        return response.status, deleted

    def list_topics(self, browser):
        return browser.api('GET', '/api/clusters/%s/topics' % self.cluster).status

    # ── rows ──
    def p5_viewer(self):
        browser = self.signed_in('ping-viewer', 'ping-viewer')
        perms = self.permissions_of(browser)
        self.permissions['ping-viewer'] = perms
        topic = [p for p in perms if p.startswith('TOPIC:')]
        create, _deleted = self.create_topic(browser, 'gate3-p5')
        listed = self.list_topics(browser)
        text = 'ping-viewer signed in through the stand-in; Kafbat permissions %s; topic create %s; topic list %s; hops: %s' % (
            topic or perms, create, listed, self.hops_text(self.hops['ping-viewer']))
        if create != 403 or listed != 200 or any('CREATE' in p for p in topic):
            fail(text)
        return 'PASS', text

    def p6_admin(self):
        browser = self.signed_in('ping-admin', 'ping-admin')
        perms = self.permissions_of(browser)
        self.permissions['ping-admin'] = perms
        create, deleted = self.create_topic(browser, 'gate3-p6')
        text = 'ping-admin signed in; topic create %s, cleanup DELETE %s (removed again); %d permission entries; hops: %s' % (
            create, deleted, len(perms), self.hops_text(self.hops['ping-admin']))
        if create != 200:
            fail(text)
        return 'PASS', text

    def p7_both(self):
        browser = self.signed_in('ping-both', 'ping-both')
        perms = self.permissions_of(browser)
        admin = self.permissions.get('ping-admin')
        create, deleted = self.create_topic(browser, 'gate3-p7')
        missing = sorted(set(admin or []) - set(perms))
        text = ('ping-both (both AD groups) signed in; topic create %s, cleanup DELETE %s (removed again); %d permission '
                'entries (viewer and administrator roles together), administrator entries of P6 missing: %s') % (
            create, deleted, len(perms), missing or 'none')
        if create != 200 or admin is None or missing:
            fail(text)
        return 'PASS', text

    def p8_none(self):
        result = self.brokered_login('ping-none', 'ping-none')
        text = 'ping-none (no AD group): %s at %s; hops: %s' % (result['kind'], result.get('landed'), self.hops_text(result['hops']))
        if result['kind'] != 'kafbat-refused':
            fail(text)
        return 'PASS', text

    def p10_no_totp(self):
        notes = []
        bad = False
        for user in ('ping-viewer', 'ping-admin', 'ping-both'):
            trail = self.hops.get(user)
            if not trail:
                fail('precondition: no recorded sign-in of %s (P5–P7 did not sign in)' % user)
            pages = [(s, p) for s, p in trail if p.startswith('/identity/') and s == 200]
            actions = [p for _, p in trail if 'required-action' in p or 'update-profile' in p or 'review-profile' in p]
            uid = self.keycloak().user_id(user)
            required = (self.keycloak().get('users/' + uid) or {}).get('requiredActions', []) if uid else ['(no realm user)']
            notes.append('%s: %d hops, realm pages %s, action hops %s, requiredActions %s' % (
                user, len(trail), pages or 'none', actions or 'none', required))
            if pages or actions or required:
                bad = True
        text = 'no Keycloak page between the stand-in and Kafbat: ' + '; '.join(notes)
        if bad:
            fail(text)
        return 'PASS', text

    def p11_break_glass(self):
        if not self.args.local_user or not self.local_pw:
            fail('precondition: --local-user and a password in the environment are required')
        browser = p2.Browser(self, 'break-glass')
        # The authorization request Kafbat makes (state, nonce, PKCE are Kafbat's own).
        response = browser.request('GET', self.base + '/oauth2/authorization/' + REGISTRATION, headers={'Accept': 'text/html'})
        if response.status not in (302, 303) or not response.location.startswith(self.realm_url):
            fail('Kafbat did not redirect to the realm: %s %s' % (response.status, short(response.location)))
        auth_url = response.location
        plain = browser.request('GET', auth_url)
        hint = browser.request('GET', auth_url + '&kc_idp_hint=')
        notes = ['default path %s -> %s' % (plain.status, short(plain.location) if plain.location else 'no redirect'),
                 'kc_idp_hint= %s %s' % (hint.status, 'login form' if 'kc-form-login' in hint.text else p2.page_message(hint.text))]
        ok_default = plain.status == 303 and short(plain.location).endswith('/broker/%s/login' % 'pingfederate')
        ok_hint = hint.status == 200 and 'kc-form-login' in hint.text
        ok_local = False
        if ok_hint:
            posted = browser.form(p2.form_action(hint.text), {'username': self.args.local_user, 'password': self.local_pw,
                                                             'credentialId': ''})
            location = posted.location or ''
            step = re.search(r'execution=([A-Z_]+)', location)
            notes.append('local user %s: %s -> %s%s' % (self.args.local_user, posted.status, short(location) or p2.page_message(posted.text),
                                                       ' (%s)' % step.group(1) if step else ''))
            ok_local = posted.status in (302, 303) and 'login-actions/required-action' in location \
                and step is not None and step.group(1) in ('CONFIGURE_TOTP', 'UPDATE_PASSWORD')
        again = p2.Browser(self, 'break-glass-2')
        response = again.request('GET', self.base + '/oauth2/authorization/' + REGISTRATION, headers={'Accept': 'text/html'})
        plain2 = again.request('GET', response.location) if response.location else response
        notes.append('hint-less path afterwards %s -> %s' % (plain2.status, short(plain2.location) if plain2.location else 'no redirect'))
        ok_again = plain2.status == 303 and short(plain2.location).endswith('/broker/pingfederate/login')
        text = '; '.join(notes)
        if not (ok_default and ok_hint and ok_local and ok_again):
            fail(text)
        return 'PASS', text

    def p12_clash(self):
        name = self.args.clash_user
        if not name:
            fail('precondition: --clash-user (an existing local user) is required')
        uid = self.keycloak().user_id(name)
        if not uid:
            fail('precondition: local user %s does not exist in the realm' % name)
        before = len(self.keycloak().get('users', 'username=' + name, 'exact=true') or [])
        try:
            self.stub('add-user', name, VIEWERS)
        except RuntimeError as error:  # a rerun on a development fixture: the stand-in user is already there
            if 'already exists' not in str(error):
                raise
            log('stand-in user %s already exists; reused' % name)
        result = self.brokered_login(name, 'clash-' + name)
        linked = self.keycloak().get('users/%s/federated-identity' % uid) or []
        after = len(self.keycloak().get('users', 'username=' + name, 'exact=true') or [])
        # Seen live (2026-10-11, fixture krate-p3): HTTP 409 at realm:login-actions/first-broker-login with
        # "User with username <name> already exists. Please login to account management to link the account."
        landed = result.get('landed') or ''
        text = ('stand-in user %s (same username as the local user): %s %s at %s (%s); local user federated identities %d, '
                'realm users named %s: %d before, %d after; hops: %s') % (
            name, result['kind'], result.get('status'), landed, result.get('page') or result.get('detail', ''), len(linked), name,
            before, after, self.hops_text(result['hops']))
        if result['kind'] != 'error' or result.get('status') != 409 or not landed.endswith('/login-actions/first-broker-login') \
                or 'already exists' not in (result.get('page') or '') or linked or after != before:
            fail(text)
        return 'PASS', text

    def p13_logout(self):
        browser = self.signed_in('ping-viewer', 'ping-viewer-logout')
        uid = self.keycloak().user_id('ping-viewer')
        if not uid:
            fail('precondition: no realm user ping-viewer after the sign-in')
        # The user may hold other realm sessions from P5/P10; the one this browser made must be the one that ends.
        sessions_before = {s.get('id') for s in self.keycloak().sessions(uid)}
        token = browser.xsrf()
        response = browser.form(self.base + '/logout', {'_csrf': token or ''}, {'X-XSRF-TOKEN': token or ''})
        end_session = self.realm_url + '/protocol/openid-connect/logout'
        rp = response.status in (302, 303) and response.location.startswith(end_session)
        notes = ['POST /logout %s -> %s' % (response.status, 'KC end_session' if rp else short(response.location or ''))]
        if rp:
            kc = browser.request('GET', response.location)
            notes.append('end-session %s -> %s' % (kc.status, (short(kc.location) or '/') if kc.location else p2.page_message(kc.text)[:40]))
        sessions_after = {s.get('id') for s in self.keycloak().sessions(uid)}
        ended = sessions_before - sessions_after
        notes.append('realm sessions of ping-viewer %d -> %d (%d ended)' % (len(sessions_before), len(sessions_after), len(ended)))
        trail = []
        self.start_login(browser, trail)
        asked_idp = any(path.endswith('/broker/pingfederate/login') for _, path in trail) \
            and any(path.startswith('/realms/pingstub/') for _, path in trail)
        notes.append('next sign-in hops: %s' % self.hops_text(trail))
        text = '; '.join(notes)
        if not rp or not sessions_before or len(ended) != 1 or sessions_after - sessions_before or not asked_idp:
            fail(text)
        return 'PASS', text

    def p9_revocation(self):
        if 'ping-admin' not in self.permissions:
            fail('precondition: P6 did not record the administrator permissions')
        self.stub('remove-group', 'ping-both', ADMINS)
        self.stub('remove-group', 'ping-admin', ADMINS)
        both = self.brokered_login('ping-both', 'ping-both-revoked')
        create, _deleted = self.create_topic(both['browser'], 'gate3-p9') if both['kind'] == 'ok' else (None, None)
        listed = self.list_topics(both['browser']) if both['kind'] == 'ok' else None
        groups = []
        uid = self.keycloak().user_id('ping-both')
        if uid:
            groups = sorted(g.get('name') for g in (self.keycloak().get('users/%s/groups' % uid) or []))
        admin = self.brokered_login('ping-admin', 'ping-admin-revoked')
        text = ('ping-both without %s in the stand-in: next sign-in %s, topic create %s, list %s, realm groups %s; '
                'ping-admin without it: %s at %s') % (ADMINS, both['kind'], create, listed, groups, admin['kind'], admin.get('landed'))
        viewer_group = self.env.get('KEYCLOAK_VIEWER_GROUP') or 'KRATE_VIEWERS'
        if both['kind'] != 'ok' or create != 403 or listed != 200 or groups != [viewer_group] or admin['kind'] != 'kafbat-refused':
            fail(text)
        return 'PASS', text

    def p21_email_clash(self):
        """E-mail collision at first broker login: a NEW stand-in user whose
        e-mail equals an existing local user's address must not silently link or duplicate; Keycloak answers 409 at
        login-actions/first-broker-login. Control: a different e-mail signs in normally."""
        name = self.args.mail_user
        address = self.args.mail_user_email
        if not name or not address:
            fail('precondition: --mail-user and --mail-user-email (a local user and its e-mail) are required')
        uid = self.keycloak().user_id(name)
        if not uid:
            fail('precondition: local user %s does not exist in the realm' % name)
        stand_in_name = 'ping-mail-%s' % self.run_id
        realm_settings = self.idp_keycloak().get('realms/krate') or {}
        duplicate_allowed = realm_settings.get('duplicateEmailsAllowed')
        if duplicate_allowed is not False:
            fail('precondition: realm setting duplicateEmailsAllowed is %r, not False' % duplicate_allowed)
        groups_before = sorted(g.get('name') for g in (self.keycloak().get('users/%s/groups' % uid) or []))
        links_before = len(self.keycloak().get('users/%s/federated-identity' % uid) or [])
        enabled_before = (self.keycloak().get('users/' + uid) or {}).get('enabled')
        named_before = len(self.keycloak().get('users', 'username=' + stand_in_name, 'exact=true') or [])
        restore_errors = []
        text = ''
        failure = None
        try:
            # the restore always tries to delete the stand-in user below, registered for cleanup BEFORE
            # this call rather than gated on its success — add-user can fail AFTER the account exists (the group
            # assignment step), leaving a user the restore must still try to delete; _restore_stub_user tolerates
            # stub_idp.sh's own "no stub user NAME" when nothing was actually made.
            try:
                self.stub('add-user', '--email', address, stand_in_name, VIEWERS)
            except RuntimeError as error:
                fail('precondition: stand-in user %s: %s' % (stand_in_name, error))
            since_ms = int(p2.time.time() * 1000) - 5000
            exact = self.brokered_login(stand_in_name, 'p21-exact')
            links_after = len(self.keycloak().get('users/%s/federated-identity' % uid) or [])
            groups_after = sorted(g.get('name') for g in (self.keycloak().get('users/%s/groups' % uid) or []))
            enabled_after = (self.keycloak().get('users/' + uid) or {}).get('enabled')
            named_after = len(self.keycloak().get('users', 'username=' + stand_in_name, 'exact=true') or [])
            by_email = self.keycloak().get('users', 'email=' + address, 'exact=true') or []
            events = self._events_of_type(self.idp_keycloak(), 'IDENTITY_PROVIDER_FIRST_LOGIN_ERROR', since_ms)
            matching_event = next((e for e in events if e.get('error') == 'federated_identity_account_exists'
                                   and (e.get('details') or {}).get('existing_email') == address), None)
            landed = exact.get('landed') or ''
            text = ('stand-in user %s (e-mail %s, same as local user %s): %s %s at %s (%s); %s links %d->%d, '
                    'groups %s->%s, enabled %s->%s; realm users named %s %d->%d; realm users with that e-mail: %d; '
                    'event IDENTITY_PROVIDER_FIRST_LOGIN_ERROR/federated_identity_account_exists existing_email=%s found: %s') % (
                stand_in_name, address, name, exact['kind'], exact.get('status'), landed, exact.get('page') or exact.get('detail', ''),
                name, links_before, links_after, groups_before, groups_after, enabled_before, enabled_after,
                stand_in_name, named_before, named_after, len(by_email), address, matching_event is not None)
            if exact['kind'] != 'error' or exact.get('status') != 409 or not landed.endswith('/login-actions/first-broker-login') \
                    or 'already exists' not in (exact.get('page') or '') or links_after != links_before \
                    or groups_after != groups_before or enabled_after != enabled_before or named_after != named_before \
                    or len(by_email) != 1 or matching_event is None:
                # a SHORT reason naming the clash sign-in's own kind/status first, not the full
                # multi-field summary (`text`, 400+ chars on its own) — a restore failure spliced in afterward
                # must still land inside EVIDENCE_MAX's first 300 characters.
                self._fail_with('e-mail clash sign-in was %s %s at %s (want error 409 at first-broker-login)' % (
                    exact['kind'], exact.get('status'), landed), (text,))
            # control: a different e-mail at the stand-in signs in normally and lands in the viewer group
            control_address = '%s@example.test' % stand_in_name
            self.stub('set-email', stand_in_name, control_address)
            control = self.brokered_login(stand_in_name, 'p21-control')
            count_ctl, links_ctl, groups_ctl = 0, 0, []
            users_ctl = self.keycloak().get('users', 'username=' + stand_in_name, 'exact=true') or []
            if users_ctl:
                count_ctl = len(users_ctl)
                uid_ctl = users_ctl[0]['id']
                links_ctl = len(self.keycloak().get('users/%s/federated-identity' % uid_ctl) or [])
                groups_ctl = sorted(g.get('name') for g in (self.keycloak().get('users/%s/groups' % uid_ctl) or []))
            viewer_group = self.env.get('KEYCLOAK_VIEWER_GROUP') or 'KRATE_VIEWERS'
            control_text = 'control (different e-mail %s): %s; realm users named %s now %d, groups %s' % (
                control_address, control['kind'], stand_in_name, count_ctl, groups_ctl)
            if control['kind'] != 'ok' or count_ctl != 1 or links_ctl != 1 or groups_ctl != [viewer_group]:
                self._fail_with('control sign-in (different e-mail) was %s (want ok, 1 realm user, groups %s)' % (
                    control['kind'], [viewer_group]), (text, control_text))
            text = text + '; ' + control_text
        except Outcome as outcome:
            failure = outcome
        except Exception as error:  # a harness error (RuntimeError from self.stub, kcadm transport, ...) still restores
            failure = Outcome('FAIL', 'harness error %s: %s' % (type(error).__name__, error))
        finally:
            self._restore(restore_errors, 'delete realm user %s (control)' % stand_in_name, self._delete_realm_user_named, stand_in_name)
            self._restore_stub_user(restore_errors, 'delete stand-in user %s' % stand_in_name, stand_in_name)
        return self._conclude_row(failure, text, restore_errors)

    def _delete_realm_user_named(self, username):
        """Delete every realm user named exactly `username` (the control sign-in's own realm user, 0 or 1 of
        them); a no-op when none exists. Uses the krate-cli kcadm session (self.keycloak()), which carries a
        delete_user method scoped to realm krate; the master-admin session (self.idp_keycloak()) is read-only."""
        for user in self.keycloak().get('users', 'username=' + username, 'exact=true') or []:
            self.keycloak().delete_user(user['id'])

    # ── P17 settings-only token negatives: live identity-provider entry plumbing (snapshot, set, restore
    # and compare of the entry) ──
    def _idp_update(self, representation):
        """kcadm update identity-provider/instances/pingfederate -r krate -n -f - with `representation` (a dict)
        piped to stdin, through the master-admin session (self.idp_keycloak()): pr.Kcadm carries no `update`
        method (it is read-only, built for the other gate rows), so this pipes the request directly with the same
        container id and kcadm config file idp_keycloak() already logged in. Raises RuntimeError on a non-zero
        kcadm exit. The representation carries the masked client secret '**********', which Keycloak keeps on an
        update that does not change it."""
        kc = self.idp_keycloak()
        body = p2.json.dumps(representation)
        cmd = ['docker', 'exec', '-i', kc.cid, pr.KCADM, 'update', IDP_PATH, '-r', REALM, '-n', '-f', '-',
              '--config', kc.config]
        rc, out, err = p2.run(cmd, stdin=body, timeout=60)
        if rc != 0:
            raise RuntimeError('kcadm update %s failed (rc %s): %s' % (IDP_PATH, rc, (err or out).strip()[-200:]))

    def _idp_snapshot(self):
        """The live identity-provider entry exactly as Keycloak returns it (client secret masked), in memory."""
        rep = self.idp_keycloak().get(IDP_PATH)
        if not rep:
            raise RuntimeError('identity-provider/instances/pingfederate GET returned nothing')
        return rep

    def _idp_set(self, **config_changes):
        """GET the entry, change keys of its `config` (a value of DEL removes the key), PUT it back without merge.
        A no-argument call is a no-change PUT: Keycloak clears its cached signing keys for
        this provider on ANY update, which the key-rollover variants rely on."""
        rep = self._idp_snapshot()
        config = dict(rep.get('config') or {})
        for key, value in config_changes.items():
            if value is _IDP_DEL:
                config.pop(key, None)
            else:
                config[key] = value
        rep['config'] = config
        self._idp_update(rep)

    def _idp_restore(self, snapshot):
        """PUT the snapshot back without merge (ported from idp_restore)."""
        self._idp_update(snapshot)

    def _idp_equal(self, snapshot):
        """(equal, detail): whole-representation equality of the live entry with `snapshot` (ported from
        idp_equal, which compares the full GET response, not a subset)."""
        live = self._idp_snapshot()
        if live == snapshot:
            return True, 'idp entry: EQUAL to the snapshot'
        top_keys = sorted(k for k in set(live) | set(snapshot) if live.get(k) != snapshot.get(k))
        cfg_keys = sorted(k for k in set(live.get('config', {})) | set(snapshot.get('config', {}))
                          if live.get('config', {}).get(k) != snapshot.get('config', {}).get(k))
        return False, 'idp entry: DIFFERS in top-level keys %s, config keys %s' % (top_keys, cfg_keys)

    def _idp_pin(self, key_info):
        """Pin a stand-in signing key on the live entry: useJwksUrl=false,
        publicKeySignatureVerifier=<publicKey> (without publicKeySignatureVerifierKeyId, so Keycloak verifies the
        RSA signature directly rather than failing kid lookup with 'PublicKey wasn't found'); then read the entry back
        and require the pinned text equal the given key's publicKey (a text that does not decode must never pass
        for a signature mismatch). Returns (pinned_ok, detail)."""
        self._idp_set(useJwksUrl='false', publicKeySignatureVerifier=key_info['publicKey'])
        rep = self._idp_snapshot()
        config = rep.get('config') or {}
        same = config.get('publicKeySignatureVerifier') == key_info['publicKey']
        detail = ('pinned text equals the GET keys publicKey: %s | useJwksUrl: %s | validateSignature: %s' % (
            'YES' if same else 'NO', config.get('useJwksUrl'), config.get('validateSignature')))
        return same, detail

    # ── P17: the stand-in realm (through self.stub, the stand-in verbs of stub_idp.sh) ──
    def _stand_shape(self):
        """The non-secret shape of the stand-in realm a P17 row may touch, as the dict stub_idp.sh shape prints
        (one JSON line)."""
        return p2.json.loads(self.stub('shape'))

    def _stand_equal(self, snapshot):
        """(equal, detail) of the CURRENT stand-in shape against `snapshot` (ported from stand_equal)."""
        current = self._stand_shape()
        if current == snapshot:
            return True, 'stand-in shape: EQUAL to the snapshot'
        keys = sorted(k for k in set(current) | set(snapshot) if current.get(k) != snapshot.get(k))
        return False, 'stand-in shape: DIFFERS in keys %s' % keys

    # ── P17: Keycloak/proxy log windows by LINE COUNT (no clock comparison between the runner and a daemon;
    # ported from kc_mark/kc_window/proxy_mark/proxy_window) ──
    @staticmethod
    def _log_mark(container):
        """The current (stdout_lines, stderr_lines) counts of `container`'s docker logs (the mark for _log_window);
        stdout and stderr are tracked separately because docker logs returns them on separate streams, so new stdout
        lines must not be hidden behind pre-existing stderr lines. Raises when docker logs fails."""
        if not container:
            raise RuntimeError('no container id given to _log_mark')
        rc, out, err = p2.docker('logs', container, timeout=60)
        if rc != 0:
            raise RuntimeError('docker logs %s failed (rc %s): %s' % (container, rc, (err or '').strip()[-160:]))
        return len(out.splitlines()), len(err.splitlines())

    @staticmethod
    def _log_window(container, mark):
        """Lines of `container`'s docker logs strictly after `mark` across both stdout and stderr streams."""
        if not container:
            raise RuntimeError('no container id given to _log_window')
        rc, out, err = p2.docker('logs', container, timeout=60)
        if rc != 0:
            raise RuntimeError('docker logs %s failed (rc %s): %s' % (container, rc, (err or '').strip()[-160:]))
        if isinstance(mark, tuple):
            out_mark, err_mark = mark
            return out.splitlines()[out_mark:] + err.splitlines()[err_mark:]
        return (out + err).splitlines()[mark:]

    def _log_assert(self, container, mark, want, forbid=None):
        """(ok, detail): in the log window after `mark`, `want` (a regex) must match at least one line and
        `forbid` (if given) must match none (ported from p17_assert)."""
        window = self._log_window(container, mark)
        want_rx = re.compile(want)
        want_n = sum(1 for line in window if want_rx.search(line))
        forbid_n = 0
        if forbid:
            forbid_rx = re.compile(forbid)
            forbid_n = sum(1 for line in window if forbid_rx.search(line))
        first_match = next((line[:260] for line in window if want_rx.search(line)), '')
        detail = "log assert: want /%s/ matched %d line(s); forbid /%s/ matched %d line(s); first: %s" % (
            want, want_n, forbid or '', forbid_n, first_match)
        return (want_n >= 1 and forbid_n == 0), detail

    def _log_absent(self, container, mark, forbid):
        """(ok, detail): none of the log lines after `mark` may match `forbid` (ported from p17_absent)."""
        window = self._log_window(container, mark)
        forbid_rx = re.compile(forbid)
        n = sum(1 for line in window if forbid_rx.search(line))
        return n == 0, 'log absent: /%s/ matched %d line(s) (expect 0)' % (forbid, n)

    def _proxy_expect(self, mark, path, status, min_rt=None):
        """(ok, detail): exactly ONE proxy access-log line for POST/GET `path` with that `status` after `mark`
        (ported from p17_proxy_expect); with `min_rt`, its rt= must be at least that many seconds."""
        cid = '%s-gate3-p17proxy' % self.project
        window = self._log_window(cid, mark)
        line_rx = re.compile(r'"(?:POST|GET) %s ' % re.escape(path))
        status_rx = re.compile(r'status=%s(?:\D|$)' % re.escape(str(status)))
        matching = [line for line in window if line_rx.search(line) and status_rx.search(line)]
        ok = len(matching) == 1
        rt_text = ''
        if ok and min_rt is not None:
            rt_match = re.search(r'rt=([0-9.]+)', matching[-1])
            rt = float(rt_match.group(1)) if rt_match else None
            if rt is None or rt < min_rt:
                ok = False
            rt_text = '; rt=%s (want >= %ss)' % (rt, min_rt)
        detail = 'proxy log: %d line(s) for %s with status=%s (expect 1)%s; %s' % (
            len(matching), path, status, rt_text, (matching[-1][:200] if matching else '(none)'))
        return ok, detail

    # ── P17: the row's own small checks (ported from p17_variant/p17_proof/p17_restore_check) ──
    def _plan_compare(self):
        """(rc, detail): the runner's realm_state --expect through a child phase3_realm.py (ported from
        plan_compare); rc 0 means the realm matches the plan's planned keys."""
        admin_user = self.env.get('KEYCLOAK_ADMIN_USER', 'admin')
        admin_pw = self.env.get('KEYCLOAK_ADMIN_PASSWORD', '') or os.environ.get('KC_CLI_PASSWORD', '')
        plan_path = os.path.join(self.edition, 'auth', 'keycloak', 'pingfederate-idp.json')
        env = dict(os.environ, KC_CLI_PASSWORD=admin_pw)
        cmd = [sys.executable, '-I', os.path.join(HERE, 'phase3_realm.py'), '--project', self.project,
              '--admin-user', admin_user, '--expect', plan_path]
        rc, out, err = p2.run(cmd, env=env, timeout=60)
        return rc, (err or out).strip()[-300:]

    def _p17_proof(self, idp_snapshot, stand_snapshot, proxy_expected, ctrl_user):
        """(ok, text) the restore proof (ported from p17_proof, design 6.3): the live entry and the stand-in
        shape equal their snapshots, `stub_idp.sh status` exits 0, the plan matches, the proxy container is
        present/absent as expected (docker ps name filter), and a positive control signs in ok with its
        federated-identity count unchanged."""
        parts = []
        ok = True
        idp_ok, idp_detail = self._idp_equal(idp_snapshot)
        ok = ok and idp_ok
        parts.append(idp_detail)
        stand_ok, stand_detail = self._stand_equal(stand_snapshot)
        ok = ok and stand_ok
        parts.append(stand_detail)
        try:
            self.stub('status')
            parts.append('stub_idp.sh status: exit 0')
        except RuntimeError as error:
            ok = False
            parts.append('stub_idp.sh status: FAILED (%s)' % error)
        plan_rc, plan_detail = self._plan_compare()
        ok = ok and plan_rc == 0
        parts.append('plan compare rc=%s (%s)' % (plan_rc, plan_detail))
        proxy_cid = '%s-gate3-p17proxy' % self.project
        rc_ps, out_ps, err_ps = p2.docker('ps', '-a', '--filter', 'name=^%s$' % proxy_cid, '--format', '{{.Names}}')
        if rc_ps != 0:
            ok = False
            parts.append('docker ps for proxy failed (rc=%s: %s)' % (rc_ps, (err_ps or out_ps).strip()[:120]))
        else:
            proxy_present = proxy_cid in out_ps.splitlines()
            if proxy_expected and not proxy_present:
                ok = False
                parts.append('proxy container missing but should be present')
            elif not proxy_expected and proxy_present:
                ok = False
                parts.append('proxy container present but should be gone')
            else:
                parts.append('proxy container %s as expected' % ('present' if proxy_expected else 'absent'))
        links_before = len(self.keycloak().get('users/%s/federated-identity' % (self.keycloak().user_id(ctrl_user) or '')) or []) \
            if self.keycloak().user_id(ctrl_user) else 0
        control = self.brokered_login(ctrl_user, 'p17-proof-control')
        parts.append('positive control (%s): %s' % (ctrl_user, control['kind']))
        if control['kind'] != 'ok':
            ok = False
        uid_ctl = self.keycloak().user_id(ctrl_user)
        links_after = len(self.keycloak().get('users/%s/federated-identity' % uid_ctl) or []) if uid_ctl else 0
        parts.append('links %s: %d -> %d' % (ctrl_user, links_before, links_after))
        if links_after != links_before:
            ok = False
        return ok, '; '.join(parts)

    def _p17_restore_check(self, idp_snapshot, ctrl_user):
        """(ok, text) the partial proof used between the two rollover blocks (ported from p17_restore_check): the
        entry equals its snapshot, the plan matches, a positive control signs in ok (no stand-in shape or proxy
        check here, since the rollover's own extra key provider still exists at that point)."""
        parts = []
        ok = True
        idp_ok, idp_detail = self._idp_equal(idp_snapshot)
        ok = ok and idp_ok
        parts.append(idp_detail)
        plan_rc, plan_detail = self._plan_compare()
        ok = ok and plan_rc == 0
        parts.append('plan compare rc=%s (%s)' % (plan_rc, plan_detail))
        control = self.brokered_login(ctrl_user, 'p17-restore-check-control')
        parts.append('positive control (%s): %s' % (ctrl_user, control['kind']))
        if control['kind'] != 'ok':
            ok = False
        return ok, '; '.join(parts)

    def _p17_variant(self, tag, want, forbid, cid_keycloak, precreated_user=None, created_cb=None):
        """(ok, text, created_here) one P17 variant: a never-signed-in stand-in user `ping-p17<tag>-<run>` (or
        `precreated_user` when the rollover timing already made it) signs in against the mutated fixture. PASS
        requires: kind 'error', HTTP 502, landing path ends /broker/pingfederate/endpoint, exactly ONE more
        IDENTITY_PROVIDER_LOGIN_ERROR event, 0 realm users of that name before and after, and the log window
        holding WANT with none of FORBID (ported from p17_variant). `created_here` tells the caller whether this
        call made the stand-in user (False when `precreated_user` was given), so the row's own restore only
        deletes what it created. `created_cb(name)`, when given, is called BEFORE the add-user attempt (
        add-user can fail AFTER the stand-in account exists — the group assignment step — so a caller that tracks
        restore state through a callback (append to its own probe_users list) must learn the name before that
        call can raise, not after it returns; the row's restore deletes through _restore_stub_user, which
        tolerates stub_idp.sh's own "no stub user NAME" when nothing was actually made)."""
        name = precreated_user or ('ping-p17%s-%s' % (tag, self.run_id))
        created_here = False
        if precreated_user is None:
            created_here = True
            if created_cb is not None:
                created_cb(name)
            try:
                self.stub('add-user', name, VIEWERS)
            except RuntimeError as error:
                return False, 'could not make stand-in user %s: %s' % (name, error), created_here
        mark = self._log_mark(cid_keycloak)
        since_ms = int(p2.time.time() * 1000) - 2000
        events_before = self._events_of_type(self.idp_keycloak(), 'IDENTITY_PROVIDER_LOGIN_ERROR', since_ms)
        realm_before = len(self.keycloak().get('users', 'username=' + name, 'exact=true') or [])
        result = self.brokered_login(name, 'p17-variant-' + tag)
        events_after = self._events_of_type(self.idp_keycloak(), 'IDENTITY_PROVIDER_LOGIN_ERROR', since_ms)
        realm_after = len(self.keycloak().get('users', 'username=' + name, 'exact=true') or [])
        log_ok, log_detail = self._log_assert(cid_keycloak, mark, want, forbid)
        landed = result.get('landed') or ''
        ok = (result['kind'] == 'error' and result.get('status') == 502
              and landed.endswith('/broker/pingfederate/endpoint')
              and len(events_after) - len(events_before) == 1
              and realm_before == 0 and realm_after == 0 and log_ok)
        text = ('variant %s: %s %s at %s; events +%d (want +1); realm users named %s %d->%d; %s' % (
            name, result['kind'], result.get('status'), landed, len(events_after) - len(events_before),
            name, realm_before, realm_after, log_detail))
        return ok, text, created_here

    def p17_token_negatives(self):
        """Settings-only token-validation refusals: mutate only the live identity-provider entry and the stand-in's
        own realm/client/keys (never the plan files) to make Keycloak's own token validation refuse a brokered sign-in
        for six distinct reasons (wrong issuer, wrong audience, a signature pinned to another realm's key, a 500 from
        the token endpoint, an expired token, a signing-key rollover); every mutation is restored and proven through
        self._p17_proof before the row returns."""
        if not self.args.nginx_image:
            fail('precondition: --nginx-image is required for P17 (the fixture\'s pinned NGINX_IMAGE)')
        ctrl_user = 'ping-viewer'
        cid_keycloak = p2.service_container(self.project, 'keycloak')
        if not cid_keycloak:
            fail('precondition: no running keycloak container in project %s' % self.project)

        # watcher invariant: no transition of its own may happen during P17 (a transition would overwrite the
        # live entry out from under this row); checked both before the row starts and after it ends.
        last_transition_before = self._idp_watch_last_transition()
        state_before, state_before_err = self._idp_watch_state()
        if state_before_err or not state_before:
            fail('precondition: idp-watch state unreadable: %s' % state_before_err)
        if state_before.get('state') != 'HEALTHY':
            fail('precondition: idp-watch state is %r, not HEALTHY' % state_before.get('state'))

        notes = []
        restore_errors = []
        text = ''
        failure = None
        idp_snapshot = None  # read by the finally's `if idp_snapshot is not None:` guard even when step 0 never ran
        stand_snapshot = None
        made_mapper = False
        made_realm = False
        made_lifespan = False
        made_key2 = False
        made_key3 = False
        made_proxy = False
        probe_users = []  # stand-in usernames this row created and must delete in the restore
        # started_at/t0_6a are NOT pre-seeded with None (unlike idp_snapshot/stand_snapshot above): nothing reads
        # them before their own unconditional first assignment further down in this same try block.

        try:
            # step 0: preconditions + baseline snapshots
            rep0 = self._idp_snapshot()
            cfg0 = rep0.get('config') or {}
            if cfg0.get('validateSignature') != 'true' or cfg0.get('useJwksUrl') != 'true':
                fail('precondition: live entry validateSignature=%r useJwksUrl=%r, want true/true' % (
                    cfg0.get('validateSignature'), cfg0.get('useJwksUrl')))
            idp_snapshot = rep0
            stand_snapshot = self._stand_shape()
            proof0_ok, proof0_text = self._p17_proof(idp_snapshot, stand_snapshot, False, ctrl_user)
            notes.append('step 0 baseline: validateSignature/useJwksUrl true/true; snapshots taken; %s' % proof0_text)
            if not proof0_ok:
                self._fail_with(notes[-1], notes)

            # step 1: wrong issuer
            self._idp_set(issuer='https://localhost:%d/realms/pingstub-other' % self.args.stub_port)
            ok1, text1, _created1 = self._p17_variant(
                'iss', 'Wrong issuer from token',
                'Unexpected response from token endpoint|Token is no longer valid|Wrong audience from token|token signature validation failed',
                cid_keycloak, created_cb=probe_users.append)
            notes.append('variant 1 (wrong issuer): %s' % text1)
            if not ok1:
                self._fail_with(notes[-1], notes)
            self._idp_set(issuer='https://localhost:%d/realms/pingstub,https://localhost:%d/realms/pingstub-other' % (
                self.args.stub_port, self.args.stub_port))
            control1 = self.brokered_login(ctrl_user, 'p17-control-iss')
            notes.append('control (issuer comma-list): %s' % control1['kind'])
            if control1['kind'] != 'ok':
                self._fail_with(notes[-1], notes)
            self._idp_restore(idp_snapshot)
            proof1_ok, proof1_text = self._p17_proof(idp_snapshot, stand_snapshot, False, ctrl_user)
            notes.append('restore proof after variant 1: %s' % proof1_text)
            if not proof1_ok:
                self._fail_with(notes[-1], notes)

            # step 2: wrong audience
            made_mapper = True
            self.stub('add-mapper', 'wrong-aud', 'aud', 'krate-other')
            ok2, text2, _created2 = self._p17_variant(
                'aud', 'Wrong audience from token',
                'Unexpected response from token endpoint|Token is no longer valid|Wrong issuer from token|token signature validation failed',
                cid_keycloak, created_cb=probe_users.append)
            notes.append('variant 2 (wrong audience): %s' % text2)
            if not ok2:
                self._fail_with(notes[-1], notes)
            self.stub('remove-mapper', 'wrong-aud')
            made_mapper = False
            proof2_ok, proof2_text = self._p17_proof(idp_snapshot, stand_snapshot, False, ctrl_user)
            notes.append('restore proof after variant 2: %s' % proof2_text)
            if not proof2_ok:
                self._fail_with(notes[-1], notes)

            # step 3: signature by a pinned OTHER key
            made_realm = True
            self.stub('add-realm', 'pingstub-keys')
            other_key = p2.json.loads(self.stub('realm-key', 'pingstub-keys'))
            own_key = p2.json.loads(self.stub('realm-key', 'pingstub'))
            pinned_own_ok, pinned_own_detail = self._idp_pin(own_key)
            notes.append('pin own key: %s' % pinned_own_detail)
            if not pinned_own_ok:
                self._fail_with(notes[-1], notes)
            control3a = self.brokered_login(ctrl_user, 'p17-control-sig-own')
            notes.append('control (own key pinned): %s' % control3a['kind'])
            if control3a['kind'] != 'ok':
                self._fail_with(notes[-1], notes)
            pinned_other_ok, pinned_other_detail = self._idp_pin(other_key)
            notes.append('pin other key: %s' % pinned_other_detail)
            if not pinned_other_ok:
                self._fail_with(notes[-1], notes)
            ok3, text3, _created3 = self._p17_variant(
                'sig', 'token signature validation failed',
                'Unexpected response from token endpoint|Token is no longer valid|Wrong issuer from token|Wrong audience from token|PublicKey wasn.t found',
                cid_keycloak, created_cb=probe_users.append)
            notes.append('variant 3 (signature, other key pinned): %s' % text3)
            if not ok3:
                self._fail_with(notes[-1], notes)
            self._idp_restore(idp_snapshot)
            self.stub('remove-realm', 'pingstub-keys')
            made_realm = False
            proof3_ok, proof3_text = self._p17_proof(idp_snapshot, stand_snapshot, False, ctrl_user)
            notes.append('restore proof after variant 3: %s' % proof3_text)
            if not proof3_ok:
                self._fail_with(notes[-1], notes)

            # step 4: token endpoint 500
            made_proxy = True
            self.stub('proxy-up', '--image', self.args.nginx_image)
            proxy_cid = '%s-gate3-p17proxy' % self.project
            proxy_mark4 = self._log_mark(proxy_cid)
            self._idp_set(tokenUrl='http://p17proxy:8080/token-500')
            ok4, text4, _created4 = self._p17_variant(
                '500', r'Unexpected response from token endpoint http://p17proxy:8080/token-500\. status=500',
                'Token is no longer valid|Wrong issuer from token|Wrong audience from token|token signature validation failed',
                cid_keycloak, created_cb=probe_users.append)
            notes.append('variant 4 (token endpoint 500): %s' % text4)
            if not ok4:
                self._fail_with(notes[-1], notes)
            proxy4_ok, proxy4_detail = self._proxy_expect(proxy_mark4, '/token-500', 500)
            notes.append('proxy line check (variant 4): %s' % proxy4_detail)
            if not proxy4_ok:
                self._fail_with(notes[-1], notes)
            self._idp_restore(idp_snapshot)
            proof4_ok, proof4_text = self._p17_proof(idp_snapshot, stand_snapshot, True, ctrl_user)
            notes.append('restore proof after variant 4 (proxy stays up): %s' % proof4_text)
            if not proof4_ok:
                self._fail_with(notes[-1], notes)

            # step 5: expired token
            made_lifespan = True
            self.stub('client-attr', 'access.token.lifespan', '3')
            control5a = self.brokered_login(ctrl_user, 'p17-control-exp-1')
            notes.append('control 1 (lifespan 3, plan tokenUrl, no throttle): %s' % control5a['kind'])
            if control5a['kind'] != 'ok':
                self._fail_with(notes[-1], notes)
            proxy_mark5 = self._log_mark(proxy_cid)
            self._idp_set(tokenUrl='http://p17proxy:8080/token-slow')
            ok5, text5, _created5 = self._p17_variant(
                'exp', 'Token is no longer valid',
                'Unexpected response from token endpoint|Wrong issuer from token|Wrong audience from token|token signature validation failed',
                cid_keycloak, created_cb=probe_users.append)
            notes.append('variant 5 (expired token): %s' % text5)
            if not ok5:
                self._fail_with(notes[-1], notes)
            proxy5_ok, proxy5_detail = self._proxy_expect(proxy_mark5, '/token-slow', 200, min_rt=4.0)
            notes.append('proxy line check (variant 5): %s' % proxy5_detail)
            if not proxy5_ok:
                self._fail_with(notes[-1], notes)
            self.stub('client-attr', 'access.token.lifespan', 'UNSET')
            made_lifespan = False
            proxy_mark5b = self._log_mark(proxy_cid)
            control5b = self.brokered_login(ctrl_user, 'p17-control-exp-2')
            notes.append('control 2 (throttle still on, lifespan default): %s' % control5b['kind'])
            if control5b['kind'] != 'ok':
                self._fail_with(notes[-1], notes)
            proxy5b_ok, proxy5b_detail = self._proxy_expect(proxy_mark5b, '/token-slow', 200)
            notes.append('proxy line check (control 2): %s' % proxy5b_detail)
            if not proxy5b_ok:
                self._fail_with(notes[-1], notes)
            self._idp_restore(idp_snapshot)
            proof5_ok, proof5_text = self._p17_proof(idp_snapshot, stand_snapshot, True, ctrl_user)
            notes.append('restore proof after variant 5: %s' % proof5_text)
            if not proof5_ok:
                self._fail_with(notes[-1], notes)

            # step 6: key rollover. A: pre-create 2 users, control (loads the key set), add key p17-key-2 (prio
            # 200); a sign-in WITHIN the 10s minimum refetch interval is refused 502 with three specific log
            # lines; a sign-in AFTER the interval is ok with none of those lines. These two timed probes are NOT
            # routed through _p17_variant (its generic WANT/FORBID shape does not fit: variant 2 needs three
            # separate log assertions, variant 1 must be 'ok' not 'error') — they call brokered_login directly,
            # the same way the shell prototype's login_probe + p17_assert/p17_absent do.
            rv1_name = 'ping-p17rv1-%s' % self.run_id
            rv2_name = 'ping-p17rv2-%s' % self.run_id
            # registered for cleanup BEFORE each add-user call — a failure after the account exists (the
            # group assignment step) must still be restored through _restore_stub_user (tolerates stub_idp.sh's
            # own "no stub user NAME" when nothing was actually made).
            probe_users.append(rv1_name)
            probe_users.append(rv2_name)
            try:
                self.stub('add-user', rv1_name, VIEWERS)
                self.stub('add-user', rv2_name, VIEWERS)
            except RuntimeError as error:
                self._fail_with('precondition: rollover stand-in users: %s' % error, notes)
            idp_eq_ok, idp_eq_detail = self._idp_equal(idp_snapshot)
            notes.append('rollover A precondition: %s' % idp_eq_detail)
            if not idp_eq_ok:
                self._fail_with(notes[-1], notes)
            self._idp_set()  # a no-change PUT clears the cached key set and starts the window
            control6a = self.brokered_login(ctrl_user, 'p17-control-rollover')
            notes.append('control (loads the key set): %s' % control6a['kind'])
            if control6a['kind'] != 'ok':
                self._fail_with(notes[-1], notes)
            mark6a = self._log_mark(cid_keycloak)
            since_6a_ms = int(p2.time.time() * 1000) - 2000
            events_6a_before = self._events_of_type(self.idp_keycloak(), 'IDENTITY_PROVIDER_LOGIN_ERROR', since_6a_ms)
            realm_6a_before = len(self.keycloak().get('users', 'username=' + rv2_name, 'exact=true') or [])
            t0_6a = p2.time.monotonic()
            made_key2 = True
            self.stub('add-key', 'p17-key-2', '200')
            # the walk's own variant 2 ran at T0+3s; this row requires the probe to START before T0+8s so the
            # 10s minimum refetch interval is actually being tested (a late start would be a void variant, not
            # a false pass)
            started_at = p2.time.monotonic() - t0_6a
            if started_at >= 8.0:
                self._fail_with('rollover variant 2 would start at T0+%.1fs (>= 8.0s): the timing window for the '
                                 'within-interval probe was missed (void variant)' % started_at, notes)
            result_rv2 = self.brokered_login(rv2_name, 'p17-rv2-within-interval')
            rv2_at = p2.time.monotonic() - t0_6a
            events_6a_after = self._events_of_type(self.idp_keycloak(), 'IDENTITY_PROVIDER_LOGIN_ERROR', since_6a_ms)
            realm_6a_after = len(self.keycloak().get('users', 'username=' + rv2_name, 'exact=true') or [])
            events_6a_delta = len(events_6a_after) - len(events_6a_before)
            landed_rv2 = result_rv2.get('landed') or ''
            notes.append('rollover variant 2 at T0+%.1fs: %s %s at %s; events +%d (want +1); realm users named %s %d->%d' % (
                rv2_at, result_rv2['kind'], result_rv2.get('status'), landed_rv2, events_6a_delta,
                rv2_name, realm_6a_before, realm_6a_after))
            if (result_rv2['kind'] != 'error' or result_rv2.get('status') != 502
                    or not landed_rv2.endswith('/broker/pingfederate/endpoint')
                    or events_6a_delta != 1 or realm_6a_before != 0 or realm_6a_after != 0):
                self._fail_with(notes[-1], notes)
            log_wont_ok, log_wont_detail = self._log_assert(cid_keycloak, mark6a, "Won.t load the keys for model",
                                                             'Unexpected response from token endpoint|Token is no longer valid|Wrong issuer from token|Wrong audience from token')
            notes.append(log_wont_detail)
            log_pk_ok, log_pk_detail = self._log_assert(cid_keycloak, mark6a, "PublicKey wasn.t found in the storage", None)
            notes.append(log_pk_detail)
            log_sig_ok, log_sig_detail = self._log_assert(cid_keycloak, mark6a, 'token signature validation failed', None)
            notes.append(log_sig_detail)
            if not log_wont_ok or not log_pk_ok or not log_sig_ok:
                self._fail_with(notes[-1], notes)
            # the second probe (variant 1) must start at or after T0+12s: a clock wait (not a readiness wait) to
            # that instant, so the probe runs PAST the 10s minimum refetch interval
            wait_to_12 = max(0.0, (t0_6a + 12.0) - p2.time.monotonic())
            if wait_to_12:
                p2.time.sleep(wait_to_12)  # clock wait to T0+12s, not a readiness poll
            mark6a_1 = self._log_mark(cid_keycloak)
            result_rv1 = self.brokered_login(rv1_name, 'p17-rv1-after-interval')
            notes.append('rollover variant 1 at T0+%.1fs: %s' % (p2.time.monotonic() - t0_6a, result_rv1['kind']))
            if result_rv1['kind'] != 'ok':
                self._fail_with('rollover variant 1 (after the refetch interval) was not ok: %s (%s)' % (
                    result_rv1['kind'], result_rv1.get('detail') or result_rv1.get('page')), notes)
            absent_ok, absent_detail = self._log_absent(
                cid_keycloak, mark6a_1,
                'token signature validation failed|PublicKey wasn.t found|Won.t load the keys|Unexpected response from token endpoint')
            notes.append('rollover variant 1 log window: %s' % absent_detail)
            if not absent_ok:
                self._fail_with(notes[-1], notes)

            # rollover B: restore check, pin the CURRENT signer, control, add key 3 (signs from now on), variant
            self._idp_restore(idp_snapshot)
            restore_check_b_ok, restore_check_b_text = self._p17_restore_check(idp_snapshot, ctrl_user)
            notes.append('rollover B restore check: %s' % restore_check_b_text)
            if not restore_check_b_ok:
                self._fail_with(notes[-1], notes)
            signer_key = p2.json.loads(self.stub('realm-key', 'pingstub'))
            pin_signer_ok, pin_signer_detail = self._idp_pin(signer_key)
            notes.append('pin current signer: %s' % pin_signer_detail)
            if not pin_signer_ok:
                self._fail_with(notes[-1], notes)
            control6b = self.brokered_login(ctrl_user, 'p17-control-rollover-b')
            notes.append('control before the rollover, signer pinned: %s' % control6b['kind'])
            if control6b['kind'] != 'ok':
                self._fail_with(notes[-1], notes)
            made_key3 = True
            self.stub('add-key', 'p17-key-3', '300')
            ok6b, text6b, _created6b = self._p17_variant(
                'rv3', 'token signature validation failed',
                'Unexpected response from token endpoint|Token is no longer valid|Wrong issuer from token|Wrong audience from token',
                cid_keycloak, created_cb=probe_users.append)
            notes.append('rollover variant 3 (key 3 signs now): %s' % text6b)
            if not ok6b:
                self._fail_with(notes[-1], notes)
            self._idp_restore(idp_snapshot)
            restore_check_b2_ok, restore_check_b2_text = self._p17_restore_check(idp_snapshot, ctrl_user)
            notes.append('rollover B restore check (after variant 3): %s' % restore_check_b2_text)
            if not restore_check_b2_ok:
                self._fail_with(notes[-1], notes)

            # rollover C: remove the extra keys, proof
            self.stub('remove-key', 'p17-key-3')
            made_key3 = False
            self.stub('remove-key', 'p17-key-2')
            made_key2 = False
            proof6_ok, proof6_text = self._p17_proof(idp_snapshot, stand_snapshot, True, ctrl_user)
            notes.append('rollover C proof: %s' % proof6_text)
            if not proof6_ok:
                self._fail_with(notes[-1], notes)

            # step 7: proxy down, final proof
            self.stub('proxy-down')
            made_proxy = False
            proof7_ok, proof7_text = self._p17_proof(idp_snapshot, stand_snapshot, False, ctrl_user)
            notes.append('step 7 (proxy down) proof: %s' % proof7_text)
            if not proof7_ok:
                self._fail_with(notes[-1], notes)
            final_shape = self._stand_shape()
            shape_equal = final_shape == stand_snapshot
            notes.append('final stand-in shape equals baseline snapshot: %s' % shape_equal)
            if not shape_equal:
                self._fail_with(notes[-1], notes)

            text = ('6 variants (wrong issuer, wrong audience, pinned-other-key signature, token endpoint 500, '
                    'expired token, key rollover), each 502 at the broker endpoint with its own log line and '
                    'exactly one more IDENTITY_PROVIDER_LOGIN_ERROR event, no realm user created; rollover probe '
                    'starts T0+%.1fs / T0+%.1fs; restore proof OK x8') % (
                started_at, p2.time.monotonic() - t0_6a) + '; ' + '; '.join(notes)
        except Outcome as outcome:
            failure = outcome
        except Exception as error:  # a harness error (RuntimeError from self.stub, kcadm transport, ...) still restores
            failure = Outcome('FAIL', 'harness error %s: %s' % (type(error).__name__, error))
        finally:
            if idp_snapshot is not None:
                self._restore(restore_errors, 'restore the live identity-provider entry', self._idp_restore, idp_snapshot)

                def verify_idp_restored():
                    ok, detail = self._idp_equal(idp_snapshot)
                    if not ok:
                        raise RuntimeError(detail)

                self._restore(restore_errors, 'verify the live identity-provider entry equals the snapshot', verify_idp_restored)
            if made_mapper:
                self._restore(restore_errors, 'remove-mapper wrong-aud', self.stub, 'remove-mapper', 'wrong-aud',
                              tolerate=lambda err: 'mapper wrong-aud not found' in str(err))
            if made_realm:
                self._restore(restore_errors, 'remove-realm pingstub-keys', self.stub, 'remove-realm', 'pingstub-keys',
                              tolerate=lambda err: 'no stub realm pingstub-keys' in str(err))
            if made_lifespan:
                self._restore(restore_errors, 'client-attr access.token.lifespan UNSET', self.stub, 'client-attr',
                              'access.token.lifespan', 'UNSET')
            if made_key3:
                self._restore(restore_errors, 'remove-key p17-key-3', self.stub, 'remove-key', 'p17-key-3',
                              tolerate=lambda err: 'no stub key component p17-key-3' in str(err))
            if made_key2:
                self._restore(restore_errors, 'remove-key p17-key-2', self.stub, 'remove-key', 'p17-key-2',
                              tolerate=lambda err: 'no stub key component p17-key-2' in str(err))
            if made_proxy:
                self._restore(restore_errors, 'proxy-down', self.stub, 'proxy-down')
            for probe_name in probe_users:
                self._restore(restore_errors, 'delete realm user %s' % probe_name, self._delete_realm_user_named, probe_name)
                self._restore_stub_user(restore_errors, 'delete stand-in user %s' % probe_name, probe_name)
            if stand_snapshot is not None:
                def verify_stand_restored():
                    ok, detail = self._stand_equal(stand_snapshot)
                    if not ok:
                        raise RuntimeError(detail)

                self._restore(restore_errors, 'verify the stand-in shape equals the snapshot', verify_stand_restored)

            def verify_watcher_quiet():
                last_after = self._idp_watch_last_transition()
                state_after, _err = self._idp_watch_state()
                if last_after != last_transition_before:
                    raise RuntimeError('watcher last_transition_ts changed during P17 (%s -> %s): a transition '
                                       'would have overwritten the live entry' % (last_transition_before, last_after))
                if (state_after or {}).get('state') != 'HEALTHY':
                    raise RuntimeError('watcher state is %r after P17, not HEALTHY' % (state_after or {}).get('state'))

            self._restore(restore_errors, 'verify the watcher made no transition during P17', verify_watcher_quiet)
        return self._conclude_row(failure, text, restore_errors)

    def _realm_user_facts(self, name):
        """(user count named NAME, federated identity count of the first, groups of the first, enabled of the
        first), merged into one read."""
        users = self.keycloak().get('users', 'username=' + name, 'exact=true') or []
        if not users:
            return 0, 0, [], None
        uid = users[0]['id']
        links = self.keycloak().get('users/%s/federated-identity' % uid) or []
        groups = sorted(g.get('name') for g in (self.keycloak().get('users/%s/groups' % uid) or []))
        return len(users), len(links), groups, users[0].get('enabled')

    def _jar_copy(self, browser, label, drop=('SESSION',), drop_path_prefix=None):
        """A new Browser carrying every cookie of `browser` except the names in `drop` and the cookies whose path
        starts with `drop_path_prefix` (P20's O21 re-login carries only the realm's
        own cookies, dropping Kafbat's SESSION and every stand-in cookie under /realms/pingstub/)."""
        fresh = p2.Browser(self, label)
        for cookie in browser.jar:
            if cookie.name in drop or (drop_path_prefix and cookie.path.startswith(drop_path_prefix)):
                continue
            fresh.jar.set_cookie(cookie)
        return fresh

    @staticmethod
    def _jar_names(browser):
        return sorted('%s@%s' % (cookie.name, cookie.path) for cookie in browser.jar)

    def p20_deprovision(self):
        """Deprovisioning survival window (sso/guides/dual-login.md:761-763): three new stand-in users, each signs in;
        at t0 the first is disabled,
        the second deleted, the third disabled, all at the stand-in only. An upstream-only change leaves the open
        Kafbat sessions answering 200 for the whole --p20-window window (O20); a realm cookie restarts a Kafbat
        login without the IdP (O21); the deleted user's realm orphan survives, re-provisioning collides (O22/O23);
        the Krate-side two-step (`identity users disable` + `identity users logout`) does end a session (O24/O25)."""
        window = self.args.p20_window
        suffix = self.run_id
        names = {'disable': 'ping-dis-%s' % suffix, 'delete': 'ping-del-%s' % suffix, 'revoke': 'ping-rev-%s' % suffix}
        restore_errors = []
        notes = []
        thread_error = []
        thread = None
        stop_event = threading.Event()
        polls = []
        # per-object restore flags (restore only what this row actually changed, no restore noise):
        # 'created' means the stand-in user exists right now and must be deleted; 'disabled' means the stand-in
        # user is currently disabled and must be re-enabled; 'krate_disabled' means `identity users disable` ran
        # and was not undone by the body (so the restore must run `identity users enable`).
        standing = {standing_role: {'created': False, 'disabled': False} for standing_role in names}
        krate_disabled = False
        text = ''
        failure = None

        def restore_all():
            stop_event.set()
            if thread is not None:
                thread.join(5.0)
            for restore_role in ('disable', 'delete', 'revoke'):
                if standing[restore_role]['disabled']:
                    self._restore(restore_errors, 'enable stand-in %s' % names[restore_role], self.stub, 'enable-user', names[restore_role])
                if standing[restore_role]['created']:
                    self._restore_stub_user(restore_errors, 'delete stand-in %s' % names[restore_role], names[restore_role])
            if krate_disabled:
                self._restore(restore_errors, 'krate identity users enable %s' % names['revoke'], self._ensure_enabled, names['revoke'])
            for username in names.values():
                self._restore(restore_errors, 'delete realm user %s' % username, self._delete_realm_user_named, username)

        try:
            for role in ('disable', 'delete', 'revoke'):
                # registered for cleanup BEFORE the call — add-user can fail AFTER the stand-in account
                # exists (the group assignment step); the restore's _restore_stub_user tolerates stub_idp.sh's
                # own "no stub user NAME" when nothing was actually made.
                standing[role]['created'] = True
                try:
                    self.stub('add-user', names[role], VIEWERS)
                except RuntimeError as error:
                    fail('precondition: stand-in user %s: %s' % (names[role], error))

            b1 = self.signed_in(names['disable'], 'p20-disable')
            b2 = self.signed_in(names['delete'], 'p20-delete')
            b3 = self.signed_in(names['revoke'], 'p20-revoke')
            s1, s2, s3 = b1.cookie('SESSION'), b2.cookie('SESSION'), b3.cookie('SESSION')
            journal_fallback_start, journal_recovery_start, journal_start_err = self._idp_watch_journal_counts()
            if journal_start_err:
                fail('precondition: idp-watch journal counts unreadable at window start: %s' % journal_start_err)
            state_start, state_start_err = self._idp_watch_state()
            if state_start_err:
                fail('precondition: idp-watch state unreadable at window start: %s' % state_start_err)

            t0 = p2.time.monotonic()
            self.stub('disable-user', names['disable'])
            standing['disable']['disabled'] = True
            self.stub('delete-user', names['delete'])
            standing['delete']['created'] = False
            self.stub('disable-user', names['revoke'])
            standing['revoke']['disabled'] = True

            def window_body():
                # poll at t0+5s first (as observed), then at t0+30s, t0+60s, ... (absolute multiples of 30s from
                # t0, not from the previous poll), until a poll lands at or after `window` (the walk's own loop
                # reaches 12 polls, t0+5 .. t0+330, when window is the 330s default), the stop event is set (a
                # restore in progress), or a poll answers something other than 200 (the thread then stops
                # and records that status/session for the row to fail on, instead of polling past a surprise).
                # The wait is through p2.time.sleep in short slices (checking stop_event between them), not
                # stop_event.wait(delay) for the whole gap: Event.wait's timeout is a real OS primitive, not the
                # `time` module, so a fake-clock test that stubs p2.time.sleep/monotonic
                # could never shorten a multi-second stop_event.wait the way it shortens p2.time.sleep.
                k = 0
                elapsed_at_last = -1.0
                while elapsed_at_last < window:
                    target = t0 + (5 if k == 0 else 30 * k)
                    while True:
                        delay = target - p2.time.monotonic()
                        if delay <= 0:
                            break
                        if stop_event.is_set():
                            return
                        p2.time.sleep(min(delay, 1.0))
                    if stop_event.is_set():
                        return
                    status1 = self._probe_session(s1).status
                    status2 = self._probe_session(s2).status
                    elapsed_at_last = p2.time.monotonic() - t0
                    polls.append((status1, status2, elapsed_at_last))
                    k += 1
                    if status1 != 200 or status2 != 200:
                        return

            def window_thread_run():
                try:
                    window_body()
                except Exception as window_error:  # the thread must record its own exception, never die silently
                    thread_error.append('%s: %s' % (type(window_error).__name__, window_error))

            thread = threading.Thread(target=window_thread_run, daemon=True)
            thread.start()

            # O19: a new sign-in of the disabled and the deleted user is refused AT THE STAND-IN itself (the
            # result must carry the stand-in's own refusal detail, not any 'unexpected' kind for an unrelated reason)
            for role in ('disable', 'delete'):
                result = self.brokered_login(names[role], 'p20-new-' + role)
                detail = result.get('detail') or result.get('page') or ''
                notes.append('O19 %s new sign-in: %s (%s)' % (role, result['kind'], detail))
                if result['kind'] != 'unexpected' or not detail.startswith('the stand-in refused the credentials') \
                        or self._probe_session(result['browser'].cookie('SESSION')).status == 200:
                    self._fail_with(notes[-1], notes)

            # O21: the realm's own cookies, without Kafbat's SESSION and without any stand-in cookie
            relogin = self._jar_copy(b1, 'p20-sso-relogin', drop_path_prefix='/realms/pingstub/')
            trail21 = []
            response, url = self.follow(relogin, self.base + '/oauth2/authorization/' + REGISTRATION, trail21)
            kind21 = 'ok' if url.startswith(self.base) and response.status == 200 and relogin.cookie('SESSION') else 'unexpected'
            hop_to_standin = any('/realms/pingstub/' in path for _, path in trail21)
            notes.append('O21 disable.sso-relogin: %s %s at %s; hops %s; hop to the stand-in: %s' % (
                kind21, response.status, short(url), self.hops_text(trail21), hop_to_standin))
            if kind21 != 'ok' or hop_to_standin:
                self._fail_with(notes[-1], notes)

            # O22: the deleted user's orphan realm user survives, enabled, in the viewer group, one federated link
            count22, links22, groups22, enabled22 = self._realm_user_facts(names['delete'])
            viewer_group = self.env.get('KEYCLOAK_VIEWER_GROUP') or 'KRATE_VIEWERS'
            notes.append('O22 delete.orphan: realm users named %s=%d, enabled=%s, groups=%s, federated identities=%d' % (
                names['delete'], count22, enabled22, groups22, links22))
            if count22 != 1 or enabled22 is not True or groups22 != [viewer_group] or links22 != 1:
                self._fail_with(notes[-1], notes)

            # O23: re-provisioning the same username/e-mail at the stand-in collides; the orphan is unchanged.
            # registered for cleanup BEFORE the call (see the role loop above for the same reasoning).
            standing['delete']['created'] = True
            try:
                self.stub('add-user', names['delete'], VIEWERS)
            except RuntimeError as error:
                fail('precondition: re-add stand-in user %s: %s' % (names['delete'], error))
            reprov = self.brokered_login(names['delete'], 'p20-reprovision')
            count23, links23, groups23, _enabled23 = self._realm_user_facts(names['delete'])
            landed23 = reprov.get('landed') or ''
            notes.append('O23 delete.reprovision: %s %s at %s (%s); orphan afterwards users=%d links=%d groups=%s' % (
                reprov['kind'], reprov.get('status'), landed23, reprov.get('page'), count23, links23, groups23))
            if reprov['kind'] != 'error' or reprov.get('status') != 409 or not landed23.endswith('/login-actions/first-broker-login') \
                    or 'already exists' not in (reprov.get('page') or '') or count23 != 1 or links23 != 1 or groups23 != [viewer_group]:
                self._fail_with(notes[-1], notes)

            # O24, O25: the Krate-side two-step beats an upstream-enabled user
            self.stub('enable-user', names['revoke'])
            standing['revoke']['disabled'] = False
            rc_disable, out_disable, err_disable = p2.run(
                [os.path.join(self.edition, 'krate'), 'identity', 'users', 'disable', names['revoke']], timeout=60)
            if rc_disable != 0:
                self._fail_with('krate identity users disable %s failed (rc %s): %s' % (
                    names['revoke'], rc_disable, (err_disable or out_disable).strip()[-160:]), notes)
            krate_disabled = True
            since_ms = int(p2.time.time() * 1000) - 5000
            attempt = self.brokered_login(names['revoke'], 'p20-revoke-check')
            events_idp = self._events_of_type(self.idp_keycloak(), 'IDENTITY_PROVIDER_LOGIN_ERROR', since_ms)
            matching = next((e for e in events_idp if e.get('error') == 'user_disabled'
                             and (e.get('details') or {}).get('identity_provider_identity', names['revoke']) == names['revoke']), None)
            landed24 = attempt.get('landed') or ''
            notes.append('O24 krate.revoke: %s %s at %s (%s); event IDENTITY_PROVIDER_LOGIN_ERROR/user_disabled found: %s' % (
                attempt['kind'], attempt.get('status'), landed24, attempt.get('page'), matching is not None))
            if attempt['kind'] != 'error' or attempt.get('status') != 400 or 'Account is disabled' not in (attempt.get('page') or '') \
                    or matching is None:
                self._fail_with(notes[-1], notes)

            start25 = p2.time.monotonic()
            rc_logout, out_logout, err_logout = p2.run(
                [os.path.join(self.edition, 'krate'), 'identity', 'users', 'logout', names['revoke']], timeout=60)
            cli_took = p2.time.monotonic() - start25
            if rc_logout != 0:
                self._fail_with('krate identity users logout %s failed (rc %s): %s' % (
                    names['revoke'], rc_logout, (err_logout or out_logout).strip()[-160:]), notes)

            def old_session_dead():
                probe_status = self._probe_session(s3).status
                return probe_status if probe_status != 200 else None

            last_status, logout_elapsed = self._deadline_poll(30.0, old_session_dead, interval=0.25)
            dead_text = '%.2fs' % logout_elapsed if last_status is not None else '>30s'
            notes.append('O25 krate.revoke logout: exit %s in %.2fs; old SESSION %s after %s' % (
                rc_logout, cli_took, last_status if last_status is not None else self._probe_session(s3).status, dead_text))
            if last_status is None:
                self._fail_with(notes[-1], notes)
            rc_enable, out_enable, err_enable = p2.run(
                [os.path.join(self.edition, 'krate'), 'identity', 'users', 'enable', names['revoke']], timeout=60)
            if rc_enable != 0:
                self._fail_with('krate identity users enable %s failed (rc %s): %s' % (
                    names['revoke'], rc_enable, (err_enable or out_enable).strip()[-160:]), notes)
            krate_disabled = False
            control25 = self.brokered_login(names['revoke'], 'p20-revoke-control')
            notes.append('O25 control after enable: %s' % control25['kind'])
            if control25['kind'] != 'ok':
                self._fail_with(notes[-1], notes)

            thread.join(max(0.0, window - (p2.time.monotonic() - t0)) + 30.0)
            if thread.is_alive():
                self._fail_with('O20 window thread did not finish in time', notes)
            if thread_error:
                self._fail_with('O20 window thread raised: ' + '; '.join(thread_error), notes)
            statuses1 = sorted({a for a, _b, _t in polls})
            statuses2 = sorted({b for _a, b, _t in polls})
            last_elapsed = polls[-1][2] if polls else 0.0
            notes.append('O20 summary: %d polls over %.0fs; S1 answers %s; S2 answers %s' % (
                len(polls), last_elapsed, statuses1, statuses2))
            if len(polls) < 2 or statuses1 != [200] or statuses2 != [200] or last_elapsed < window:
                self._fail_with(notes[-1], notes)

            journal_fallback_end, journal_recovery_end, journal_end_err = self._idp_watch_journal_counts()
            if journal_end_err:
                self._fail_with('idp-watch journal counts unreadable at window end: %s' % journal_end_err, notes)
            state_end, state_end_err = self._idp_watch_state()
            if state_end_err:
                self._fail_with('idp-watch state unreadable at window end: %s' % state_end_err, notes)
            healthy_both_ends = (state_start or {}).get('state') == 'HEALTHY' == (state_end or {}).get('state')
            delta_fallback = journal_fallback_end - journal_fallback_start
            delta_recovery = journal_recovery_end - journal_recovery_start
            notes.append('watcher: HEALTHY at both ends: %s; journal deltas fallback=%+d recovery=%+d' % (
                healthy_both_ends, delta_fallback, delta_recovery))
            if not healthy_both_ends or delta_fallback != 0 or delta_recovery != 0:
                self._fail_with(notes[-1], notes)

            lifetime_note = ' (> 300s access-token lifetime)' if window >= 330 else ''
            text = ('upstream disable/delete alone left both sessions answering 200 for %.0fs%s; a realm cookie '
                    'started a new Kafbat login without the IdP; krate identity users disable -> 400 Account is '
                    'disabled / user_disabled; krate identity users logout ended the session in %s (CLI %.2fs); ' % (
                        last_elapsed, lifetime_note, dead_text, cli_took)) + '; '.join(notes)
        except Outcome as outcome:
            failure = outcome
        except Exception as error:  # a harness error (RuntimeError from self.stub, kcadm transport, ...) still restores
            failure = Outcome('FAIL', 'harness error %s: %s' % (type(error).__name__, error))
        finally:
            restore_all()
        return self._conclude_row(failure, text, restore_errors)

    def _ensure_enabled(self, username):
        """krate identity users enable NAME, raising on a non-zero exit (a restore step, run through _restore)."""
        rc, out, err = p2.run([os.path.join(self.edition, 'krate'), 'identity', 'users', 'enable', username], timeout=60)
        if rc != 0:
            raise RuntimeError('krate identity users enable %s failed (rc %s): %s' % (username, rc, (err or out).strip()[-160:]))

    def p19_outage(self):
        """Enterprise IdP outage and recovery: a dedicated
        recovery administrator (--recovery-user, separate from --local-user so P11/P22 keep an un-enrolled local
        user) signs in on the break-glass path while the stand-in is stopped, both with and without kc_idp_hint=;
        the watcher's fallback and recovery transitions are bound the same way the gate's own P22/P23 rows are."""
        recovery_name = self.args.recovery_user
        if not recovery_name or not self.args.recovery_password_env:
            fail('precondition: --recovery-user and --recovery-password-env are required')
        if self.args.local_user and recovery_name == self.args.local_user:
            fail('precondition: --recovery-user must not be --local-user (P11/P22 need that user un-enrolled)')
        recovery_pw = os.environ.get(self.args.recovery_password_env, '')
        if not recovery_pw:
            fail('precondition: %s is empty' % self.args.recovery_password_env)
        REDACT.add(recovery_pw)
        recovery_uid = self.keycloak().user_id(recovery_name)
        if not recovery_uid:
            fail('precondition: local user %s does not exist in the realm' % recovery_name)
        recovery_user = p2.User(recovery_name, ['admin'])
        recovery_user.password = recovery_pw
        recovery_user.uid = recovery_uid

        rep = self.idp_keycloak().get('identity-provider/instances/pingfederate') or {}
        if not rep.get('enabled'):
            fail('precondition: provider pingfederate must be enabled before the outage')
        state0, state0_err = self._idp_watch_state()
        if state0_err or not state0:
            fail('precondition: idp-watch state unreadable: %s' % state0_err)
        if state0.get('state') != 'HEALTHY':
            fail('precondition: idp-watch state is %r, not HEALTHY' % state0.get('state'))
        dwell = int(self.env.get('IDP_WATCH_DWELL_SECONDS') or 30)
        last_transition = self._idp_watch_last_transition()
        if last_transition:
            elapsed_since = p2.time.time() - last_transition
            if elapsed_since < dwell:
                _found, _elapsed = self._deadline_poll(
                    dwell + 15 - elapsed_since,
                    lambda: (p2.time.time() - (self._idp_watch_last_transition() or 0)) >= dwell or None)

        outage_name = 'ping-out-%s' % self.run_id
        notes = []
        restore_errors = []
        text = ''
        failure = None
        try:
            # the restore always tries to delete the stand-in user (below), not gated on add-user's own
            # success — a failure after the account exists (group assignment) must still be cleaned up;
            # _restore_stub_user tolerates stub_idp.sh's "no stub user NAME" when nothing was actually made.
            try:
                self.stub('add-user', outage_name, VIEWERS)
            except RuntimeError as error:
                fail('precondition: stand-in user %s: %s' % (outage_name, error))

            # baseline facts
            admin_browser = self.signed_in('ping-admin', 'p19-adminset')
            admin_set = self.permissions_of(admin_browser)
            session = self.signed_in(outage_name, 'p19-session').cookie('SESSION')
            cid_keycloak = p2.service_container(self.project, 'keycloak')
            cid_watch = self._idp_watch_cid()
            kc_started_before, kc_restarts_before = self._container_facts(cid_keycloak)
            watch_started_before, watch_restarts_before = self._container_facts(cid_watch)
            journal_fallback_before, journal_recovery_before, journal_before_err = self._idp_watch_journal_counts()
            if journal_before_err:
                fail('precondition: idp-watch journal counts unreadable: %s' % journal_before_err)
            secret_sha_before = self._env_secret_sha('PING_KEYCLOAK_CLIENT_SECRET')
            notes.append('baseline: %s session answers %s; keycloak StartedAt=%s RestartCount=%s; administrator set %d entries' % (
                outage_name, self._probe_session(session).status, kc_started_before, kc_restarts_before, len(admin_set)))

            # a fresh browser posts the stand-in password up to its 302 (not followed): the callback is held
            browser = p2.Browser(self, 'p19-backchannel')
            trail = []
            response, url = self.start_login(browser, trail)
            action = self.stub_form(response, url)
            posted = browser.form(action, {'username': outage_name, 'password': self.stub_pw, 'credentialId': ''})
            if posted.status != 302 or not posted.location:
                fail('precondition: the stand-in did not redirect after the password post: %s' % posted.status)
            callback_url = urllib.parse.urljoin(action, str(posted.location))

            # enabled_mid/fallback_since_stop/banner_text/fallback_elapsed are not pre-seeded with None here:
            # nothing reads them before their own unconditional first assignment further down (the success-only
            # `text = (...)` that reads fallback_elapsed/fallback_since_stop again, much further below, only runs
            # after that first assignment already ran, since a raise anywhere in between is caught by this row's
            # own outer except before reaching it).
            # t_stop_cmd is stamped BEFORE the stop call itself (the walk's own anchor: "21.8s (since
            # t_stop_cmd) / 20.6s (since t_stop_done)"); t_stop_done right after stop_stub_idp() returns (the
            # anchor p22_fallback uses as its own start_t). Both are reported; assertions use t_stop_done.
            t_stop_cmd = p2.time.monotonic()
            t_stop_cmd_wall = p2.time.time()
            # This inner try/finally does ONLY the outage window (stop the stand-in, probe it, wait for
            # fallback, run the break-glass logins) and its finally ONLY starts the stand-in back up and stamps
            # t_start; the recovery assertions run AFTER this block (in the outer try body), so they still execute
            # when the body up to here passed. The watcher settle and the stand-in/realm user deletes are NOT
            # here: they run unconditionally in the OUTER finally below, so a failure anywhere in the body still
            # leaves the watcher settled before this row returns (never inherited by P22/P24).
            try:
                self.stop_stub_idp()
                t_stop_done = p2.time.monotonic()
                t_stop_done_wall = p2.time.time()

                # PRE-FALLBACK probes, back to back, cheap HTTP only (no kcadm call between them)
                back_response = browser.request('GET', callback_url, headers={'Accept': 'text/html, application/json'})
                trail.append((back_response.status, short(callback_url)))
                regime_kind, regime_detail, _banner = self._regime()
                if regime_kind != 'broker-303':
                    fail('O14: the callback probe landed after the fallback (regime %s: %s), not pre-fallback as required' % (
                        regime_kind, regime_detail))
                notes.append('O14 back-channel: HTTP %s at %s; regime after this probe: %s (%s)' % (
                    back_response.status, short(callback_url), regime_kind, regime_detail))
                if back_response.status != 500:
                    self._fail_with('expected HTTP 500 at the broker endpoint, got %s' % back_response.status, notes)

                regime_default_kind, regime_default_detail, _banner2 = self._regime()
                notes.append('default path: %s' % regime_default_detail)
                if regime_default_kind != 'broker-303':
                    self._fail_with(notes[-1], notes)

                browser2 = p2.Browser(self, 'p19-frontchannel')
                trail2 = []
                front_error = None
                try:
                    idp_url = self._until_idp(browser2, trail2)
                    browser2.request('GET', idp_url)
                except Exception as error:
                    front_error = error
                notes.append('front-channel: raised %s' % (
                    '%s: %s' % (type(front_error).__name__, front_error) if front_error else 'NOTHING (unexpected: it should have failed to connect)'))
                if front_error is None:
                    self._fail_with(notes[-1], notes)

                # Both windows are anchored at the STOP, not at "now minus a margin" taken after the probes
                # above already ran (which could slide past the actual event as the probes take their own time).
                since_ms = int(t_stop_cmd_wall * 1000) - 2000
                log_lines = self._container_log(cid_keycloak, t_stop_cmd_wall - 1, r'Failed to make identity provider oauth callback')
                events14 = self._events_of_type(self.idp_keycloak(), 'IDENTITY_PROVIDER_LOGIN_ERROR', since_ms)
                event = next((e for e in events14 if e.get('error') == 'identity_provider_login_failure'), None)
                notes.append('O14 Keycloak log holds the stable prefix: %s; event identity_provider_login_failure found: %s' % (
                    bool(log_lines), event is not None))
                if not log_lines or event is None:
                    self._fail_with(notes[-1], notes)

                # FALLBACK: poll regime() once per second, bound 25.0s from t_stop_done (the P22 bound:
                # the deadline is explicitly anchored at t_stop_done, not at the moment this call happens to run).
                # the last observed regime (kind, detail) and the number of probes made are tracked so a
                # poll failure names the actual cause (for example a transport error such as an SSLError) instead
                # of just "did not occur".
                # two single-purpose mutable cells (not one [str, int] list/dict, which would still infer a
                # str|int union value type) so '%s'/'%d' below each format a single, statically known type.
                fallback_last_regime = ['(no probe yet)']
                fallback_probe_count = [0]

                def fallback_found():
                    kind_poll, detail_poll, banner_poll = self._regime()
                    fallback_last_regime[0] = '%s: %s' % (kind_poll, detail_poll)
                    fallback_probe_count[0] += 1
                    # (True,) / (False,) marks "reached local-form-200" regardless of the banner's own presence;
                    # a bare False/None from _regime() (kind not yet local-form-200) must not stop the poll.
                    return (banner_poll,) if kind_poll == 'local-form-200' else None

                banner_found, fallback_elapsed = self._deadline_poll(25.0, fallback_found, interval=1.0, start=t_stop_done)
                if banner_found is None:
                    self._fail_with('fallback to the local form did not occur within 25.0s (since t_stop_done); '
                                     '%d probe(s); last regime observed: %s' % (
                                         fallback_probe_count[0], fallback_last_regime[0]), notes)
                banner_present = banner_found[0]
                banner_text = 'present' if banner_present else 'ABSENT'
                enabled_mid = (self.idp_keycloak().get('identity-provider/instances/pingfederate') or {}).get('enabled')
                last_transition_mid = self._idp_watch_last_transition()
                fallback_since_stop = (last_transition_mid - t_stop_done_wall) if last_transition_mid else None
                fallback_since_stop_text = self._optional_seconds(fallback_since_stop)
                notes.append('fallback transition: authorize-path 200 kc-form-login at %.1fs (since t_stop_done, bound <= 25.0s; '
                             't_stop_cmd anchor: %.1fs); banner: %s; watcher clock since t_stop_done: %s' % (
                                 fallback_elapsed, p2.time.monotonic() - t_stop_cmd, banner_text, fallback_since_stop_text))
                if banner_present is not True or enabled_mid is not False:
                    self._fail_with(notes[-1], notes)

                if self._probe_session(session).status != 200:
                    self._fail_with('existing session S did not answer 200 post-fallback', notes)
                shared_status = self._shared_login_probe('p19-shared')
                notes.append('shared-login probe /api/clusters: %s (expect 302, no session)' % shared_status)
                if shared_status != 302:
                    self._fail_with(notes[-1], notes)

                # O16: the recovery administrator on the break-glass path, with and without kc_idp_hint=
                rec1 = self._local_login(recovery_user, True, 'p19-recovery-1-hint')
                notes.append('O16 local login 1 WITH hint (enrolment/password update): %s %s' % (rec1['kind'], rec1.get('detail', '')))
                if rec1['kind'] != 'ok':
                    self._fail_with(notes[-1], notes)
                rec2 = self._local_login(recovery_user, True, 'p19-recovery-2-hint')
                if rec2['kind'] == 'ok':
                    perms2 = self.permissions_of(rec2['browser'])
                    mappings = self.idp_keycloak().get('users/%s/role-mappings' % recovery_uid) or {}
                    client_roles = sorted(mappings.get('clientMappings') or {})
                    groups2 = sorted(g.get('name') for g in (self.keycloak().get('users/%s/groups' % recovery_uid) or []))
                    admin_group = self.env.get('KEYCLOAK_ADMIN_GROUP') or 'KRATE_ADMINS'
                    notes.append('O16 local login 2 WITH hint (OTP): ok; permissions equal to ping-admin set: %s; '
                                 'client mappings %s (realm-management absent: %s); groups %s' % (
                                     perms2 == admin_set, client_roles, 'realm-management' not in client_roles, groups2))
                    if perms2 != admin_set or 'realm-management' in client_roles or groups2 != [admin_group]:
                        self._fail_with(notes[-1], notes)
                else:
                    self._fail_with('O16 local login 2 WITH hint: %s %s' % (rec2['kind'], rec2.get('detail', '')), notes)

                # no hand-made TOTP step-boundary sleep here. p2.User.code() (phase2_kafbat.py:330-345)
                # already tracks which 30s counter it last handed out per user (self.used) and sleeps itself
                # until a FRESH step when the current one was already used or is within 3s of expiring, so a
                # second hand-made wait on top of it only duplicates (and could still race) that logic.
                rec3 = self._local_login(recovery_user, False, 'p19-recovery-3-nohint')
                notes.append('O16 local login 3 WITHOUT hint (automatic fallback path): %s' % rec3['kind'])
                if rec3['kind'] != 'ok':
                    self._fail_with(notes[-1], notes)

                # O15: not before t_stop_done + 60s
                wait_more = max(0.0, 60.0 - (p2.time.monotonic() - t_stop_done))
                if wait_more:
                    p2.time.sleep(wait_more)
                kc_started_mid, kc_restarts_mid = self._container_facts(cid_keycloak)
                rc_status, out_status, err_status = p2.run(
                    [os.path.join(self.edition, 'krate'), 'identity', 'status'], timeout=60)
                notes.append('O15 at t_stop_done+60s: keycloak StartedAt/RestartCount unchanged: %s; krate identity status exit=%s' % (
                    (kc_started_mid, kc_restarts_mid) == (kc_started_before, kc_restarts_before), rc_status))
                if (kc_started_mid, kc_restarts_mid) != (kc_started_before, kc_restarts_before) or rc_status != 0:
                    self._fail_with('O15 krate identity status/keycloak check failed: %s' % (
                        (err_status or out_status).strip()[-160:]), notes)
            finally:
                self._restore(restore_errors, 'start stub IdP', self.start_stub_idp)
                t_start = p2.time.monotonic()
                t_start_wall = p2.time.time()

            if restore_errors:
                self._fail_with('restore failed (start_stub_idp): ' + '; '.join(restore_errors), notes)

            # RECOVERY: poll regime() until broker-303, bound 45.0s from t_start (the P23 bound: anchored
            # explicitly at t_start, the moment start_stub_idp() returned, not at whenever this call happens to
            # run). the last observed regime (kind, detail) and probe count are tracked the same way the
            # fallback poll above does, so a poll failure names the actual last-seen cause.
            # two single-purpose mutable cells (not one [str, int] list/dict, which would still infer a str|int
            # union value type) so '%s'/'%d' below each format a single, statically known type.
            recovery_last_regime = ['(no probe yet)']
            recovery_probe_count = [0]

            def recovery_found():
                kind_poll, detail_poll, _banner_poll = self._regime()
                recovery_last_regime[0] = '%s: %s' % (kind_poll, detail_poll)
                recovery_probe_count[0] += 1
                return kind_poll == 'broker-303' or None

            recovered, recovery_elapsed = self._deadline_poll(45.0, recovery_found, interval=1.0, start=t_start)
            if recovered is None:
                self._fail_with('recovery did not occur within 45.0s (since t_start); %d probe(s); last regime '
                                 'observed: %s' % (recovery_probe_count[0], recovery_last_regime[0]), notes)
            rep_after_recovery = self.idp_keycloak().get('identity-provider/instances/pingfederate') or {}
            if not rep_after_recovery.get('enabled'):
                self._fail_with('expected provider enabled=True after recovery, got %s' % rep_after_recovery.get('enabled'), notes)
            last_transition_after = self._idp_watch_last_transition()
            recovery_since_start = (last_transition_after - t_start_wall) if last_transition_after else None
            recovery_since_start_text = self._optional_seconds(recovery_since_start)
            notes.append('recovery transition: authorize-path 303 at %.1fs (since t_start, bound <= 45.0s); watcher clock: %s' % (
                recovery_elapsed, recovery_since_start_text))

            # O17: the first ok brokered sign-in of the outage user within 120s of t_start. retry ONLY
            # while the reason is "the stand-in is not answering yet" — a transport error (brokered_login's HTTP
            # calls can raise urllib/socket errors right after the restart, before the stand-in is actually
            # listening), or stub_form's own "expected the stand-in login form" Outcome (the stand-in answered
            # something other than its login form, which right after a restart still means "not up yet"). ANY
            # OTHER outcome — kind 'error' (a realm-side refusal), 'kafbat-refused', or 'unexpected' (the stand-in
            # itself refusing the credentials, per brokered_login's own docstring) — is a real answer, not a
            # not-yet, and ends the poll immediately instead of retrying for the rest of the 120s budget.
            o17_last_reason = ['(no attempt yet)']
            o17_ended = []  # [] while still retryable; [(kind, status, page)] once a definitive answer arrived

            def o17_not_yet(detail):
                o17_last_reason[0] = detail

            def o17_step():
                try:
                    result = self.brokered_login(outage_name, 'p19-recovery-check')
                except Outcome as attempt_outcome:
                    if 'expected the stand-in login form' in attempt_outcome.text:
                        o17_not_yet('stand-in not answering yet (stub_form): %s' % attempt_outcome.text)
                        return None
                    o17_ended.append(('Outcome', attempt_outcome.status, attempt_outcome.text))
                    return True
                except Exception as attempt_error:  # a transport/connection error IS "not answering yet"
                    o17_not_yet('stand-in not answering yet (%s): %s' % (
                        type(attempt_error).__name__, attempt_error))
                    return None
                if result['kind'] == 'ok':
                    o17_ended.append(('ok', result.get('status'), result.get('page')))
                    return True
                # kind in (error, kafbat-refused, unexpected): a definitive answer, not a "not yet" — stop at once
                o17_ended.append((result['kind'], result.get('status'), result.get('detail') or result.get('page') or ''))
                return True

            # o17_within_bound is None when the final attempt finishes after the 120s deadline; require both a
            # within-bound poll completion and an 'ok' terminal outcome in o17_ended.
            o17_within_bound, recovered_elapsed = self._deadline_poll(120.0, o17_step, interval=5.0, start=t_start)
            if o17_ended:
                end_kind, end_status, end_page = o17_ended[-1]
                o17_last_reason[0] = '%s status=%s page=%s' % (end_kind, end_status, end_page)
            notes.append('O17: first ok brokered sign-in of %s at %.1fs (bound <= 120.0s, since t_start); last reason: %s' % (
                outage_name, recovered_elapsed, o17_last_reason[0]))
            if not o17_within_bound or not o17_ended or o17_ended[-1][0] != 'ok':
                self._fail_with(notes[-1], notes)

            # O18: ping-viewer signs in (the stand-in realm, users and secrets survived)
            survive = self.brokered_login('ping-viewer', 'p19-survive-check')
            notes.append('O18 ping-viewer signs in after the restart: %s' % survive['kind'])
            if survive['kind'] != 'ok':
                self._fail_with(notes[-1], notes)
            if self._probe_session(session).status != 200:
                fail('; '.join(notes) + '; existing session S did not answer 200 after recovery')

            # watcher/secret invariants
            kc_started_after, kc_restarts_after = self._container_facts(cid_keycloak)
            watch_started_after, watch_restarts_after = self._container_facts(cid_watch)
            journal_fallback_after, journal_recovery_after, journal_after_err = self._idp_watch_journal_counts()
            if journal_after_err:
                fail('; '.join(notes) + '; idp-watch journal counts unreadable at end: %s' % journal_after_err)
            secret_sha_after = self._env_secret_sha('PING_KEYCLOAK_CLIENT_SECRET')
            delta_fallback = journal_fallback_after - journal_fallback_before
            delta_recovery = journal_recovery_after - journal_recovery_before
            kc_unchanged = (kc_started_after, kc_restarts_after) == (kc_started_before, kc_restarts_before)
            watch_unchanged = (watch_started_after, watch_restarts_after) == (watch_started_before, watch_restarts_before)
            notes.append('watcher/secret invariants: journal deltas fallback=%+d recovery=%+d (expect +1/+1); '
                         'secret sha256 unchanged: %s; keycloak unchanged: %s; idp-watch unchanged: %s' % (
                             delta_fallback, delta_recovery, secret_sha_before == secret_sha_after, kc_unchanged, watch_unchanged))
            if delta_fallback != 1 or delta_recovery != 1 or secret_sha_before != secret_sha_after or not kc_unchanged or not watch_unchanged:
                self._fail_with(notes[-1], notes)

            text = ('fallback path %.1fs / watcher clock %s after the stop; recovery path %.1fs / watcher clock %s '
                    'after the start; first ok sign-in at %.1fs; journal deltas fallback=+1 recovery=+1; secret '
                    'sha256 unchanged; O14: HTTP 500 at .../broker/pingfederate/endpoint') % (
                fallback_elapsed, fallback_since_stop_text, recovery_elapsed, recovery_since_start_text,
                recovered_elapsed) + '; ' + '; '.join(notes)
        except Outcome as outcome:
            failure = outcome
        except Exception as error:  # a harness error (RuntimeError from self.stub, kcadm transport, ...) still restores
            failure = Outcome('FAIL', 'harness error %s: %s' % (type(error).__name__, error))
        finally:
            # ALWAYS run a bounded settle after the stand-in is back up, regardless of whether the body
            # above passed or failed partway: the rows that follow (P24, P22) must never inherit a watcher still
            # in FALLBACK or inside its dwell. A settle that does not complete in time is a restore error (it
            # joins restore_errors like every other step here), never silently skipped.
            def settled():
                rep_now = self.idp_keycloak().get('identity-provider/instances/pingfederate') or {}
                state_now, _err = self._idp_watch_state()
                last_now = self._idp_watch_last_transition()
                if rep_now.get('enabled') is True and (state_now or {}).get('state') == 'HEALTHY' \
                        and last_now is not None and p2.time.time() - last_now >= dwell:
                    return True
                return None

            def settle_or_raise():
                settled_ok, _settled_elapsed = self._deadline_poll(45.0 + dwell + 15, settled, interval=1.0)
                if settled_ok is None:
                    raise RuntimeError('the watcher did not settle to HEALTHY (provider enabled, past its dwell) '
                                       'before the row returned')

            self._restore(restore_errors, 'settle the watcher after the outage', settle_or_raise)
            self._restore(restore_errors, 'delete realm user %s' % outage_name, self._delete_realm_user_named, outage_name)
            self._restore_stub_user(restore_errors, 'delete stand-in user %s' % outage_name, outage_name)
        return self._conclude_row(failure, text, restore_errors)

    def _until_idp(self, browser, trail):
        """Follow Kafbat -> realm -> broker login up to (not including) the redirect to the IdP's own authorize
        URL; returns that URL unrequested."""
        url = self.base + '/oauth2/authorization/' + REGISTRATION
        idp = self.stub_realm + '/protocol/openid-connect/auth'
        for _ in range(MAX_HOPS):
            if url.startswith(idp):
                return url
            response = browser.request('GET', url, headers={'Accept': 'text/html'})
            trail.append((response.status, short(url)))
            if response.status in (301, 302, 303) and response.location:
                url = urllib.parse.urljoin(url, response.location)
                continue
            raise RuntimeError('the chain stopped before the IdP: %s %s' % (response.status, short(url)))
        raise RuntimeError('more than %d redirects' % MAX_HOPS)

    @staticmethod
    def _container_log(container, since_epoch, pattern):
        """Lines of `docker logs --since` (stdout and stderr) matching `pattern`, since an epoch timestamp. Raises
        RuntimeError when the container cannot be found or `docker logs` itself fails: a log that cannot be
        read must never read as "no line" (an empty list would pass both "the line IS present" and "the line is
        ABSENT" assertions the same way a real empty window does), so an unreadable log is a row failure instead."""
        if not container:
            raise RuntimeError('no container id given to _container_log')
        since_iso = p2.time.strftime('%Y-%m-%dT%H:%M:%SZ', p2.time.gmtime(since_epoch))
        rc, out, err = p2.docker('logs', '--since', since_iso, container, timeout=60)
        if rc != 0:
            raise RuntimeError('docker logs %s failed (rc %s): %s' % (container, rc, (err or '').strip()[-160:]))
        rx = re.compile(pattern)
        return [line for line in (out + err).splitlines() if rx.search(line)]

    def _shared_login_probe(self, label):
        """The K8 shared-login sequence (GET /login, XSRF, POST /login and POST /api/config/authentication with
        the shared Kafbat credentials from .env), then the /api/clusters status with that browser's jar (302 = no
        session)."""
        browser = p2.Browser(self, label)
        browser.request('GET', self.base + '/login', headers={'Accept': 'text/html'})
        token = browser.xsrf()
        user = self.env.get('KAFKA_UI_USER') or 'admin'
        password = self.env.get('KAFKA_UI_PASSWORD') or secrets.token_urlsafe(16)
        REDACT.add(password)
        browser.form(self.base + '/login', {'username': user, 'password': password, '_csrf': token or ''},
                    {'X-XSRF-TOKEN': token} if token else {})
        browser.api('POST', '/api/config/authentication', raw=urllib.parse.urlencode(
            {'username': user, 'password': password}).encode(), content_type='application/x-www-form-urlencoded')
        return browser.api('GET', '/api/clusters').status

    def p24_flapping(self):
        """Flapping suppression: a brief IdP outage shorter than failure threshold must not trigger fallback."""
        rep = self.idp_keycloak().get('identity-provider/instances/pingfederate') or {}
        if not rep.get('enabled'):
            fail('precondition: provider pingfederate must be enabled before flapping test')

        self.stop_stub_idp()
        try:
            p2.time.sleep(4)
        finally:
            self.start_stub_idp()

        rep_after = self.idp_keycloak().get('identity-provider/instances/pingfederate') or {}
        if not rep_after.get('enabled'):
            fail(f'provider pingfederate was disabled during brief outage (flapping suppression failed); enabled={rep_after.get("enabled")}')

        b = p2.Browser(self, 'flapping-check')
        response = b.request('GET', self.base + '/oauth2/authorization/' + REGISTRATION, headers={'Accept': 'text/html'})
        if response.status not in (302, 303) or not response.location:
            fail(f'Kafbat did not redirect to realm: HTTP {response.status}')
        auth_resp = b.request('GET', response.location)
        if auth_resp.status != 303 or not short(auth_resp.location or '').endswith('/broker/pingfederate/login'):
            fail(f'default path did not stay 303 -> /broker/pingfederate/login; got HTTP {auth_resp.status} {short(auth_resp.location or "")}')

        text = 'stub IdP stopped for 4s (< failure threshold); provider remained enabled=True; authorization path remained 303 -> /broker/pingfederate/login'
        return 'PASS', text

    def p22_fallback(self):
        """IdP outage: reachability watcher detects failure and sets enabled=false; local username/password form taken."""
        self.stop_stub_idp()
        start_t = p2.time.time()
        timeout_bound = 25.0
        fallback_found = False
        last_status = None
        last_loc = None
        form_resp = None
        form_browser = None

        while p2.time.time() - start_t < timeout_bound:
            b = p2.Browser(self, 'p22-poll')
            resp = b.request('GET', self.base + '/oauth2/authorization/' + REGISTRATION, headers={'Accept': 'text/html'})
            if resp.status in (302, 303) and resp.location:
                auth_resp = b.request('GET', resp.location)
                last_status = auth_resp.status
                last_loc = short(auth_resp.location or '')
                if auth_resp.status == 200 and 'kc-form-login' in auth_resp.text:
                    fallback_found = True
                    form_resp = auth_resp
                    form_browser = b
                    break
            p2.time.sleep(1)

        elapsed = p2.time.time() - start_t
        if not fallback_found or not form_resp or not form_browser:
            fail(f'fallback to local form did not occur within {timeout_bound}s (last response: HTTP {last_status} {last_loc})')

        rep = self.idp_keycloak().get('identity-provider/instances/pingfederate') or {}
        if rep.get('enabled') is not False:
            fail(f'expected provider pingfederate enabled=False in Keycloak; got {rep.get("enabled")}')

        if 'id="kc-idp-fallback-warning"' not in form_resp.text:
            fail('warning banner #kc-idp-fallback-warning not found in login form DOM')
        if 'Corporate SSO is unavailable' not in form_resp.text:
            fail('warning text not found in fallback banner')

        if not self.args.local_user or not self.local_pw:
            fail('precondition: --local-user and local password required for P22')
        action = p2.form_action(form_resp.text)
        if not action:
            fail('login form has no action URL')
        posted = form_browser.form(action, {'username': self.args.local_user, 'password': self.local_pw, 'credentialId': ''})
        location = posted.location or ''
        step = re.search(r'execution=([A-Z_]+)', location)
        ok_local = posted.status in (302, 303) and ('login-actions/required-action' in location or step is not None or 'session' in location.lower())
        if not ok_local:
            fail(f'local admin {self.args.local_user} login on fallback form failed: HTTP {posted.status} {short(location)} ({p2.page_message(posted.text)})')

        text = (f'outage detected in {elapsed:.1f}s (bound <= {timeout_bound}s); provider enabled=False; '
                f'warning banner #kc-idp-fallback-warning rendered; local admin {self.args.local_user} accepted on local form (HTTP {posted.status})')
        return 'PASS', text

    def p26_reconcile_idempotence(self):
        """Reconciliation idempotence: krate auth apply and krate identity up while provider is disabled must not clobber disabled state."""
        rep = self.idp_keycloak().get('identity-provider/instances/pingfederate') or {}
        if rep.get('enabled') is not False:
            fail(f'precondition: provider must be disabled before P26; got enabled={rep.get("enabled")}')

        rc1, out1, err1 = p2.run([os.path.join(self.edition, 'krate'), 'auth', 'apply'], timeout=120)
        if rc1 != 0:
            fail(f'krate auth apply failed (rc {rc1}): {(err1 or out1).strip()[-160:]}')

        rc2, out2, err2 = p2.run([os.path.join(self.edition, 'krate'), 'identity', 'up'], timeout=120)
        if rc2 != 0:
            fail(f'krate identity up failed (rc {rc2}): {(err2 or out2).strip()[-160:]}')

        rep_after = self.idp_keycloak().get('identity-provider/instances/pingfederate') or {}
        if rep_after.get('enabled') is not False:
            fail(f'krate auth apply / krate identity up clobbered disabled provider; enabled is now {rep_after.get("enabled")}')

        text = 'both krate auth apply and krate identity up executed while provider disabled; provider remained enabled=False'
        return 'PASS', text

    def p27_break_glass_parity(self):
        """Break-glass parity: ?kc_idp_hint= returns 200 kc-form-login in disabled state as well as enabled state."""
        b = p2.Browser(self, 'break-glass-parity')
        resp = b.request('GET', self.base + '/oauth2/authorization/' + REGISTRATION, headers={'Accept': 'text/html'})
        if resp.status not in (302, 303) or not resp.location:
            fail(f'Kafbat did not redirect to realm: HTTP {resp.status}')
        auth_url = resp.location
        hint_resp = b.request('GET', auth_url + '&kc_idp_hint=')
        if hint_resp.status != 200 or 'kc-form-login' not in hint_resp.text:
            fail(f'?kc_idp_hint= in disabled state returned HTTP {hint_resp.status} (expected 200 kc-form-login)')

        text = '?kc_idp_hint= returns 200 kc-form-login in disabled state (parity with enabled state in P11)'
        return 'PASS', text

    def p23_recovery(self):
        """IdP restored: reachability watcher observes recovery, satisfies dwell, and re-enables provider."""
        self.start_stub_idp()
        start_t = p2.time.time()
        timeout_bound = 45.0
        recovered = False
        last_status = None
        last_loc = None

        while p2.time.time() - start_t < timeout_bound:
            b = p2.Browser(self, 'p23-poll')
            resp = b.request('GET', self.base + '/oauth2/authorization/' + REGISTRATION, headers={'Accept': 'text/html'})
            if resp.status in (302, 303) and resp.location:
                auth_resp = b.request('GET', resp.location)
                last_status = auth_resp.status
                last_loc = short(auth_resp.location or '')
                if auth_resp.status == 303 and short(auth_resp.location or '').endswith('/broker/pingfederate/login'):
                    recovered = True
                    break
            p2.time.sleep(1)

        elapsed = p2.time.time() - start_t
        if not recovered:
            fail(f'recovery did not occur within {timeout_bound}s (last response: HTTP {last_status} {last_loc})')

        rep = self.idp_keycloak().get('identity-provider/instances/pingfederate') or {}
        if not rep.get('enabled'):
            fail(f'expected provider pingfederate enabled=True in Keycloak; got {rep.get("enabled")}')

        admin = self.brokered_login('ping-admin', 'p23-ping-admin')
        if admin['kind'] != 'ok':
            fail(f'brokered sign-in after recovery failed: {admin["kind"]} ({admin.get("detail", "")})')

        text = (f'recovery detected in {elapsed:.1f}s (bound <= {timeout_bound}s); provider enabled=True; '
                f'path returned to 303 /broker/pingfederate/login; brokered sign-in of ping-admin succeeded')
        return 'PASS', text

    def p25_watcher_fault(self):
        """Watcher fault: stopping idp-watch container warns of stale heartbeat; restart preserves state; reset restores steady state."""
        cid = p2.service_container(self.project, 'idp-watch')
        if not cid:
            fail('precondition: idp-watch container not found')

        # Thread 6: capture actual persisted watcher state before stopping
        rc, state_pre, _ = p2.docker('exec', cid, 'cat', '/var/run/idp_watch/state.json')
        if rc != 0:
            fail('failed to read state.json before stopping watcher')
        pre_data = json.loads(state_pre)
        saved_ts = pre_data.get('last_transition_ts')

        # Thread 6: set a distinct state property (pause the watcher)
        rc, _, err = p2.run([os.path.join(self.edition, 'krate'), 'identity', 'idp-watch', 'pause'], timeout=30)
        if rc != 0:
            fail(f'failed to pause idp-watch: {(err or "").strip()[-160:]}')
        p2.time.sleep(1)

        # Thread 5 + Thread 6: wrap stopped-watcher inspection in try...finally
        try:
            rc, _, err = p2.docker('stop', '-t', '2', cid)
            if rc != 0:
                fail(f'docker stop idp-watch failed: {err}')

            rc, out, err_out = p2.run([os.path.join(self.edition, 'krate'), 'identity', 'status'], timeout=30)
            combined = (out or '') + '\n' + (err_out or '')
            warned = 'idp-watch' in combined and ('not running' in combined or 'stale' in combined or 'offline' in combined)
            if not warned:
                fail(f'identity status did not warn of stopped idp-watch; got: {combined.strip()[-300:]}')

            rc, _, err = p2.docker('start', cid)
            if rc != 0:
                fail(f'docker start idp-watch failed: {err}')
            p2.time.sleep(2)

            # Thread 6: verify persisted state after restart
            rc, state_post, _ = p2.docker('exec', cid, 'cat', '/var/run/idp_watch/state.json')
            if rc != 0:
                fail('failed to read state.json after restarting watcher')
            post_data = json.loads(state_post)

            # Assert persisted state is preserved
            if post_data.get('last_transition_ts') != saved_ts:
                fail(f'last_transition_ts changed: was {saved_ts}, now {post_data.get("last_transition_ts")}')
            if post_data.get('paused') is not True:
                fail('paused flag not preserved across restart')
        finally:
            # Thread 5: guaranteed restart and unpause in finally block
            p2.docker('start', cid)
            p2.time.sleep(1)
            p2.run([os.path.join(self.edition, 'krate'), 'identity', 'idp-watch', 'resume'], timeout=30)

        p2.time.sleep(2)

        # Thread 6: reset
        rc, rout, rerr = p2.run([os.path.join(self.edition, 'krate'), 'identity', 'idp-watch', 'reset'], timeout=30)
        if rc != 0:
            fail(f'krate identity idp-watch reset failed: {(rerr or rout).strip()[-160:]}')

        rep = self.idp_keycloak().get('identity-provider/instances/pingfederate') or {}
        if not rep.get('enabled'):
            fail('provider not enabled after idp-watch reset')

        text = 'stopped watcher detected; state volume preserved across restart; persisted state (last_transition_ts, paused flag) verified; idp-watch reset restored steady state'
        return 'PASS', text

    # ── driver ──
    def login_probe(self, user):
        """One brokered sign-in for the runner (P16): kind, status, landing, page, federated identities, hops."""
        result = self.brokered_login(user, 'probe-' + user)
        uid = self.keycloak().user_id(user)
        linked = len(self.keycloak().get('users/%s/federated-identity' % uid) or []) if uid else 0
        text = '%s: %s %s at %s%s; federated identities %d; hops: %s' % (
            user, result['kind'], result.get('status', ''), result.get('landed'),
            ' (%s)' % (result.get('page') or result.get('detail')) if result.get('page') or result.get('detail') else '',
            linked, self.hops_text(result['hops']))
        print('LOGIN\t%s\t%s' % (result['kind'], evidence(text)), flush=True)
        return 0

    def _otp_user(self, name, group=VIEWERS):
        """A stand-in OTP user made with `stub('add-user', '--otp', ...)`: reads its shared password (.user-pw)
        and its own TOTP seed (.otp-<name>, base32, mode 0600) from the stub directory.
        The caller is responsible for the restore: `stub('delete-user', name)` AND removing
        `user.seed_path`, since the stand-in's own teardown does not reach into the stub directory."""
        self.stub('add-user', '--otp', name, group)
        user = p2.User(name, [group])
        user.password = self.stub_pw
        seed_path = os.path.join(self.stub_dir, '.otp-%s' % name)
        with open(seed_path, encoding='utf-8') as handle:
            seed = handle.read().strip()
        REDACT.add(seed)
        user.secret = seed
        user.seed_path = seed_path
        return user

    @staticmethod
    def _remove_otp_seed(seed_path):
        """Restore step for _otp_user: remove the .otp-<name> seed file if it is still there (os.remove raises
        FileNotFoundError when a previous restore attempt, or the row itself, already removed it; that is not an
        error here)."""
        try:
            os.remove(seed_path)
        except FileNotFoundError:
            pass

    def _stub_password_post(self, user, label):
        """Start a brokered login and post the password only to the stand-in's form; returns (browser, trail, form
        action, the response to the password post), so the caller can look for an OTP form before deciding what to
        post next."""
        browser = p2.Browser(self, label)
        trail = []
        response, url = self.start_login(browser, trail)
        action = self.stub_form(response, url)
        posted = browser.form(action, {'username': user.name, 'password': user.password, 'credentialId': ''})
        return browser, trail, action, posted

    def _stub_otp_post(self, browser, otp_page_text, code, trail):
        """Post an OTP code to the stand-in's OTP form and follow whatever comes back. Returns a brokered_login-
        shaped dict: kind ok|error|kafbat-refused|unexpected|refused, plus otp_form_again when the stand-in
        re-displayed the OTP form (the wrong-code case, O10)."""
        action = p2.form_action(otp_page_text)
        posted = browser.form(action, {'otp': code})
        if posted.status in (301, 302, 303) and posted.location:
            response, url = self.follow(browser, urllib.parse.urljoin(action, str(posted.location)), trail)
            query = urllib.parse.urlsplit(url).query
            if url.startswith(self.base + '/login') and 'error' in query:
                kind = 'kafbat-refused'
            elif url.startswith(self.realm_url) and response.status != 200:
                kind = 'error'
            elif url.startswith(self.base) and response.status == 200 and browser.cookie('SESSION'):
                kind = 'ok'
            else:
                kind = 'unexpected'
            return {'kind': kind, 'browser': browser, 'hops': trail, 'landed': short(url),
                    'page': p2.page_message(response.text), 'status': response.status}
        again = posted.status == 200 and 'name="otp"' in posted.text
        return {'kind': 'refused' if again else 'unexpected', 'browser': browser, 'hops': trail, 'status': posted.status,
                'page': p2.page_message(posted.text), 'otp_form_again': again}

    def p18_base(self, user):
        """P18 base probes: two new stand-in users with
        TOTP, posted against a run-suffixed name derived from `user` (`user` is a NAME PREFIX, not a literal
        stand-in username — both users carry the run suffix so a rerun never meets a leftover of the same name);
        printed once by the runner as a P18 row. Precondition failures raise Outcome('FAIL', ...) like a row; the
        caller (main()) prints the P18BASE line and the exit code."""
        # '<USER>-<run>' and '<USER>-f-<run>', both within ^[a-z0-9][a-z0-9._-]{0,62}$ (self.run_id is a
        # 6-hex-digit secrets.token_hex(3), so the suffix alone never breaks that pattern).
        ok_name = '%s-%s' % (user, self.run_id)
        fail_name = '%s-f-%s' % (user, self.run_id)
        notes = []
        restore_errors = []
        text = ''
        failure = None
        ok_user = None
        fail_user = None
        ok_attempted = False
        fail_attempted = False
        try:
            # registered for cleanup BEFORE each _otp_user call, not gated on ok_user/fail_user ending up
            # bound — _otp_user's own add-user can fail AFTER the stand-in account exists (the group assignment
            # step), which would otherwise leave ok_user/fail_user None and skip the restore below entirely.
            ok_attempted = True
            ok_user = self._otp_user(ok_name)
            fail_attempted = True
            fail_user = self._otp_user(fail_name)
            # O9 control: the correct code
            browser, trail, _action, posted = self._stub_password_post(ok_user, 'p18b-control')
            asked_otp = posted.status == 200 and 'name="otp"' in posted.text
            notes.append('O9 control: password posted -> %s; OTP form shown: %s' % (posted.status, asked_otp))
            if not asked_otp:
                self._fail_with(notes[-1], notes)
            result9 = self._stub_otp_post(browser, posted.text, ok_user.code(), trail)
            notes.append('O9 control result: %s %s at %s' % (result9['kind'], result9.get('status'), result9.get('landed')))
            if result9['kind'] != 'ok':
                self._fail_with(notes[-1], notes)

            # O10 wrong-otp: a code outside the one-step look-ahead window
            browser2, trail2, _action2, posted2 = self._stub_password_post(fail_user, 'p18b-wrong-otp')
            asked_otp2 = posted2.status == 200 and 'name="otp"' in posted2.text
            if not asked_otp2:
                fail('; '.join(notes) + '; O10 wrong-otp: OTP form not shown (%s %s)' % (posted2.status, p2.page_message(posted2.text)))
            valid = {p2.totp(fail_user.secret, int(p2.time.time() // 30) + d) for d in (-1, 0, 1)}
            wrong = next(c for c in ('000000', '111111', '222222', '999999') if c not in valid)
            since_wrong = p2.time.time()
            result10 = self._stub_otp_post(browser2, posted2.text, wrong, trail2)
            clusters_after10 = browser2.api('GET', '/api/clusters').status
            count10 = len(self.keycloak().get('users', 'username=' + fail_name, 'exact=true') or [])
            stand_in_cid = self.args.stub_container or ('%s-gate3-pingstub' % self.project)
            stand_in_log = self._container_log(stand_in_cid, since_wrong - 5, r'type="LOGIN_ERROR"')
            has_invalid = any('error="invalid_user_credentials"' in line for line in stand_in_log)
            notes.append('O10 wrong-otp: OTP form shown again=%s; page: %s; /api/clusters=%s; realm users named %s=%d; '
                         'stand-in log LOGIN_ERROR invalid_user_credentials: %s' % (
                             result10.get('otp_form_again'), result10.get('page'), clusters_after10, fail_name, count10, has_invalid))
            if not result10.get('otp_form_again') or 'Invalid authenticator code' not in (result10.get('page') or '') \
                    or clusters_after10 != 302 or count10 != 0 or not has_invalid:
                self._fail_with(notes[-1], notes)

            # O11 bogus-code: a fresh browser stopped before the IdP hop, then the realm's own broker endpoint
            # called with a code the IdP never issued
            browser3 = p2.Browser(self, 'p18b-bogus-code')
            trail3 = []
            idp_url = self._until_idp(browser3, trail3)
            state = urllib.parse.parse_qs(urllib.parse.urlsplit(idp_url).query)['state'][0]
            since11 = p2.time.time()
            response11 = browser3.request('GET', self.realm_url + '/broker/pingfederate/endpoint?code=bogus&state=' + urllib.parse.quote(state))
            kc_log11 = self._container_log(p2.service_container(self.project, 'keycloak'), since11 - 5, r'Unexpected response from token endpoint')
            has_400 = any('status=400' in line for line in kc_log11)
            notes.append('O11 bogus-code: HTTP %s at the broker endpoint; Keycloak log token endpoint status=400: %s' % (
                response11.status, has_400))
            if response11.status != 502 or not has_400:
                self._fail_with(notes[-1], notes)

            # O12/O13: IdP error callbacks (access_denied, server_error) answer 200 locally, no Kafbat session,
            # no credential accepted, no realm user/event created. The failing condition
            # asserts the SECURITY FACTS, not the page — status/form/banner text are evidence only; the actual
            # assertion is that the response is not a redirect to Kafbat's own callback (self.callback) and that
            # following up to MAX_HOPS redirects from it never reaches that callback either, plus the pre-existing
            # /api/clusters 302, no KEYCLOAK_IDENTITY cookie, and users/count unchanged.
            m = self.idp_keycloak()
            success_types = ('LOGIN', 'IDENTITY_PROVIDER_LOGIN', 'IDENTITY_PROVIDER_FIRST_LOGIN')

            def success_event_set(since_ms_arg):
                # The set of events of each SUCCESS type (one kcadm query per type, merged), keyed by
                # (time, type, userId, sessionId); error-type events are counted into the evidence text only.
                found = set()
                for event_type in success_types:
                    for e in self._events_of_type(m, event_type, since_ms_arg):
                        found.add((e.get('time'), e.get('type'), e.get('userId'), e.get('sessionId')))
                return found

            for label in ('access_denied', 'server_error'):
                users_before = m.get('users/count')
                since_label = int(p2.time.time() * 1000) - 1000
                success_before = success_event_set(since_label)
                browser_n = p2.Browser(self, 'p18b-idp-error-' + label)
                trail_n = []
                idp_url_n = self._until_idp(browser_n, trail_n)
                state_n = urllib.parse.parse_qs(urllib.parse.urlsplit(idp_url_n).query)['state'][0]
                url_n = self.realm_url + '/broker/pingfederate/endpoint?error=' + label + '&state=' + urllib.parse.quote(state_n)
                response_n = browser_n.request('GET', url_n, headers={'Accept': 'text/html, application/json'})
                reached_callback = response_n.status in (301, 302, 303) and (response_n.location or '').startswith(self.callback)
                if not reached_callback and response_n.status in (301, 302, 303) and response_n.location:
                    hop_trail = []
                    try:
                        _hop_response, hop_url = self.follow(browser_n, urllib.parse.urljoin(url_n, str(response_n.location)), hop_trail, hops=MAX_HOPS)
                        reached_callback = hop_url.startswith(self.callback)
                    except RuntimeError:
                        reached_callback = False  # the chain stopped or exceeded MAX_HOPS before reaching anything
                probe_n = browser_n.request('GET', self.base + '/api/clusters', headers={'Accept': 'application/json'})
                names_n = self._jar_names(browser_n)
                has_identity_cookie = any('KEYCLOAK_IDENTITY' in n for n in names_n)
                users_after = m.get('users/count')
                error_events_n = self._events_of_type(m, 'IDENTITY_PROVIDER_LOGIN_ERROR', since_label)
                success_after = success_event_set(since_label)
                new_success_events = success_after - success_before
                notes.append('O12/O13 %s: endpoint status %s; kc-form-login: %s; reached Kafbat callback: %s; '
                             '/api/clusters=%s; KEYCLOAK_IDENTITY cookie: %s; users/count %s->%s; '
                             'new success events: %d; error-type events seen: %d' % (
                                 label, response_n.status, 'kc-form-login' in (response_n.text or ''), reached_callback,
                                 probe_n.status, has_identity_cookie, users_before, users_after,
                                 len(new_success_events), len(error_events_n)))
                if reached_callback or probe_n.status != 302 or has_identity_cookie or users_before != users_after \
                        or new_success_events:
                    self._fail_with(notes[-1], notes)
            text = '; '.join(notes)
        except Outcome as outcome:
            failure = outcome
        except Exception as error:  # a harness error (RuntimeError from self.stub, kcadm transport, ...) still restores
            failure = Outcome('FAIL', 'harness error %s: %s' % (type(error).__name__, error))
        finally:
            self._restore(restore_errors, 'delete realm user %s' % ok_name, self._delete_realm_user_named, ok_name)
            self._restore(restore_errors, 'delete realm user %s' % fail_name, self._delete_realm_user_named, fail_name)
            if ok_attempted:
                self._restore_stub_user(restore_errors, 'delete stand-in user %s' % ok_name, ok_name)
            if ok_user is not None:
                self._restore(restore_errors, 'remove OTP seed for %s' % ok_name, self._remove_otp_seed, ok_user.seed_path)
            if fail_attempted:
                self._restore_stub_user(restore_errors, 'delete stand-in user %s' % fail_name, fail_name)
            if fail_user is not None:
                self._restore(restore_errors, 'remove OTP seed for %s' % fail_name, self._remove_otp_seed, fail_user.seed_path)
        return self._conclude_row(failure, text, restore_errors)

    def main(self):
        problem = self.preflight()
        if problem is not None:
            log('preflight: ' + problem)
            if self.args.login_probe:
                print('LOGIN\tFAIL\t' + evidence('precondition: ' + problem), flush=True)
                return 1
            if self.args.p18_base:
                print('P18BASE\tFAIL\t' + evidence('precondition: ' + problem), flush=True)
                return 1
            for case in CASES:
                if self.wanted(case):
                    self.results[case] = ('FAIL', evidence('precondition: ' + problem))
            return self.finish()
        if self.args.login_probe:
            try:
                return self.login_probe(self.args.login_probe)
            except Outcome as outcome:
                print('LOGIN\tFAIL\t' + evidence(outcome.text), flush=True)
                return 1
            finally:
                self.close_sessions()
        if self.args.p18_base:
            try:
                status, text = self.p18_base(self.args.p18_base)
            except Outcome as outcome:
                status, text = outcome.status, outcome.text
            except Exception as error:  # a harness error is reported, never hidden
                status, text = 'FAIL', 'harness error %s: %s' % (type(error).__name__, error)
            finally:
                self.close_sessions()
            print('P18BASE\t%s\t%s' % (status, evidence(text)), flush=True)
            return 0 if status == 'PASS' else 1
        try:
            for name, func in (('P5', self.p5_viewer), ('P6', self.p6_admin), ('P7', self.p7_both), ('P8', self.p8_none),
                               ('P10', self.p10_no_totp), ('P11', self.p11_break_glass), ('P12', self.p12_clash),
                               ('P13', self.p13_logout), ('P21', self.p21_email_clash),
                               ('P17', self.p17_token_negatives),
                               ('P20', self.p20_deprovision), ('P19', self.p19_outage),
                               ('P24', self.p24_flapping), ('P22', self.p22_fallback),
                               ('P26', self.p26_reconcile_idempotence), ('P27', self.p27_break_glass_parity),
                               ('P23', self.p23_recovery), ('P25', self.p25_watcher_fault), ('P9', self.p9_revocation)):
                self.case(name, func)
        finally:
            self.cleanup()
            self.close_sessions()
        return self.finish()

    def close_sessions(self):
        """Close both kcadm sessions this Gate may have opened (self.kc, the krate-cli session; self._idp_kc, the
        master-admin session idp_keycloak() opens lazily), each guarded and logged rather than raised (the
        master-admin session was previously closed only inside cleanup()'s early-return guard, which the
        --login-probe and --p18-base paths never reach, and cleanup() itself returned before closing it whenever
        no topic had been created). Called from the finally of every main() branch; errors are logged, never
        allowed to mask the row result or a precondition failure already being returned."""
        if self.kc:
            try:
                self.kc.close()
            except Exception as error:  # closing a session must never hide the row's own result
                log('close_sessions: krate-cli session: %s' % error)
            self.kc = None
        if self._idp_kc:
            try:
                self._idp_kc.close()
            except Exception as error:
                log('close_sessions: master-admin session: %s' % error)
            self._idp_kc = None

    def cleanup(self):
        """Teardown backstop like the Phase 2 helper's: every topic a row tried to create is deleted in the broker
        (`--if-exists`, so a topic the row already removed is a no-op); a rerun with the same fixed names never meets
        a leftover. The rows themselves still fail when their own cleanup DELETE did not succeed (create_topic)."""
        if not self.cleanup_topics:
            return
        cid = p2.service_container(self.project, 'kafka-92')
        if not cid:
            log('cleanup: no kafka-92 container; topics %s not removed' % ','.join(sorted(self.cleanup_topics)))
            return
        failed = []
        for topic in sorted(self.cleanup_topics):
            rc, _, err = p2.docker('exec', cid, '/opt/kafka/bin/kafka-topics.sh', '--bootstrap-server', 'kafka-92:9092',
                                   '--delete', '--if-exists', '--topic', topic, timeout=60)
            if rc != 0:
                failed.append(topic)
                log('cleanup: kafka-topics.sh --delete %s exit %s: %s' % (topic, rc, err.strip()[-200:]))
        removed = sorted(self.cleanup_topics - set(failed))
        log('cleanup: topics %s removed (--if-exists)%s' % (','.join(removed) or 'none',
                                                             ('; NOT removed: ' + ','.join(failed)) if failed else ''))

    def finish(self):
        for case in CASES:
            if case not in self.results:
                self.results[case] = ('NOT_RUN', 'not selected (--only)' if not self.wanted(case) else 'not reached')
            status, text = self.results[case]
            if self.tls and status != 'NOT_RUN':  # the TLS mode of the run is part of every row's evidence
                text = 'TLS pinned; %s' % text
            print('%s\t%s\t%s' % (case, status, evidence(text)), flush=True)
        return 1 if any(status == 'FAIL' for status, _ in self.results.values()) else 0


def parse_args(argv):
    parser = argparse.ArgumentParser(prog='phase3_broker.py', formatter_class=argparse.RawDescriptionHelpFormatter,
                                     description=(__doc__ or '').split('\n\n')[0],
                                     epilog='\n\n'.join((__doc__ or '').split('\n\n')[1:]))
    parser.add_argument('--edition-dir', required=True, help='kraft directory containing .env, auth/ and certs/')
    parser.add_argument('--base-url', required=True, help='public origin, e.g. https://localhost:8443')
    parser.add_argument('--project', required=True, help='Compose project name of the fixture')
    parser.add_argument('--stub-dir', required=True, help='directory stub_idp.sh up wrote (.user-pw, stub.crt, ...)')
    parser.add_argument('--stub-port', type=int, default=18443, help='published port of the stand-in on 127.0.0.1')
    parser.add_argument('--stub-script', default=os.path.join(HERE, 'stub_idp.sh'), help='path of stub_idp.sh')
    parser.add_argument('--stub-container', help='the stand-in container when it is not <project>-gate3-pingstub')
    parser.add_argument('--login-probe', metavar='USER', help='one brokered sign-in of USER, printed as a LOGIN line (no rows)')
    parser.add_argument('--p18-base', metavar='USER', help='P18 base probes (OTP control/wrong-code, bogus code, IdP '
                        'error callbacks) against two new stand-in users derived from USER, printed as a P18BASE '
                        'line (no rows); the runner records this once as P18')
    parser.add_argument('--local-user', help='P11: a local realm user made by krate identity users add')
    parser.add_argument('--local-password-env', help='P11: environment variable holding that user\'s temporary password')
    parser.add_argument('--clash-user', help='P12: an existing local user whose name the stand-in will reuse')
    parser.add_argument('--recovery-user', help='P19: a second local administrator dedicated to the outage row '
                        '(must not be --local-user, which P11/P22 need un-enrolled)')
    parser.add_argument('--recovery-password-env', help='P19: environment variable holding the recovery '
                        'administrator\'s temporary password')
    parser.add_argument('--mail-user', help='P21: an existing local user that carries an e-mail the stand-in will reuse')
    parser.add_argument('--mail-user-email', help='P21: that local user\'s e-mail address')
    parser.add_argument('--p20-window', type=int, default=int(os.environ.get('P20_WINDOW', '330') or 330),
                        help='P20: seconds the open-session survival window is polled (default 330, minimum 30; '
                        'also readable from the environment variable P20_WINDOW, this argument wins)')
    parser.add_argument('--nginx-image', help='P17: the fixture\'s pinned NGINX_IMAGE, passed to stub_idp.sh '
                        'proxy-up --image for the token-500/token-slow sidecar (required for P17; its absence is '
                        'a precondition failure of that row, not of the whole run)')
    parser.add_argument('--only', type=lambda v: [x.strip().upper() for x in v.split(',') if x.strip()],
                        help='comma-separated row ids, e.g. P5,P8 (others print NOT_RUN)')
    args = parser.parse_args(argv)
    if not re.match(r'^https://[^/]+$', args.base_url.rstrip('/')):
        parser.error('--base-url must be an https origin without a path')
    if args.only and any(case not in CASES for case in args.only):
        parser.error('--only accepts ' + ', '.join(CASES))
    if not os.access(args.stub_script, os.X_OK):
        parser.error('stub script not executable: ' + args.stub_script)
    if args.p20_window < 30:
        parser.error('--p20-window must be at least 30')
    return args


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    return Gate(args).main()


if __name__ == '__main__':
    sys.exit(main())
