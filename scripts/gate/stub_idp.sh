#!/usr/bin/env bash
# Stand-in enterprise IdP for the Phase 3 gate: a second Keycloak from the edition's
# pinned KEYCLOAK_IMAGE (so it also runs from an offline bundle), dev mode, throwaway.
# Realm `pingstub`, confidential client `krate-keycloak` whose redirect is the Krate
# realm's broker endpoint, a `groups` claim from group membership, the groups
# APP-KAFKA-VIEWERS / APP-KAFKA-ADMINS and the users ping-viewer, ping-admin,
# ping-both and ping-none. TLS: a certificate generated per run (SAN localhost +
# pingstub) so the browser side reaches it on 127.0.0.1:<port> and the Krate
# Keycloak reaches it as `pingstub` over the fixture's identity-egress network.
# Every secret (admin password, client secret, user password) is a 0600 file under
# the output directory and travels to kcadm through the environment, never argv.
# Used by scripts/gate-identity.sh (Phase 3); proven by hand first in
# harness/phase3/stub-up.sh (rule 11).
#
#   stub_idp.sh up   --project NAME --edition-dir DIR --base URL --out DIR [--port N] [--cluster NAME]
#   stub_idp.sh down --project NAME [--container NAME]
#   stub_idp.sh status --project NAME [--port N]
#   stub_idp.sh add-user --project NAME --out DIR [--email ADDRESS] [--otp] USERNAME [GROUP...]
#   stub_idp.sh remove-group --project NAME --out DIR USERNAME GROUP
#   stub_idp.sh rotate-secret --project NAME --out DIR        (new client secret; written to DIR/.client-secret)
#   stub_idp.sh disable-user --project NAME --out DIR USERNAME
#   stub_idp.sh enable-user --project NAME --out DIR USERNAME
#   stub_idp.sh delete-user --project NAME --out DIR USERNAME
#   stub_idp.sh set-email --project NAME --out DIR USERNAME ADDRESS
#   stub_idp.sh add-mapper --project NAME --out DIR NAME CLAIM VALUE
#   stub_idp.sh remove-mapper --project NAME --out DIR NAME
#   stub_idp.sh add-realm --project NAME --out DIR NAME
#   stub_idp.sh remove-realm --project NAME --out DIR NAME
#   stub_idp.sh realm-key --project NAME --out DIR REALM       (prints {"kid": ..., "publicKey": ...})
#   stub_idp.sh add-key --project NAME --out DIR NAME PRIORITY
#   stub_idp.sh remove-key --project NAME --out DIR NAME
#   stub_idp.sh client-attr --project NAME --out DIR NAME VALUE|UNSET
#   stub_idp.sh shape --project NAME --out DIR                 (prints the restore-proof snapshot as JSON)
#   stub_idp.sh proxy-up --project NAME --out DIR --image REF
#   stub_idp.sh proxy-down --project NAME --out DIR
# --container NAME names a stand-in started under another name (the Phase 3 development fixture).
set -uo pipefail
umask 077

ACTION="${1:-}"; shift || true
PROJECT=""; EDITION_DIR=""; BASE=""; OUT=""; PORT=18443; CLUSTER="cluster-1-kraft"; CONTAINER_ARG=""
EMAIL=""; OTP="no"; IMAGE_ARG=""
POSITIONAL=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --project) PROJECT="$2"; shift 2 ;;
    --edition-dir) EDITION_DIR="$(cd "$2" 2>/dev/null && pwd)" || { echo "stub_idp.sh: --edition-dir $2 is not a directory" >&2; exit 2; }; shift 2 ;;
    --base) BASE="${2%/}"; shift 2 ;;
    --out) mkdir -p "$2" 2>/dev/null; OUT="$(cd "$2" 2>/dev/null && pwd)" || { echo "stub_idp.sh: cannot use --out $2" >&2; exit 2; }; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --cluster) CLUSTER="$2"; shift 2 ;;
    --container) CONTAINER_ARG="$2"; shift 2 ;;
    --email) EMAIL="$2"; shift 2 ;;
    --otp) OTP="yes"; shift ;;
    --image) IMAGE_ARG="$2"; shift 2 ;;
    -*) echo "stub_idp.sh: unknown option $1" >&2; exit 2 ;;
    *) POSITIONAL+=("$1"); shift ;;
  esac
done
[[ -n "$PROJECT" ]] || { echo "stub_idp.sh: --project is required" >&2; exit 2; }
[[ "$PORT" =~ ^[0-9]+$ ]] || { echo "stub_idp.sh: --port must be a number" >&2; exit 2; }
CONTAINER="${CONTAINER_ARG:-${PROJECT}-gate3-pingstub}"
NETWORK="${PROJECT}_identity-egress"
ALIAS=pingstub
ADMIN_USER=stubadmin
REALM=pingstub
CLIENT=krate-keycloak
VIEWERS=APP-KAFKA-VIEWERS
ADMINS=APP-KAFKA-ADMINS
LABELS=(--label "com.docker.compose.project=$PROJECT" --label krate.gate=phase3)
P17_PROXY="${PROJECT}-gate3-p17proxy"
P17_HOST=p17proxy

say() { printf 'stub: %s\n' "$*"; }
fail() { printf 'stub: %s\n' "$*" >&2; exit 1; }

# kcadm inside the stub, logged in as its bootstrap admin; the password comes from the
# 0600 file through the exec environment. Dev mode listens on plain HTTP inside the
# container, which is what kcadm uses (its own self-signed HTTPS is not trusted by it).
KC_CFG="/tmp/kcadm-gate3.config"
LOGGED_IN=0
kc_login() {
  [[ -f "$OUT/.admin-pw" ]] || fail "no admin password file in $OUT (run: stub_idp.sh up)"
  KC_CLI_PASSWORD="$(cat "$OUT/.admin-pw")" docker exec -e KC_CLI_PASSWORD "$CONTAINER" /opt/keycloak/bin/kcadm.sh config credentials \
    --server http://localhost:8080 --realm master --user "$ADMIN_USER" --config "$KC_CFG" >/dev/null 2>&1 \
    && LOGGED_IN=1
}
kc() { docker exec "$CONTAINER" /opt/keycloak/bin/kcadm.sh "$@" --config "$KC_CFG" </dev/null; }
kc_logout() { docker exec "$CONTAINER" rm -f "$KC_CFG" >/dev/null 2>&1 || true; }
# a 36-character id from a csv listing; empty when absent
id_of() { grep -o -E '[0-9a-f-]{36}' | head -1; }
# The three lookups below report a truthful status: they return non-zero only when the
# underlying `kc get` itself failed (so callers can tell "lookup of X failed" apart from
# "X does not exist"), never because `grep`/`id_of` found nothing — pipefail would otherwise
# make an empty-but-successful listing look like a failed lookup, so the kcadm exit status is
# captured into a local variable before the id-extraction pipe runs.
group_id() {
  local csv rc
  csv="$(kc get groups -r "$REALM" -q search="$1" -q exact=true --fields id,name --format csv --noquotes 2>/dev/null)"; rc=$?
  (( rc == 0 )) || return 1
  printf '%s\n' "$csv" | grep -E ",$1\$" | cut -d, -f1 | id_of
  return 0
}
user_id() {
  local csv rc
  csv="$(kc get users -r "$REALM" -q username="$1" -q exact=true --fields id --format csv --noquotes 2>/dev/null)"; rc=$?
  (( rc == 0 )) || return 1
  printf '%s\n' "$csv" | id_of
  return 0
}
client_id() {
  local csv rc
  csv="$(kc get clients -r "$REALM" -q "clientId=$1" --fields id --format csv --noquotes 2>/dev/null)"; rc=$?
  (( rc == 0 )) || return 1
  printf '%s\n' "$csv" | id_of
  return 0
}
http_code() { curl -sk -o /dev/null -w '%{http_code}' --max-time 5 "$1" 2>/dev/null || true; }

# EXIT cleanup: removes the kcadm config left in the container by any verb that logged in (tracked by
# LOGGED_IN, so a verb that never calls kc_login — down, status — never issues the extra docker exec a
# fixed test of `down` pins the absence of), plus every temporary body/shape file this script created
# under OUT. Safe to run when nothing was ever created: every rm is -f and CLEANUP_FILES may be empty.
CLEANUP_FILES=()
cleanup_on_exit() {
  [[ "$LOGGED_IN" == 1 ]] && kc_logout
  if [[ ${#CLEANUP_FILES[@]} -gt 0 ]]; then
    rm -f "${CLEANUP_FILES[@]}"
  fi
}
trap cleanup_on_exit EXIT

# Creates a stub user with the shared user password (sent inside the JSON body on
# kcadm's stdin: it never appears on a command line, host or container side), in the
# named groups. EMAIL (global, set by the add-user option parser) overrides the
# default <name>@example.test; OTP=yes (ditto) adds an HmacSHA1 6-digit 30-second TOTP
# credential to the initial user representation and writes the base32 seed to
# OUT/.otp-<name> mode 0600.
make_user() {
  local name="$1" otp="${OTP:-no}" uid gid g body seedfile existing; shift
  [[ "$name" =~ ^[a-z0-9][a-z0-9._-]{0,62}$ ]] || fail "user name $name: lowercase letters, digits, . _ - only"
  existing="$(user_id "$name")" || fail "lookup of $name failed"
  [[ -z "$existing" ]] || fail "stub user $name already exists"
  body="$OUT/.user.json"
  seedfile="$OUT/.otp-$name"
  python3 -I - "$OUT/.user-pw" "$name" "${EMAIL:-$name@example.test}" "$otp" "$seedfile" > "$body" <<'PY'
import base64, json, os, secrets, sys
pwfile, name, email, otp, seedfile = sys.argv[1:6]
password = open(pwfile).read().strip()
credentials = [{"type": "password", "value": password, "temporary": False}]
if otp == "yes":
    secret = secrets.token_hex(10)
    credentials.append({"type": "otp", "secretData": json.dumps({"value": secret}),
                        "credentialData": json.dumps({"subType": "totp", "digits": 6, "counter": 0,
                                                      "period": 30, "algorithm": "HmacSHA1"})})
    with open(seedfile, "w") as handle:
        handle.write(base64.b32encode(secret.encode()).decode() + "\n")
    os.chmod(seedfile, 0o600)
print(json.dumps({"username": name, "enabled": True, "email": email, "emailVerified": True,
                  "firstName": name, "lastName": "Stub", "credentials": credentials}))
PY
  [[ -s "$body" ]] || fail "could not build the stub user body for $name"
  chmod 600 "$body" || { rm -f "$body"; fail "cannot secure $body"; }
  docker exec -i "$CONTAINER" /opt/keycloak/bin/kcadm.sh create users -r "$REALM" -f - --config "$KC_CFG" < "$body" >/dev/null 2>&1 \
    || { rm -f "$body" "$seedfile"; fail "could not create stub user $name"; }
  rm -f "$body"
  uid="$(user_id "$name")" || { rm -f "$seedfile"; fail "lookup of $name failed"; }
  [[ -n "$uid" ]] || { rm -f "$seedfile"; fail "stub user $name not found after creation"; }
  # The base32 seed of an --otp user is appended as one line to the cumulative leak-scan
  # ledger $OUT/.otp-issued (created 0600 on first use); unlike the per-user $OUT/.otp-<name>
  # file, this ledger is never removed by delete-user (the gate's teardown removes the whole
  # stub directory), so the leak scan still sees a seed that was issued for a user later deleted.
  if [[ "$otp" == yes && -s "$seedfile" ]]; then
    { cat "$seedfile" >> "$OUT/.otp-issued" && chmod 600 "$OUT/.otp-issued"; } \
      || { kc delete "users/$uid" -r "$REALM" >/dev/null 2>&1 || true; rm -f "$seedfile"; fail "could not record the OTP seed of $name in $OUT/.otp-issued"; }
  fi
  # From here on, `create users` has already succeeded (uid is known): any later failure
  # (group lookup, group assignment) must not leave a half-made user behind, so every
  # failure path below best-effort deletes the user it just created and removes the OTP
  # seed file before calling `fail` — a failed add-user leaves nothing.
  for g in "$@"; do
    gid="$(group_id "$g")" || { kc delete "users/$uid" -r "$REALM" >/dev/null 2>&1 || true; rm -f "$seedfile"; fail "lookup of $g failed"; }
    [[ -n "$gid" ]] || { kc delete "users/$uid" -r "$REALM" >/dev/null 2>&1 || true; rm -f "$seedfile"; fail "stub group $g does not exist"; }
    kc update "users/$uid/groups/$gid" -r "$REALM" -s "realm=$REALM" -s "userId=$uid" -s "groupId=$gid" -n >/dev/null 2>&1 \
      || { kc delete "users/$uid" -r "$REALM" >/dev/null 2>&1 || true; rm -f "$seedfile"; fail "could not add stub user $name to $g"; }
  done
  say "user $name: groups [$*]"
}

port_free() { # 127.0.0.1:PORT accepts a bind → free
  python3 -I -c 'import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    s.bind(("127.0.0.1", int(sys.argv[1])))
except OSError:
    sys.exit(1)
finally:
    s.close()' "$1"
}

case "$ACTION" in
  up)
    [[ -n "$EDITION_DIR" && -f "$EDITION_DIR/.env.template" ]] || fail "--edition-dir must name an edition directory with .env.template"
    [[ "$BASE" == https://* ]] || fail "--base must be the fixture's public https origin"
    [[ -n "$OUT" ]] || fail "--out DIR is required"
    IMAGE="$(grep -E '^KEYCLOAK_IMAGE=' "$EDITION_DIR/.env.template" | tail -1 | cut -d= -f2-)"
    [[ -n "$IMAGE" ]] || fail "no KEYCLOAK_IMAGE in $EDITION_DIR/.env.template"
    docker image inspect "$IMAGE" >/dev/null 2>&1 || fail "image $IMAGE is not on this host (the stand-in IdP is the edition's Keycloak image; load the bundle's images first)"
    docker network inspect "$NETWORK" >/dev/null 2>&1 || fail "network $NETWORK does not exist (the fixture's identity services must be up)"
    [[ -z "$(docker ps -aq --filter "name=^${CONTAINER}$")" ]] || fail "container $CONTAINER already exists (run: stub_idp.sh down --project $PROJECT)"
    port_free "$PORT" || fail "127.0.0.1:$PORT is in use; pass a free port with --port"
    { mkdir -p "$OUT" && chmod 700 "$OUT"; } || fail "cannot create $OUT"
    openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 7 -subj "/CN=$ALIAS" \
      -addext "subjectAltName=DNS:localhost,DNS:$ALIAS,IP:127.0.0.1" -keyout "$OUT/stub.key" -out "$OUT/stub.crt" >/dev/null 2>&1 \
      || fail "openssl could not generate the stub certificate"
    chmod 644 "$OUT/stub.crt" || fail "cannot chmod $OUT/stub.crt"
    chmod 600 "$OUT/stub.key" || fail "cannot chmod $OUT/stub.key"
    for f in .admin-pw .client-secret .user-pw; do
      { python3 -I -c 'import secrets; print(secrets.token_urlsafe(24))' > "$OUT/$f" && chmod 600 "$OUT/$f"; } || fail "cannot write $OUT/$f"
    done
    # The container reads the certificate and key through bind mounts; the key file must be
    # readable by Keycloak's user (1000) inside the container, so a copy with mode 644 is
    # mounted from the 0700 output directory (unreadable to other host users).
    { cp "$OUT/stub.key" "$OUT/.stub-mount.key" && chmod 644 "$OUT/.stub-mount.key"; } || fail "cannot stage the key for the container"
    KC_BOOTSTRAP_ADMIN_PASSWORD="$(cat "$OUT/.admin-pw")" docker run -d --pull never --name "$CONTAINER" "${LABELS[@]}" \
      --network "$NETWORK" --network-alias "$ALIAS" -p "127.0.0.1:$PORT:8443" \
      -v "$OUT/stub.crt:/opt/keycloak/conf/stub.crt:ro" -v "$OUT/.stub-mount.key:/opt/keycloak/conf/stub.key:ro" \
      -e KC_BOOTSTRAP_ADMIN_USERNAME="$ADMIN_USER" -e KC_BOOTSTRAP_ADMIN_PASSWORD \
      -e KC_HOSTNAME="https://localhost:$PORT" -e KC_HOSTNAME_BACKCHANNEL_DYNAMIC=true \
      -e KC_HTTPS_CERTIFICATE_FILE=/opt/keycloak/conf/stub.crt -e KC_HTTPS_CERTIFICATE_KEY_FILE=/opt/keycloak/conf/stub.key \
      -e KC_HEALTH_ENABLED=true -e JAVA_OPTS_APPEND="-Dliquibase.analytics.enabled=false" \
      "$IMAGE" start-dev >/dev/null || fail "docker run of the stand-in IdP failed"
    say "container $CONTAINER started from $IMAGE on 127.0.0.1:$PORT, alias $ALIAS on $NETWORK"
    waited=0
    until [[ "$(http_code "https://127.0.0.1:$PORT/realms/master")" == 200 ]]; do
      (( waited < 240 )) || { docker logs --tail 20 "$CONTAINER" >&2; fail "the stand-in IdP did not answer within 240 s"; }
      sleep 3; waited=$((waited + 3))
    done
    say "master realm answers after ${waited}s"
    tries=0
    until kc_login; do tries=$((tries + 1)); (( tries < 10 )) || fail "kcadm login into the stand-in IdP failed"; sleep 3; done
    kc create realms -s "realm=$REALM" -s enabled=true -s displayName='PingFederate stand-in' >/dev/null 2>&1 || fail "could not create realm $REALM"
    CLIENT_JSON="$OUT/.client.json"
    python3 -I - "$OUT/.client-secret" "$CLIENT" "$BASE/identity/realms/krate/broker/pingfederate/endpoint" > "$CLIENT_JSON" <<'PY'
import json, sys
secret = open(sys.argv[1]).read().strip()
print(json.dumps({"clientId": sys.argv[2], "enabled": True, "publicClient": False, "standardFlowEnabled": True,
                  "directAccessGrantsEnabled": False, "secret": secret, "redirectUris": [sys.argv[3]]}))
PY
    [[ -s "$CLIENT_JSON" ]] || fail "could not build the client body for $CLIENT"
    chmod 600 "$CLIENT_JSON" || { rm -f "$CLIENT_JSON"; fail "cannot secure $CLIENT_JSON"; }
    docker exec -i "$CONTAINER" /opt/keycloak/bin/kcadm.sh create clients -r "$REALM" -f - --config "$KC_CFG" < "$CLIENT_JSON" >/dev/null 2>&1 \
      || { rm -f "$CLIENT_JSON"; fail "could not create client $CLIENT"; }
    rm -f "$CLIENT_JSON"
    CID="$(kc get clients -r "$REALM" -q clientId="$CLIENT" --fields id --format csv --noquotes 2>/dev/null | id_of)"
    [[ -n "$CID" ]] || fail "client $CLIENT not found after creation"
    kc create "clients/$CID/protocol-mappers/models" -r "$REALM" -s name=groups -s protocol=openid-connect -s protocolMapper=oidc-group-membership-mapper \
      -s 'config={"claim.name":"groups","full.path":"false","id.token.claim":"true","access.token.claim":"true","userinfo.token.claim":"true"}' >/dev/null 2>&1 \
      || fail "could not create the groups claim mapper"
    for g in "$VIEWERS" "$ADMINS"; do kc create groups -r "$REALM" -s "name=$g" >/dev/null 2>&1 || fail "could not create group $g"; done
    make_user ping-viewer "$VIEWERS"
    make_user ping-admin "$ADMINS"
    make_user ping-both "$VIEWERS" "$ADMINS"
    make_user ping-none
    kc_logout
    ISSUER="https://localhost:$PORT/realms/$REALM"
    BACK="https://$ALIAS:8443/realms/$REALM/protocol/openid-connect"
    python3 -I - "$OUT/site.json" "$ISSUER" "$BASE" "$CLIENT" "$VIEWERS" "$ADMINS" "$CLUSTER" "$BACK" <<'PY' || fail "could not write $OUT/site.json"
import json, sys
out, issuer, base, client, viewers, admins, cluster, back = sys.argv[1:9]
# The explicit MFA stance (gate row P18): the stand-in asserts no claim Krate requires yet
# (no amr mapper; an unobserved acr value), so its site file opts out until a walk observes one.
site = {"issuer": issuer, "public_url": base, "client_id": client, "viewer_group": viewers, "admin_group": admins,
        "groups_claim": "groups", "scopes": ["openid", "profile", "email"], "clusters": [cluster],
        "mfa_not_asserted": True,
        "authorization_url": issuer + "/protocol/openid-connect/auth", "token_url": back + "/token",
        "userinfo_url": back + "/userinfo", "jwks_url": back + "/certs"}
open(out, "w").write(json.dumps(site, indent=2) + "\n")
PY
    [[ -s "$OUT/site.json" ]] || fail "$OUT/site.json was not written"
    chmod 644 "$OUT/site.json" || fail "cannot chmod $OUT/site.json"
    code="$(http_code "$ISSUER/.well-known/openid-configuration")"
    [[ "$code" == 200 ]] || fail "discovery document of $ISSUER answers HTTP $code"
    say "realm $REALM ready: issuer $ISSUER, client $CLIENT, groups $VIEWERS/$ADMINS, users ping-viewer ping-admin ping-both ping-none; site file $OUT/site.json; PEM $OUT/stub.crt"
    ;;
  down)
    removed=""
    # The resolved stand-in (the --container name, else the default) plus the project's other gate3 stand-ins;
    # both queries carry the krate.gate=phase3 label filter, so neither --container nor the default name can
    # remove a container this script did not start. A container matched by both queries is removed once.
    for c in $({ docker ps -aq --filter "label=krate.gate=phase3" --filter "name=^${CONTAINER}$";
                 docker ps -aq --filter "label=krate.gate=phase3" --filter "name=^${PROJECT}-gate3-"; } | sort -u); do
      docker rm -f "$c" >/dev/null 2>&1 && removed="$removed $c"
    done
    # A container of that exact name that survived the loop above does not carry the label: it was not started
    # by stub_idp.sh (for example the development fixture of harness/phase3/stub-up.sh from before it labelled
    # its stand-in). Never remove it silently or report success; name it and fail. An absent name is a no-op.
    if [[ -n "$(docker ps -aq --filter "name=^${CONTAINER}$")" ]]; then
      [[ -z "$removed" ]] || say "removed containers:$removed"
      printf 'stub: container %s exists but was not started by stub_idp.sh (it lacks the label krate.gate=phase3), so it was left in place; if you intend to remove it, run: docker rm -f %s\n' "$CONTAINER" "$CONTAINER" >&2
      exit 1
    fi
    say "removed containers:${removed:- none}"
    ;;
  status)
    state="$(docker inspect -f '{{.State.Status}}' "$CONTAINER" 2>/dev/null || echo absent)"
    say "container $CONTAINER: $state; https://127.0.0.1:$PORT/realms/$REALM: HTTP $(http_code "https://127.0.0.1:$PORT/realms/$REALM")"
    [[ "$state" == running ]]
    ;;
  add-user)
    [[ -n "$OUT" && ${#POSITIONAL[@]} -ge 1 ]] || fail "usage: add-user --project NAME --out DIR [--email ADDRESS] [--otp] USERNAME [GROUP...]"
    kc_login || fail "kcadm login into the stand-in IdP failed"
    make_user "${POSITIONAL[@]}"
    kc_logout
    ;;
  disable-user|enable-user)
    [[ -n "$OUT" && ${#POSITIONAL[@]} -eq 1 ]] || fail "usage: $ACTION --project NAME --out DIR USERNAME"
    kc_login || fail "kcadm login into the stand-in IdP failed"
    uid="$(user_id "${POSITIONAL[0]}")" || fail "lookup of ${POSITIONAL[0]} failed"
    [[ -n "$uid" ]] || fail "no stub user ${POSITIONAL[0]}"
    flag=true; [[ "$ACTION" == enable-user ]] || flag=false
    kc update "users/$uid" -r "$REALM" -s "enabled=$flag" >/dev/null 2>&1 || fail "could not set enabled=$flag on ${POSITIONAL[0]}"
    kc_logout
    say "user ${POSITIONAL[0]}: enabled=$flag"
    ;;
  delete-user)
    [[ -n "$OUT" && ${#POSITIONAL[@]} -eq 1 ]] || fail "usage: delete-user --project NAME --out DIR USERNAME"
    kc_login || fail "kcadm login into the stand-in IdP failed"
    uid="$(user_id "${POSITIONAL[0]}")" || fail "lookup of ${POSITIONAL[0]} failed"
    [[ -n "$uid" ]] || fail "no stub user ${POSITIONAL[0]}"
    kc delete "users/$uid" -r "$REALM" >/dev/null 2>&1 || fail "could not delete ${POSITIONAL[0]}"
    kc_logout
    # The per-user OTP seed file (if add-user --otp wrote one) is removed along with the user;
    # the cumulative $OUT/.otp-issued leak-scan ledger is deliberately NOT touched here (it is
    # never removed by delete-user — the gate's teardown removes the whole stub directory).
    rm -f "$OUT/.otp-${POSITIONAL[0]}"
    say "user ${POSITIONAL[0]}: deleted"
    ;;
  set-email)
    [[ -n "$OUT" && ${#POSITIONAL[@]} -eq 2 ]] || fail "usage: set-email --project NAME --out DIR USERNAME ADDRESS"
    kc_login || fail "kcadm login into the stand-in IdP failed"
    uid="$(user_id "${POSITIONAL[0]}")" || fail "lookup of ${POSITIONAL[0]} failed"
    [[ -n "$uid" ]] || fail "no stub user ${POSITIONAL[0]}"
    kc update "users/$uid" -r "$REALM" -s "email=${POSITIONAL[1]}" -s emailVerified=true >/dev/null 2>&1 \
      || fail "could not set the e-mail of ${POSITIONAL[0]}"
    kc_logout
    say "user ${POSITIONAL[0]}: email ${POSITIONAL[1]} (verified)"
    ;;
  add-mapper)
    [[ -n "$OUT" && ${#POSITIONAL[@]} -eq 3 ]] || fail "usage: add-mapper --project NAME --out DIR NAME CLAIM VALUE"
    MNAME="${POSITIONAL[0]}"; MCLAIM="${POSITIONAL[1]}"; MVALUE="${POSITIONAL[2]}"
    [[ "$MNAME" =~ ^[a-z0-9][a-z0-9-]{0,40}$ ]] || fail "mapper name $MNAME: lowercase letters, digits, - only"
    [[ "$MCLAIM" =~ ^[a-z][a-z0-9._-]{0,40}$ ]] || fail "mapper claim $MCLAIM: lowercase letters, digits, . _ - only, starting with a letter"
    [[ "$MVALUE" =~ ^[A-Za-z0-9._:/-]{1,120}$ ]] || fail "mapper value $MVALUE: letters, digits, . _ : / - only, 1-120 characters"
    kc_login || fail "kcadm login into the stand-in IdP failed"
    CID="$(client_id "$CLIENT")" || fail "lookup of $CLIENT failed"
    [[ -n "$CID" ]] || fail "client $CLIENT not found"
    mappers_csv="$(kc get "clients/$CID/protocol-mappers/models" -r "$REALM" --fields id,name --format csv --noquotes 2>/dev/null)" \
      || fail "could not list the mappers of $CLIENT"
    existing="$(printf '%s\n' "$mappers_csv" | grep -E ",$MNAME\$" | id_of)"
    [[ -z "$existing" ]] || fail "mapper $MNAME already exists"
    kc create "clients/$CID/protocol-mappers/models" -r "$REALM" -s "name=$MNAME" -s protocol=openid-connect \
      -s protocolMapper=oidc-hardcoded-claim-mapper \
      -s "config={\"claim.name\":\"$MCLAIM\",\"claim.value\":\"$MVALUE\",\"jsonType.label\":\"String\",\"id.token.claim\":\"true\",\"access.token.claim\":\"false\",\"userinfo.token.claim\":\"false\"}" \
      >/dev/null 2>&1 || fail "could not add mapper $MNAME"
    kc_logout
    say "mapper $MNAME: claim $MCLAIM=$MVALUE added to $CLIENT"
    ;;
  remove-mapper)
    [[ -n "$OUT" && ${#POSITIONAL[@]} -eq 1 ]] || fail "usage: remove-mapper --project NAME --out DIR NAME"
    MNAME="${POSITIONAL[0]}"
    [[ "$MNAME" =~ ^[a-z0-9][a-z0-9-]{0,40}$ ]] || fail "mapper name $MNAME: lowercase letters, digits, - only"
    kc_login || fail "kcadm login into the stand-in IdP failed"
    CID="$(client_id "$CLIENT")" || fail "lookup of $CLIENT failed"
    [[ -n "$CID" ]] || fail "client $CLIENT not found"
    mappers_csv="$(kc get "clients/$CID/protocol-mappers/models" -r "$REALM" --fields id,name --format csv --noquotes 2>/dev/null)" \
      || fail "could not list the mappers of $CLIENT"
    MID="$(printf '%s\n' "$mappers_csv" | grep -E ",$MNAME\$" | id_of)"
    [[ -n "$MID" ]] || fail "mapper $MNAME not found"
    kc delete "clients/$CID/protocol-mappers/models/$MID" -r "$REALM" >/dev/null 2>&1 || fail "could not remove mapper $MNAME"
    kc_logout
    say "mapper $MNAME: removed from $CLIENT"
    ;;
  add-realm)
    [[ -n "$OUT" && ${#POSITIONAL[@]} -eq 1 ]] || fail "usage: add-realm --project NAME --out DIR NAME"
    RNAME="${POSITIONAL[0]}"
    [[ "$RNAME" =~ ^[a-z0-9][a-z0-9-]{0,40}$ ]] || fail "realm name $RNAME: lowercase letters, digits, - only"
    [[ "$RNAME" != master && "$RNAME" != "$REALM" ]] || fail "realm name $RNAME is refused (built-in realm)"
    kc_login || fail "kcadm login into the stand-in IdP failed"
    kc create realms -s "realm=$RNAME" -s enabled=true >/dev/null 2>&1 || fail "could not create realm $RNAME"
    kc_logout
    say "realm $RNAME: created"
    ;;
  remove-realm)
    [[ -n "$OUT" && ${#POSITIONAL[@]} -eq 1 ]] || fail "usage: remove-realm --project NAME --out DIR NAME"
    RNAME="${POSITIONAL[0]}"
    [[ "$RNAME" =~ ^[a-z0-9][a-z0-9-]{0,40}$ ]] || fail "realm name $RNAME: lowercase letters, digits, - only"
    [[ "$RNAME" != master && "$RNAME" != "$REALM" ]] || fail "realm name $RNAME is refused (built-in realm)"
    kc_login || fail "kcadm login into the stand-in IdP failed"
    rlist="$(kc get realms --fields realm --format csv --noquotes 2>/dev/null)" || fail "could not list realms"
    printf '%s\n' "$rlist" | grep -qxF "$RNAME" || fail "no stub realm $RNAME"
    kc delete "realms/$RNAME" >/dev/null 2>&1 || fail "could not delete realm $RNAME"
    kc_logout
    say "realm $RNAME: deleted"
    ;;
  realm-key)
    [[ -n "$OUT" && ${#POSITIONAL[@]} -eq 1 ]] || fail "usage: realm-key --project NAME --out DIR REALM"
    KREALM="${POSITIONAL[0]}"
    kc_login || fail "kcadm login into the stand-in IdP failed"
    KEYS_JSON="$OUT/.keys.json"
    CLEANUP_FILES+=("$KEYS_JSON")
    kc get keys -r "$KREALM" > "$KEYS_JSON" 2>/dev/null || fail "could not read keys of realm $KREALM"
    [[ -s "$KEYS_JSON" ]] || fail "no keys for realm $KREALM"
    chmod 600 "$KEYS_JSON" || fail "cannot secure $KEYS_JSON"
    python3 -I - "$KEYS_JSON" <<'PY' || fail "no active RS256 signature key for realm $KREALM"
import json, sys
data = json.load(open(sys.argv[1]))
kid = data["active"]["RS256"]
key = next(k for k in data["keys"] if k["kid"] == kid)
print(json.dumps({"kid": key["kid"], "publicKey": key["publicKey"]}))
PY
    kc_logout
    ;;
  add-key)
    [[ -n "$OUT" && ${#POSITIONAL[@]} -eq 2 ]] || fail "usage: add-key --project NAME --out DIR NAME PRIORITY"
    KNAME="${POSITIONAL[0]}"; KPRIORITY="${POSITIONAL[1]}"
    [[ "$KNAME" =~ ^[a-z0-9][a-z0-9-]{0,40}$ ]] || fail "key component name $KNAME: lowercase letters, digits, - only"
    [[ "$KPRIORITY" =~ ^[0-9]+$ ]] || fail "add-key PRIORITY must be a number"
    kc_login || fail "kcadm login into the stand-in IdP failed"
    comps_csv="$(kc get components -r "$REALM" -q "name=$KNAME" --fields id --format csv --noquotes 2>/dev/null)" || fail "could not list key components"
    existing="$(printf '%s\n' "$comps_csv" | id_of)"
    [[ -z "$existing" ]] || fail "key component $KNAME already exists"
    realm_json="$(kc get "realms/$REALM" --fields id 2>/dev/null)" || fail "could not read realm $REALM"
    RID="$(printf '%s\n' "$realm_json" | id_of)"; [[ -n "$RID" ]] || fail "realm $REALM not found"
    kc create components -r "$REALM" -s "name=$KNAME" -s providerId=rsa-generated -s providerType=org.keycloak.keys.KeyProvider \
      -s "parentId=$RID" -s "config.priority=[\"$KPRIORITY\"]" -s 'config.enabled=["true"]' -s 'config.active=["true"]' -s 'config.keySize=["2048"]' \
      >/dev/null 2>&1 || fail "could not create key component $KNAME"
    kc_logout
    say "key $KNAME: created (priority $KPRIORITY, rsa-generated, RS256, keySize 2048)"
    ;;
  remove-key)
    [[ -n "$OUT" && ${#POSITIONAL[@]} -eq 1 ]] || fail "usage: remove-key --project NAME --out DIR NAME"
    KNAME="${POSITIONAL[0]}"
    [[ "$KNAME" =~ ^[a-z0-9][a-z0-9-]{0,40}$ ]] || fail "key component name $KNAME: lowercase letters, digits, - only"
    case "$KNAME" in
      rsa-generated|rsa-enc-generated|aes-generated|hmac-generated|hmac-generated-hs512)
        fail "key component $KNAME is a built-in provider and is refused" ;;
    esac
    kc_login || fail "kcadm login into the stand-in IdP failed"
    comps_csv="$(kc get components -r "$REALM" -q "name=$KNAME" -q type=org.keycloak.keys.KeyProvider --fields id --format csv --noquotes 2>/dev/null)" \
      || fail "could not list key components"
    KID="$(printf '%s\n' "$comps_csv" | id_of)"
    [[ -n "$KID" ]] || fail "no stub key component $KNAME"
    kc delete "components/$KID" -r "$REALM" >/dev/null 2>&1 || fail "could not delete key component $KNAME"
    kc_logout
    say "key $KNAME: deleted"
    ;;
  client-attr)
    [[ -n "$OUT" && ${#POSITIONAL[@]} -eq 2 ]] || fail "usage: client-attr --project NAME --out DIR NAME VALUE|UNSET"
    ANAME="${POSITIONAL[0]}"; AVALUE="${POSITIONAL[1]}"
    [[ "$ANAME" =~ ^[a-z0-9][a-z0-9._-]{0,60}$ ]] || fail "client attribute name $ANAME: lowercase letters, digits, . _ - only"
    kc_login || fail "kcadm login into the stand-in IdP failed"
    CID="$(client_id "$CLIENT")" || fail "lookup of $CLIENT failed"
    [[ -n "$CID" ]] || fail "client $CLIENT not found"
    ABODY="$OUT/.attr.json"
    CLEANUP_FILES+=("$ABODY")
    if [[ "$AVALUE" == UNSET ]]; then
      python3 -I -c 'import json, sys; print(json.dumps({"attributes": {sys.argv[1]: ""}}))' "$ANAME" > "$ABODY" \
        || fail "could not build the client attribute body for $ANAME"
    else
      python3 -I -c 'import json, sys; print(json.dumps({"attributes": {sys.argv[1]: sys.argv[2]}}))' "$ANAME" "$AVALUE" > "$ABODY" \
        || fail "could not build the client attribute body for $ANAME"
    fi
    [[ -s "$ABODY" ]] || fail "could not build the client attribute body for $ANAME"
    chmod 600 "$ABODY" || fail "cannot secure $ABODY"
    docker exec -i "$CONTAINER" /opt/keycloak/bin/kcadm.sh update "clients/$CID" -r "$REALM" -f - --config "$KC_CFG" < "$ABODY" >/dev/null 2>&1 \
      || fail "the stand-in refused the client attribute update for $ANAME"
    FULL_JSON="$OUT/.client-full.json"
    CLEANUP_FILES+=("$FULL_JSON")
    kc get "clients/$CID" -r "$REALM" > "$FULL_JSON" 2>/dev/null || fail "could not read back client $CLIENT"
    [[ -s "$FULL_JSON" ]] || fail "empty client representation for $CLIENT"
    chmod 600 "$FULL_JSON" || fail "cannot secure $FULL_JSON"
    got="$(python3 -I -c '
import json, sys
rep = json.load(open(sys.argv[1]))
attrs = rep.get("attributes", {}) or {}
print(attrs.get(sys.argv[2], "(absent)"))' "$FULL_JSON" "$ANAME")" || fail "could not read the stored attribute $ANAME"
    kc_logout
    if [[ "$AVALUE" == UNSET ]]; then
      [[ "$got" == "(absent)" ]] || fail "client attribute $ANAME is still $got after UNSET"
      say "client attribute $ANAME absent"
    else
      [[ "$got" == "$AVALUE" ]] || fail "client attribute $ANAME read back as $got, expected $AVALUE"
      say "client attribute $ANAME=$AVALUE"
    fi
    ;;
  shape)
    [[ -n "$OUT" ]] || fail "usage: shape --project NAME --out DIR"
    kc_login || fail "kcadm login into the stand-in IdP failed"
    CID="$(client_id "$CLIENT")" || fail "lookup of $CLIENT failed"
    [[ -n "$CID" ]] || fail "client $CLIENT not found"
    CLIENT_DOC="$OUT/.shape-client.json"; REALMS_DOC="$OUT/.shape-realms.json"
    COMPONENTS_DOC="$OUT/.shape-components.json"; CLIENTS_DOC="$OUT/.shape-clients.json"
    CLEANUP_FILES+=("$CLIENT_DOC" "$REALMS_DOC" "$COMPONENTS_DOC" "$CLIENTS_DOC")
    kc get "clients/$CID" -r "$REALM" > "$CLIENT_DOC" 2>/dev/null || fail "could not read client $CLIENT"
    [[ -s "$CLIENT_DOC" ]] || fail "empty client representation for $CLIENT"
    chmod 600 "$CLIENT_DOC" || fail "cannot secure $CLIENT_DOC"
    kc get realms --fields realm > "$REALMS_DOC" 2>/dev/null || fail "could not list realms"
    [[ -s "$REALMS_DOC" ]] || fail "could not list realms (empty)"
    chmod 600 "$REALMS_DOC" || fail "cannot secure $REALMS_DOC"
    kc get components -r "$REALM" -q type=org.keycloak.keys.KeyProvider --fields id,name,providerId > "$COMPONENTS_DOC" 2>/dev/null \
      || fail "could not list key components"
    [[ -s "$COMPONENTS_DOC" ]] || fail "could not list key components (empty)"
    chmod 600 "$COMPONENTS_DOC" || fail "cannot secure $COMPONENTS_DOC"
    kc get clients -r "$REALM" --fields clientId > "$CLIENTS_DOC" 2>/dev/null || fail "could not list clients"
    [[ -s "$CLIENTS_DOC" ]] || fail "could not list clients (empty)"
    chmod 600 "$CLIENTS_DOC" || fail "cannot secure $CLIENTS_DOC"
    python3 -I - "$CLIENT_DOC" "$REALMS_DOC" "$COMPONENTS_DOC" "$CLIENTS_DOC" <<'PY' || fail "could not assemble the stand-in shape"
import json, sys
client_f, realms_f, components_f, clients_f = sys.argv[1:5]
client = json.load(open(client_f))
realms = json.load(open(realms_f))
comps = json.load(open(components_f))
clients = json.load(open(clients_f))
print(json.dumps({"attributes": client.get("attributes", {}) or {},
                  "clients": sorted(c["clientId"] for c in clients),
                  "components": sorted((c["id"], c["name"], c["providerId"]) for c in comps),
                  "mappers": sorted((m["id"], m["name"]) for m in client.get("protocolMappers", []) or []),
                  "realms": sorted(r["realm"] for r in realms)}, sort_keys=True))
PY
    kc_logout
    ;;
  proxy-up)
    [[ -n "$OUT" && ${#POSITIONAL[@]} -eq 0 ]] || fail "usage: proxy-up --project NAME --out DIR --image REF"
    [[ -n "$IMAGE_ARG" ]] || fail "usage: proxy-up --project NAME --out DIR --image REF (--image is required)"
    [[ "$IMAGE_ARG" == *"@sha256:"* || "$IMAGE_ARG" == sha256:* || "$IMAGE_ARG" =~ ^krate-offline/image:sha256-[0-9a-f]{64}$ ]] \
      || fail "--image must contain @sha256:, be an image id sha256:..., or be an offline bundle ref krate-offline/image:sha256-..."
    # The refusal text distinguishes the two cases proxy-down/down tell apart: a container of
    # that name carrying the krate.gate=phase3 label (a stub-owned proxy already up; run
    # proxy-down) from one without it (left behind by something else; stub_idp.sh refuses to
    # touch it, same as `down`'s unlabelled-container rule).
    existing_proxy="$(docker ps -aq --filter "name=^${P17_PROXY}\$" 2>/dev/null)" || fail "could not query docker for $P17_PROXY"
    if [[ -n "$existing_proxy" ]]; then
      if [[ -n "$(docker ps -aq --filter "name=^${P17_PROXY}\$" --filter "label=krate.gate=phase3" 2>/dev/null)" ]]; then
        fail "container $P17_PROXY already exists (run: stub_idp.sh proxy-down --project $PROJECT)"
      else
        fail "container $P17_PROXY exists but was not started by stub_idp.sh (it lacks the label krate.gate=phase3); if you intend to remove it, run: docker rm -f $P17_PROXY"
      fi
    fi
    # $OUT/stub.crt is bind-mounted read-only into the proxy; if it is missing or not a
    # regular file (for example a directory left behind by an earlier aborted `docker run`
    # whose bind source did not exist yet), Docker would silently create a directory at the
    # bind source instead of mounting a certificate, so that is refused up front.
    [[ -f "$OUT/stub.crt" ]] || fail "$OUT/stub.crt is missing or not a regular file (run: stub_idp.sh up first)"
    PROXY_CONF="$OUT/p17-nginx.conf"
    cat > "$PROXY_CONF" <<'CONF' || fail "could not write $PROXY_CONF"
log_format p17 '$remote_addr "$request" status=$status upstream=$upstream_status bytes=$body_bytes_sent rt=$request_time';
server {
  listen 8080;
  access_log /dev/stdout p17;
  default_type application/json;
  location = /token-500 { return 500 '{"error":"server_error"}'; }
  location = /token-slow {
    proxy_pass https://pingstub:8443/realms/pingstub/protocol/openid-connect/token;
    proxy_ssl_verify on; proxy_ssl_trusted_certificate /etc/nginx/stub.crt; proxy_ssl_name pingstub; proxy_ssl_server_name on;
    proxy_buffering on; limit_rate 512;
  }
  location / { return 404 '{}'; }
}
CONF
    [[ -s "$PROXY_CONF" ]] || fail "$PROXY_CONF was not written"
    # Everything from here on has written the conf file, so every failure path below removes
    # it (and the container, once started) before calling `fail`, leaving nothing behind.
    docker run -d --pull never --name "$P17_PROXY" "${LABELS[@]}" --network "$NETWORK" --network-alias "$P17_HOST" \
      -v "$PROXY_CONF:/etc/nginx/conf.d/default.conf:ro" -v "$OUT/stub.crt:/etc/nginx/stub.crt:ro" "$IMAGE_ARG" >/dev/null \
      || { rm -f "$PROXY_CONF"; fail "docker run of the p17 proxy failed"; }
    # Readiness here is container state `running` plus `nginx -t` accepting the mounted config; there
    # is no observed in-container client to prove the listener itself answers requests, so that proof
    # is NOT invented here. A proxy that is up but not yet listening never reaches `ready=1`: the loop
    # keeps polling until the 20 s deadline and then falls into the failure branch below, so the caller
    # sees a failed row (the wrong log line for whatever it tried against the proxy), never a pass.
    # A container that has already reached `exited` or `dead` will never become `running`, so the
    # loop stops at once instead of polling out the remaining deadline, and the failure carries the
    # last 20 lines of `docker logs` (stdout+stderr merged, folded to one line, cut to 300 characters)
    # so the caller sees why the proxy died instead of a bare timeout message.
    deadline=$((SECONDS + 20))
    ready=0
    dead=0
    while (( SECONDS < deadline )); do
      state="$(docker inspect -f '{{.State.Status}}' "$P17_PROXY" 2>/dev/null || echo absent)"
      if [[ "$state" == running ]] && docker exec "$P17_PROXY" nginx -t >/dev/null 2>&1; then
        ready=1
        break
      fi
      if [[ "$state" == exited || "$state" == dead ]]; then
        dead=1
        break
      fi
      sleep 1
    done
    if [[ "$ready" != 1 ]]; then
      tail_log="$(docker logs --tail 20 "$P17_PROXY" 2>&1 | tr '\n' ' ' | cut -c1-300)"
      # Best-effort cleanup on the not-ready path: the container is removed here (rather than
      # left for a later `proxy-down`/`down` sweep) so a failed `proxy-up` leaves nothing behind;
      # the conf file written above is removed on every failure path past this point.
      docker rm -f "$P17_PROXY" >/dev/null 2>&1 || true
      rm -f "$PROXY_CONF"
      if [[ "$dead" == 1 ]]; then
        fail "the p17 proxy container exited before becoming ready; docker logs --tail 20: $tail_log"
      fi
      fail "the p17 proxy did not become ready within 20 s; docker logs --tail 20: $tail_log"
    fi
    say "proxy $P17_PROXY up (alias $P17_HOST, port 8080)"
    ;;
  proxy-down)
    [[ -n "$OUT" ]] || fail "usage: proxy-down --project NAME --out DIR"
    # Same ownership rule as `down`: only a container carrying krate.gate=phase3 is removed.
    # A container of that exact name WITHOUT the label was not started by stub_idp.sh and is
    # a different case from "absent" — it agrees with `down`'s rule by printing the same kind
    # of message `down` prints (exists but was not started by stub_idp.sh, left in place) and
    # exiting 1, instead of silently reporting the proxy as absent.
    labelled="$(docker ps -aq --filter "name=^${P17_PROXY}\$" --filter "label=krate.gate=phase3" 2>/dev/null)" \
      || fail "could not query docker for $P17_PROXY"
    unlabelled="$(docker ps -aq --filter "name=^${P17_PROXY}\$" 2>/dev/null)" || fail "could not query docker for $P17_PROXY"
    if [[ -z "$labelled" && -n "$unlabelled" ]]; then
      printf 'stub: container %s exists but was not started by stub_idp.sh (it lacks the label krate.gate=phase3), so it was left in place; if you intend to remove it, run: docker rm -f %s\n' "$P17_PROXY" "$P17_PROXY" >&2
      exit 1
    fi
    if [[ -z "$labelled" ]]; then
      rm -f "$OUT/p17-nginx.conf" || fail "cannot remove $OUT/p17-nginx.conf"
      say "proxy $P17_PROXY: absent"
    else
      docker rm -f "$P17_PROXY" >/dev/null 2>&1 || fail "could not remove $P17_PROXY"
      [[ -z "$(docker ps -aq --filter "name=^${P17_PROXY}\$" 2>/dev/null)" ]] || fail "$P17_PROXY still present after docker rm -f"
      rm -f "$OUT/p17-nginx.conf" || fail "cannot remove $OUT/p17-nginx.conf"
      say "proxy $P17_PROXY: removed"
    fi
    ;;
  rotate-secret)
    # A new client secret for krate-keycloak, sent inside the JSON body on kcadm's stdin (merged into the
    # client's representation); the file is replaced only after the stand-in accepted it.
    [[ -n "$OUT" && -f "$OUT/.client-secret" ]] || fail "usage: rotate-secret --project NAME --out DIR (after: stub_idp.sh up)"
    kc_login || fail "kcadm login into the stand-in IdP failed"
    CID="$(kc get clients -r "$REALM" -q clientId="$CLIENT" --fields id --format csv --noquotes 2>/dev/null | id_of)"
    [[ -n "$CID" ]] || fail "client $CLIENT not found in the stand-in"
    { python3 -I -c 'import secrets; print(secrets.token_urlsafe(24))' > "$OUT/.client-secret.new" && chmod 600 "$OUT/.client-secret.new"; } || fail "cannot write the new secret"
    python3 -I - "$OUT/.client-secret.new" > "$OUT/.client.json" <<'PY' || { rm -f "$OUT/.client-secret.new"; fail "could not build the client secret body"; }
import json, sys
print(json.dumps({"secret": open(sys.argv[1]).read().strip()}))
PY
    [[ -s "$OUT/.client.json" ]] || { rm -f "$OUT/.client.json" "$OUT/.client-secret.new"; fail "$OUT/.client.json was not written"; }
    chmod 600 "$OUT/.client.json" || { rm -f "$OUT/.client.json" "$OUT/.client-secret.new"; fail "cannot secure $OUT/.client.json"; }
    docker exec -i "$CONTAINER" /opt/keycloak/bin/kcadm.sh update "clients/$CID" -r "$REALM" -f - --config "$KC_CFG" < "$OUT/.client.json" >/dev/null 2>&1 \
      || { rm -f "$OUT/.client.json" "$OUT/.client-secret.new"; fail "the stand-in refused the new client secret"; }
    rm -f "$OUT/.client.json"
    stored="$(kc get "clients/$CID/client-secret" -r "$REALM" --fields value --format csv --noquotes 2>/dev/null | tr -d '"\r\n')"
    kc_logout
    [[ -n "$stored" && "$stored" == "$(tr -d '\n' < "$OUT/.client-secret.new")" ]] || { rm -f "$OUT/.client-secret.new"; fail "the stand-in does not report the new client secret"; }
    mv -f "$OUT/.client-secret.new" "$OUT/.client-secret" || fail "cannot store the new client secret"
    say "client secret rotated"
    ;;
  remove-group)
    [[ -n "$OUT" && ${#POSITIONAL[@]} -eq 2 ]] || fail "usage: remove-group --project NAME --out DIR USERNAME GROUP"
    kc_login || fail "kcadm login into the stand-in IdP failed"
    uid="$(user_id "${POSITIONAL[0]}")" || fail "lookup of ${POSITIONAL[0]} failed"
    [[ -n "$uid" ]] || fail "no stub user ${POSITIONAL[0]}"
    gid="$(group_id "${POSITIONAL[1]}")" || fail "lookup of ${POSITIONAL[1]} failed"
    [[ -n "$gid" ]] || fail "no stub group ${POSITIONAL[1]}"
    kc delete "users/$uid/groups/$gid" -r "$REALM" >/dev/null 2>&1 || fail "could not remove ${POSITIONAL[0]} from ${POSITIONAL[1]}"
    left="$(kc get "users/$uid/groups" -r "$REALM" --fields name --format csv --noquotes 2>/dev/null | tr '\n' ' ')"
    kc_logout
    say "user ${POSITIONAL[0]} removed from ${POSITIONAL[1]}; groups now [${left}]"
    ;;
  *)
    sed -n '2,36p' "$0" | sed 's/^# \{0,1\}//' >&2
    exit 2
    ;;
esac
