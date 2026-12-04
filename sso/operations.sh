#!/usr/bin/env bash
# Shared operational boundary for the Krate CLI and Krate Studio.
# Sourced by kraft/krate and epc/krate.

OPERATION_LOCK=""
KCADM_OWNER_PID=""
IDENTITY_TMPDIR_OWNER_PID=""

if declare -f kcadm_login >/dev/null 2>&1 && ! declare -f _orig_kcadm_login >/dev/null 2>&1; then
  eval "_orig_$(declare -f kcadm_login)"
  kcadm_login() {
    local self_pid="${BASHPID:-$$}"
    if [[ -n "${KCADM_OWNER_PID:-}" && "$KCADM_OWNER_PID" != "$self_pid" ]]; then
      KCADM_CONFIG=""
    fi
    KCADM_OWNER_PID="$self_pid"
    local rc=0
    _orig_kcadm_login "$@" || rc=$?
    if [[ -n "${KCADM_CONFIG:-}" ]]; then
      KCADM_OWNER_PID="$self_pid"
    else
      KCADM_OWNER_PID=""
    fi
    return "$rc"
  }
fi

if declare -f kcadm_logout >/dev/null 2>&1 && ! declare -f _orig_kcadm_logout >/dev/null 2>&1; then
  eval "_orig_$(declare -f kcadm_logout)"
  kcadm_logout() {
    _orig_kcadm_logout
    local rc=$?
    KCADM_OWNER_PID=""
    return "$rc"
  }
fi

# Verify whether the current shell (or an ancestor in the same process tree)
# legitimately owns $SCRIPT_DIR/auth/.operation.lock.
# An environment variable alone NEVER bypasses locking: the lock's pid file
# must exist, match KRATE_OP_LOCK_PID, be a live process, and be an ancestor of $$.
operation_lock_is_owner() {
  local dir="$SCRIPT_DIR/auth/.operation.lock" lock_pid owner_pid cur ppid depth=0
  owner_pid="${KRATE_OP_LOCK_PID:-}"
  [[ "$owner_pid" =~ ^[0-9]+$ ]] || return 1
  [[ -d "$dir" && -f "$dir/pid" ]] || return 1
  lock_pid="$(cat "$dir/pid" 2>/dev/null || true)"
  [[ "$lock_pid" == "$owner_pid" ]] || return 1
  identity_lock_live "$lock_pid" 0 || return 1
  cur="$$"
  while [[ "$cur" =~ ^[0-9]+$ && "$cur" -gt 1 && $depth -lt 16 ]]; do
    if [[ "$cur" == "$lock_pid" ]]; then
      return 0
    fi
    ppid="$(ps -o ppid= -p "$cur" 2>/dev/null | tr -d '[:space:]' || true)"
    [[ -n "$ppid" && "$ppid" != "$cur" ]] || break
    cur="$ppid"
    depth=$((depth + 1))
  done
  return 1
}

operation_lock() {
  local op_name="${1:-op}"
  local dir="$SCRIPT_DIR/auth/.operation.lock" tmp pid mtime now
  if operation_lock_is_owner; then
    return 0
  fi
  mkdir -p "$SCRIPT_DIR/auth"
  now="$(date +%s)"
  tmp="$dir.$$.tmp"
  rm -rf "$tmp"
  {
    mkdir "$tmp" \
      && echo "$$" > "$tmp/pid" \
      && echo "$now" > "$tmp/start_time" \
      && echo "${op_name}-$$-${now}" > "$tmp/op_id"
  } || { rm -rf "$tmp"; die "Cannot create the operation lock $dir"; }

  mtime="$(stat -c %Y "$dir" 2>/dev/null || stat -f %m "$dir" 2>/dev/null || echo 0)"
  if ! identity_lock_rename "$tmp" "$dir"; then
    pid="$(cat "$dir/pid" 2>/dev/null || true)"
    if identity_lock_live "$pid" "$mtime"; then
      die "Another krate operation is running (pid ${pid:-?}). Wait for it to finish."
    fi
    warn "Removing the stale operation lock left by process ${pid:-?}" >&2
    rm -rf "$dir"
    {
      mkdir "$tmp" \
        && echo "$$" > "$tmp/pid" \
        && echo "$now" > "$tmp/start_time" \
        && echo "${op_name}-$$-${now}" > "$tmp/op_id"
    } || { rm -rf "$tmp"; die "Cannot create the operation lock $dir"; }
    identity_lock_rename "$tmp" "$dir" || die "Cannot create the operation lock $dir"
  fi
  OPERATION_LOCK="$dir"
  export KRATE_OP_LOCK_PID="$$"
  trap operation_cleanup EXIT
}

operation_cleanup() {
  local self_pid="${BASHPID:-$$}"
  # Each shell cleans up its own kcadm session file and IDENTITY_TMPDIR even when
  # an ancestor process owns .identity.lock or .operation.lock.
  if [[ -n "${KCADM_CONFIG:-}" && "${KCADM_OWNER_PID:-$self_pid}" == "$self_pid" ]]; then
    kcadm_logout 2>/dev/null || true
  fi
  if [[ -n "${IDENTITY_TMPDIR:-}" && "${IDENTITY_TMPDIR_OWNER_PID:-$self_pid}" == "$self_pid" ]]; then
    rm -rf "$IDENTITY_TMPDIR"
    IDENTITY_TMPDIR=""
    IDENTITY_TMPDIR_OWNER_PID=""
  fi
  # Only the top-level shell that acquired the lock removes .identity.lock and .operation.lock.
  if [[ -n "${OPERATION_LOCK:-}" ]]; then
    local op_pid
    op_pid="$(cat "$OPERATION_LOCK/pid" 2>/dev/null || true)"
    if [[ "$op_pid" != "$self_pid" ]]; then
      return 0
    fi
  elif [[ -n "${IDENTITY_LOCK:-}" ]]; then
    local id_pid
    id_pid="$(cat "$IDENTITY_LOCK/pid" 2>/dev/null || true)"
    if [[ "$id_pid" != "$self_pid" ]]; then
      return 0
    fi
  fi
  if [[ -n "${IDENTITY_LOCK:-}" ]]; then
    local id_pid
    id_pid="$(cat "$IDENTITY_LOCK/pid" 2>/dev/null || true)"
    if [[ "$id_pid" == "$self_pid" ]]; then
      rm -rf "$IDENTITY_LOCK"
    fi
    IDENTITY_LOCK=""
  fi
  if [[ -n "${OPERATION_LOCK:-}" ]]; then
    local op_pid
    op_pid="$(cat "$OPERATION_LOCK/pid" 2>/dev/null || true)"
    if [[ "$op_pid" == "$self_pid" ]]; then
      rm -rf "$OPERATION_LOCK"
    fi
    OPERATION_LOCK=""
  fi
}

# Ensure any internal call that resets `trap identity_cleanup EXIT` (e.g. `kcadm_login`)
# still cleans up both `IDENTITY_LOCK` and `OPERATION_LOCK` on exit.
identity_cleanup() {
  operation_cleanup
}

# Hierarchical lock coordination: when an outer operation holds operation_lock,
# nested calls to identity_lock within the same verified process tree are re-entrant
# and do not deadlock or prematurely drop the outer EXIT trap.
identity_lock() {
  local dir="$SCRIPT_DIR/auth/.identity.lock" tmp pid mtime holder_pid
  if [[ -d "$dir" && -f "$dir/pid" ]]; then
    holder_pid="$(cat "$dir/pid" 2>/dev/null || true)"
    if [[ "$holder_pid" == "$$" ]] && identity_lock_live "$holder_pid" 0; then
      IDENTITY_LOCK="$dir"
      trap identity_cleanup EXIT
      return 0
    fi
    if operation_lock_is_owner && [[ "$holder_pid" == "${KRATE_OP_LOCK_PID:-}" ]]; then
      IDENTITY_LOCK="$dir"
      trap operation_cleanup EXIT
      return 0
    fi
  fi
  mkdir -p "$SCRIPT_DIR/auth"
  tmp="$dir.$$.tmp"
  rm -rf "$tmp"
  holder_pid="$$"
  if operation_lock_is_owner; then
    holder_pid="$KRATE_OP_LOCK_PID"
  fi
  { mkdir "$tmp" && echo "$holder_pid" > "$tmp/pid"; } || { rm -rf "$tmp"; die "Cannot create the lock $dir"; }
  mtime="$(stat -c %Y "$dir" 2>/dev/null || stat -f %m "$dir" 2>/dev/null || echo 0)"
  if ! identity_lock_rename "$tmp" "$dir"; then
    pid="$(cat "$dir/pid" 2>/dev/null || true)"
    if identity_lock_live "$pid" "$mtime"; then
      die "Another krate identity command is running (pid ${pid:-?}). Wait for it to finish."
    fi
    warn "Removing the stale identity lock left by process ${pid:-?}" >&2
    rm -rf "$dir"
    { mkdir "$tmp" && echo "$holder_pid" > "$tmp/pid"; } || { rm -rf "$tmp"; die "Cannot create the lock $dir"; }
    identity_lock_rename "$tmp" "$dir" || die "Cannot create the lock $dir"
  fi
  IDENTITY_LOCK="$dir"
  if [[ -n "${OPERATION_LOCK:-}" ]] || operation_lock_is_owner; then
    trap operation_cleanup EXIT
  else
    trap identity_cleanup EXIT
  fi
}

identity_tmpdir() {
  local self_pid="${BASHPID:-$$}" lock_pid=""
  mkdir -p "$SCRIPT_DIR/auth"
  if [[ -f "$SCRIPT_DIR/auth/.identity.lock/pid" ]]; then
    lock_pid="$(cat "$SCRIPT_DIR/auth/.identity.lock/pid" 2>/dev/null || true)"
  fi
  if [[ -z "$lock_pid" || "$lock_pid" == "$self_pid" ]]; then
    rm -rf "$SCRIPT_DIR"/auth/.identity-work.??????
  fi
  IDENTITY_TMPDIR="$(mktemp -d "$SCRIPT_DIR/auth/.identity-work.XXXXXX")" || die "Cannot create a working directory under $SCRIPT_DIR/auth"
  chmod 700 "$IDENTITY_TMPDIR"
  IDENTITY_TMPDIR_OWNER_PID="$self_pid"
  if [[ -n "${OPERATION_LOCK:-}" ]] || operation_lock_is_owner; then
    trap operation_cleanup EXIT
  else
    trap identity_cleanup EXIT
  fi
}

_ops_py() {
  local sso_path
  sso_path="$(sso_dir)"
  PYTHONDONTWRITEBYTECODE=1 python3 -B "$sso_path/operations.py" "$@"
}

# Validate the Keycloak client readback before granting Kafka permissions. A
# DCR response alone does not prove that the rotation policy or kafka scope was
# applied to the registered service account.
kafka_client_verify_registration() {
  local client_id="$1" uuid account_id principal
  kcadm_login master user "$(env_value KEYCLOAK_ADMIN_USER)" "$(env_value KEYCLOAK_ADMIN_PASSWORD)" >/dev/null \
    || die "Keycloak admin login failed; run: krate identity status"
  uuid="$(kcadm_client_id "$IDENTITY_REALM" "$client_id")" || die "Keycloak client lookup failed"
  [[ -n "$uuid" ]] || die "The DCR client $client_id is not registered in realm $IDENTITY_REALM"
  if ! kcadm -- get "clients/$uuid" -r "$IDENTITY_REALM" 2>/dev/null \
      | python3 -c '
import json, sys
c = json.load(sys.stdin)
expected = sys.argv[1]
attrs = c.get("attributes") or {}
valid = (c.get("clientId") == expected and c.get("enabled") is True
         and c.get("publicClient") is False and c.get("serviceAccountsEnabled") is True
         and c.get("clientAuthenticatorType") == "client-secret"
         and attrs.get("krate.managed.kafka.client") == "true"
         and attrs.get("krate.kafka.auth.mode") == "secret-dcr"
         and "kafka" in (c.get("defaultClientScopes") or []))
sys.exit(0 if valid else 1)
' "$client_id"; then
    die "DCR client $client_id must be enabled, confidential, service-account based, managed secret-dcr, and have the kafka default scope"
  fi
  account_id="$(kcadm -- get "clients/$uuid/service-account-user" -r "$IDENTITY_REALM" --fields id --format csv --noquotes)" \
    || die "Keycloak service-account lookup failed"
  [[ -n "$account_id" ]] || die "DCR client $client_id has no service-account user"
  principal="service-account-$client_id"
  if ! kcadm -- get "users/$account_id" -r "$IDENTITY_REALM" \
      | python3 -c '
import json, sys
user = json.load(sys.stdin)
user.setdefault("attributes", {})["kafka_principal"] = [sys.argv[1]]
print(json.dumps(user))
' "$principal" \
      | KCADM_STDIN=1 kcadm -- update "users/$account_id" -r "$IDENTITY_REALM" -f - >/dev/null 2>&1; then
    die "Cannot set the Kafka principal for DCR client $client_id"
  fi
  if ! kcadm -- get "users/$account_id" -r "$IDENTITY_REALM" 2>/dev/null \
      | python3 -c 'import json,sys; u=json.load(sys.stdin); sys.exit(0 if u.get("attributes",{}).get("kafka_principal")==[sys.argv[1]] else 1)' "$principal"; then
    die "Keycloak did not retain the Kafka principal for DCR client $client_id"
  fi
  kcadm_logout
}

# Keycloak's default DCR provider accepts the managed ClientRepresentation but
# returns camelCase fields. A same-RAT read through the OpenID DCR provider
# yields the standard secret/expiry/RAT/URI contract used by the Java client.
# Both representations stay in the private identity work directory.
kafka_client_dcr_bridge() {
  local default_file="$1" oidc_file="$2" issuer="$3" trust_pem="$4"
  python3 - "$default_file" "$oidc_file" "$issuer" "$trust_pem" <<'PY'
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

try:
    source, target, issuer, trust_pem = sys.argv[1:]
    with open(source, encoding='utf-8') as handle:
        default = json.load(handle)
    client_id = default['clientId']
    rat = default['registrationAccessToken']
    secret = default['secret']
    if not all(isinstance(item, str) and item for item in (client_id, rat, secret)):
        raise ValueError('incomplete default DCR response')
    if not issuer.startswith('https://'):
        raise ValueError('issuer must be HTTPS')
    url = issuer.rstrip('/') + '/clients-registrations/openid-connect/' + urllib.parse.quote(client_id, safe='')
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    def read_oidc(legacy_ca):
        context = ssl.create_default_context(cafile=trust_pem or None)
        if legacy_ca:
            # Older Krate CAs omitted keyUsage. Keep CA and hostname checks.
            context.verify_flags &= ~ssl.VERIFY_X509_STRICT
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), NoRedirect)
        request = urllib.request.Request(url, headers={'Authorization': 'Bearer ' + rat})
        with opener.open(request, timeout=15) as response:
            if response.status != 200:
                raise ValueError('OpenID DCR read failed')
            return response.read(65537)

    try:
        raw = read_oidc(False)
    except urllib.error.URLError as exc:
        reason = exc.reason
        if not isinstance(reason, ssl.SSLCertVerificationError) or 'CA cert does not include key usage extension' not in str(reason):
            raise
        raw = read_oidc(True)
    if len(raw) > 65536:
        raise ValueError('OpenID DCR response is too large')
    oidc = json.loads(raw)
    if (oidc.get('client_id') != client_id or oidc.get('client_secret') != secret
            or not oidc.get('registration_access_token')
            or not str(oidc.get('registration_client_uri', '')).startswith('https://')
            or int(oidc.get('client_secret_expires_at') or 0) <= int(time.time()) + 60):
        raise ValueError('OpenID DCR response is incomplete or expired')
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as handle:
        handle.write(raw)
        handle.flush()
        os.fsync(handle.fileno())
    print(client_id)
except Exception:
    raise SystemExit('Cannot validate the private DCR response or retrieve its OpenID registration credentials')
PY
}

# Refresh a registration access token through the Keycloak admin API and read
# its OpenID registration representation over the trusted public HTTPS endpoint.
# The RAT and client secret travel only in memory/standard streams.
kafka_client_admin_oidc() {
  local client_id="$1" issuer="$2" trust_pem="$3" uuid rat_response rc=0
  kcadm_login master user "$(env_value KEYCLOAK_ADMIN_USER)" "$(env_value KEYCLOAK_ADMIN_PASSWORD)" >/dev/null \
    || die "Keycloak admin login failed; run: krate identity status"
  uuid="$(kcadm_client_id "$IDENTITY_REALM" "$client_id")" \
    || die "Keycloak client lookup failed for $client_id"
  [[ -n "$uuid" ]] || die "Keycloak client $client_id does not exist"
  rat_response="$(kcadm -- create "clients/$uuid/registration-access-token" -r "$IDENTITY_REALM" -o 2>/dev/null)" \
    || die "Keycloak could not refresh the registration access token for $client_id"
  python3 - "$client_id" "$issuer" "$trust_pem" 3<<< "$rat_response" <<'PY' || rc=$?
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

try:
    client_id, issuer, trust_pem = sys.argv[1:]
    response = json.load(os.fdopen(3))
    rat = response['registrationAccessToken']
    if not isinstance(rat, str) or not rat or not issuer.startswith('https://'):
        raise ValueError('invalid registration token')
    url = issuer.rstrip('/') + '/clients-registrations/openid-connect/' + urllib.parse.quote(client_id, safe='')

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    def read_oidc(legacy_ca):
        context = ssl.create_default_context(cafile=trust_pem or None)
        if legacy_ca:
            # Existing PR64 CAs may lack keyUsage; trust and hostname remain checked.
            context.verify_flags &= ~ssl.VERIFY_X509_STRICT
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), NoRedirect)
        request = urllib.request.Request(url, headers={'Authorization': 'Bearer ' + rat})
        with opener.open(request, timeout=20) as response:
            if response.status != 200:
                raise ValueError('OpenID DCR read failed')
            return response.read(65537)

    try:
        raw = read_oidc(False)
    except urllib.error.URLError as exc:
        reason = exc.reason
        if not isinstance(reason, ssl.SSLCertVerificationError) or 'CA cert does not include key usage extension' not in str(reason):
            raise
        raw = read_oidc(True)
    if len(raw) > 65536:
        raise ValueError('OpenID DCR response is too large')
    created = json.loads(raw)
    if (created.get('client_id') != client_id or not created.get('client_secret')
            or created.get('registration_access_token') != rat
            or not str(created.get('registration_client_uri', '')).startswith('https://')
            or int(created.get('client_secret_expires_at') or 0) <= int(time.time()) + 60):
        raise ValueError('OpenID DCR response is incomplete or expired')
    sys.stdout.buffer.write(raw)
except Exception:
    raise SystemExit('Cannot retrieve current OpenID registration credentials; inspect Keycloak logs')
PY
  unset rat_response
  kcadm_logout
  return "$rc"
}

# Admin registration is retryable after client creation but before private state
# creation: an existing client must pass the same managed registration readback.
kafka_client_register_dcr() {
  local client_id="$1" issuer="$2" trust_pem="$3" uuid
  kcadm_login master user "$(env_value KEYCLOAK_ADMIN_USER)" "$(env_value KEYCLOAK_ADMIN_PASSWORD)" >/dev/null \
    || die "Keycloak admin login failed; run: krate identity status"
  uuid="$(kcadm_client_id "$IDENTITY_REALM" "$client_id")" \
    || die "Keycloak client lookup failed for $client_id"
  if [[ -z "$uuid" ]]; then
    python3 "$(sso_dir)/identity.py" kafka-auth managed-client --client-id "$client_id" \
      | KCADM_STDIN=1 kcadm -- create clients -r "$IDENTITY_REALM" -f - >/dev/null 2>&1 \
      || die "Keycloak refused to create the managed client $client_id"
  fi
  kcadm_logout
  kafka_client_verify_registration "$client_id"
  kafka_client_admin_oidc "$client_id" "$issuer" "$trust_pem" \
    | python3 -c 'import json,sys; c=json.load(sys.stdin); print(json.dumps({"clientId":c["client_id"],"secret":c["client_secret"],"registrationAccessToken":c["registration_access_token"]}))'
}

kafka_client_acl_readback_has() {
  local broker="$1" principal="$2" kind="$3" name="$4"; shift 4
  local -a resource_args=()
  case "$kind" in
    TOPIC) resource_args=(--topic "$name") ;;
    GROUP) resource_args=(--group "$name") ;;
    CLUSTER) resource_args=(--cluster) ;;
    *) return 1 ;;
  esac
  local output attempt
  for ((attempt=0; attempt<5; attempt++)); do
    output="$(docker exec "$broker" /opt/kafka/bin/kafka-acls.sh \
      --bootstrap-server "$BOOTSTRAP" \
      --command-config /mnt/shared/config/admin.properties \
      --list --resource-pattern-type literal "${resource_args[@]}" 2>/dev/null)" || output=""
    if printf '%s\n' "$output" | python3 -c '
import re, sys
kind, name, principal, *ops = sys.argv[1:]
text = sys.stdin.read()
header = re.compile(r"Current ACLs for resource `?ResourcePattern\(resourceType="
                    + re.escape(kind) + r",\s*name=" + re.escape(name)
                    + r",\s*patternType=LITERAL\)`?:")
match = header.search(text)
if match is None:
    sys.exit(1)
section = text[match.end():].split("Current ACLs for resource ", 1)[0]
for op in ops:
    pattern = (r"\(principal=" + re.escape(principal)
               + r",\s*host=[^,]+,\s*operation=" + re.escape(op)
               + r",\s*permissionType=ALLOW\)")
    if re.search(pattern, section) is None:
        sys.exit(1)
' "$kind" "$name" "$principal" "$@"; then
      return 0
    fi
    if (( attempt < 4 )); then sleep 1; fi
  done
  return 1
}

kafka_client_validate_acl_args() {
  local access="$1"; shift
  local -a topics=() groups=()
  local option resource
  while [[ $# -gt 0 ]]; do
    [[ $# -ge 2 ]] || die "$1 needs a literal resource name"
    option="$1"; resource="$2"; shift 2
    [[ "$resource" =~ ^[A-Za-z0-9._-]{1,249}$ && "$resource" != . && "$resource" != .. ]] \
      || die "Kafka topic and group names must be literal 1-249 character names without wildcards"
    case "$option" in
      --topic) topics+=("$resource") ;;
      --group) groups+=("$resource") ;;
      *) die "Unknown Kafka ACL resource option: $option" ;;
    esac
  done
  (( ${#topics[@]} )) || die "At least one literal --topic is required"
  [[ "$access" == read || "$access" == write || "$access" == read-write ]] \
    || die "--access must be read, write, or read-write"
  if [[ "$access" != write && ${#groups[@]} -eq 0 ]]; then
    die "Read access needs at least one literal --group"
  fi
  if [[ "$access" == write && ${#groups[@]} -ne 0 ]]; then
    die "Write-only access cannot include a consumer group ACL"
  fi
}

kafka_client_grant_acls() {
  local client_id="$1" access="$2"; shift 2
  kafka_client_validate_acl_args "$access" "$@"
  local -a topics=() groups=()
  local option resource broker principal
  while [[ $# -gt 0 ]]; do
    option="$1"; resource="$2"; shift 2
    case "$option" in
      --topic) topics+=("$resource") ;;
      --group) groups+=("$resource") ;;
    esac
  done
  [[ "$(env_value KAFKA_AUTH_MODE)" == oauth_ssl ]] || die "Kafka OAuth/TLS is not enabled; run: krate kafka auth enable"
  broker="$(find_broker 2>/dev/null)" || die "No running broker found; start Kafka before granting client ACLs"
  principal="User:service-account-$client_id"
  local -a base=(exec "$broker" /opt/kafka/bin/kafka-acls.sh --bootstrap-server "$BOOTSTRAP" --command-config /mnt/shared/config/admin.properties --add --allow-principal "$principal" --resource-pattern-type literal)
  local topic group
  for topic in "${topics[@]}"; do
    local -a permissions=(--operation Describe)
    local -a required=(DESCRIBE)
    [[ "$access" == write ]] || permissions+=(--operation Read)
    [[ "$access" == write ]] || required+=(READ)
    [[ "$access" == read ]] || permissions+=(--operation Write)
    [[ "$access" == read ]] || required+=(WRITE)
    docker "${base[@]}" "${permissions[@]}" --topic "$topic" >/dev/null 2>&1 \
      || die "Cannot grant $access ACLs on topic $topic to $client_id"
    kafka_client_acl_readback_has "$broker" "$principal" TOPIC "$topic" "${required[@]}" \
      || die "Kafka did not confirm the requested topic ACLs for $client_id on $topic"
  done
  for group in "${groups[@]}"; do
    docker "${base[@]}" --operation Read --group "$group" >/dev/null 2>&1 \
      || die "Cannot grant group ACL on $group to $client_id"
    kafka_client_acl_readback_has "$broker" "$principal" GROUP "$group" READ \
      || die "Kafka did not confirm the requested group ACL for $client_id on $group"
  done
  if [[ "$access" != read ]]; then
    docker "${base[@]}" --operation IdempotentWrite --cluster >/dev/null 2>&1 \
      || die "Cannot grant idempotent producer permission to $client_id"
    kafka_client_acl_readback_has "$broker" "$principal" CLUSTER kafka-cluster IDEMPOTENT_WRITE \
      || die "Kafka did not confirm the idempotent producer ACL for $client_id"
  fi
}

_ops_common_args() {
  local pkg="false"
  if is_package; then
    pkg="true"
  fi
  printf '%s\n' \
    --source-dir "$SCRIPT_DIR" \
    --install-dir "$KRATE_HOME" \
    --edition "$KRATE_VARIANT" \
    --repo-dir "${REPO_DIR:-}" \
    --is-package "$pkg"
}

cmd_workspace() {
  local action="${1:-resolve}"
  shift || true
  case "$action" in
    resolve)
      local -a common_args=()
      mapfile -t common_args < <(_ops_common_args)
      _ops_py workspace-resolve "${common_args[@]}" "$@"
      ;;
    *)
      die "Usage: krate workspace resolve [--json]"
      ;;
  esac
}

_reconcile_config_service() {
  local proj="$1" svc="$2" reason="${3:-config_change}"
  local mon_proj="krate-${KRATE_VARIANT}-monitoring"
  # Only reconcile live containers if Docker Compose shows the service is currently created/running
  if ! command -v docker >/dev/null 2>&1; then
    return 0
  fi
  if [[ "$proj" == "$mon_proj" ]]; then
    local mon_cid
    mon_cid="$(docker ps -q --filter "label=com.docker.compose.project=$proj" --filter "label=com.docker.compose.service=$svc" 2>/dev/null | head -1 || true)"
    if [[ "$reason" == "auth_transition" ]]; then
      local mon_running="$mon_cid"
      if [[ -z "$mon_running" ]]; then
        mon_running="$(docker ps -q --filter "label=com.docker.compose.project=$proj" 2>/dev/null | head -1 || true)"
      fi
      if [[ -n "$mon_running" && -f "$SCRIPT_DIR/auth/.operation-recovery/current.json" ]]; then
        python3 -c 'import json,sys; p=sys.argv[1]; d=json.load(open(p)); d["monitoring_was_running"]=True; json.dump(d,open(p,"w"),indent=2)' "$SCRIPT_DIR/auth/.operation-recovery/current.json" 2>/dev/null || true
      elif [[ -z "$mon_running" && -f "$SCRIPT_DIR/auth/.operation-recovery/current.json" ]]; then
        if grep -Eq '"operation":[[:space:]]*"auth_transition"|"monitoring_was_running":[[:space:]]*true' "$SCRIPT_DIR/auth/.operation-recovery/current.json" 2>/dev/null; then
          mon_running="recover"
        fi
      fi
      [[ -n "$mon_running" ]] || return 0
      "$SCRIPT_DIR/krate" monitor up >&2 || return $?
    else
      [[ -n "$mon_cid" ]] || return 0
      monitor_compose up -d --pull never --no-build --no-deps "$svc" >&2 || return $?
    fi
  else
    local cl_cid
    cl_cid="$(docker ps -q --filter "label=com.docker.compose.project=$proj" --filter "label=com.docker.compose.service=$svc" 2>/dev/null | head -1 || true)"
    [[ -n "$cl_cid" ]] || return 0
    if [[ "$svc" == "proxy" ]]; then
      sync_proxy_env "$(env_value KAFKA_UI_AUTH_CONFIG)" >&2 || true
    elif [[ "$svc" == "keycloak" ]]; then
      sync_truststore_env >&2 || true
    fi
    if [[ "$reason" == "auth_transition" && ( "$svc" == "kafka-ui" || "$svc" == "proxy" ) ]]; then
      if [[ "$(env_value KAFKA_UI_AUTH_CONFIG)" == "runtime.yml" && ! -f "$SCRIPT_DIR/auth/ui/runtime.yml" ]]; then
        # This function is called under `if !`, which disables errexit in its
        # subshells. A fresh CLI process must own the auth call's exit status.
        "$SCRIPT_DIR/krate" auth configure >&2 || return $?
      fi
      "$SCRIPT_DIR/krate" auth apply >&2 || return $?
    elif [[ "$svc" == "keycloak" || "$svc" == "keycloak-db" ]]; then
      identity_compose up -d --pull never --no-build --no-deps "$svc" >&2 || return $?
    else
      compose_cmd up -d --pull never --no-build --no-deps "$svc" >&2 || return $?
    fi
  fi
}

_execute_staged_config_work() {
  local emit_json="${1:-true}"
  local -a common_args=()
  mapfile -t common_args < <(_ops_common_args)

  local work_lines kind arg1 arg2 arg3 err_msg rot_out
  work_lines="$(_ops_py config-exec-helper "${common_args[@]}" --action list-work)" || return 1

  while IFS=$'\t' read -r kind arg1 arg2 arg3; do
    [[ -n "$kind" ]] || continue
    case "$kind" in
      ROTATE)
        _ops_py config-exec-helper "${common_args[@]}" --action step --step "rotate_${arg1}" --status applying >/dev/null
        local rot_in_file rot_rc=0
        rot_in_file="$(mktemp "$SCRIPT_DIR/auth/.operation-recovery/rot.XXXXXX")"
        chmod 600 "$rot_in_file"
        if ! _ops_py config-exec-helper "${common_args[@]}" --action stage-rotation-input --key "$arg1" --out-file "$rot_in_file"; then
          rm -f "$rot_in_file"
          return 1
        fi
        set +e
        rot_out="$(
          set -eo pipefail
          cmd_identity_rotate "$arg1" --value < "$rot_in_file" 2>&1
        )"
        rot_rc=$?
        set -e
        rm -f "$rot_in_file"
        if [[ $rot_rc -ne 0 ]]; then
          err_msg="Failed rotating $arg1: $(printf '%s' "$rot_out" | tail -1)"
          if [[ "$emit_json" == "true" ]]; then
            _ops_py config-exec-helper "${common_args[@]}" --action step --step "rotate_${arg1}" --status failed --error "$err_msg"
          else
            _ops_py config-exec-helper "${common_args[@]}" --action step --step "rotate_${arg1}" --status failed --error "$err_msg" >/dev/null
            err "$err_msg"
          fi
          return 1
        fi
        _ops_py config-exec-helper "${common_args[@]}" --action step --step "rotate_${arg1}" --status succeeded >/dev/null
        ;;
      WRITE_FILES)
        if ! _ops_py config-exec-helper "${common_args[@]}" --action write-files; then
          err_msg="Failed writing configuration file $arg1"
          _ops_py config-exec-helper "${common_args[@]}" --action step --step "write_${arg1}" --status failed --error "$err_msg"
          return 1
        fi
        ;;
      RENDER_AUTH)
        _ops_py config-exec-helper "${common_args[@]}" --action step --step render_auth --status applying >/dev/null || return 1
        if ! _ops_py config-exec-helper "${common_args[@]}" --action render-auth; then
          err_msg="Failed rendering authentication artifacts"
          if [[ "$emit_json" == "true" ]]; then
            _ops_py config-exec-helper "${common_args[@]}" --action step --step render_auth --status failed --error "$err_msg"
          else
            _ops_py config-exec-helper "${common_args[@]}" --action step --step render_auth --status failed --error "$err_msg" >/dev/null
            err "$err_msg"
          fi
          return 1
        fi
        _ops_py config-exec-helper "${common_args[@]}" --action step --step render_auth --status succeeded >/dev/null || return 1
        ;;
      IDENTITY_UP)
        _ops_py config-exec-helper "${common_args[@]}" --action step --step identity_up --status applying >/dev/null || return 1
        local should_run_identity_up=true
        if declare -F cluster_project >/dev/null 2>&1 && command -v docker >/dev/null 2>&1; then
          local cl_proj cl_any_running
          cl_proj="$(cluster_project)"
          cl_any_running="$(docker ps -q --filter "label=com.docker.compose.project=$cl_proj" 2>/dev/null | head -1 || true)"
          [[ -n "$cl_any_running" ]] || should_run_identity_up=false
        fi
        if [[ "$should_run_identity_up" == "true" ]]; then
          if ! "$SCRIPT_DIR/krate" identity up >&2; then
            err_msg="Failed reconciling the identity stack"
            if [[ "$emit_json" == "true" ]]; then
              _ops_py config-exec-helper "${common_args[@]}" --action step --step identity_up --status failed --error "$err_msg"
            else
              _ops_py config-exec-helper "${common_args[@]}" --action step --step identity_up --status failed --error "$err_msg" >/dev/null
              err "$err_msg"
            fi
            return 1
          fi
          _ops_py config-exec-helper "${common_args[@]}" --action step --step identity_up --status succeeded >/dev/null || return 1
        else
          _ops_py config-exec-helper "${common_args[@]}" --action step --step identity_up --status pending >/dev/null || return 1
        fi
        ;;
      RECONCILE)
        local step_id="reconcile_${arg1}_${arg2}"
        _ops_py config-exec-helper "${common_args[@]}" --action step --step "$step_id" --status applying >/dev/null
        if ! _reconcile_config_service "$arg1" "$arg2" "$arg3"; then
          err_msg="Failed reconciling service $arg2 in project $arg1"
          if [[ "$emit_json" == "true" ]]; then
            _ops_py config-exec-helper "${common_args[@]}" --action step --step "$step_id" --status failed --error "$err_msg"
          else
            _ops_py config-exec-helper "${common_args[@]}" --action step --step "$step_id" --status failed --error "$err_msg" >/dev/null
            err "$err_msg"
          fi
          return 1
        fi
        _ops_py config-exec-helper "${common_args[@]}" --action step --step "$step_id" --status succeeded >/dev/null
        ;;
    esac
  done <<< "$work_lines"

  local final_json
  final_json="$(_ops_py config-exec-helper "${common_args[@]}" --action finalize)" || return 1
  identity_journal "config-apply" ok "applied"
  if [[ "$emit_json" == "true" ]]; then
    printf '%s\n' "$final_json"
  else
    ok "Configuration applied and verified"
  fi
  return 0
}

cmd_config() {
  local action="${1:-show}"
  if [[ "$action" == "--json" ]]; then
    action="show"
  else
    shift || true
  fi

  local -a common_args=()
  mapfile -t common_args < <(_ops_common_args)

  case "$action" in
    show)
      local want_json=false arg
      for arg in "$@"; do
        [[ "$arg" == "--json" ]] && want_json=true
      done
      if $want_json; then
        _ops_py config-show "${common_args[@]}" --json
        return $?
      fi
      local file
      for file in "$ENV_FILE" "$MONITOR_DIR/.env"; do
        [[ -f "$file" ]] || continue
        sep
        echo -e "${BOLD}  $file${RESET}"
        sep
        cat "$file"
      done
      sep
      [[ -f "$ENV_FILE" ]] || warn ".env does not exist yet; krate setup creates it."
      ;;
    set)
      local kv="${1:-}" want_json=false
      shift || true
      [[ "${1:-}" == "--json" ]] && want_json=true
      [[ "$kv" == *=* ]] || die "Usage: krate config set KEY=VALUE"
      local key="${kv%%=*}"
      [[ "$key" =~ ^[A-Z0-9_]+_IMAGE$ ]] && die "Image pins come from .env.template; change $key there, or export it in the shell for one run."

      operation_lock "config-set"
      case "$key" in
        KAFKA_*|KEYCLOAK_KAFBAT_KAFKA_CLIENT_SECRET|KRATE_KAFKA_AUTH_SHA)
          identity_lock ;;
      esac
      local state="pristine"
      case "$key" in
        KEYCLOAK_DB_PASSWORD|KEYCLOAK_ADMIN_PASSWORD|KEYCLOAK_CLI_CLIENT_SECRET|KEYCLOAK_KAFBAT_CLIENT_SECRET|KEYCLOAK_IDP_WATCH_CLIENT_SECRET|PING_KEYCLOAK_CLIENT_SECRET)
          state="$(identity_state)" || exit 1
          ;;
      esac

      local out_target err_file rc=0
      err_file="$(mktemp)"
      if $want_json; then
        if ! printf '%s\n' "$kv" | _ops_py config-set "${common_args[@]}" --identity-state "$state" --json 2>"$err_file"; then
          rc=1
        fi
      else
        if ! out_target="$(printf '%s\n' "$kv" | _ops_py config-set "${common_args[@]}" --identity-state "$state" 2>"$err_file")"; then
          rc=1
        fi
      fi
      if [[ $rc -ne 0 ]]; then
        local msg
        msg="$(sed 's/^ERROR: //' "$err_file")"
        rm -f "$err_file"
        die "$msg"
      fi
      rm -f "$err_file"
      if ! $want_json; then
        ok "Set ${key} in ${out_target}"
      fi
      ;;
    plan)
      local want_json=false arg
      for arg in "$@"; do
        [[ "$arg" == "--json" ]] && want_json=true
      done
      local state
      state="$(identity_state 2>/dev/null || echo unknown)"
      if $want_json; then
        _ops_py config-plan "${common_args[@]}" --identity-state "$state" --json
      else
        _ops_py config-plan "${common_args[@]}" --identity-state "$state"
      fi
      ;;
    draft)
      local want_json=false arg
      for arg in "$@"; do
        [[ "$arg" == "--json" ]] && want_json=true
      done
      operation_lock "config-draft"
      local state
      state="$(identity_state 2>/dev/null || echo unknown)"
      if $want_json; then
        _ops_py config-draft "${common_args[@]}" --identity-state "$state" --json
      else
        _ops_py config-draft "${common_args[@]}" --identity-state "$state"
      fi
      ;;
    apply)
      local want_json=false arg
      for arg in "$@"; do
        [[ "$arg" == "--json" ]] && want_json=true
      done
      operation_lock "config-apply"
      identity_lock
      local state stage_out stage_rc=0
      state="$(identity_state 2>/dev/null || echo unknown)"
      stage_out="$(_ops_py config-stage-apply "${common_args[@]}" --identity-state "$state" --json)" || stage_rc=$?
      if [[ $stage_rc -ne 0 ]]; then
        if $want_json; then
          printf '%s\n' "$stage_out"
        else
          local err_text
          err_text="$(printf '%s' "$stage_out" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("error","Apply failed"))' 2>/dev/null || echo "Apply failed")"
          err "$err_text"
        fi
        return "$stage_rc"
      fi
      local stage_state
      stage_state="$(printf '%s' "$stage_out" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("state",""))' 2>/dev/null || true)"
      if [[ "$stage_state" == "succeeded" ]]; then
        if $want_json; then
          printf '%s\n' "$stage_out"
        else
          ok "No configuration changes to apply"
        fi
        return 0
      fi
      _execute_staged_config_work "$want_json"
      ;;
    recover)
      local want_json=false arg
      for arg in "$@"; do
        [[ "$arg" == "--json" ]] && want_json=true
      done
      operation_lock "config-recover"
      identity_lock
      local rec_file="$SCRIPT_DIR/auth/.operation-recovery/current.json"
      if [[ ! -f "$rec_file" ]]; then
        if $want_json; then
          printf '{"schema_version": 1, "state": "succeeded", "message": "No recovery required"}\n'
        else
          ok "No unfinished operation requires recovery"
        fi
        return 0
      fi
      _execute_staged_config_work "$want_json"
      ;;
    *)
      die "Usage: krate config [show [--json] | set KEY=VALUE | plan [--stdin] [--json] | apply [--stdin] [--json] | draft [--stdin] [--json] | recover [--json]]"
      ;;
  esac
}

if declare -f cmd_auth >/dev/null 2>&1 && ! declare -f _orig_cmd_auth >/dev/null 2>&1; then
  eval "_orig_$(declare -f cmd_auth)"
fi

if declare -f cmd_monitor >/dev/null 2>&1 && ! declare -f _orig_cmd_monitor >/dev/null 2>&1; then
  eval "_orig_$(declare -f cmd_monitor)"
fi

if declare -f cmd_identity >/dev/null 2>&1 && ! declare -f _orig_cmd_identity >/dev/null 2>&1; then
  eval "_orig_$(declare -f cmd_identity)"
fi

cmd_auth_transition() {
  local want_json=false target="" mode="" arg
  while [[ $# -gt 0 ]]; do
    arg="$1"
    shift
    case "$arg" in
      --json) want_json=true ;;
      --stdin) ;;
      --target) target="${1:-}"; shift || true ;;
      --mode) mode="${1:-}"; shift || true ;;
      *) ;;
    esac
  done

  local -a common_args=()
  mapfile -t common_args < <(_ops_common_args)

  local req_json
  if [[ -n "$target" || -n "$mode" ]]; then
    req_json="$(python3 -c 'import json,sys; print(json.dumps({"target": sys.argv[1] or "both", "mode": sys.argv[2] or "realm"}))' "$target" "$mode")"
  else
    req_json="$(cat)"
    [[ -n "$req_json" ]] || req_json="{}"
  fi

  local plan_out plan_rc=0
  plan_out="$(printf '%s\n' "$req_json" | _ops_py auth-transition-helper "${common_args[@]}" --action plan)" || plan_rc=$?
  if [[ $plan_rc -ne 0 ]]; then
    if $want_json; then
      printf '%s\n' "$plan_out"
    else
      local err_msg
      err_msg="$(printf '%s' "$plan_out" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("error","Auth transition refused"))' 2>/dev/null || echo "Auth transition refused")"
      err "$err_msg"
    fi
    return "$plan_rc"
  fi

  operation_lock "auth-transition"
  identity_lock

  local norm_mode inc_kafbat inc_grafana inc_perses graf_needs_prep
  read -r norm_mode inc_kafbat inc_grafana inc_perses graf_needs_prep < <(
    printf '%s' "$plan_out" | python3 -c '
import json, sys
d = json.load(sys.stdin)
print(
    d.get("mode", "realm"),
    "true" if d.get("include_kafbat") else "false",
    "true" if d.get("include_grafana") else "false",
    "true" if d.get("include_perses") else "false",
    "true" if d.get("grafana_needs_realm_prep") else "false",
)
'
  )

  local kafbat_status="not_selected" grafana_status="not_selected" perses_status="not_selected"
  local grafana_prep_step="not_applicable"
  local failed_step="" fail_error=""
  local sso_path
  sso_path="$(sso_dir)"

  # 1. Realm prerequisite: ensure identity stack is up when transitioning to realm mode
  if [[ "$norm_mode" == "realm" ]]; then
    local id_st
    id_st="$(identity_state 2>/dev/null || echo unknown)"
    if [[ "${id_st%% *}" != "existing" ]]; then
      if ! cmd_identity up >&2; then
        failed_step="identity_up"
        fail_error="Keycloak identity stack failed to start (krate identity up)"
      fi
    fi
  fi

  # 2. Kafbat UI transition (when selected)
  if [[ -z "$failed_step" && "$inc_kafbat" == "true" ]]; then
    if [[ "$norm_mode" == "realm" && ! -f "$SCRIPT_DIR/auth/ui/runtime.yml" ]]; then
      if ! ( set -eo pipefail; auth_configure "$sso_path" ) >&2; then
        kafbat_status="failed"
        failed_step="kafbat_configure"
        fail_error="Failed generating auth/ui/runtime.yml"
      fi
    fi
    if [[ -z "$failed_step" ]]; then
      _ops_py auth-transition-helper "${common_args[@]}" --action persist-target --target-app kafbat --mode "$norm_mode" >/dev/null
      if ( set -eo pipefail; _orig_cmd_auth apply ) >&2; then
        kafbat_status="succeeded"
      else
        kafbat_status="failed"
        failed_step="kafbat_apply"
        fail_error="krate auth apply failed during Kafbat transition"
      fi
    fi
  fi

  # 3. Grafana first-switch realm preparation (local.ini -> realm.ini ONLY)
  if [[ -z "$failed_step" && "$inc_grafana" == "true" ]]; then
    if [[ "$norm_mode" == "realm" ]]; then
      if [[ "$graf_needs_prep" == "true" ]]; then
        grafana_prep_step="monitor_realm_executed"
        if ! ( set -eo pipefail; _orig_cmd_monitor realm ) >&2; then
          grafana_status="failed"
          failed_step="grafana_realm_prep"
          fail_error="krate monitor realm preparation failed"
        fi
      else
        grafana_prep_step="skipped_already_realm"
      fi
    else
      grafana_prep_step="local_fallback"
    fi
    if [[ -z "$failed_step" ]]; then
      _ops_py auth-transition-helper "${common_args[@]}" --action persist-target --target-app grafana --mode "$norm_mode" >/dev/null
    fi
  fi

  # 4. Perses configuration persistence
  if [[ -z "$failed_step" && "$inc_perses" == "true" ]]; then
    _ops_py auth-transition-helper "${common_args[@]}" --action persist-target --target-app perses --mode "$norm_mode" >/dev/null
  fi

  # 5. Monitoring stack reconciliation (`monitor up`) when Grafana or Perses is included
  if [[ -z "$failed_step" && ( "$inc_grafana" == "true" || "$inc_perses" == "true" ) ]]; then
    if ( set -eo pipefail; _orig_cmd_monitor up ) >&2; then
      [[ "$inc_grafana" == "true" ]] && grafana_status="succeeded"
      [[ "$inc_perses" == "true" ]] && perses_status="succeeded"
    else
      [[ "$inc_grafana" == "true" ]] && grafana_status="failed"
      [[ "$inc_perses" == "true" ]] && perses_status="failed"
      failed_step="monitor_up"
      fail_error="krate monitor up failed during monitoring reconciliation"
    fi
  fi

  local overall_state="succeeded"
  if [[ -n "$failed_step" ]]; then
    overall_state="recovery_required"
  fi

  local finalize_in final_out final_rc=0
  finalize_in="$(python3 -c '
import json, sys
plan = json.loads(sys.argv[1])
state, k_st, g_st, p_st, g_prep, f_step, f_err = sys.argv[2:9]
targets = plan.get("targets", {})
if "kafbat" in targets:
    targets["kafbat"]["status"] = k_st
    targets["kafbat"]["verified"] = (k_st == "succeeded")
if "grafana" in targets:
    targets["grafana"]["status"] = g_st
    targets["grafana"]["prep_action"] = g_prep
    targets["grafana"]["verified"] = (g_st == "succeeded")
if "perses" in targets:
    targets["perses"]["status"] = p_st
    targets["perses"]["verified"] = (p_st == "succeeded")
out = {
    "state": state,
    "mode": plan.get("mode"),
    "target": plan.get("target"),
    "grafana_prep_action": g_prep,
    "targets": targets,
    "recovery_required": state != "succeeded",
}
if f_step:
    out["failed_step"] = f_step
    out["error"] = f_err
print(json.dumps(out))
' "$plan_out" "$overall_state" "$kafbat_status" "$grafana_status" "$perses_status" "$grafana_prep_step" "$failed_step" "$fail_error")"

  final_out="$(printf '%s\n' "$finalize_in" | _ops_py auth-transition-helper "${common_args[@]}" --action finalize)" || final_rc=$?
  if $want_json; then
    printf '%s\n' "$final_out"
  else
    if [[ $final_rc -eq 0 ]]; then
      ok "Authentication transition (${norm_mode}) completed and verified"
    else
      err "Authentication transition failed at ${failed_step}: ${fail_error}"
    fi
  fi
  return "$final_rc"
}

cmd_auth() {
  local sub="${1:-}"
  if [[ "$sub" == "transition" ]]; then
    shift || true
    cmd_auth_transition "$@"
    return $?
  fi
  _orig_cmd_auth "$@"
  local rc=$?
  if [[ $rc -eq 0 && "$sub" == "apply" ]] \
      && { ! operation_lock_is_owner || [[ ! -f "$SCRIPT_DIR/auth/.operation-recovery/current.json" ]]; }; then
    local -a common_args=()
    mapfile -t common_args < <(_ops_common_args)
    _ops_py config-clear-pending "${common_args[@]}" --scope cluster >/dev/null 2>&1 || true
  fi
  return $rc
}

cmd_identity() {
  local sub="${1:-}"
  _orig_cmd_identity "$@"
  local rc=$?
  if [[ $rc -eq 0 && "$sub" == "up" ]] \
      && { ! operation_lock_is_owner || [[ ! -f "$SCRIPT_DIR/auth/.operation-recovery/current.json" ]]; }; then
    local -a common_args=()
    mapfile -t common_args < <(_ops_common_args)
    _ops_py config-clear-pending "${common_args[@]}" --scope identity >/dev/null 2>&1 || true
  fi
  return $rc
}

cmd_monitor() {
  local sub="${1:-}"
  case "$sub" in
    restart)
      shift || true
      local want_json=false
      [[ "${1:-}" == "--json" ]] && want_json=true
      operation_lock "monitor-restart"
      local -a common_args=()
      mapfile -t common_args < <(_ops_common_args)
      info "Restarting observability stack (single-operation down -> up)..." >&2
      if ! ( set -eo pipefail; _orig_cmd_monitor down ) >&2; then
        die "Monitoring stop step (monitor down) failed during restart"
      fi
      if ! ( set -eo pipefail; _orig_cmd_monitor up ) >&2; then
        printf '%s\n' '{"state":"recovery_required","failed_step":"monitor_up","error":"Monitoring stack stopped cleanly but monitor up failed during restart"}' \
          | _ops_py auth-transition-helper "${common_args[@]}" --action finalize >/dev/null 2>&1 || true
        die "Monitoring start step (monitor up) failed after monitor down; recovery required"
      fi
      _ops_py config-clear-pending "${common_args[@]}" --scope monitoring >/dev/null 2>&1 || true
      if $want_json; then
        printf '{"schema_version": 1, "state": "succeeded", "operation": "monitor_restart"}\n'
      else
        ok "Observability stack restarted and verified"
      fi
      return 0
      ;;
    up)
      operation_lock "monitor-up"
      _orig_cmd_monitor "$@"
      local rc=$?
      if [[ $rc -eq 0 ]] \
          && { ! operation_lock_is_owner || [[ ! -f "$SCRIPT_DIR/auth/.operation-recovery/current.json" ]]; }; then
        local -a common_args=()
        mapfile -t common_args < <(_ops_common_args)
        _ops_py config-clear-pending "${common_args[@]}" --scope monitoring >/dev/null 2>&1 || true
      fi
      return $rc
      ;;
    down)
      operation_lock "monitor-down"
      _orig_cmd_monitor "$@"
      return $?
      ;;
    *)
      _orig_cmd_monitor "$@"
      return $?
      ;;
  esac
}

cmd_service() {
  local action="${1:-}"
  shift || true
  case "$action" in
    start|stop|restart|logs) ;;
    *)
      die "Usage: krate service {start|stop|restart|logs} --project <project> --service <service> [--tail N] [-f] [--json]"
      ;;
  esac

  local project="" service="" tail_lines="100" follow=false want_json=false
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --project) project="${2:-}"; shift 2 || true ;;
      --service) service="${2:-}"; shift 2 || true ;;
      --tail) tail_lines="${2:-100}"; shift 2 || true ;;
      -f|--follow) follow=true; shift ;;
      --json) want_json=true; shift ;;
      *) shift ;;
    esac
  done

  local -a common_args=()
  mapfile -t common_args < <(_ops_common_args)

  local val_out handler_kind resolved_proj
  if ! val_out="$(_ops_py service-validate "${common_args[@]}" --project "$project" --service "$service")"; then
    exit 1
  fi
  IFS=$'\t' read -r handler_kind resolved_proj <<< "$val_out"

  require_compose
  if [[ "$action" != "logs" ]]; then
    operation_lock "service-${action}-${service}"
    if [[ "$handler_kind" == "identity" ]]; then
      identity_lock
    elif [[ "$handler_kind" == "cluster" ]]; then
      identity_lock_if_enabled
    fi
  fi

  case "$handler_kind" in
    monitoring)
      case "$action" in
        start)   monitor_compose up -d --no-deps "$service" >&2 ;;
        stop)    monitor_compose stop "$service" >&2 ;;
        restart) monitor_compose restart "$service" >&2 ;;
        logs)
          if $follow; then
            monitor_compose logs --tail "$tail_lines" -f "$service"
          else
            monitor_compose logs --tail "$tail_lines" "$service"
          fi
          ;;
      esac
      ;;
    identity)
      require_compose_file
      case "$action" in
        start)   identity_compose up -d --pull never --no-build --no-deps "$service" >&2 ;;
        stop)    identity_compose stop "$service" >&2 ;;
        restart) identity_compose restart "$service" >&2 ;;
        logs)
          if $follow; then
            identity_compose logs --tail "$tail_lines" -f "$service"
          else
            identity_compose logs --tail "$tail_lines" "$service"
          fi
          ;;
      esac
      ;;
    cluster)
      require_compose_file
      case "$action" in
        start)   compose_cmd up -d --pull never --no-build --no-deps "$service" >&2 ;;
        stop)    compose_cmd stop "$service" >&2 ;;
        restart) compose_cmd restart "$service" >&2 ;;
        logs)
          if $follow; then
            compose_cmd logs --tail "$tail_lines" -f "$service"
          else
            compose_cmd logs --tail "$tail_lines" "$service"
          fi
          ;;
      esac
      ;;
  esac

  if [[ "$action" != "logs" ]]; then
    if $want_json; then
      python3 -c 'import json,sys; print(json.dumps({"schema_version": 1, "state": "succeeded", "action": sys.argv[1], "project": sys.argv[2], "service": sys.argv[3], "handler": sys.argv[4]}))' \
        "$action" "$resolved_proj" "$service" "$handler_kind"
    else
      ok "Service ${service} (${resolved_proj}): ${action} completed"
    fi
  fi
}

cmd_observe() {
  local mon_state="down"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --monitoring-state) mon_state="${2:-down}"; shift 2 || true ;;
      --json) shift ;;
      *) shift ;;
    esac
  done
  if [[ "$mon_state" == "down" ]] && command -v docker >/dev/null 2>&1; then
    local mon_proj="krate-${KRATE_VARIANT}-monitoring"
    local prom_cid
    prom_cid="$(docker ps -q --filter "label=com.docker.compose.project=$mon_proj" --filter "label=com.docker.compose.service=prometheus" 2>/dev/null | head -1 || true)"
    [[ -n "$prom_cid" ]] && mon_state="up"
  fi
  local -a common_args=()
  mapfile -t common_args < <(_ops_common_args)
  _ops_py observe "${common_args[@]}" --monitoring-state "$mon_state" --json
}

cmd_verify() {
  local want_json=false status_only=false
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --json) want_json=true; shift ;;
      --status|--status-only) status_only=true; shift ;;
      *) shift ;;
    esac
  done
  local -a common_args=()
  mapfile -t common_args < <(_ops_common_args)
  local -a extra_args=()
  $want_json && extra_args+=(--json)
  $status_only && extra_args+=(--status-only)
  _ops_py verify "${common_args[@]}" "${extra_args[@]}"
}
