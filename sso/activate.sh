#!/usr/bin/env bash
# Shared authentication activation for the packaged Krate CLI. Sourced by
# krate, whose helpers (compose_cmd, identity_ready, env_value, die, ...) it uses.
#
# Applies the Kafbat UI authentication mode in .env: validates the rendered
# configuration, then reconciles only kafka-ui and the proxy (each is recreated
# when its inputs changed). Keycloak is managed by `krate identity`; in
# runtime.yml mode it must already be ready. In that mode the PingFederate
# plan (auth/keycloak/pingfederate-idp.json), when it exists, is applied to
# the realm, and Keycloak is recreated first when the trust material in
# auth/keycloak/truststores changed since it started (it reads PEMs at start
# only); without the plan a leftover provider is removed.
apply_auth() {
  require_compose; require_compose_file
  require_sso_compose
  require_env
  local sso_dir="$1" mode timeout=180 service image cid
  mode="$(env_value KAFKA_UI_AUTH_CONFIG)"
  [[ "$mode" == runtime.yml || "$mode" == local.yml ]] || die "KAFKA_UI_AUTH_CONFIG must be runtime.yml or local.yml"
  if [[ "$mode" == runtime.yml ]] && ! identity_ready; then
    die "Keycloak is not ready. Run: krate identity up (then: krate identity status)"
  fi
  # Render into the validator's stdin: credentials never reach terminal output.
  compose_cmd config --format json | python3 "$sso_dir/preflight.py" --directory "$SCRIPT_DIR" --mode "$mode" || return $?
  if [[ "$mode" == runtime.yml ]]; then
    # Keycloak and its realm change below: the same lock the identity commands hold.
    identity_lock
    local kc_before kc_after trust_changed=false prev_theme_sha prev_trust_sha
    kc_before="$(compose_cmd ps -q keycloak)"
    prev_theme_sha="$(env_value KRATE_KEYCLOAK_THEME_SHA)"
    prev_trust_sha="$(env_value KRATE_TRUSTSTORE_SHA)"
    local theme_dir="$sso_dir/theme/krate" theme_sha=""
    if [[ -d "$theme_dir" ]]; then
      theme_sha="$(python3 -c 'import hashlib, sys; from pathlib import Path; p=Path(sys.argv[1]); h=hashlib.sha256(); [h.update(f.read_bytes()) for f in sorted(p.rglob("*")) if f.is_file()]; print(h.hexdigest()[:32])' "$theme_dir" 2>/dev/null || echo "")"
      [[ "$(env_value KRATE_KEYCLOAK_THEME_SHA)" == "$theme_sha" ]] || set_env_file_value "$ENV_FILE" KRATE_KEYCLOAK_THEME_SHA "$theme_sha"
    fi
    if sync_truststore_env; then
      trust_changed=true
      info "Trust material in auth/keycloak/truststores changed; recreating Keycloak..."
    fi
    if ! compose_cmd up -d --pull never --no-build --no-deps --wait --wait-timeout "$timeout" keycloak; then
      [[ "$(env_value KRATE_KEYCLOAK_THEME_SHA)" == "$prev_theme_sha" ]] || set_env_file_value "$ENV_FILE" KRATE_KEYCLOAK_THEME_SHA "$prev_theme_sha"
      [[ "$(env_value KRATE_TRUSTSTORE_SHA)" == "$prev_trust_sha" ]] || set_env_file_value "$ENV_FILE" KRATE_TRUSTSTORE_SHA "$prev_trust_sha"
      return 1
    fi
    kc_after="$(compose_cmd ps -q keycloak)"
    if [[ "$kc_before" == "$kc_after" && -n "$kc_before" ]]; then
      ok "Keycloak unchanged (same trust material and image)"
    elif $trust_changed; then
      ok "Keycloak recreated with the trust material in auth/keycloak/truststores"
      identity_journal apply recreated "keycloak: truststores changed"
    else
      ok "Keycloak recreated (its service definition, image or container changed)"
      identity_journal apply recreated "keycloak: service definition changed"
    fi
    identity_apply_idp apply
    if [[ "$(env_value IDP_WATCH_ENABLED)" == true && -f "$SCRIPT_DIR/$IDENTITY_IDP_PLAN" ]]; then
      local admin_group gid enabled_admins
      admin_group="$(env_value KEYCLOAK_ADMIN_GROUP)"
      admin_group="${admin_group:-KRATE_ADMINS}"
      kcadm_login master user "$(env_value KEYCLOAK_ADMIN_USER)" "$(env_value KEYCLOAK_ADMIN_PASSWORD)" || true
      gid="$(kcadm_group_id "$IDENTITY_REALM" "$admin_group" 2>/dev/null || echo "")"
      if [[ -n "$gid" ]]; then
        enabled_admins="$(kcadm -- get "groups/$gid/members" -r "$IDENTITY_REALM" --fields username,enabled --format csv --noquotes 2>/dev/null | awk -F, '$2=="true" {print $1}' || echo "")"
        if [[ -z "$enabled_admins" ]]; then
          warn "No enabled local users found in group '$admin_group'; fallback sign-in requires at least one local operator account (krate identity users add <user> --admin)"
        fi
      fi
      kcadm_logout
      local watch_sha
      watch_sha="$(python3 -c '
import hashlib, sys, os
h = hashlib.sha256()
for path in sys.argv[1:]:
    if os.path.isfile(path):
        h.update(open(path, "rb").read())
print(h.hexdigest()[:32])' "$sso_dir/idp_watch.py" "$SCRIPT_DIR/$IDENTITY_IDP_PLAN" 2>/dev/null || echo "")$(env_value KRATE_TRUSTSTORE_SHA)"
      [[ "$(env_value KRATE_IDP_WATCH_SHA)" == "$watch_sha" ]] || set_env_file_value "$ENV_FILE" KRATE_IDP_WATCH_SHA "$watch_sha"
      identity_compose --profile idp-watch up -d --pull never --no-build --no-deps --wait --wait-timeout "$timeout" idp-watch
      ok "IdP reachability watcher reconciled (idp-watch)"
    else
      local watch_cid
      watch_cid="$(identity_compose --profile idp-watch ps -q idp-watch 2>/dev/null || echo "")"
      if [[ -n "$watch_cid" ]]; then
        identity_compose --profile idp-watch stop idp-watch >/dev/null 2>&1 || true
      fi
    fi
  else
    local watch_cid
    watch_cid="$(identity_compose --profile idp-watch ps -q idp-watch 2>/dev/null || echo "")"
    if [[ -n "$watch_cid" ]]; then
      identity_compose --profile idp-watch stop idp-watch >/dev/null 2>&1 || true
    fi
  fi
  # Only kafka-ui is recreated below, and it depends on healthy brokers.
  while IFS= read -r service; do
    [[ "$service" == kafka-* && "$service" != kafka-ui ]] || continue
    cid="$(compose_cmd ps -q "$service")"
    [[ -n "$cid" && "$(docker inspect --format '{{.State.Status}}' "$cid")" == running ]] || die "Start the broker cluster before applying authentication; $service is not running"
    [[ "$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$cid")" == healthy ]] || die "$service must be healthy before authentication activation"
  done < <(compose_cmd config --services)
  for service in kafka-ui proxy; do
    image="$(compose_cmd config --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)["services"][sys.argv[1]]["image"])' "$service")"
    docker image inspect "$image" >/dev/null 2>&1 || die "Packaged image for $service is missing; run krate load-images first"
  done
  # The digest of the applied auth file is part of kafka-ui's environment, so Compose
  # recreates the UI (ending its sessions) only when that file or the image changed.
  # Broker containers and volumes are never reconciled.
  local auth_sha before after
  auth_sha="$(python3 -c 'import hashlib, sys; h = hashlib.sha256(sys.argv[1].encode() + b"\n"); h.update(open(sys.argv[2], "rb").read()); print(h.hexdigest()[:32])' "$mode" "$SCRIPT_DIR/auth/ui/$mode")"
  [[ "$(env_value KRATE_UI_AUTH_SHA)" == "$auth_sha" ]] || set_env_file_value "$ENV_FILE" KRATE_UI_AUTH_SHA "$auth_sha"
  # The same for the proxy: KRATE_PROXY_CONF_SHA (nginx.conf and the certificate, which a
  # running proxy never rereads) and KRATE_PROXY_PUBLIC_HOST (the one Host value served in
  # runtime.yml mode, port included) are part of its environment, so it is recreated exactly when they changed.
  sync_proxy_env "$mode"
  before="$(compose_cmd ps -q kafka-ui)"
  compose_cmd up -d --pull never --no-build --no-deps --wait --wait-timeout "$timeout" kafka-ui
  compose_cmd up -d --pull never --no-build --no-deps --wait --wait-timeout "$timeout" proxy
  after="$(compose_cmd ps -q kafka-ui)"
  if [[ "$before" == "$after" && -n "$before" ]]; then
    ok "Kafbat UI unchanged (same auth file and image); user sessions kept"
  else
    ok "Kafbat UI recreated with the applied authentication"
  fi
  if [[ "$mode" == runtime.yml ]]; then
    local -a probe_args=()
    [[ -z "${KRATE_PROBE_CONNECT_IP:-}" ]] || probe_args+=(--connect-ip "$KRATE_PROBE_CONNECT_IP")
    python3 "$sso_dir/probe.py" --directory "$SCRIPT_DIR" "${probe_args[@]}"
  fi
  ok "Authentication applied ($mode). Broker services and stored data were unchanged."
  # The login model now in force, so nobody looks for a form that is not there.
  if [[ "$mode" == runtime.yml && -f "$SCRIPT_DIR/$IDENTITY_IDP_PLAN" ]]; then
    echo "  Sign-in: Keycloak (realm krate) sends users to PingFederate; local users (krate identity users) sign in through the"
    echo "           break-glass URL with ?kc_idp_hint= (empty), see docs/dual-login.md; there is no shared form login"
  elif [[ "$mode" == runtime.yml ]]; then
    echo "  Sign-in: Keycloak (realm krate) — manage users with krate identity users; there is no shared form login"
  else
    echo "  Sign-in: shared Admin login (KAFKA_UI_USER / KAFKA_UI_PASSWORD in .env)"
  fi
}
