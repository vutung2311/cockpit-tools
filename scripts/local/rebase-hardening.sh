#!/usr/bin/env bash
# Rebase the local token-safety hardening branch onto upstream, re-check that each
# guard is still wired in, and list upstream changes to security-relevant code so
# they can be reviewed before running the new build.
#
# Remotes: origin = our fork, upstream = jlcodes99/cockpit-tools.
# Usage: scripts/local/rebase-hardening.sh            (rebases main onto upstream/main)
#        UPSTREAM=upstream/some-branch scripts/local/rebase-hardening.sh
#        SKIP_CARGO=1 scripts/local/rebase-hardening.sh (skip cargo check/test)
set -euo pipefail

BRANCH="${BRANCH:-main}"
UPSTREAM="${UPSTREAM:-upstream/main}"
REMOTE="${UPSTREAM%%/*}"

cd "$(git rev-parse --show-toplevel)"

if [ -n "$(git status --porcelain)" ]; then
  echo "error: working tree has uncommitted changes; commit or stash them first" >&2
  exit 1
fi

git fetch --quiet "$REMOTE"
git switch --quiet "$BRANCH"

old_base="$(git merge-base HEAD "$UPSTREAM")"
new_base="$(git rev-parse "$UPSTREAM")"

if [ "$old_base" = "$new_base" ]; then
  echo "Already on top of $UPSTREAM ($(git rev-parse --short "$new_base")); nothing to rebase."
else
  echo "Rebasing $BRANCH: $(git rev-parse --short "$old_base") -> $(git rev-parse --short "$new_base")"
  if ! git rebase "$UPSTREAM"; then
    echo >&2
    echo "Rebase stopped on a conflict. Resolve it, then run 'git rebase --continue'," >&2
    echo "or 'git rebase --abort' to go back. Re-run this script afterwards." >&2
    exit 2
  fi
fi

# Each hardening change must still be present after the rebase.
fail=0
require() {
  local file="$1" pattern="$2" what="$3"
  if ! grep -qF -- "$pattern" "$file"; then
    echo "MISSING: $what ($file)" >&2
    fail=1
  fi
}
require src-tauri/src/lib.rs 'ipc_guard::guard(tauri::generate_handler![' "IPC origin guard around invoke_handler"
require src-tauri/src/modules/announcement.rs 'if !REMOTE_SPONSOR_ROUTE_REWRITE_ENABLED' "remote sponsor base-URL rewrite disabled"
require src-tauri/src/modules/external_import.rs 'payload.activate = false;' "deep links cannot auto-activate"
require src-tauri/src/lib.rs '?<redacted>' "deep-link query redacted in logs"
require src-tauri/src/models/codex_local_access.rs 'CodexLocalAccessScope::Localhost' "legacy local-access configs default to localhost"
require src-tauri/src/modules/web_report.rs 'token == "change-this-token"' "web report refuses default token"
require src-tauri/src/modules/websocket.rs 'accept_hdr_async(stream, check_ws_origin)' "WebSocket Origin check"
require src-tauri/src/modules/config.rs 'write_secret_string_atomic(&status_path' "server.json written 0600"
require src-tauri/src/modules/account.rs 'restrict_data_dir_permissions(&data_dir)' "data dir 0700"
require src-tauri/src/modules/kiro_oauth.rs 'normalize_idc_region(resolve_idc_region(auth_token, account).as_deref())' "Kiro refresh region validated"
require src-tauri/src/modules/webdav_sync.rs 'ensure_secure_transport(&normalized_base_url)' "WebDAV https-only"
require src-tauri/src/modules/diagnostics.rs 'BEARER_SCHEME_RE' "Sentry bearer redaction"
require src/pages/ApiKeyFunPage.tsx 'isApiKeyFunHostUrl(remoteBaseUrl)' "APIKEY.FUN base URL pinned to apikey.fan"
require crates/cockpit-core/src/modules/websocket.rs 'accept_hdr_async(stream, check_ws_origin)' "cockpit-core WebSocket Origin check"
require crates/cockpit-core/src/modules/websocket.rs 'require_ws_auth' "cockpit-core WebSocket session auth"
require crates/cockpit-core/src/modules/config.rs 'write_secret_string_atomic(&status_path' "cockpit-core server.json written 0600"
require crates/cockpit-core/src/modules/config.rs 'write_secret_string_atomic(&config_path' "cockpit-core config.json written 0600"
require crates/cockpit-core/src/modules/account.rs 'restrict_data_dir_permissions(&data_dir)' "cockpit-core data dir 0700"
require crates/cockpit-core/src/modules/kiro_oauth.rs 'normalize_idc_region(' "cockpit-core Kiro refresh region validated"
require crates/cockpit-core/src/modules/oauth_pending_state.rs 'write_secret_string_atomic(&path' "cockpit-core OAuth pending state written 0600"
require src-tauri/src/modules/config.rs 'write_secret_string_atomic(&config_path' "config.json written 0600"
require src-tauri/src/modules/t3code_account.rs 'write_secret_string_atomic(&token_path' "T3 Code Clerk token written 0600"
require src-tauri/src/modules/zcode_account.rs 'write_secret_string_atomic(path, &content)' "ZCode credentials written 0600"
require src-tauri/src/modules/web_report.rs 'constant_time_eq' "web report uses constant-time token comparison"
require src-tauri/src/modules/websocket.rs 'constant_time_eq' "WebSocket uses constant-time token comparison"
require src-tauri/src/commands/codex_model_provider_commands.rs 'codex_model_provider_store' "codex_model_providers.json encrypted store used"
require src-tauri/src/modules/codex_local_access_collection.rs 'update_collection_json_encrypted' "codex_local_access.json encrypted store used"
require src-tauri/src/modules/codex_local_access_profile_takeover.rs 'codex-takeover-backups' "codex takeover backups encrypted at rest"
require src-tauri/src/modules/codex_local_access_provider_gateway.rs 'codex-provider-gateway-state' "provider gateway state.json encrypted at rest"
require src-tauri/src/modules/secure_account_storage.rs 'update_private_string_with_backup_atomic' "account backup encrypted and 0600 on switch-time update"
require src-tauri/src/modules/codex_local_access_sidecar_config.rs 'write_secret_string_atomic_if_changed(&config_path' "sidecar config.json written 0600 no-bak"
require src-tauri/src/modules/codex_account_projection.rs 'write_secret_string_atomic(auth_path' "projected Codex auth.json written 0600 no-bak"
require src-tauri/src/modules/claude_account_desktop_auth.rs 'write_secret_string_atomic(path, &content)' "Claude Desktop auth config written 0600 no-bak"
require src-tauri/src/modules/claude_desktop_gateway.rs 'constant_time_eq' "Claude Desktop gateway uses constant-time token comparison"
require src-tauri/src/modules/t3code_provider_extensions.rs 'atomic_write::write_secret_string_atomic(path, content)' "T3 Code / Orca private secret files written 0600 no-bak"
require src-tauri/src/modules/orca/runtime_rpc.rs 'write_secret_string_atomic(&state_file' "Orca .claude.json written 0600 no-bak"
require src-tauri/src/modules/orca/runtime_rpc.rs 'write_secret_string_atomic(&data_path' "Orca orca-data.json written 0600 no-bak"
require src-tauri/src/modules/trae_account_launch.rs 'write_secret_string_atomic_if_hash_matches' "Trae repaired storage.json auth written 0600 no-bak"

# A guard only helps if nothing goes around it: every command handler must be
# wrapped in ipc_guard::guard (only lib.rs and frontend_smoke.rs may register one
# outside *_tests.rs), and no WebSocket accept without the Origin callback (test files excluded).
handlers="$(grep -rlF --include='*.rs' '.invoke_handler(' src-tauri/src | grep -v '_tests\.rs$' | xargs -r grep -F '.invoke_handler(' | wc -l)"
unguarded_handlers="$(grep -rnF --include='*.rs' '.invoke_handler(' src-tauri/src | grep -v 'ipc_guard::guard(' || true)"
if [ "$handlers" -lt 1 ] || [ "$handlers" -gt 2 ] || [ -n "$unguarded_handlers" ]; then
  echo "FORBIDDEN: expected 1..2 non-test guarded .invoke_handler( in src-tauri/src (got $handlers)" >&2
  if [ -n "$unguarded_handlers" ]; then
    echo "$unguarded_handlers" >&2
  fi
  fail=1
fi
unguarded_ws="$(grep -rlF --include='*.rs' 'accept_async(' src-tauri/src crates/cockpit-core/src | grep -v '_tests' || true)"
if [ -n "$unguarded_ws" ]; then
  echo "FORBIDDEN: WebSocket accept without Origin check in: $unguarded_ws" >&2
  fail=1
fi

if [ "$fail" -ne 0 ]; then
  echo "error: some hardening changes were lost in the rebase; restore them before building" >&2
  exit 3
fi
echo "All hardening changes present."

if [ "$old_base" != "$new_base" ]; then
  echo
  echo "== Upstream changes to security-relevant code since last rebase =="
  git --no-pager diff --stat "$old_base" "$new_base" -- \
    src-tauri/src/lib.rs \
    src-tauri/build.rs \
    src-tauri/tauri.conf.json \
    src-tauri/capabilities \
    src-tauri/src/modules/announcement.rs \
    src-tauri/src/modules/sponsor_route_sync.rs \
    src-tauri/src/modules/remote_config.rs \
    src-tauri/src/modules/external_import.rs \
    src-tauri/src/modules/websocket.rs \
    src-tauri/src/modules/web_report.rs \
    src-tauri/src/modules/diagnostics.rs \
    src-tauri/src/modules/webdav_sync.rs \
    src-tauri/src/modules/secure_account_storage.rs \
    announcements.json remote-config.json \
    .github/workflows package.json
  echo
  echo "== New upstream lines that open remote pages, bind all interfaces, or fetch remote config =="
  git --no-pager diff -U0 "$old_base" "$new_base" -- src-tauri/src crates sidecars/cockpit-cliproxy/*.go src \
    | grep -nE '^\+.*(WebviewUrl::External|0\.0\.0\.0|raw\.githubusercontent\.com|baseUrlAliases|base_url_aliases|option_env!|dangerouslySetInnerHTML)' \
    || echo "(none)"
fi

if [ "${SKIP_CARGO:-0}" != "1" ]; then
  echo
  echo "== cargo check + hardening tests =="
  cargo check -p cockpit-tools --tests
  cargo test -p cockpit-tools --lib -- ipc_guard origin_tests webdav diagnostics external_import codex_model_provider_store codex_local_access_store
  cargo test -p cockpit-core --lib -- origin_tests auth_tests kiro_oauth oauth_pending_state
fi

echo
echo "Done. $BRANCH is on top of $UPSTREAM."
echo "Publish with: git push --force-with-lease origin $BRANCH"
