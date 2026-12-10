#!/usr/bin/env bash
# Audspect BAS Platform -BFSI-Grade Installer
#
# Usage:
#   sudo bash install.sh --check                          # prereq report (attach to CAB)
#   sudo bash install.sh --install  --config setup.conf [--yes]  # first-time install
#   sudo bash install.sh --upgrade  --config setup.conf  # in-place upgrade
#   sudo bash install.sh --rollback                      # restore previous version
#   sudo bash install.sh --status                        # current state
#   sudo bash install.sh --uninstall [--purge-images] [--yes]
#
# Out-of-band cosign key (optional, for --check/--install/--upgrade):
#   --cosign-pub <path>   or   BAS_COSIGN_PUB=<path>   (flag wins over env)
# verifies the orchestrator image with a key you obtained separately instead of
# the bundle's cosign.pub (a bundled key proves integrity, not origin). With sudo,
# prefer the flag, or: sudo --preserve-env=BAS_COSIGN_PUB bash install.sh ...
#
# If Docker/Docker Compose are missing, --install asks for explicit
# confirmation before installing Docker CE from Docker's official
# repository. --yes also grants that consent, for unattended runs.
#
# Aleef API token references: put one line per reference in setup.conf,
#   ALEEF_SECRET_<NAME>=<token>      e.g. ALEEF_SECRET_LAB_ALICE=...
# <NAME> is A-Z 0-9 _ ; the reference "lab/alice" resolves to ALEEF_SECRET_LAB_ALICE
# (upper-case, / - . become _). Values are written (never printed) to
# ${DATA_DIR}/aleef-secrets.env (mode 0600, always present, empty when none are set) on
# both --install and --upgrade, and mounted read-only into the orchestrator only
# (ALEEF_SECRETS_FILE). A value may not contain a quote, a backslash, or a newline/NUL.
#
# All secrets not supplied in setup.conf are auto-generated and written to
# ${DATA_DIR}/.env which is readable only by root. setup.conf is the
# change-management artefact approved before the maintenance window.
#
# Supported OS: Ubuntu 20.04/22.04/24.04, Rocky Linux / RHEL 9
set -euo pipefail

# ── Audspect licence public key ───────────────────────────────────────────────
readonly _LIC_PUBKEY='-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEA1Tkfvrt9afADqXrViDca
CMqjC9YC7FPQ/cEG5Uyw/mHa17/oeVAselWrfyw3sd8c/aS8dCUzE+DhMGRmnPm7
Kf9eCT4pGxVbkKq6h1/ospdsFUgWmrfHECmPgVLK6fppLPnpOEoC8g6ZDm0N5+Wi
v7r1Ke7ZAfKIxjkOHY2J4/sbexV5yNshO7y54nuhV2HO5aO8bIcbleqEejYB5p+o
waz/nlY+CQEQvkhvAb3ycBmcdUn1JJx3/uFNRANzWMjXvUm6svc89PqmeztFQyh1
D3JN8H8DP3tpu6sYJB546Bp/ibha3q2daQdaZBzPMG3stqx8vuRBDk6oP3Git1Oc
sLwFvk21TPctYgG2ZIIe79X6OZURBM3pmh2MMv3EGGosZQjwjKK2XJHBXTQRKbOu
DALVvcNDHOHJuJ79uN4ZQgRKcTh9+rbc+U8ItiqxMPaz6PgnWXp232MknfNd0o5c
+FgMfeAWEUyZwu2iO172ghWYkM5JzFCijJz9u5yTxL/25qferhhD9XcerdPJT1uS
viWhPS0KAZel/o+9jJg2H4P7H1NrZc4diIMhPMhmm6jxC9S3TyCQjf2rvl8oNeD6
ZKTftlLSAELFxhi81iDw7789G53Ur0+PQTcf9wCVFAPFk7DjCykHNcMf3c05vTdn
/CNAusfhqKmVI/VkLgROhr0CAwEAAQ==
-----END PUBLIC KEY-----'

# ── Constants ─────────────────────────────────────────────────────────────────
readonly PRODUCT="Audspect BAS"
readonly DEFAULT_DATA_DIR="/opt/audspect"
readonly DEFAULT_PORT="9443"
readonly DEFAULT_ENROLL_PORT="9444"
readonly DEFAULT_LEGACY_PORT="9000"
readonly DEFAULT_DASHBOARD_PORT="9543"
readonly MIN_RAM_MB=3800
readonly COSIGN_VERSION="v3.1.3"
readonly COSIGN_SHA256_AMD64="4629c757b7618056f8ddd7e2625ae9fdd94c0372a65049520bc7d9df9efc7f71"
readonly COSIGN_SHA256_ARM64="c5d324e091826b0d7a78eb16fef316450b4eb9aaec045611c08ba06f5e73220a"
readonly MIN_DISK_MB=10240        # 10 GB -images + DB + logs
readonly MIN_CPU_CORES=2
readonly COMPOSE_PROJECT="audspect"
readonly SERVICE_NAME="audspect"
unset CDPATH
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# Interim database encryption key provisioning (db-encryption-key.sh). Functions only; nothing runs on source.
[[ -f "${SCRIPT_DIR}/db-encryption-key.sh" ]] || { echo "missing ${SCRIPT_DIR}/db-encryption-key.sh" >&2; exit 1; }
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/db-encryption-key.sh"
# Database server TLS material (db-tls.sh, P0.1) and CA key backup wrapping (ca-backup.sh, P0.2).
[[ -f "${SCRIPT_DIR}/db-tls.sh" ]] || { echo "missing ${SCRIPT_DIR}/db-tls.sh" >&2; exit 1; }
source "${SCRIPT_DIR}/db-tls.sh"
[[ -f "${SCRIPT_DIR}/ca-backup.sh" ]] || { echo "missing ${SCRIPT_DIR}/ca-backup.sh" >&2; exit 1; }
source "${SCRIPT_DIR}/ca-backup.sh"
[[ -f "${SCRIPT_DIR}/backup-key.sh" ]] || { echo "missing ${SCRIPT_DIR}/backup-key.sh" >&2; exit 1; }
source "${SCRIPT_DIR}/backup-key.sh"
readonly SCRIPT_DIR

# Bundled (offline) Docker installer, shared with setup.sh.
# shellcheck source=docker-offline-lib.sh
if [[ -f "${SCRIPT_DIR}/docker-offline-lib.sh" ]]; then
  . "${SCRIPT_DIR}/docker-offline-lib.sh"
else
  _bundled_has() { return 1; }   # older/incomplete bundle: fall back to the ask-first online path
fi

# Read version from bundle VERSION file (written by windows-build.ps1).
_ver="$(cat "${SCRIPT_DIR}/VERSION" 2>/dev/null || true)"
_ver="${_ver#$'\xEF\xBB\xBF'}"; _ver="${_ver//$'\r'/}"; _ver="${_ver//[[:space:]]/}"
readonly BAS_VERSION="${_ver:-latest}"

# ── Colours ───────────────────────────────────────────────────────────────────
if [ -t 1 ]; then
  RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
  BOLD='\033[1m';   CYAN='\033[0;36m';  NC='\033[0m'
else
  RED=''; GREEN=''; YELLOW=''; BOLD=''; CYAN=''; NC=''
fi

log()   { echo -e "${GREEN}[PASS]${NC} $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
err()   { echo -e "${RED}[FAIL]${NC} $*" >&2; }
step()  { CURRENT_STEP="$*"; echo -e "\n${BOLD}${CYAN}--  $*${NC}"; }
info()  { echo -e "      $*"; }

# ── Argument parsing ──────────────────────────────────────────────────────────
MODE=""
CONFIG_FILE=""
DB_KEY_RECOVERY_PATH=""
PURGE_IMAGES=false
YES=false
COSIGN_PUB_FLAG=""
NEED_DOCKER=false
NEED_COMPOSE=false
DOCKER_AUTO_INSTALLED=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check)        MODE="check"     ;;
    --install)      MODE="install"   ;;
    --upgrade)      MODE="upgrade"   ;;
    --rollback)     MODE="rollback"  ;;
    --status)       MODE="status"    ;;
    --uninstall)    MODE="uninstall" ;;
    --backup)          MODE="backup"          ;;
    --backup-request)  MODE="backup-request"  ;;
    --backup-worker)   MODE="backup-worker"   ;;
    --export-db-key)   MODE="export-db-key"; shift; DB_KEY_RECOVERY_PATH="${1:-}" ;;
    --import-db-key)   MODE="import-db-key"; shift; DB_KEY_RECOVERY_PATH="${1:-}" ;;
    --export-backup-key) MODE="export-backup-key"; shift; BAS_BACKUP_KEY_RECOVERY_PATH="${1:-}" ;;
    --import-backup-key) MODE="import-backup-key"; shift; BAS_BACKUP_KEY_RECOVERY_PATH="${1:-}" ;;
    --restore)
      MODE="restore"
      shift
      RESTORE_ARCHIVE="${1:-}"
      ;;
    --config)       shift; CONFIG_FILE="$1" ;;
    --cosign-pub=*) COSIGN_PUB_FLAG="${1#--cosign-pub=}"
                    [[ -n "$COSIGN_PUB_FLAG" ]] || { echo "--cosign-pub requires a path"; exit 1; } ;;
    --cosign-pub)   shift; COSIGN_PUB_FLAG="${1:-}"
                    [[ -n "$COSIGN_PUB_FLAG" ]] || { echo "--cosign-pub requires a path"; exit 1; } ;;
    --purge-images) PURGE_IMAGES=true ;;
    --yes|-y)       YES=true ;;
    *)
      echo "Unknown option: $1"
      echo "Usage: sudo bash install.sh --check | --install --config setup.conf | --upgrade --config setup.conf | --rollback | --status | --uninstall [--purge-images] [--yes]   (--check/--install/--upgrade accept: --cosign-pub <key.pub> | --cosign-pub=<key.pub>, or env BAS_COSIGN_PUB)"
      exit 1 ;;
  esac
  shift
done

if [[ -z "$MODE" ]]; then
  echo "Usage: sudo bash install.sh --check | --install --config setup.conf | --upgrade --config setup.conf | --rollback | --status | --uninstall [--purge-images] [--yes]   (--check/--install/--upgrade accept: --cosign-pub <key.pub> | --cosign-pub=<key.pub>, or env BAS_COSIGN_PUB)"
  exit 1
fi

# ── Interrupt handling ────────────────────────────────────────────────────────
# Message-only: no automatic cleanup/rollback. Most steps below are safe to
# re-run as-is (mkdir -p, docker load, .env/file staging are all idempotent);
# the one non-obvious gotcha is that once docker-compose.yml has been copied
# into DATA_DIR (step 7/10 of --install), a plain --install re-run refuses
# with "already installed" even though the run never finished. This handler
# just tells the operator which resume command is correct -- it doesn't touch
# Docker or DATA_DIR itself, matching this script's existing policy elsewhere
# (see _diagnose_orchestrator_failure) of leaving risky actions to the operator.
CURRENT_STEP=""
_on_interrupt() {
  echo ""
  echo -e "${YELLOW}${BOLD}Interrupted${NC} (mode: ${MODE:-none}${CURRENT_STEP:+, during: ${CURRENT_STEP}})"
  if [[ -n "${DATA_DIR:-}" && -f "${DATA_DIR}/docker-compose.yml" ]]; then
    echo "  docker-compose.yml is already installed at ${DATA_DIR} -- a plain --install"
    echo "  re-run will refuse with \"already installed\". To resume:"
    echo "    sudo bash install.sh --upgrade --config ${CONFIG_FILE:-setup.conf}"
  elif [[ "${MODE:-}" == "install" ]]; then
    echo "  Nothing has been finalised yet -- safe to resume with:"
    echo "    sudo bash install.sh --install --config ${CONFIG_FILE:-setup.conf}"
  fi
  exit 130
}
trap _on_interrupt INT TERM

# ── Root check ────────────────────────────────────────────────────────────────
if [[ $EUID -ne 0 ]]; then
  echo "This installer must be run as root: sudo bash $0 $*"
  exit 1
fi

# ── Config variables (populated by load_config) ───────────────────────────────
DATA_DIR=""
ALEEF_SECRET_LINES=()   # validated ALEEF_SECRET_<NAME>=<value> lines from setup.conf (never logged)
BAS_PORT=""
BAS_ENROLL_PORT=""
BAS_LEGACY_PORT=""
BAS_DASHBOARD_PORT=""
DNS_SINK_BIND_IP=""
BAS_TLS=""
BAS_SERVER_SANS=""
BAS_CSP_MODE=""
AUDSPECT_PHISH_IDENTITY_TARGET_USERS=""
AUDSPECT_PHISH_OAUTH_SP_OBJECT_IDS=""
# EmailGW real-run connector (optional). Empty Defender fields keep it disabled.
AUDSPECT_EMAILGW_TENANT_ENVIRONMENT=""
AUDSPECT_EMAILGW_DEFENDER_TENANT_ID=""
AUDSPECT_EMAILGW_DEFENDER_CLIENT_ID=""
AUDSPECT_EMAILGW_DEFENDER_CLIENT_SECRET=""
AUDSPECT_EMAILGW_INJECTION_HELO_DOMAIN=""
AUDSPECT_EMAILGW_INJECTION_TARGET_MX=""
AUDSPECT_EMAILGW_INJECTION_RELAY_HOST=""
BAS_OTLP_ENDPOINT=""
BAS_ALERT_WEBHOOK=""
BAS_REMOTE_WRITE_URL=""
TLS_CERT=""
TLS_KEY=""
DB_PASSWORD=""
ADMIN_EMAIL=""
ADMIN_PASSWORD=""
RECOVERY_PASSPHRASE=""
LOG_RETENTION_DAYS=""
JWT_SECRET=""
AGENT_SECRET=""
BAS_APP_DB_PASSWORD=""
SINK_SFTP_PORT=""
SINK_SFTP_HOST=""
SINK_SMTP_PORT=""
SINK_SMTP_HOST=""
LIC_PATH=""
# LICENSE_FILE is never set directly by the operator's config -- it's
# derived from LIC_PATH's own basename (see _resolve_license_file) so the
# customer-ID-named file a license is issued as (e.g. hdfc-prod-001.lic,
# see packaging/licensing/licensegen) is used verbatim end-to-end, with no
# forced rename to a generic "bas.lic" anywhere in the stack.
LICENSE_FILE=""
BACKUP_RETENTION_DAILY=""
BACKUP_RETENTION_WEEKLY=""
BACKUP_RETENTION_MONTHLY=""
BACKUP_SCHEDULE_TIME=""
REMOTE_BACKUP_ENABLED=""
REMOTE_BACKUP_TYPE=""
REMOTE_BACKUP_PATH=""
REMOTE_BACKUP_RETENTION=""
RESTORE_ARCHIVE=""
# TCF Phase 6 validation lab (optional). Empty agent ID keeps the lab disabled.
VALIDATION_LAB_AGENT_ID=""
VALIDATION_LAB_POLL_MINUTES=""
# Lab-only spray/guessing exemption (is_spray_lab). Empty turns it off everywhere.
SPRAY_LAB_AGENT_ID=""
# Kubernetes state-changing scenarios (lab only). Off unless KUBE_SCENARIO_ENABLED=true.
KUBE_SCENARIO_ENABLED=""
KUBE_SCENARIO_API=""
KUBE_SCENARIO_CLUSTER=""
KUBE_SCENARIO_NAMESPACE=""
KUBE_SCENARIO_TOKEN=""
KUBE_SCENARIO_CA_FILE=""
# Read-only Kubernetes analysis (cloud product). Off unless KUBE_DISCOVERY_ENABLED=true. The token must belong to a
# read-only account: discovery lists pods, ServiceAccounts, namespaces and RBAC, and cannot write or read secrets.
KUBE_DISCOVERY_ENABLED=""
KUBE_DISCOVERY_API=""
KUBE_DISCOVERY_CLUSTER=""
KUBE_DISCOVERY_TOKEN=""
KUBE_DISCOVERY_CA_FILE=""

# ── Config loader -safe key=value parser (no source / eval) ─────────────────
# Validates the install-wide phishing target allowlists. They must match the
# orchestrator's phishscope parser exactly, so a malformed value fails here
# rather than leaving the scenarios silently unconfigured. Empty is valid.
validate_phish_scope() {
  local guid_re='^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
  local upn_re='^[^[:space:]@*]+@[^[:space:]@*]+\.[^[:space:]@*]+$'
  local item
  while IFS= read -r item; do
    item="${item#"${item%%[![:space:]]*}"}"; item="${item%"${item##*[![:space:]]}"}"
    [[ -z "$item" ]] && continue
    if ! [[ $item =~ $guid_re || $item =~ $upn_re ]]; then
      err "setup.conf: AUDSPECT_PHISH_IDENTITY_TARGET_USERS entry '${item}' is not a user principal name or object ID."; exit 1
    fi
  done < <(tr ',' '\n' <<<"${AUDSPECT_PHISH_IDENTITY_TARGET_USERS}")
  while IFS= read -r item; do
    item="${item#"${item%%[![:space:]]*}"}"; item="${item%"${item##*[![:space:]]}"}"
    [[ -z "$item" ]] && continue
    if ! [[ $item =~ $guid_re ]]; then
      err "setup.conf: AUDSPECT_PHISH_OAUTH_SP_OBJECT_IDS entry '${item}' is not a service principal object ID."; exit 1
    fi
  done < <(tr ',' '\n' <<<"${AUDSPECT_PHISH_OAUTH_SP_OBJECT_IDS}")
}

# Validates the EmailGW real-run connector. It must match what the orchestrator reads
# (cmd/server/main.go). The three Defender values are all-or-none: the orchestrator
# enables EmailGW only when all three are set, so a partial set is refused here,
# not silently left disabled. The client secret is never echoed in an error.
# Kubernetes scenarios: validated only when enabled. Disabled means nothing is staged and the
# orchestrator stays off. Enabled means every value must be present and the cluster must answer
# with this token, so a bad configuration fails the install instead of enabling a broken feature.
validate_k8s_scenario_config() {
  KUBE_SCENARIO_ENABLED="${KUBE_SCENARIO_ENABLED:-false}"
  case "$KUBE_SCENARIO_ENABLED" in
    true|false) ;;
    *) err "setup.conf: KUBE_SCENARIO_ENABLED must be true or false."; exit 1 ;;
  esac
  # Disabled: no API address, so the orchestrator never builds the scenario client.
  if [[ "$KUBE_SCENARIO_ENABLED" != "true" ]]; then KUBE_SCENARIO_API=""; return 0; fi
  KUBE_SCENARIO_CLUSTER="${KUBE_SCENARIO_CLUSTER:-kind-bas-lab}"
  KUBE_SCENARIO_NAMESPACE="${KUBE_SCENARIO_NAMESPACE:-bas-sandbox}"
  [[ "$KUBE_SCENARIO_API" =~ ^https://[^[:space:]]+$ ]] || { err "setup.conf: KUBE_SCENARIO_API must be an https:// URL."; exit 1; }
  [[ -n "$KUBE_SCENARIO_TOKEN" ]] || { err "setup.conf: KUBE_SCENARIO_TOKEN is required when KUBE_SCENARIO_ENABLED=true."; exit 1; }
  [[ "$KUBE_SCENARIO_TOKEN" =~ ^[A-Za-z0-9._~+/=-]+$ ]] || { err "setup.conf: KUBE_SCENARIO_TOKEN contains characters a token cannot have. Paste the token only."; exit 1; }
  [[ -r "$KUBE_SCENARIO_CA_FILE" ]] || { err "setup.conf: KUBE_SCENARIO_CA_FILE must point to a readable PEM file on this server."; exit 1; }
  grep -q -- "-----BEGIN CERTIFICATE-----" "$KUBE_SCENARIO_CA_FILE" || { err "setup.conf: KUBE_SCENARIO_CA_FILE is not a PEM certificate."; exit 1; }
  command -v curl >/dev/null 2>&1 || { err "curl is required to check the Kubernetes connection."; exit 1; }
  # Permission probe: the scenario account must be able to read its sandbox namespace. Token is not echoed.
  local code
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 --cacert "$KUBE_SCENARIO_CA_FILE"     -H "Authorization: Bearer ${KUBE_SCENARIO_TOKEN}" "${KUBE_SCENARIO_API}/api/v1/namespaces/${KUBE_SCENARIO_NAMESPACE}" || true)
  [[ "$code" == "200" ]] || { err "Kubernetes check failed (HTTP ${code:-none}): the API did not accept the scenario token for namespace ${KUBE_SCENARIO_NAMESPACE}."; exit 1; }
  log "Kubernetes scenario connection verified (${KUBE_SCENARIO_CLUSTER}/${KUBE_SCENARIO_NAMESPACE})"
}

validate_emailgw_config() {
  local guid_re='^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
  local host_re='^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$'
  case "${AUDSPECT_EMAILGW_TENANT_ENVIRONMENT:-lab}" in
    lab|customer) ;;
    *) err "setup.conf: AUDSPECT_EMAILGW_TENANT_ENVIRONMENT must be lab or customer."; exit 1 ;;
  esac
  local set_count=0
  [[ -n "$AUDSPECT_EMAILGW_DEFENDER_TENANT_ID" ]] && set_count=$((set_count+1))
  [[ -n "$AUDSPECT_EMAILGW_DEFENDER_CLIENT_ID" ]] && set_count=$((set_count+1))
  [[ -n "$AUDSPECT_EMAILGW_DEFENDER_CLIENT_SECRET" ]] && set_count=$((set_count+1))
  if (( set_count != 0 && set_count != 3 )); then
    err "setup.conf: EmailGW needs AUDSPECT_EMAILGW_DEFENDER_TENANT_ID, _CLIENT_ID and _CLIENT_SECRET together, or none of them."; exit 1
  fi
  if [[ -n "$AUDSPECT_EMAILGW_DEFENDER_TENANT_ID" ]] && ! [[ $AUDSPECT_EMAILGW_DEFENDER_TENANT_ID =~ $guid_re ]]; then
    err "setup.conf: AUDSPECT_EMAILGW_DEFENDER_TENANT_ID is not a GUID."; exit 1
  fi
  if [[ -n "$AUDSPECT_EMAILGW_DEFENDER_CLIENT_ID" ]] && ! [[ $AUDSPECT_EMAILGW_DEFENDER_CLIENT_ID =~ $guid_re ]]; then
    err "setup.conf: AUDSPECT_EMAILGW_DEFENDER_CLIENT_ID is not a GUID."; exit 1
  fi
  # The secret is written unquoted to .env and interpolated by compose, so reject
  # any character that would break that or leak into a shell. The value is not echoed.
  case "$AUDSPECT_EMAILGW_DEFENDER_CLIENT_SECRET" in
    *[[:space:]\'\"\\\$#]*)
      err "setup.conf: AUDSPECT_EMAILGW_DEFENDER_CLIENT_SECRET contains a character that is not allowed (whitespace, quotes, backslash, \$ or #)."; exit 1 ;;
  esac
  local name value
  for name in AUDSPECT_EMAILGW_INJECTION_HELO_DOMAIN AUDSPECT_EMAILGW_INJECTION_TARGET_MX AUDSPECT_EMAILGW_INJECTION_RELAY_HOST; do
    value="${!name}"
    if [[ -n "$value" ]] && ! [[ $value =~ $host_re ]]; then
      err "setup.conf: ${name} must be a hostname (letters, digits, dots, hyphens)."; exit 1
    fi
  done
}

load_config() {
  local cfg="$1"
  [[ -f "$cfg" ]] || { err "Config file not found: $cfg"; exit 1; }

  local key val
  while IFS='=' read -r key val; do
    # strip comments and blank lines
    key="${key%%#*}"
    val="${val%%[[:space:]]#*}"
    [[ -z "${key// }" ]] && continue
    # trim whitespace
    key="${key#"${key%%[![:space:]]*}"}"; key="${key%"${key##*[![:space:]]}"}"
    val="${val#"${val%%[![:space:]]*}"}"; val="${val%"${val##*[![:space:]]}"}"
    # Aleef token references: validate here (before quotes are stripped, so a quote is
    # rejected, not silently trimmed) and collect. Messages never contain the value.
    if [[ "$key" == ALEEF_SECRET_* ]]; then
      [[ "$key" =~ ^ALEEF_SECRET_[A-Z0-9_]+$ ]] || { err "setup.conf: '${key}' is not a valid Aleef secret name (use ALEEF_SECRET_ then A-Z, 0-9, _ only)."; exit 1; }
      [[ -z "$val" ]] && continue
      case "$val" in
        *\"*|*\'*|*\\*) err "setup.conf: ${key} contains a quote or backslash, which is not allowed. The value was not printed."; exit 1 ;;
      esac
      ALEEF_SECRET_LINES+=("${key}=${val}")
      continue
    fi
    # strip surrounding quotes
    val="${val#\'}"; val="${val%\'}"; val="${val#\"}"; val="${val%\"}"
    case "$key" in
      DATA_DIR)             DATA_DIR="$val"             ;;
      BAS_PORT)             BAS_PORT="$val"             ;;
      BAS_ENROLL_PORT)      BAS_ENROLL_PORT="$val"      ;;
      BAS_LEGACY_PORT)      BAS_LEGACY_PORT="$val"      ;;
      BAS_DASHBOARD_PORT)   BAS_DASHBOARD_PORT="$val"   ;;
      DNS_SINK_BIND_IP)     DNS_SINK_BIND_IP="$val"     ;;
      BAS_TLS)              BAS_TLS="$val"              ;;
      BAS_SERVER_SANS)      BAS_SERVER_SANS="$val"      ;;
      BAS_CSP_MODE)         BAS_CSP_MODE="$val"         ;;
      AUDSPECT_PHISH_IDENTITY_TARGET_USERS) AUDSPECT_PHISH_IDENTITY_TARGET_USERS="$val" ;;
      AUDSPECT_PHISH_OAUTH_SP_OBJECT_IDS)      AUDSPECT_PHISH_OAUTH_SP_OBJECT_IDS="$val"      ;;
      AUDSPECT_EMAILGW_TENANT_ENVIRONMENT)     AUDSPECT_EMAILGW_TENANT_ENVIRONMENT="$val"     ;;
      AUDSPECT_EMAILGW_DEFENDER_TENANT_ID)     AUDSPECT_EMAILGW_DEFENDER_TENANT_ID="$val"     ;;
      AUDSPECT_EMAILGW_DEFENDER_CLIENT_ID)     AUDSPECT_EMAILGW_DEFENDER_CLIENT_ID="$val"     ;;
      AUDSPECT_EMAILGW_DEFENDER_CLIENT_SECRET) AUDSPECT_EMAILGW_DEFENDER_CLIENT_SECRET="$val" ;;
      AUDSPECT_EMAILGW_INJECTION_HELO_DOMAIN)  AUDSPECT_EMAILGW_INJECTION_HELO_DOMAIN="$val"  ;;
      AUDSPECT_EMAILGW_INJECTION_TARGET_MX)    AUDSPECT_EMAILGW_INJECTION_TARGET_MX="$val"    ;;
      AUDSPECT_EMAILGW_INJECTION_RELAY_HOST)   AUDSPECT_EMAILGW_INJECTION_RELAY_HOST="$val"   ;;
      BAS_OTLP_ENDPOINT)    BAS_OTLP_ENDPOINT="$val"    ;;
      BAS_ALERT_WEBHOOK)    BAS_ALERT_WEBHOOK="$val"    ;;
      BAS_REMOTE_WRITE_URL) BAS_REMOTE_WRITE_URL="$val" ;;
      TLS_CERT)             TLS_CERT="$val"             ;;
      TLS_KEY)              TLS_KEY="$val"              ;;
      DB_PASSWORD)          DB_PASSWORD="$val"          ;;
      ADMIN_EMAIL)          ADMIN_EMAIL="$val"          ;;
      ADMIN_PASSWORD)       ADMIN_PASSWORD="$val"       ;;
      RECOVERY_PASSPHRASE)  RECOVERY_PASSPHRASE="$val"  ;;
      LOG_RETENTION_DAYS)   LOG_RETENTION_DAYS="$val"  ;;
      JWT_SECRET)              JWT_SECRET="$val"              ;;
      AGENT_SECRET)            AGENT_SECRET="$val"            ;;
      SINK_SFTP_PORT)          SINK_SFTP_PORT="$val"          ;;
      SINK_SFTP_HOST)          SINK_SFTP_HOST="$val"          ;;
      SINK_SMTP_PORT)          SINK_SMTP_PORT="$val"          ;;
      SINK_SMTP_HOST)          SINK_SMTP_HOST="$val"          ;;
      LIC_PATH)                LIC_PATH="$val"                ;;
      BACKUP_RETENTION_DAILY)   BACKUP_RETENTION_DAILY="$val"   ;;
      BACKUP_RETENTION_WEEKLY)  BACKUP_RETENTION_WEEKLY="$val"  ;;
      BACKUP_RETENTION_MONTHLY) BACKUP_RETENTION_MONTHLY="$val" ;;
      BACKUP_SCHEDULE_TIME)     BACKUP_SCHEDULE_TIME="$val"     ;;
      REMOTE_BACKUP_ENABLED)    REMOTE_BACKUP_ENABLED="$val"    ;;
      REMOTE_BACKUP_TYPE)       REMOTE_BACKUP_TYPE="$val"       ;;
      REMOTE_BACKUP_PATH)       REMOTE_BACKUP_PATH="$val"       ;;
      REMOTE_BACKUP_RETENTION)  REMOTE_BACKUP_RETENTION="$val"  ;;
      VALIDATION_LAB_AGENT_ID)     VALIDATION_LAB_AGENT_ID="$val"     ;;
      VALIDATION_LAB_POLL_MINUTES) VALIDATION_LAB_POLL_MINUTES="$val" ;;
      SPRAY_LAB_AGENT_ID)          SPRAY_LAB_AGENT_ID="$val"          ;;
      KUBE_SCENARIO_ENABLED)   KUBE_SCENARIO_ENABLED="$val"   ;;
      KUBE_SCENARIO_API)       KUBE_SCENARIO_API="$val"       ;;
      KUBE_SCENARIO_CLUSTER)   KUBE_SCENARIO_CLUSTER="$val"   ;;
      KUBE_SCENARIO_NAMESPACE) KUBE_SCENARIO_NAMESPACE="$val" ;;
      KUBE_SCENARIO_TOKEN)     KUBE_SCENARIO_TOKEN="$val"     ;;
      KUBE_SCENARIO_CA_FILE)   KUBE_SCENARIO_CA_FILE="$val"   ;;
      KUBE_DISCOVERY_ENABLED)  KUBE_DISCOVERY_ENABLED="$val"  ;;
      KUBE_DISCOVERY_API)      KUBE_DISCOVERY_API="$val"      ;;
      KUBE_DISCOVERY_CLUSTER)  KUBE_DISCOVERY_CLUSTER="$val"  ;;
      KUBE_DISCOVERY_TOKEN)    KUBE_DISCOVERY_TOKEN="$val"    ;;
      KUBE_DISCOVERY_CA_FILE)  KUBE_DISCOVERY_CA_FILE="$val"  ;;
    esac
  done < "$cfg"

  # A NUL byte is dropped by `read`, so check the raw file for one on an Aleef secret line.
  if LC_ALL=C grep -qaP '^[[:space:]]*ALEEF_SECRET_[^\n]*\x00' "$cfg" 2>/dev/null; then
    err "setup.conf: an ALEEF_SECRET_ line contains a NUL byte, which is not allowed. The value was not printed."; exit 1
  fi

  # Defaults
  [[ -z "$DATA_DIR"           ]] && DATA_DIR="$DEFAULT_DATA_DIR"
  [[ -z "$BAS_PORT"           ]] && BAS_PORT="$DEFAULT_PORT"
  [[ -z "$BAS_ENROLL_PORT"    ]] && BAS_ENROLL_PORT="$DEFAULT_ENROLL_PORT"
  [[ -z "$BAS_LEGACY_PORT"    ]] && BAS_LEGACY_PORT="$DEFAULT_LEGACY_PORT"
  [[ -z "$BAS_DASHBOARD_PORT" ]] && BAS_DASHBOARD_PORT="$DEFAULT_DASHBOARD_PORT"
  # Auto-detect the DNS sink's bind IP: first non-loopback address `hostname
  # -I` reports. Deliberately NOT a route-lookup (e.g. `ip route get`) --
  # this must work identically on air-gapped hosts with no route to the
  # internet, since it only reads local interface config, never sends a
  # packet. See setup.conf.template's DNS_SINK_BIND_IP comment for why this
  # can't be 0.0.0.0.
  [[ -z "$DNS_SINK_BIND_IP"   ]] && DNS_SINK_BIND_IP=$(hostname -I 2>/dev/null | awk '{print $1}')
  # Reuse that same auto-detected host IP as the deployment CA's default
  # Subject Alternative Name -- without an IP SAN on the certificate every
  # listener presents, agents connecting to this host by IP (the ordinary
  # case) fail TLS verification outright (Go's client has no CommonName
  # fallback since Go 1.15). Not the same variable as DNS_SINK_BIND_IP on
  # purpose -- they serve unrelated concerns that happen to often share a
  # value -- so an operator can extend this with a hostname (e.g.
  # BAS_SERVER_SANS="192.168.10.78,bas.internal.example.com" in
  # setup.conf) without touching the DNS sink's own binding.
  [[ -z "$BAS_SERVER_SANS"    ]] && BAS_SERVER_SANS="$DNS_SINK_BIND_IP"
  [[ -z "$BAS_TLS"            ]] && BAS_TLS="false"
  # Dashboard Content-Security-Policy (G1d): enforce, or report-only as a
  # temporary escape hatch. No "off"; the orchestrator refuses anything else
  # at boot, so refuse it here first rather than install a server that won't start.
  BAS_CSP_MODE="$(tr '[:upper:]' '[:lower:]' <<<"${BAS_CSP_MODE:-enforce}")"
  case "$BAS_CSP_MODE" in
    enforce|report-only) ;;
    *) err "setup.conf: BAS_CSP_MODE must be enforce or report-only (got: ${BAS_CSP_MODE})."; exit 1 ;;
  esac
  validate_phish_scope
  validate_emailgw_config
  validate_k8s_scenario_config
  validate_k8s_discovery_config
  # Trace export (optional, empty = off). The orchestrator skips a malformed
  # endpoint with a log line, so refuse it here instead of shipping no traces.
  if [[ -n "$BAS_OTLP_ENDPOINT" ]] && ! [[ "$BAS_OTLP_ENDPOINT" =~ ^https?://[^[:space:]]+$ ]]; then
    err "setup.conf: BAS_OTLP_ENDPOINT must be an http(s) URL (got: ${BAS_OTLP_ENDPOINT})."; exit 1
  fi
  # Alert webhook (optional, empty = history only). Same rule as the trace endpoint.
  if [[ -n "$BAS_ALERT_WEBHOOK" ]] && ! [[ "$BAS_ALERT_WEBHOOK" =~ ^https?://[^[:space:]]+$ ]]; then
    err "setup.conf: BAS_ALERT_WEBHOOK must be an http(s) URL (got: ${BAS_ALERT_WEBHOOK})."; exit 1
  fi
  # Prometheus remote-write receiver (optional, empty = no push). Same URL rule.
  if [[ -n "$BAS_REMOTE_WRITE_URL" ]] && ! [[ "$BAS_REMOTE_WRITE_URL" =~ ^https?://[^[:space:]]+$ ]]; then
    err "setup.conf: BAS_REMOTE_WRITE_URL must be an http(s) URL (got: ${BAS_REMOTE_WRITE_URL})."; exit 1
  fi
  [[ -z "$LOG_RETENTION_DAYS" ]] && LOG_RETENTION_DAYS="90"
  [[ -z "$BACKUP_RETENTION_DAILY"   ]] && BACKUP_RETENTION_DAILY="7"
  [[ -z "$BACKUP_RETENTION_WEEKLY"  ]] && BACKUP_RETENTION_WEEKLY="4"
  [[ -z "$BACKUP_RETENTION_MONTHLY" ]] && BACKUP_RETENTION_MONTHLY="3"
  [[ -z "$BACKUP_SCHEDULE_TIME"     ]] && BACKUP_SCHEDULE_TIME="02:00"
  [[ -z "$REMOTE_BACKUP_ENABLED"    ]] && REMOTE_BACKUP_ENABLED="false"
  [[ -z "$REMOTE_BACKUP_RETENTION"  ]] && REMOTE_BACKUP_RETENTION="30"

  # Validate required fields
  local missing=false
  [[ -z "$DB_PASSWORD"    ]] && { err "setup.conf: DB_PASSWORD is required.";    missing=true; }
  [[ -z "$ADMIN_EMAIL"    ]] && { err "setup.conf: ADMIN_EMAIL is required.";    missing=true; }
  [[ -z "$ADMIN_PASSWORD" ]] && { err "setup.conf: ADMIN_PASSWORD is required."; missing=true; }
  [[ -z "$LIC_PATH"       ]] && { err "setup.conf: LIC_PATH is required.";       missing=true; }
  $missing && exit 1

  [[ ${#DB_PASSWORD}    -lt 8  ]] && { err "DB_PASSWORD must be at least 8 characters.";      exit 1; }
  [[ ${#ADMIN_PASSWORD} -lt 10 ]] && { err "ADMIN_PASSWORD must be at least 10 characters.";  exit 1; }
  [[ "$ADMIN_EMAIL" != *@*     ]] && { err "ADMIN_EMAIL must be a valid email address.";       exit 1; }

  # Recovery passphrase: lets an operator who forgot the administrator password set a new one from the login page.
  # Blank on an upgrade keeps the value already installed; a fresh install must set one.
  if [[ -z "$RECOVERY_PASSPHRASE" && -f "${DATA_DIR}/.env" ]]; then
    # sed, not grep -P: grep -P needs a UTF-8 locale and fails silently here, which dropped the kept passphrase.
    RECOVERY_PASSPHRASE=$(sed -n 's/^BAS_RECOVERY_PASSPHRASE=//p' "${DATA_DIR}/.env" 2>/dev/null | tail -n 1 || true)
  fi
  if [[ -z "$RECOVERY_PASSPHRASE" ]]; then
    if [[ "$MODE" == "install" ]]; then
      err "setup.conf: RECOVERY_PASSPHRASE is required (exactly 14 letters and digits). It is the only way to reset the administrator password if it is forgotten."
      exit 1
    elif [[ "$MODE" == "upgrade" ]]; then
      warn "setup.conf has no RECOVERY_PASSPHRASE: password recovery from the login page stays unavailable until you add one (14 letters and digits) and run --upgrade again."
    fi
  elif ! [[ "$RECOVERY_PASSPHRASE" =~ ^[A-Za-z0-9]{14}$ ]]; then
    err "RECOVERY_PASSPHRASE must be exactly 14 letters and digits (no spaces or symbols)."
    exit 1
  fi
  [[ -z "$DNS_SINK_BIND_IP"    ]] && { err "Could not auto-detect a host IP for DNS_SINK_BIND_IP (hostname -I returned nothing). Set DNS_SINK_BIND_IP explicitly in setup.conf."; exit 1; }

  [[ -z "$SINK_SFTP_PORT" ]] && SINK_SFTP_PORT="2222"
  [[ "$SINK_SFTP_PORT" == "22" ]] && { err "setup.conf: SINK_SFTP_PORT must not be 22 -- this collides with the deployment host's own sshd. Leave unset for the default (2222) or choose a different unused host port."; exit 1; }

  # SMTP sink: container-internal and host-published are the SAME value
  # (unlike SFTP's 22-vs-2222 split) -- 587 carries no equivalent
  # collision risk (a host's local MTA, if any, conventionally listens on
  # 25, not 587), so this needs only a default, no rejection check.
  [[ -z "$SINK_SMTP_PORT" ]] && SINK_SMTP_PORT="587"

  # TLS cert paths
  if [[ "$BAS_TLS" == "true" ]]; then
    [[ -z "$TLS_CERT" ]] && { err "setup.conf: TLS_CERT path required when BAS_TLS=true."; exit 1; }
    [[ -z "$TLS_KEY"  ]] && { err "setup.conf: TLS_KEY path required when BAS_TLS=true.";  exit 1; }
  else
    # The dashboard then falls back to the self-signed deployment CA cert. The
    # orchestrator and agents trust it, but a browser does not: it shows a
    # security warning and — critically — can silently BLOCK the in-console
    # agent-binary download (it fails with a generic "check your internet
    # connection" error even though the server served the bytes fine). Flag it
    # loudly here so an operator sets a trusted cert before that bites a client.
    warn "BAS_TLS=false: the dashboard uses a self-signed certificate."
    info "Browsers will warn and MAY BLOCK the in-console agent download. For production,"
    info "set BAS_TLS=true with a TLS_CERT/TLS_KEY your users' browsers trust, then --upgrade."
  fi

  # JWT/agent secrets — priority order:
  #   1. explicit setup.conf value
  #   2. existing .env in DATA_DIR (upgrade of an already-installed system —
  #      regenerating here would invalidate every enrolled agent's secret
  #      and every live session's JWT with no visible error to the operator)
  #   3. generate fresh random value (very first install)
  local existing_env="${DATA_DIR}/.env"
  if [[ -z "$JWT_SECRET" && -f "$existing_env" ]]; then
    JWT_SECRET=$(grep -oP '(?<=^JWT_SECRET=).+' "$existing_env" 2>/dev/null || true)
  fi
  if [[ -z "$AGENT_SECRET" && -f "$existing_env" ]]; then
    AGENT_SECRET=$(grep -oP '(?<=^AGENT_SECRET=).+' "$existing_env" 2>/dev/null || true)
  fi
  [[ -z "$JWT_SECRET"   ]] && JWT_SECRET=$(openssl rand -hex 32)
  [[ -z "$AGENT_SECRET" ]] && AGENT_SECRET=$(openssl rand -hex 24)

  # bas_app runtime DB password -- same priority order as JWT_SECRET/
  # AGENT_SECRET above (existing .env, then generate). Never operator-
  # configurable: unlike DB_PASSWORD (the bas_user admin credential), this
  # is a purely internal orchestrator<->Postgres secret, so there is no
  # setup.conf key or CLI flag for it -- only auto-generation and .env
  # persistence.
  if [[ -z "$BAS_APP_DB_PASSWORD" && -f "$existing_env" ]]; then
    BAS_APP_DB_PASSWORD=$(grep -oP '(?<=^BAS_APP_DB_PASSWORD=).+' "$existing_env" 2>/dev/null || true)
  fi
  [[ -z "$BAS_APP_DB_PASSWORD" ]] && BAS_APP_DB_PASSWORD=$(openssl rand -hex 32)

  # Caldera keys — priority order:
  #   1. running Caldera container (ground truth — what is actually deployed)
  #   2. existing .env in DATA_DIR (no container running yet, e.g. fresh install)
  #   3. generate fresh random key (very first install)
  #
  # The container is checked FIRST so that install/upgrade never silently writes
  # a different key than what Caldera is running with, which would cause every
  # orchestrator→Caldera call to get a 401 with no visible error to the operator.
  local CALDERA_KEY CALDERA_KEY_BLUE
  CALDERA_KEY=""
  CALDERA_KEY_BLUE=""

  if docker inspect audspect-caldera &>/dev/null 2>&1; then
    CALDERA_KEY=$(docker exec audspect-caldera python3 -c \
      "import yaml; c=yaml.safe_load(open('conf/local.yml')); print(c.get('api_key_red',''))" \
      2>/dev/null | tr -d '[:space:]' || true)
    CALDERA_KEY_BLUE=$(docker exec audspect-caldera python3 -c \
      "import yaml; c=yaml.safe_load(open('conf/local.yml')); print(c.get('api_key_blue',''))" \
      2>/dev/null | tr -d '[:space:]' || true)
  fi

  if [[ -z "$CALDERA_KEY" && -f "$existing_env" ]]; then
    CALDERA_KEY=$(grep -oP '(?<=^CALDERA_API_KEY=).+' "$existing_env" 2>/dev/null || true)
    CALDERA_KEY_BLUE=$(grep -oP '(?<=^CALDERA_API_KEY_BLUE=).+' "$existing_env" 2>/dev/null || true)
  fi

  [[ -z "$CALDERA_KEY"      ]] && CALDERA_KEY=$(openssl rand -hex 20)
  [[ -z "$CALDERA_KEY_BLUE" ]] && CALDERA_KEY_BLUE=$(openssl rand -hex 20)

  # Expose caldera keys to callers via global
  _CALDERA_KEY="$CALDERA_KEY"
  _CALDERA_KEY_BLUE="$CALDERA_KEY_BLUE"
}

# ── Prerequisite checks ───────────────────────────────────────────────────────
# Each check function prints one line: "PASS:<msg>" | "FAIL:<msg>" | "WARN:<msg>"
# The check mode renders these with colour; the report mode writes them raw.

_check_os() {
  local os_id os_ver
  os_id=$(grep -oP '(?<=^ID=).+' /etc/os-release 2>/dev/null | tr -d '"' || echo "unknown")
  os_ver=$(grep -oP '(?<=^VERSION_ID=).+' /etc/os-release 2>/dev/null | tr -d '"' || echo "0")
  case "$os_id" in
    ubuntu)
      [[ "${os_ver%%.*}" -ge 20 ]] && echo "PASS:OS -Ubuntu ${os_ver} LTS" \
                                    || echo "FAIL:OS -Ubuntu ${os_ver} not supported (need 20.04+)";;
    rocky|rhel|centos)
      [[ "${os_ver%%.*}" -ge 9  ]] && echo "PASS:OS -Rocky/RHEL ${os_ver}" \
                                    || echo "FAIL:OS -Rocky/RHEL ${os_ver} not supported (need 9+)";;
    *) echo "WARN:OS -${os_id} ${os_ver} (untested)" ;;
  esac
}

# Callers use results+=( "$(_check_docker)" ) -- that $(...) runs this in a
# subshell, so it cannot set NEED_DOCKER itself; mode_install sets it directly.
_check_docker() {
  if ! command -v docker &>/dev/null; then
    echo "INST:Docker -not installed (installer can install it from the bundle with your consent)"; return
  fi
  if ! docker info &>/dev/null 2>&1; then
    echo "FAIL:Docker -daemon not running (start it before install)"; return
  fi
  local ver
  ver=$(docker --version 2>/dev/null | grep -oP '[\d]+\.[\d]+\.[\d]+' | head -1 || echo "?")
  echo "PASS:Docker -${ver}"
}

# Minimum Docker Compose version: v2.8.0 added `--pull`, which this installer
# (and setup.sh/import.sh) rely on everywhere images are loaded offline
# (`--pull never`). An older Compose would silently lack the flag. Numeric
# major.minor compare only -- never a naive string compare (e.g. "2.9" < "2.10"
# as strings but not as versions).
_compose_version_ok() {
  local ver="$1" major minor
  IFS='.' read -r major minor _ <<< "${ver#v}"
  [[ "$major" =~ ^[0-9]+$ && "$minor" =~ ^[0-9]+$ ]] || return 1
  (( major > 2 || (major == 2 && minor >= 8) ))
}

_check_compose() {
  if ! docker compose version &>/dev/null 2>&1; then
    echo "INST:Docker Compose -not installed (installer can install it with your consent)"
    return
  fi
  local ver
  ver=$(docker compose version --short 2>/dev/null | tr -d '[:space:]')
  if [[ -z "$ver" ]] || ! _compose_version_ok "$ver"; then
    echo "FAIL:Docker Compose -version ${ver:-unknown} is too old (need >= 2.8.0, which added --pull; this installer depends on it for every offline image load)"
    return
  fi
  echo "PASS:Docker Compose -${ver}"
}

# The orchestrator release artifact ships cosign-signed (packaging/build.sh,
# packaging/windows-build.ps1, via sign-blob/verify-blob against the
# docker-save tarball -- cosign's image subcommands all need a registry,
# which doesn't exist here); this installer must be able to verify that
# signature before the tarball is ever loaded. This air-gapped installer never
# downloads cosign: the release bundle ships tools/cosign-linux-<arch>, which is
# installed on operator consent only if its SHA-256 matches the pin above.
# Minimum confirmed-working cosign version for the sigstore bundle format
# sign-blob/verify-blob now always produce. Real cross-version testing
# during review found v2.2.4/v2.4.3/v2.5.3/v2.6.1/v3.0.2 all reject a
# genuinely valid, offline signature ("trusted root is required when
# using new bundle format" or a decode error); v3.1.3 verifies correctly.
# Without this check, an operator with an older cosign sees "refusing to
# install a tampered or unsigned orchestrator artifact" for a perfectly
# valid artifact -- a version problem misreported as a tamper finding.
_cosign_version_ok() {
  local ver="$1" major minor
  IFS='.' read -r major minor _ <<< "${ver#v}"
  [[ "$major" =~ ^[0-9]+$ && "$minor" =~ ^[0-9]+$ ]] || return 1
  (( major > 3 || (major == 3 && minor >= 1) ))
}

# Selects the cosign public key verification MUST use. Precedence: --cosign-pub
# flag, BAS_COSIGN_PUB env, then the bundle's cosign.pub. An external key is
# used exclusively (never overridden by the bundled one); a missing/unreadable
# path is fatal. Sets COSIGN_PUB_USED and prints its sha256 fingerprint.
# (Duplicated from packaging/airgap/cosign-verify-lib.sh on purpose: install.sh
# ships flat in the release bundle with no lib next to it.)

# Key fingerprint: sha256 of the DER SubjectPublicKeyInfo (stable across PEM
# re-wrapping; openssl is already required by this installer). Falls back to the
# plain file sha256, labelled as such, if openssl cannot parse the key.
_key_fp() {
  local f="$1"
  if command -v openssl &>/dev/null && openssl pkey -pubin -in "$f" -noout 2>/dev/null; then
    openssl pkey -pubin -in "$f" -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1
  else
    echo "$(sha256sum "$f" | cut -d' ' -f1) (file sha256; not a parsable public key)"
  fi
}

_tar_image_id() {
  local tar="$1" want="$2" m cfg tags idx d ids
  m=$(tar -xOf "$tar" --occurrence=1 manifest.json 2>/dev/null) || return 1
  [[ $(grep -o '"Config"' <<<"$m" | wc -l) -eq 1 ]] || return 1
  tags=$(sed -n 's/.*"RepoTags":\[\([^]]*\)\].*/\1/p' <<<"$m")
  [[ "$tags" == "\"${want}\"" ]] || return 1
  cfg=$(sed -n 's/.*"Config":"\([^"]*\)".*/\1/p' <<<"$m")
  cfg="${cfg##*/}"; cfg="${cfg%.json}"
  [[ "$cfg" =~ ^[0-9a-f]{64}$ ]] || return 1
  # Candidate 1 (classic overlay2 store): the Config digest. Candidate 2
  # (containerd store, the default on new Docker Engines): `docker image inspect`
  # reports the top-level manifest/index digest from index.json. Both come from
  # the cosign-verified tar, so neither can be chosen by an attacker. Older
  # `docker save` tars have no index.json: Config only.
  ids="sha256:${cfg}"
  idx=$(tar -xOf "$tar" --occurrence=1 index.json 2>/dev/null || true)
  if [[ -n "$idx" ]]; then
    while read -r d; do
      ids="${ids} ${d}"
    done < <(grep -o '"digest"[[:space:]]*:[[:space:]]*"sha256:[0-9a-f]\{64\}"' <<<"$idx" | grep -o 'sha256:[0-9a-f]*')
  fi
  echo "$ids"
}

# <tag>'s ID in the local daemon must equal one of the space-separated candidate
# IDs recorded from the verified tar (see above); anything else is a mismatch.
_docker_tag_is() {
  local got want
  got=$(docker image inspect -f '{{.Id}}' "$1" 2>/dev/null) || return 1
  for want in $2; do
    [[ "$got" == "$want" ]] && return 0
  done
  return 1
}

# ── Bundle image verification + load ─────────────────────────────────────────
# _expected_image_tag, _verify_all_images and _load_verified_images are
# BYTE-IDENTICAL in packaging/compose/install.sh and packaging/compose/setup.sh
# (packaging/airgap/airgap-cosign.test.sh fails if they drift): edit both.

# Image tag each shipped tar must carry (name is pinned to the bundle version).
# Every bundle type (release ZIP, build.sh bundle, air-gap bundle) ships these
# four signed; anything else in images/ is refused.
_expected_image_tag() {
  case "$1" in
    "bas-orchestrator-${BAS_VERSION}.tar") echo "bas-orchestrator:${BAS_VERSION}" ;;
    postgres-16-alpine.tar)                echo "postgres:16-alpine" ;;
    headless-shell.tar)                    echo "chromedp/headless-shell:151.0.7922.109" ;;
    "bas-caldera-${BAS_VERSION}.tar")      echo "bas-caldera:${BAS_VERSION}" ;;
    *) return 1 ;;
  esac
}

# _verify_all_images <images_dir> <what>
# Verifies EVERY image tar (cosign + exact RepoTag) BEFORE any is loaded. A
# missing images/ directory is FATAL: nothing is ever pulled from a registry,
# every runtime image must come from this bundle. Fills IMG_TARS/IMG_TAGS/IMG_IDS
# (everything but the orchestrator) and ORCH_TAR/ORCH_ID. Unsigned, unlisted or
# legacy .tar.gz files are fatal. <what> ("installation"/"upgrade") words errors.
_verify_all_images() {
  local images_dir="$1" what="$2" img base tag id
  IMG_TARS=(); IMG_TAGS=(); IMG_IDS=(); ORCH_TAR=""; ORCH_ID=""
  if [[ ! -d "$images_dir" ]]; then
    err "images/ directory not found at ${images_dir} -- ${what} aborted. Every runtime image must come from this bundle's signed images/ (nothing is pulled from a registry)."
    exit 1
  fi
  for img in "${images_dir}"/*; do
    [[ -f "$img" ]] || continue
    base="$(basename "$img")"
    case "$base" in
      *.bundle) continue ;;
      *.tar) ;;
      *) err "Unexpected file in images/: ${base} -- ${what} aborted (only signed .tar images are allowed)."; exit 1 ;;
    esac
    tag=$(_expected_image_tag "$base") || { err "Unlisted image tar in images/: ${base} -- ${what} aborted."; exit 1; }
    _verify_orchestrator_artifact "$img" || { err "Image ${base} failed verification -- ${what} aborted."; exit 1; }
    id=$(_tar_image_id "$img" "$tag") || { err "${base}: manifest.json does not carry exactly the tag ${tag} -- ${what} aborted (the verified image must be the one compose runs)."; exit 1; }
    if [[ "$base" == bas-orchestrator-* ]]; then
      ORCH_TAR="$img"; ORCH_ID="$id"
    else
      IMG_TARS+=("$img"); IMG_TAGS+=("$tag"); IMG_IDS+=("$id")
    fi
  done
  if [[ -z "$ORCH_TAR" ]]; then
    err "No orchestrator artifact (bas-orchestrator-${BAS_VERSION}.tar) found in ${images_dir} -- ${what} aborted."
    exit 1
  fi
  # ALL runtime images are required (compose starts them with no profile).
  local req
  for req in postgres-16-alpine.tar headless-shell.tar "bas-caldera-${BAS_VERSION}.tar"; do
    [[ -f "${images_dir}/${req}" ]] || { err "Required runtime image ${req} missing from ${images_dir} -- ${what} aborted."; exit 1; }
  done
}

# _load_verified_images <what>   (after _verify_all_images)
# Loads every other image first and the orchestrator LAST. Deliberate: docker
# load's tag assignment is last-write-wins and tags are embedded in each tar's
# own manifest, independent of its filename, so nothing loaded after the
# orchestrator can re-point "bas-orchestrator:<ver>". After EVERY load the tag
# must resolve to the image ID recorded from the verified tar.
_load_verified_images() {
  local what="$1" i
  for i in "${!IMG_TARS[@]}"; do
    docker load < "${IMG_TARS[$i]}" || { err "docker load failed for $(basename "${IMG_TARS[$i]}") -- ${what} aborted."; exit 1; }
    _docker_tag_is "${IMG_TAGS[$i]}" "${IMG_IDS[$i]}" || { err "${IMG_TAGS[$i]} is not the verified image after load -- ${what} aborted."; exit 1; }
    log "Loaded: $(basename "${IMG_TARS[$i]}")"
  done
  docker load < "$ORCH_TAR" || { err "docker load failed for $(basename "$ORCH_TAR") -- ${what} aborted."; exit 1; }
  _docker_tag_is "bas-orchestrator:${BAS_VERSION}" "$ORCH_ID" || { err "bas-orchestrator:${BAS_VERSION} is not the verified image after load -- ${what} aborted."; exit 1; }
  log "Loaded: $(basename "$ORCH_TAR")"
}

COSIGN_PUB_USED="${SCRIPT_DIR}/cosign.pub"
_resolve_cosign_pub() {
  local ext="${COSIGN_PUB_FLAG:-${BAS_COSIGN_PUB:-}}" bundled="${SCRIPT_DIR}/cosign.pub" fp
  if [[ -n "$ext" ]]; then
    if [[ ! -f "$ext" || ! -r "$ext" ]]; then
      err "External cosign public key not found or unreadable: ${ext}"
      return 1
    fi
    COSIGN_PUB_USED="$(unset CDPATH; cd -- "$(dirname -- "$ext")" && pwd)/$(basename -- "$ext")"
    fp=$(_key_fp "$COSIGN_PUB_USED")
    {
      echo ""
      echo "  ============================================================"
      echo "   Verifying with EXTERNAL key, sha256: ${fp}"
      echo "   (${COSIGN_PUB_USED}) -- compare with the published Audspect fingerprint"
      echo "  ============================================================"
      echo ""
    } >&2
    if [[ -f "$bundled" ]] && ! cmp -s "$bundled" "$COSIGN_PUB_USED"; then
      warn "The bundle's own cosign.pub DIFFERS from the external key (sha256: $(_key_fp "$bundled")). The external key is used."
    fi
  else
    COSIGN_PUB_USED="$bundled"
    if [[ -f "$bundled" ]]; then
      info "Verifying with BUNDLED key, sha256: $(_key_fp "$bundled") (use --cosign-pub or BAS_COSIGN_PUB for an out-of-band key)"
    fi
  fi
}

_cosign_installed_version() {
  cosign version 2>/dev/null | sed -n 's/^GitVersion:[[:space:]]*\(.*\)$/\1/p' | tr -d '[:space:]'
}

_cosign_arch() {
  case "$(uname -m)" in
    x86_64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    *) return 1 ;;
  esac
}

_cosign_needs_install() {
  command -v cosign &>/dev/null || return 0
  local ver
  ver=$(_cosign_installed_version)
  [[ -z "$ver" ]] || ! _cosign_version_ok "$ver"
}

_install_bundled_cosign() {
  local arch sha src
  arch=$(_cosign_arch) || { err "No bundled cosign for this architecture ($(uname -m))."; exit 1; }
  case "$arch" in amd64) sha="$COSIGN_SHA256_AMD64" ;; arm64) sha="$COSIGN_SHA256_ARM64" ;; esac
  src="${SCRIPT_DIR}/tools/cosign-linux-${arch}"
  [[ -f "$src" ]] || { err "Bundled cosign not found at ${src}. The release bundle is incomplete -- obtain a complete bundle."; exit 1; }
  if ! echo "${sha}  ${src}" | sha256sum -c --status -; then
    err "Bundled cosign does not match the SHA-256 pinned in this installer -- refusing to install it."; exit 1
  fi
  install -m 0755 "$src" /usr/local/bin/cosign
}

_ensure_cosign() {
  _cosign_needs_install || return 0
  echo ""
  echo "  cosign ${COSIGN_VERSION} is required to verify the release artifact before it is loaded."
  echo "  The installer can install it from the copy inside this release bundle (no network)."
  echo ""
  if ! $YES; then
    read -rp "  Install cosign ${COSIGN_VERSION} from the bundle now? [yes/N] " confirm
    [[ "$confirm" == "yes" ]] || { err "cosign is required to continue. Install it manually (or re-run with --yes) and re-run."; exit 1; }
  fi
  _install_bundled_cosign
  if _cosign_needs_install; then err "cosign is still missing or too old after install."; exit 1; fi
  log "cosign installed: $(_cosign_installed_version)"
}

_check_cosign() {
  if ! command -v cosign &>/dev/null; then
    local arch
    arch=$(_cosign_arch 2>/dev/null) || arch=""
    if [[ -n "$arch" && -f "${SCRIPT_DIR}/tools/cosign-linux-${arch}" ]]; then
      echo "INST:Cosign -not installed (installer can install ${COSIGN_VERSION} from the release bundle, SHA-256 pinned)"
    else
      echo "FAIL:Cosign -not installed and not in the release bundle (tools/cosign-linux-<arch> missing; the bundle is incomplete)"
    fi
    return
  fi
  local ver
  ver=$(_cosign_installed_version)
  if [[ -z "$ver" ]] || ! _cosign_version_ok "$ver"; then
    echo "INST:Cosign -version ${ver:-unknown} is too old (installer can install ${COSIGN_VERSION} from the release bundle; need >= v3.1.0)"
    return
  fi
  if [[ ! -f "$COSIGN_PUB_USED" ]]; then
    echo "FAIL:Cosign -public key not found at ${COSIGN_PUB_USED} (corrupt or incomplete release bundle)"
    return
  fi
  echo "PASS:Cosign -${ver}"
}

# Verifies the orchestrator tarball against the bundle's cosign.pub BEFORE
# any docker load call touches it -- the tarball's bytes never reach the
# Docker daemon at all if verification fails. Caller must treat a nonzero
# return as fatal (abort the whole install/upgrade), not skip-and-continue.
_verify_orchestrator_artifact() {
  local tar="$1"
  if [[ ! -f "$COSIGN_PUB_USED" ]]; then
    err "cosign public key not found (${COSIGN_PUB_USED}) -- cannot verify $(basename "$tar"), refusing to proceed"
    return 1
  fi
  if ! command -v cosign &>/dev/null; then
    err "cosign is not installed -- cannot verify $(basename "$tar"), refusing to proceed"
    return 1
  fi
  if [[ ! -f "${tar}.bundle" ]]; then
    err "Signature bundle not found: $(basename "$tar").bundle -- refusing to install an unsigned orchestrator artifact"
    return 1
  fi
  local verify_output kind=BUNDLED
  [[ -n "${COSIGN_PUB_FLAG:-${BAS_COSIGN_PUB:-}}" ]] && kind=EXTERNAL
  if ! verify_output=$(cosign verify-blob --key "$COSIGN_PUB_USED" --bundle "${tar}.bundle" --insecure-ignore-tlog "$tar" 2>&1); then
    err "cosign verification FAILED for $(basename "$tar") using ${kind} key ${COSIGN_PUB_USED} (fingerprint $(_key_fp "$COSIGN_PUB_USED")) -- refusing to install a tampered or unsigned orchestrator artifact"
    echo "$verify_output" >&2
    return 1
  fi
  log "cosign: verified $(basename "$tar")"
  return 0
}

# ── Docker CE installation ─────────────────────────────────────────────────────
# Installs from Docker's own officially documented apt/dnf repositories.
# Called only after explicit operator consent (see mode_install).
_install_docker() {
  local os_id
  os_id=$(grep -oP '(?<=^ID=).+' /etc/os-release 2>/dev/null | tr -d '"' || echo "unknown")
  case "$os_id" in
    ubuntu|debian)
      apt-get update -qq
      apt-get install -y -qq ca-certificates curl gnupg lsb-release
      install -m 0755 -d /etc/apt/keyrings
      curl -fsSL "https://download.docker.com/linux/${os_id}/gpg" \
        | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
      chmod a+r /etc/apt/keyrings/docker.gpg
      echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] \
https://download.docker.com/linux/${os_id} $(lsb_release -cs) stable" \
        > /etc/apt/sources.list.d/docker.list
      apt-get update -qq
      apt-get install -y -qq \
        docker-ce docker-ce-cli containerd.io \
        docker-buildx-plugin docker-compose-plugin
      ;;
    rocky|rhel|centos)
      dnf install -y -q dnf-plugins-core
      dnf config-manager --add-repo https://download.docker.com/linux/rhel/docker-ce.repo
      dnf install -y -q \
        docker-ce docker-ce-cli containerd.io \
        docker-buildx-plugin docker-compose-plugin
      ;;
    *)
      err "Automatic Docker install is not supported on this OS (${os_id})."
      info "Install Docker CE manually: https://docs.docker.com/engine/install/"
      exit 1
      ;;
  esac
  systemctl enable --now docker
}

_check_ram() {
  local mb
  mb=$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)
  [[ $mb -ge $MIN_RAM_MB ]] && echo "PASS:RAM -${mb} MB available" \
                              || echo "FAIL:RAM -${mb} MB available (need ${MIN_RAM_MB} MB)"
}

_check_cpu() {
  local cores
  cores=$(nproc 2>/dev/null || echo 0)
  [[ $cores -ge $MIN_CPU_CORES ]] && echo "PASS:CPU -${cores} cores" \
                                   || echo "FAIL:CPU -${cores} cores (need ${MIN_CPU_CORES})"
}

_check_disk() {
  local dir="${1:-$DEFAULT_DATA_DIR}"
  local parent="$dir"
  while [[ ! -d "$parent" ]]; do parent="$(dirname "$parent")"; done
  local mb
  mb=$(df -m "$parent" 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)
  [[ $mb -ge $MIN_DISK_MB ]] && echo "PASS:Disk -${mb} MB free on $(df -m "$parent" | awk 'NR==2{print $6}')" \
                              || echo "FAIL:Disk -${mb} MB free (need ${MIN_DISK_MB} MB)"
}

_check_port() {
  local port="${1:-$DEFAULT_PORT}"
  if ss -tlnp 2>/dev/null | grep -q ":${port}[[:space:]]"; then
    local proc
    proc=$(ss -tlnp 2>/dev/null | grep ":${port}[[:space:]]" | grep -oP '"[^"]+"' | head -1 || echo "unknown")
    echo "FAIL:Port ${port} -already in use by ${proc}"
  else
    echo "PASS:Port ${port} -available"
  fi
}

# Checks UDP/53 on the specific DNS_SINK_BIND_IP (not the wildcard address --
# see setup.conf.template's DNS_SINK_BIND_IP comment). Binding to a specific
# non-loopback IP means this only conflicts with something else that has
# ALSO bound that exact IP:53/udp -- systemd-resolved's stub listener
# (127.0.0.53/127.0.0.54, loopback-only) never collides with it. If this
# still FAILs, a real service (not systemd-resolved) already owns that IP.
_check_dns_sink_port() {
  local bind_ip="$1"
  if [[ -z "$bind_ip" ]]; then
    echo "FAIL:DNS sink (UDP/53) -DNS_SINK_BIND_IP is empty, cannot check"
    return
  fi
  if ss -ulnp 2>/dev/null | grep -q "${bind_ip}:53[[:space:]]"; then
    local proc
    proc=$(ss -ulnp 2>/dev/null | grep "${bind_ip}:53[[:space:]]" | grep -oP '"[^"]+"' | head -1 || echo "unknown")
    echo "FAIL:DNS sink (UDP/53) -${bind_ip}:53 already in use by ${proc}"
  else
    echo "PASS:DNS sink (UDP/53) -${bind_ip}:53 available"
  fi
}

_check_openssl() {
  command -v openssl &>/dev/null \
    && echo "PASS:openssl -$(openssl version 2>/dev/null | awk '{print $1,$2}')" \
    || echo "FAIL:openssl -not found (required for secret generation)"
}

_check_bundle_integrity() {
  local manifest="${SCRIPT_DIR}/MANIFEST.sha256"
  if [[ ! -f "$manifest" ]]; then
    echo "WARN:Bundle integrity -MANIFEST.sha256 not found (standalone run?)"
    return
  fi
  local fail=0
  while IFS='  ' read -r hash rel; do
    if [[ -z "$hash" || -z "$rel" ]]; then continue; fi
    local fp="${SCRIPT_DIR}/${rel}"
    if [[ ! -f "$fp" ]]; then
      echo "FAIL:Bundle -missing file: $rel"
      fail=1; continue
    fi
    local actual
    actual=$(sha256sum "$fp" | awk '{print $1}')
    if [[ "$actual" != "$hash" ]]; then
      echo "FAIL:Bundle -hash mismatch: $rel"
      fail=1
    fi
  done < "$manifest"
  if [[ $fail -eq 0 ]]; then echo "PASS:Bundle integrity -all files verified"; fi
}

_check_tls_certs() {
  local cert="$1" key="$2"
  [[ -z "$cert" && -z "$key" ]] && { echo "INFO:TLS -disabled in setup.conf"; return; }
  [[ ! -f "$cert" ]] && { echo "FAIL:TLS cert -not found: $cert"; return; }
  [[ ! -f "$key"  ]] && { echo "FAIL:TLS key  -not found: $key";  return; }
  if ! openssl x509 -noout -in "$cert" &>/dev/null 2>&1; then
    echo "FAIL:TLS cert -not a valid X.509 certificate: $cert"
    return
  fi
  local expiry
  expiry=$(openssl x509 -noout -enddate -in "$cert" 2>/dev/null | cut -d= -f2 || echo "unknown")
  echo "PASS:TLS certs -cert valid, expires ${expiry}"
}

_check_licence() {
  local lic="$1"
  [[ -z "$lic" ]] && { echo "WARN:Licence -LIC_PATH not set in setup.conf"; return; }
  [[ ! -f "$lic" ]] && { echo "FAIL:Licence -file not found: $lic"; return; }
  # Structural check: must be JSON with the three fields the orchestrator requires.
  # Full cryptographic validation happens at orchestrator start.
  if grep -q '"customer_id"' "$lic" 2>/dev/null && \
     grep -q '"signature"'   "$lic" 2>/dev/null && \
     grep -q '"expires_at"'  "$lic" 2>/dev/null; then
    echo "PASS:Licence -file present and valid format: $lic"
  else
    echo "WARN:Licence -file present but missing required fields (customer_id/expires_at/signature): $lic"
  fi
}

# ── Render check results ──────────────────────────────────────────────────────
render_checks() {
  local results=("$@")
  local fails=0 warns=0
  for line in "${results[@]}"; do
    local severity="${line%%:*}"
    local msg="${line#*:}"
    case "$severity" in
      PASS) echo -e "  ${GREEN}[PASS]${NC} $msg" ;;
      FAIL) echo -e "  ${RED}[FAIL]${NC} $msg"; fails=$((fails + 1)) ;;
      WARN) echo -e "  ${YELLOW}[WARN]${NC} $msg"; warns=$((warns + 1)) ;;
      INST) echo -e "  ${CYAN}[INST]${NC} $msg" ;;
      INFO) echo -e "        $msg" ;;
    esac
  done
  echo ""
  if [[ $fails -gt 0 ]]; then
    echo -e "  ${RED}${BOLD}${fails} prerequisite(s) failed -resolve before install.${NC}"
    return 1
  fi
  [[ $warns -gt 0 ]] && echo -e "  ${YELLOW}${BOLD}${warns} warning(s) -review before install.${NC}"
  echo -e "  ${GREEN}${BOLD}All checks passed -system is ready.${NC}"
  return 0
}

# ═════════════════════════════════════════════════════════════════════════════
# MODE: --check
# ═════════════════════════════════════════════════════════════════════════════
mode_check() {
  echo ""
  echo -e "${BOLD}${CYAN}===  ${PRODUCT} -Prerequisite Report  ===${NC}"
  echo "    Generated: $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
  echo "    Host     : $(hostname -f 2>/dev/null || hostname)"
  echo "    Bundle   : ${BAS_VERSION}"
  if [[ -n "$CONFIG_FILE" ]]; then
    echo "    Config   : ${CONFIG_FILE}"
  fi
  echo ""

  # Collect all check results
  local results=()
  results+=( "$(_check_os)" )
  results+=( "$(_check_docker)" )
  results+=( "$(_check_compose)" )
  results+=( "$(_check_cosign)" )
  results+=( "$(_check_ram)" )
  results+=( "$(_check_cpu)" )

  # Disk and port checks use config values if supplied
  local check_dir="$DEFAULT_DATA_DIR"
  local check_port="$DEFAULT_PORT"
  local check_enroll_port="$DEFAULT_ENROLL_PORT"
  local check_legacy_port="$DEFAULT_LEGACY_PORT"
  local check_dashboard_port="$DEFAULT_DASHBOARD_PORT"
  local check_dns_ip=""
  local check_cert="" check_key="" check_lic=""
  if [[ -n "$CONFIG_FILE" ]]; then
    load_config "$CONFIG_FILE" 2>/dev/null || true
    [[ -n "$DATA_DIR" ]] && check_dir="$DATA_DIR"
    [[ -n "$BAS_PORT" ]] && check_port="$BAS_PORT"
    [[ -n "$BAS_ENROLL_PORT"    ]] && check_enroll_port="$BAS_ENROLL_PORT"
    [[ -n "$BAS_LEGACY_PORT"    ]] && check_legacy_port="$BAS_LEGACY_PORT"
    [[ -n "$BAS_DASHBOARD_PORT" ]] && check_dashboard_port="$BAS_DASHBOARD_PORT"
    check_dns_ip="$DNS_SINK_BIND_IP"
    check_cert="$TLS_CERT"; check_key="$TLS_KEY"; check_lic="$LIC_PATH"
  fi
  [[ -z "$check_dns_ip" ]] && check_dns_ip=$(hostname -I 2>/dev/null | awk '{print $1}')

  results+=( "$(_check_disk "$check_dir")" )
  results+=( "$(_check_port "$check_port")" )
  results+=( "$(_check_port "$check_enroll_port")" )
  results+=( "$(_check_port "$check_legacy_port")" )
  results+=( "$(_check_port "$check_dashboard_port")" )
  results+=( "$(_check_dns_sink_port "$check_dns_ip")" )
  results+=( "$(_check_openssl)" )
  results+=( "$(_check_bundle_integrity)" )
  if [[ -n "$check_cert" || -n "$CONFIG_FILE" ]]; then results+=( "$(_check_tls_certs "$check_cert" "$check_key")" ); fi
  if [[ -n "$check_lic"  || -n "$CONFIG_FILE" ]]; then results+=( "$(_check_licence "$check_lic")" ); fi

  render_checks "${results[@]}"
}

# ═════════════════════════════════════════════════════════════════════════════
# MODE: --install
# ═════════════════════════════════════════════════════════════════════════════
mode_install() {
  [[ -z "$CONFIG_FILE" ]] && { err "--install requires --config <file>"; exit 1; }
  load_config "$CONFIG_FILE"

  # Refuse to install over an existing installation -- same detection
  # mode_upgrade already uses (${DATA_DIR}/docker-compose.yml presence),
  # inverted: error here instead of there.
  local existing_compose="${DATA_DIR}/docker-compose.yml"
  if [[ -f "$existing_compose" ]]; then
    local existing_ver="unknown" existing_env="${DATA_DIR}/.env"
    if [[ -f "$existing_env" ]]; then
      existing_ver=$(grep -oP '(?<=BAS_VERSION=).+' "$existing_env" 2>/dev/null | head -1 || echo "unknown")
    fi
    err "${PRODUCT} v${existing_ver} is already installed at ${DATA_DIR}."
    info "Run 'sudo bash install.sh --uninstall' first, or --upgrade to update in place."
    exit 1
  fi

  local LOG_FILE="${DATA_DIR}/install.log"

  step "1/10  Prerequisite checks"
  local results=()
  results+=( "$(_check_os)" )
  results+=( "$(_check_docker)" )
  results+=( "$(_check_compose)" )
  results+=( "$(_check_cosign)" )
  # _check_docker/_check_compose run inside $(...) subshells above and can't
  # set NEED_DOCKER/NEED_COMPOSE themselves -- mirror their own detection here.
  command -v docker &>/dev/null || NEED_DOCKER=true
  docker compose version &>/dev/null 2>&1 || NEED_COMPOSE=true
  results+=( "$(_check_ram)" )
  results+=( "$(_check_cpu)" )
  results+=( "$(_check_disk "$DATA_DIR")" )
  results+=( "$(_check_port "$BAS_PORT")" )
  results+=( "$(_check_port "$BAS_ENROLL_PORT")" )
  results+=( "$(_check_port "$BAS_LEGACY_PORT")" )
  results+=( "$(_check_port "$BAS_DASHBOARD_PORT")" )
  results+=( "$(_check_dns_sink_port "$DNS_SINK_BIND_IP")" )
  results+=( "$(_check_openssl)" )
  results+=( "$(_check_bundle_integrity)" )
  if [[ "$BAS_TLS" == "true" ]]; then results+=( "$(_check_tls_certs "$TLS_CERT" "$TLS_KEY")" ); fi
  results+=( "$(_check_licence "$LIC_PATH")" )
  render_checks "${results[@]}" || exit 1
  # Verify EVERY bundled image before anything is installed or written: a
  # missing images/ or any unsigned/unlisted/tampered tar aborts here.
  _ensure_cosign
  _verify_all_images "${SCRIPT_DIR}/images" "installation"

  step "2/10  Docker Engine"
  if $NEED_DOCKER || $NEED_COMPOSE; then
    echo ""
    echo "  Docker and/or Docker Compose are not installed on this host."
    local need_engine=false need_compose=false
    $NEED_DOCKER && need_engine=true
    { $NEED_DOCKER || $NEED_COMPOSE; } && need_compose=true
    if { ! $need_engine || _bundled_has docker; } && { ! $need_compose || _bundled_has compose; }; then
      # Everything missing ships inside this bundle: no network, no package manager.
      echo "  The installer will install them from the copy inside this release bundle"
      echo "  (Docker ${DOCKER_STATIC_VERSION}, Compose ${COMPOSE_STATIC_VERSION}; SHA-256 verified; no internet needed)."
      echo ""
      if ! $YES; then
        read -rp "  Install Docker from the bundle now? [yes/N] " confirm
        [[ "$confirm" == "yes" ]] || { err "Docker is required to continue. Install it manually (or re-run with --yes) and re-run --install."; exit 1; }
      fi
      $need_engine && _install_bundled_docker
      $need_compose && _install_bundled_compose
      docker compose version &>/dev/null || { err "Docker Compose is still unavailable after the bundled install."; exit 1; }
      DOCKER_AUTO_INSTALLED=true
      log "Docker installed from the bundle: $(docker --version)"
    else
      echo "  This bundle does not contain Docker for this CPU (${HOSTTYPE:-$(uname -m)}), so the installer would have to"
      echo "  download Docker CE from Docker's official repository (download.docker.com)."
      echo "  THIS NEEDS INTERNET ACCESS. Nothing is downloaded unless you answer yes."
      echo ""
      read -rp "  Download and install Docker CE from the internet now? [yes/N] " confirm
      [[ "$confirm" == "yes" ]] || { err "Docker is required to continue. Install it manually and re-run --install."; exit 1; }
      _install_docker
      DOCKER_AUTO_INSTALLED=true
      log "Docker CE installed: $(docker --version)"
    fi
  else
    log "Docker already present -skipping"
  fi

  step "3/10  Creating data directories"
  mkdir -p "${DATA_DIR}"/{data/postgres,logs,backups,scenarios,wwwroot,art-payloads,sharphound,pki,certs,signing}
  chmod 750 "${DATA_DIR}"
  # scenarios is written by the orchestrator container (runs as UID 65532 -distroless nonroot).
  # Without this the UI cannot create or save custom scenarios.
  chown -R 65532:65532 "${DATA_DIR}/scenarios"
  # pki holds the deployment CA (agent mTLS trust root) -- the orchestrator
  # container writes it (same UID 65532 nonroot user as above) via the
  # ./pki:/etc/audspect/pki bind mount in docker-compose.yml. A host
  # directory created here while running as root (this script requires
  # sudo) defaults to root ownership, which UID 65532 cannot write into
  # without this chown. certs is read-only from the container's side and
  # only ever written by this script itself (BAS_TLS=true path below), so
  # it doesn't need the same treatment.
  chown 65532:65532 "${DATA_DIR}/pki"
  chmod 700 "${DATA_DIR}/pki"
  # signing holds the deployment command-signing key (B4) -- independent
  # lifecycle from pki's CA above, but needs the identical nonroot-writable
  # treatment for the identical reason: the orchestrator container (UID
  # 65532) generates/persists it via the ./signing bind mount.
  chown 65532:65532 "${DATA_DIR}/signing"
  chmod 700 "${DATA_DIR}/signing"
  log "Created: ${DATA_DIR}"
  # Interim database encryption key, kept outside DATA_DIR so dumps and the upgrade backup do not capture it.
  DB_KEY_MARKER="${DATA_DIR}/.db-key-issued"
  db_key_provision fresh || { err "encryption key provisioning failed; installation stopped at step 3"; exit 1; }
  DB_TLS_DIR="${DATA_DIR}/dbtls"
  db_tls_ensure || { err "database TLS setup failed; no service was started."; _bk_options "Your options:" "Fix the file reported above, then run the install again." "Or move ${DATA_DIR}/dbtls aside so the installer regenerates it, then run again."; exit 1; }

  step "4/10  Loading Docker images (air-gap safe -no pull)"
  # Fail closed: every tar was verified after the prerequisite checks (a missing
  # images/ is fatal, nothing is ever pulled); the orchestrator is loaded last
  # and every tag is bound to its verified image ID (see _load_verified_images).
  _load_verified_images "installation"

  step "5/10  Staging bundle files"
  # Scenarios
  if [[ -d "${SCRIPT_DIR}/scenarios" ]]; then
    cp -r "${SCRIPT_DIR}/scenarios/." "${DATA_DIR}/scenarios/"
    log "Scenarios staged"
  fi
  # wwwroot
  if [[ -d "${SCRIPT_DIR}/wwwroot" ]]; then
    cp -r "${SCRIPT_DIR}/wwwroot/." "${DATA_DIR}/wwwroot/"
    log "wwwroot staged"
  fi
  # ART payloads
  if [[ -d "${SCRIPT_DIR}/art-payloads" ]]; then
    cp -r "${SCRIPT_DIR}/art-payloads/." "${DATA_DIR}/art-payloads/"
    log "ART payloads staged"
  fi
  # Licence -- kept under its own issued filename (e.g. hdfc-prod-001.lic),
  # never renamed to a generic bas.lic. See _resolve_license_file.
  _resolve_license_file
  if [[ -f "$LIC_PATH" ]]; then
    cp "$LIC_PATH" "${DATA_DIR}/${LICENSE_FILE}"
    chmod 644 "${DATA_DIR}/${LICENSE_FILE}"
    log "Licence installed: ${LICENSE_FILE}"
  fi
  # TLS certs
  if [[ "$BAS_TLS" == "true" ]]; then
    mkdir -p "${DATA_DIR}/certs"
    cp "$TLS_CERT" "${DATA_DIR}/certs/bas.crt"
    cp "$TLS_KEY"  "${DATA_DIR}/certs/bas.key"
    # The orchestrator container reads these read-only as UID 65532
    # (distroless nonroot) via ./certs:/etc/bas/certs:ro. Without this
    # chown they stay root-owned from the copy above, tls.LoadX509KeyPair
    # gets a permission error, and the whole orchestrator (not just the
    # dashboard listener) fails to start.
    chown 65532:65532 "${DATA_DIR}/certs/bas.crt" "${DATA_DIR}/certs/bas.key"
    chmod 640 "${DATA_DIR}/certs/bas.key"
    log "TLS certificates installed"
  fi

  # Backup archive encryption key (backup-key.sh, P0.3): outside DATA_DIR, so
  # a copy of the backup directory cannot be decrypted with it. Losing this
  # file makes archives unrecoverable; keep an offline copy.
  backup_key_provision || { err "backup encryption key could not be created; installation stopped"; exit 1; }
  backup_key_gate || { err "installation stopped: no confirmed recovery copy of the backup key. Nothing has been started."; exit 1; }

  step "6/10  Writing .env (root-readable only)"
  _write_env
  log ".env written to ${DATA_DIR}/.env"

  step "7/10  Installing docker-compose.yml"
  cp "${SCRIPT_DIR}/docker-compose.yml" "${DATA_DIR}/docker-compose.yml"
  cp "${SCRIPT_DIR}/install.sh" "${DATA_DIR}/install.sh"
  log "Compose file installed"

  step "8/10  Installing systemd service (auto-start on boot)"
  _write_systemd_unit
  systemctl daemon-reload
  systemctl enable "${SERVICE_NAME}"
  log "Systemd service enabled: ${SERVICE_NAME}.service"

  step "8b/10  Installing backup worker + schedule timers"
  _write_backup_systemd_units

  step "9/10  Starting stack"
  systemctl start "${SERVICE_NAME}"
  log "Stack started via systemd"
  _wait_healthy

  step "10/10  Creating admin user"
  _create_admin

  _write_install_log "$LOG_FILE"
  echo ""
  echo -e "${GREEN}${BOLD}===  ${PRODUCT} -Installation Complete  ===${NC}"
  _print_access_info
}

# ═════════════════════════════════════════════════════════════════════════════
# MODE: --upgrade
# ═════════════════════════════════════════════════════════════════════════════
mode_upgrade() {
  [[ -z "$CONFIG_FILE" ]] && { err "--upgrade requires --config <file>"; exit 1; }
  load_config "$CONFIG_FILE"

  # Detect existing install
  local existing_compose="${DATA_DIR}/docker-compose.yml"
  if [[ ! -f "$existing_compose" ]]; then
    err "No existing installation found at ${DATA_DIR}."
    info "Run --install to perform a fresh installation."
    exit 1
  fi

  # The encryption key must exist and verify before anything changes. An upgrade never generates one: that would make
  # every stored credential unreadable.
  DB_KEY_MARKER="${DATA_DIR}/.db-key-issued"
  db_key_provision upgrade || { err "encryption key check failed; the upgrade was not started"; exit 1; }
  DB_TLS_DIR="${DATA_DIR}/dbtls"
  db_tls_ensure || { err "database TLS check failed; the upgrade was not started. Nothing has been changed."; _bk_options "Your options:" "Fix the file reported above, then run the upgrade again." "Or move ${DATA_DIR}/dbtls aside so the installer regenerates it, then run again."; exit 1; }
  backup_key_provision || { err "backup encryption key could not be created; the upgrade was not started"; exit 1; }
  backup_key_gate || { err "upgrade not started: no confirmed recovery copy of the backup key. Nothing has been changed."; exit 1; }
  if backup_key_legacy_present; then
    warn "Legacy backup key $(_bk_legacy) is still present. It opens only archives made before this version."
    _bk_options "Your options for the legacy key:"       "Keep it. Older archives still restore with it. It is not used for new archives."       "Remove it only after: a new backup has restored successfully on a clean host, and every older archive has been removed by secure erasure. The steps are in docs/security/req-039-customer-managed-keys.md (historical cleanup)."
  fi

  # Detect an upgrade FROM a pre-mTLS install: BAS_ENROLL_PORT's absence
  # from the existing .env means the current deployment predates the
  # four-listener topology, so every enrolled agent is still configured
  # for http://<host>:9443 in plaintext. After this upgrade, 9443 requires
  # a client certificate -- those agents go dark unless repointed to the
  # new legacy listener (:9000) BEFORE this upgrade runs. See
  # docs/guides/upgrade-guide.md's migration-runbook section.
  if [[ -f "${DATA_DIR}/.env" ]] && ! grep -q '^BAS_ENROLL_PORT=' "${DATA_DIR}/.env"; then
    warn "This upgrade moves your existing deployment to a new per-agent mTLS"
    warn "trust model. Your CURRENT fleet is configured for plaintext"
    warn "http://<host>:9443 -- after this upgrade, that port requires a"
    warn "client certificate and those agents will go dark."
    warn ""
    warn "Read the migration section in docs/guides/upgrade-guide.md and"
    warn "repoint your existing agents to :9000 BEFORE proceeding, or they"
    warn "will lose connectivity until manually reconfigured."
    if ! $YES; then
      warn ""
      read -rp "Have you already repointed the existing fleet to :9000? [yes/N] " confirm
      [[ "$confirm" == "yes" ]] || { err "Upgrade aborted -- repoint the fleet first (or re-run with --yes), then re-run --upgrade."; exit 1; }
    fi
  fi

  # Verify EVERY bundled image before anything is backed up or replaced: a
  # missing images/ is FATAL (nothing is pulled, BAS_VERSION is not rewritten).
  local what="upgrade (the previous version is still running; nothing was replaced)"
  _ensure_cosign
  _verify_all_images "${SCRIPT_DIR}/images" "$what"

  step "1/5  Backup current installation"
  local backup_ts backup_dir
  backup_ts=$(date -u '+%Y%m%d-%H%M%S')
  backup_dir="${DATA_DIR}/backups/${backup_ts}"
  mkdir -p "$backup_dir"
  cp "${DATA_DIR}/docker-compose.yml" "${backup_dir}/docker-compose.yml"
  [[ -f "${DATA_DIR}/.env" ]] && cp "${DATA_DIR}/.env" "${backup_dir}/.env"
  # Deployment CA keypair (bind-mounted ./pki -> /etc/audspect/pki). It is
  # generated once and never regenerated, so losing it forces regenerating the
  # CA and re-enrolling every agent. -a preserves the 0600 mode on ca-key.pem.
  if [[ -d "${DATA_DIR}/pki" ]]; then
    ca_backup_stage "${DATA_DIR}/pki" "${backup_dir}/pki"       || { err "CA key backup could not be staged safely (database encryption key missing or unusable). The upgrade was stopped before any change."; rm -rf "$backup_dir"; exit 1; }
  fi
  local legacy_ca
  legacy_ca=$(ca_backup_plaintext_report "${DATA_DIR}/backups" | grep -v "^${backup_dir}$" || true)
  if [[ -n "$legacy_ca" ]]; then
    warn "Earlier backups still hold a plaintext CA private key (they predate this fix). Once a current backup is verified, remove them:"
    echo "$legacy_ca" | sed 's/^/    /'
  fi
  echo "$BAS_VERSION" > "${backup_dir}/VERSION"
  log "Backup created: ${backup_dir}"

  step "2/5  Loading new images"
  # Same as mode_install: everything was verified above; the orchestrator is
  # loaded last and every tag is bound to its verified image ID.
  _load_verified_images "$what"

  step "3/5  Updating bundle files"
  [[ -d "${SCRIPT_DIR}/scenarios"   ]] && cp -r "${SCRIPT_DIR}/scenarios/."   "${DATA_DIR}/scenarios/"
  [[ -d "${SCRIPT_DIR}/wwwroot"     ]] && cp -r "${SCRIPT_DIR}/wwwroot/."     "${DATA_DIR}/wwwroot/"
  [[ -d "${SCRIPT_DIR}/art-payloads" ]] && cp -r "${SCRIPT_DIR}/art-payloads/." "${DATA_DIR}/art-payloads/"
  # An upgrade FROM a pre-mTLS install (see the BAS_ENROLL_PORT check above)
  # has never had a pki/ directory -- only mode_install created one. Without
  # this, the new ./pki:/etc/audspect/pki bind mount auto-creates a
  # root-owned directory the orchestrator (UID 65532) cannot write the CA
  # into, and the container crash-loops. Safe to re-run on every upgrade:
  # mkdir -p and chown are both no-ops once ownership is already correct.
  # signing gets the identical treatment for the identical reason -- an
  # upgrade from a pre-B4 install has never had a signing/ directory either.
  mkdir -p "${DATA_DIR}"/{pki,certs,signing}
  chown 65532:65532 "${DATA_DIR}/pki"
  chmod 700 "${DATA_DIR}/pki"
  chown 65532:65532 "${DATA_DIR}/signing"
  chmod 700 "${DATA_DIR}/signing"
  _resolve_license_file
  [[ -f "$LIC_PATH" ]] && { cp "$LIC_PATH" "${DATA_DIR}/${LICENSE_FILE}"; chmod 644 "${DATA_DIR}/${LICENSE_FILE}"; }
  cp "${SCRIPT_DIR}/docker-compose.yml" "${DATA_DIR}/docker-compose.yml"
  cp "${SCRIPT_DIR}/install.sh" "${DATA_DIR}/install.sh"
  _write_env        # refreshes BAS_VERSION; preserves existing secrets via load_config
  _write_systemd_unit  # refresh WorkingDirectory in case DATA_DIR changed
  _write_backup_systemd_units
  systemctl daemon-reload
  log "Files updated"

  step "4/5  Rolling restart"
  systemctl restart "${SERVICE_NAME}" 2>/dev/null \
    || (cd "${DATA_DIR}" && docker compose -p "$COMPOSE_PROJECT" up -d --pull never --remove-orphans)
  log "Stack restarted"
  _wait_healthy

  step "5/5  Verifying upgrade"
  mode_status
  log "Upgrade to v${BAS_VERSION} complete. Rollback: sudo bash install.sh --rollback"
}

# ═════════════════════════════════════════════════════════════════════════════
# MODE: --rollback
# ═════════════════════════════════════════════════════════════════════════════
mode_rollback() {
  local backup_root="${DEFAULT_DATA_DIR}/backups"
  # Find existing DATA_DIR from systemd or default
  if [[ -f /etc/systemd/system/${SERVICE_NAME}.service ]]; then
    detected=$(grep -oP '(?<=WorkingDirectory=)[^\s]+' /etc/systemd/system/${SERVICE_NAME}.service || true)
    [[ -n "$detected" ]] && backup_root="${detected}/backups"
  fi

  # Find most recent backup
  local latest
  # shellcheck disable=SC2012  # glob only matches YYYYMMDD-HHMMSS dirs (no whitespace); ls -t is the mtime sort
  latest=$(ls -1dt "${backup_root}"/[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9][0-9][0-9]/ 2>/dev/null | head -1 || true)
  if [[ -z "$latest" ]]; then
    err "No backup found under ${backup_root}. Cannot rollback."
    exit 1
  fi

  local install_dir
  install_dir=$(dirname "$backup_root")

  echo -e "${YELLOW}${BOLD}===  Rollback  ===${NC}"
  echo "  Restoring from: ${latest}"
  echo "  Install dir   : ${install_dir}"
  echo ""

  if ! $YES; then
    read -rp "  Confirm rollback? [yes/N] " confirm
    [[ "$confirm" == "yes" ]] || { echo "Aborted."; exit 0; }
  fi

  cp "${latest}/docker-compose.yml" "${install_dir}/docker-compose.yml"
  [[ -f "${latest}/.env" ]] && cp "${latest}/.env" "${install_dir}/.env"
  local prev_ver
  prev_ver=$(cat "${latest}/VERSION" 2>/dev/null || echo "unknown")
  log "Compose and .env restored (version: ${prev_ver})"

  systemctl restart "${SERVICE_NAME}" 2>/dev/null \
    || (cd "${install_dir}" && docker compose -p "$COMPOSE_PROJECT" up -d --pull never --remove-orphans)
  log "Stack restarted with previous version"
  _wait_healthy
  log "Rollback complete (v${BAS_VERSION} → v${prev_ver})"
}

# ═════════════════════════════════════════════════════════════════════════════
# MODE: --status
# ═════════════════════════════════════════════════════════════════════════════
mode_status() {
  # Detect install dir
  local data_dir="$DEFAULT_DATA_DIR"
  if [[ -f /etc/systemd/system/${SERVICE_NAME}.service ]]; then
    detected=$(grep -oP '(?<=WorkingDirectory=)[^\s]+' /etc/systemd/system/${SERVICE_NAME}.service || true)
    [[ -n "$detected" ]] && data_dir="$detected"
  fi

  echo ""
  echo -e "${BOLD}${CYAN}===  ${PRODUCT} -Status  ===${NC}"
  echo ""

  # Containers
  local running=0 total=0
  for ctr in audspect-orchestrator audspect-caldera audspect-postgres audspect-chrome; do
    if docker inspect "$ctr" &>/dev/null 2>&1; then
      total=$(( total + 1 ))
      local st
      st=$(docker inspect --format '{{.State.Status}}' "$ctr" 2>/dev/null || echo "unknown")
      local health=""
      health=$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$ctr" 2>/dev/null || true)
      if [[ "$st" == "running" ]]; then
        running=$(( running + 1 ))
        [[ -n "$health" ]] \
          && echo -e "  ${GREEN}●${NC} ${ctr} -running (health: ${health})" \
          || echo -e "  ${GREEN}●${NC} ${ctr} -running"
      else
        echo -e "  ${RED}●${NC} ${ctr} -${st}"
      fi
    fi
  done

  echo ""
  # Version + ports from .env
  local env_file="${data_dir}/.env"
  local bas_port="9443" dash_port="9543"
  if [[ -f "$env_file" ]]; then
    local ver
    ver=$(grep -oP '(?<=BAS_VERSION=).+' "$env_file" 2>/dev/null | head -1 || echo "unknown")
    info "Version   : ${ver}"
    local ep
    ep=$(grep -oP '(?<=BAS_PORT=).+' "$env_file" 2>/dev/null | head -1 || true)
    [[ -n "$ep" ]] && bas_port="$ep"
    ep=$(grep -oP '(?<=BAS_DASHBOARD_PORT=).+' "$env_file" 2>/dev/null | head -1 || true)
    [[ -n "$ep" ]] && dash_port="$ep"
  fi
  # Console URL (for browsers) and the agent port, which is mutual-TLS only and not a web address
  if ss -tlnp 2>/dev/null | grep -qP ":${dash_port}[[:space:]]"; then
    info "Console   : https://$(hostname -f 2>/dev/null || hostname):${dash_port}"
  else
    info "Console   : port ${dash_port} not yet bound"
  fi
  if ss -tlnp 2>/dev/null | grep -qP ":${bas_port}[[:space:]]"; then
    info "Agent port: ${bas_port} (agents only, not a browser address)"
  else
    info "Agent port: ${bas_port} not yet bound"
  fi
  # systemd
  if systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
    info "systemd   : active (auto-restart enabled)"
  else
    info "systemd   : not enabled (containers managed manually)"
  fi
  echo ""
  [[ $running -eq $total && $total -gt 0 ]] \
    && echo -e "  ${GREEN}${BOLD}${running}/${total} containers running${NC}" \
    || echo -e "  ${YELLOW}${BOLD}${running}/${total} containers running${NC}"
  echo ""
}

# ═════════════════════════════════════════════════════════════════════════════
# MODE: --uninstall
# ═════════════════════════════════════════════════════════════════════════════
mode_uninstall() {
  # One implementation: uninstall.sh (shipped beside this script) finds the install itself, protects against deleting
  # the wrong directory, removes the backup timers too, and verifies the result. The code below is only the fallback
  # for a bundle that lacks it.
  if [[ -f "${SCRIPT_DIR}/uninstall.sh" ]]; then
    local fwd=()
    $YES && fwd+=(--yes)
    $PURGE_IMAGES && fwd+=(--purge-images)
    exec bash "${SCRIPT_DIR}/uninstall.sh" ${fwd[@]+"${fwd[@]}"}
  fi
  local data_dir="$DEFAULT_DATA_DIR"
  if [[ -f /etc/systemd/system/${SERVICE_NAME}.service ]]; then
    detected=$(grep -oP '(?<=WorkingDirectory=)[^\s]+' /etc/systemd/system/${SERVICE_NAME}.service || true)
    [[ -n "$detected" ]] && data_dir="$detected"
  fi

  echo ""
  echo -e "${RED}${BOLD}===  ${PRODUCT} -Uninstall  ===${NC}"
  echo ""
  echo "  This will PERMANENTLY DELETE:"
  echo "    • All running containers"
  echo "    • PostgreSQL database : ${data_dir}/data/postgres (ALL database data)"
  echo "    • Deployment CA       : ${data_dir}/pki (enrolled agents are locked out until reinstalled)"
  echo "    • Command-signing key : ${data_dir}/signing"
  echo "    • Docker volumes and network"
  echo "    • Install directory   : ${data_dir} (settings, secrets, backups, logs)"
  echo "    • systemd service: ${SERVICE_NAME}"
  $PURGE_IMAGES && echo "    • Docker images"
  echo ""

  if ! $YES; then
    read -rp "  Type 'yes' to confirm complete removal: " confirm
    [[ "$confirm" == "yes" ]] || { echo "Aborted."; exit 0; }
  fi

  step "1/5  Stopping systemd service"
  local svc_unit="/etc/systemd/system/${SERVICE_NAME}.service"
  if systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
    if systemctl stop "${SERVICE_NAME}"; then log "Service stopped"; else warn "Stop failed (continuing)"; fi
  fi
  if systemctl is-enabled --quiet "${SERVICE_NAME}" 2>/dev/null; then
    systemctl disable "${SERVICE_NAME}" && log "Service disabled"
  fi
  if [[ -f "$svc_unit" ]]; then
    rm -f "$svc_unit"; systemctl daemon-reload; log "Unit file removed"
  fi

  step "2/5  Removing containers and volumes"
  if [[ -f "${data_dir}/docker-compose.yml" ]]; then
    if (cd "${data_dir}" && docker compose -p "$COMPOSE_PROJECT" down --volumes --remove-orphans 2>&1); then
      log "Compose stack removed"
    else
      warn "Compose down had errors (continuing)"
    fi
  else
    for ctr in audspect-orchestrator audspect-caldera audspect-postgres audspect-chrome; do
      docker inspect "$ctr" &>/dev/null 2>&1 && docker rm -f "$ctr" && log "Removed: $ctr"
    done
  fi

  step "3/5  Removing Docker network"
  for net in "${COMPOSE_PROJECT}_bas-internal" "bas-internal"; do
    docker network inspect "$net" &>/dev/null 2>&1 \
      && docker network rm "$net" && log "Removed network: $net"
  done

  step "4/5  Removing images"
  if $PURGE_IMAGES; then
    for img in $(docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep '^audspect-\|^bas-' || true); do
      docker rmi -f "$img" && log "Removed image: $img"
    done
  else
    warn "Images retained (re-run with --purge-images to remove them)"
  fi

  step "5/5  Removing install directory"
  [[ -d "$data_dir" ]] && rm -rf "$data_dir" && log "Removed: ${data_dir}"

  echo ""
  echo -e "${GREEN}${BOLD}Uninstall complete.${NC}"
}

# ── Helpers ───────────────────────────────────────────────────────────────────
_write_systemd_unit() {
  local unit_file="/etc/systemd/system/${SERVICE_NAME}.service"
  cat > "$unit_file" << EOF
[Unit]
Description=Audspect BAS Platform (Docker Compose)
Requires=docker.service
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=${DATA_DIR}
EnvironmentFile=${DATA_DIR}/.env
ExecStart=/usr/bin/docker compose -p ${COMPOSE_PROJECT} up -d --pull never --remove-orphans
ExecStop=/usr/bin/docker compose -p ${COMPOSE_PROJECT} down
TimeoutStartSec=300
TimeoutStopSec=120
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 "$unit_file"
}

_write_backup_systemd_units() {
  cat > /etc/systemd/system/audspect-backup-worker.service << EOF
[Unit]
Description=Audspect backup worker (executes requested backup_jobs rows)
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
WorkingDirectory=${DATA_DIR}
ExecStart=/usr/bin/env bash ${DATA_DIR}/install.sh --backup-worker
EOF
  chmod 644 /etc/systemd/system/audspect-backup-worker.service

  cat > /etc/systemd/system/audspect-backup-worker.timer << 'EOF'
[Unit]
Description=Poll backup_jobs every 60s

[Timer]
OnUnitActiveSec=60s
AccuracySec=5s

[Install]
WantedBy=timers.target
EOF
  chmod 644 /etc/systemd/system/audspect-backup-worker.timer

  cat > /etc/systemd/system/audspect-backup-schedule.service << EOF
[Unit]
Description=Audspect scheduled backup request (inserts one requested row)
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
Environment=TRIGGER=scheduled
WorkingDirectory=${DATA_DIR}
ExecStart=/usr/bin/env bash ${DATA_DIR}/install.sh --backup-request
EOF
  chmod 644 /etc/systemd/system/audspect-backup-schedule.service

  cat > /etc/systemd/system/audspect-backup-schedule.timer << EOF
[Unit]
Description=Daily scheduled backup trigger

[Timer]
OnCalendar=*-*-* ${BACKUP_SCHEDULE_TIME}:00
Persistent=true

[Install]
WantedBy=timers.target
EOF
  chmod 644 /etc/systemd/system/audspect-backup-schedule.timer

  systemctl daemon-reload
  systemctl enable --now audspect-backup-worker.timer audspect-backup-schedule.timer
}

# _resolve_license_file sets LICENSE_FILE to the actual filename the
# license should be known by everywhere (the compose mount, the container's
# BAS_LICENSE_PATH, .env). If LIC_PATH was supplied this run (fresh install,
# or an explicit license refresh during --upgrade), it wins and LICENSE_FILE
# becomes that file's own basename -- e.g. LIC_PATH=/tmp/hdfc-prod-001.lic
# -> LICENSE_FILE=hdfc-prod-001.lic, preserving the customer-ID name
# licensegen issued it under. Otherwise (a routine upgrade not re-supplying
# a license) falls back to whatever LICENSE_FILE the existing .env already
# has, so it survives an upgrade run untouched. Only a brand-new install
# with no prior .env and no LIC_PATH falls back to "bas.lic" for backward
# compatibility with deployments from before this existed.
_resolve_license_file() {
  if [[ -n "$LIC_PATH" ]]; then
    LICENSE_FILE="$(basename "$LIC_PATH")"
  elif [[ -z "$LICENSE_FILE" && -f "${DATA_DIR}/.env" ]]; then
    LICENSE_FILE=$(grep -oP '(?<=^LICENSE_FILE=).+' "${DATA_DIR}/.env" 2>/dev/null | head -1 || true)
  fi
  LICENSE_FILE="${LICENSE_FILE:-bas.lic}"
}

# Read-only Kubernetes analysis. Enabled means every value is present and the cluster accepts this token for a list
# of pods, so a bad value fails the install instead of enabling a broken analysis.
validate_k8s_discovery_config() {
  KUBE_DISCOVERY_ENABLED="${KUBE_DISCOVERY_ENABLED:-false}"
  case "$KUBE_DISCOVERY_ENABLED" in
    true|false) ;;
    *) err "setup.conf: KUBE_DISCOVERY_ENABLED must be true or false."; exit 1 ;;
  esac
  if [[ "$KUBE_DISCOVERY_ENABLED" != "true" ]]; then KUBE_DISCOVERY_API=""; return 0; fi
  KUBE_DISCOVERY_CLUSTER="${KUBE_DISCOVERY_CLUSTER:-kind-bas-lab}"
  [[ "$KUBE_DISCOVERY_API" =~ ^https://[^[:space:]]+$ ]] || { err "setup.conf: KUBE_DISCOVERY_API must be an https:// URL."; exit 1; }
  [[ -n "$KUBE_DISCOVERY_TOKEN" ]] || { err "setup.conf: KUBE_DISCOVERY_TOKEN is required when KUBE_DISCOVERY_ENABLED=true."; exit 1; }
  [[ "$KUBE_DISCOVERY_TOKEN" =~ ^[A-Za-z0-9._~+/=-]+$ ]] || { err "setup.conf: KUBE_DISCOVERY_TOKEN contains characters a token cannot have. Paste the token only."; exit 1; }
  [[ -r "$KUBE_DISCOVERY_CA_FILE" ]] || { err "setup.conf: KUBE_DISCOVERY_CA_FILE must point to a readable PEM file on this server."; exit 1; }
  grep -q -- "-----BEGIN CERTIFICATE-----" "$KUBE_DISCOVERY_CA_FILE" || { err "setup.conf: KUBE_DISCOVERY_CA_FILE is not a PEM certificate."; exit 1; }
  command -v curl >/dev/null 2>&1 || { err "curl is required to check the Kubernetes connection."; exit 1; }
  # Permission probe: the account must be able to list pods across namespaces, which discovery needs. Token is not echoed.
  local code
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 --cacert "$KUBE_DISCOVERY_CA_FILE" -H "Authorization: Bearer ${KUBE_DISCOVERY_TOKEN}" "${KUBE_DISCOVERY_API}/api/v1/pods?limit=1" || true)
  [[ "$code" == "200" ]] || { err "Kubernetes check failed (HTTP ${code:-none}): the API did not accept the discovery token to list pods."; exit 1; }
  log "Kubernetes analysis connection verified (${KUBE_DISCOVERY_CLUSTER}, read-only)"
}

# Stages the scenario token and CA into ${DATA_DIR}/k8s-scenario, readable only by the orchestrator.
# When disabled, any staged token is removed so no credential is left on disk.
_stage_k8s_scenario() {
  local dir="${DATA_DIR}/k8s-scenario"
  mkdir -p "$dir"
  if [[ "$KUBE_SCENARIO_ENABLED" == "true" ]]; then
    umask 077
    printf '%s' "$KUBE_SCENARIO_TOKEN" > "${dir}/token"
    cp "$KUBE_SCENARIO_CA_FILE" "${dir}/ca.pem"
    chown 65532:65532 "${dir}/token" "${dir}/ca.pem"
    chmod 600 "${dir}/token"
    chmod 644 "${dir}/ca.pem"
    umask 022
    log "Kubernetes scenario credentials staged (owner: orchestrator, mode 600)"
  else
    rm -f "${dir}/token" "${dir}/ca.pem"
  fi
}

# Stages the discovery token and CA into ${DATA_DIR}/k8s-discovery, readable only by the orchestrator.
# When disabled, any staged token is removed.
_stage_k8s_discovery() {
  local dir="${DATA_DIR}/k8s-discovery"
  mkdir -p "$dir"
  if [[ "$KUBE_DISCOVERY_ENABLED" == "true" ]]; then
    umask 077
    printf '%s' "$KUBE_DISCOVERY_TOKEN" > "${dir}/token"
    cp "$KUBE_DISCOVERY_CA_FILE" "${dir}/ca.pem"
    chown 65532:65532 "${dir}/token" "${dir}/ca.pem"
    chmod 600 "${dir}/token"
    chmod 644 "${dir}/ca.pem"
    umask 022
    log "Kubernetes analysis credentials staged (owner: orchestrator, mode 600)"
  else
    rm -f "${dir}/token" "${dir}/ca.pem"
  fi
}

# Writes the Aleef token references from setup.conf to ${DATA_DIR}/aleef-secrets.env: always
# present (empty when none are set), mode 0600, owned by the orchestrator user (UID 65532, the
# only account in the container that must read it; other host users cannot). Rewritten in place
# only when the content changed, so the inode (and the container's bind mount) stays stable and a
# re-run is a no-op. Values are never echoed.
_write_aleef_secrets() {
  local f="${DATA_DIR}/aleef-secrets.env" want="" line
  for line in ${ALEEF_SECRET_LINES[@]+"${ALEEF_SECRET_LINES[@]}"}; do
    want+="${line}"$'\n'
  done
  mkdir -p "$DATA_DIR"
  if [[ -d "$f" ]]; then
    err "${f} is a directory (Docker created it before the file existed). Remove it and re-run."
  fi
  if [[ ! -f "$f" ]]; then
    ( umask 077; : > "$f" )
  fi
  # Lock the mode before any secret is written, so an existing file is never world-readable.
  chown 65532:65532 "$f"
  chmod 600 "$f"
  if [[ "$(cat "$f")" != "${want%$'\n'}" ]]; then
    printf '%s' "$want" > "$f"
  fi
  log "Aleef secret references staged: ${#ALEEF_SECRET_LINES[@]} (${f}, mode 600)"
}

_write_env() {
  _stage_k8s_scenario
  _stage_k8s_discovery
  _write_aleef_secrets
  local env_file="${DATA_DIR}/.env"
  # In-container paths for the operator-supplied dashboard TLS cert -- only
  # set when BAS_TLS=true, so docker-compose.yml's TLS_CERT/TLS_KEY env vars
  # (sourced from these, via ${TLS_CERT_CONTAINER_PATH:-}) stay empty
  # otherwise and config.go's DashboardTLSCertPath/DashboardTLSKeyPath
  # correctly default empty too, falling back to the deployment CA's own
  # certificate. Distinct var names from the existing TLS_CERT/TLS_KEY keys
  # below (which hold the HOST paths install.sh itself validates/copies
  # from) -- compose reads THESE for the in-container path instead.
  local tls_cert_container_path="" tls_key_container_path=""
  if [[ "$BAS_TLS" == "true" ]]; then
    tls_cert_container_path="/etc/bas/certs/bas.crt"
    tls_key_container_path="/etc/bas/certs/bas.key"
  fi
  cat > "$env_file" << EOF
# Audspect BAS -Runtime environment
# Generated by install.sh -do not edit manually.
# Regenerated on upgrade; secrets survive in this file.
BAS_VERSION=${BAS_VERSION}
COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT}
POSTGRES_DB=bas_platform
POSTGRES_USER=bas_user
POSTGRES_PASSWORD=${DB_PASSWORD}
JWT_SECRET=${JWT_SECRET}
AGENT_SECRET=${AGENT_SECRET}
BAS_APP_DB_PASSWORD=${BAS_APP_DB_PASSWORD}
SINK_SFTP_PORT=${SINK_SFTP_PORT}
SINK_SFTP_HOST=${SINK_SFTP_HOST}
SINK_SMTP_PORT=${SINK_SMTP_PORT}
SINK_SMTP_HOST=${SINK_SMTP_HOST}
CALDERA_API_KEY=${_CALDERA_KEY:-$(openssl rand -hex 20)}
CALDERA_API_KEY_BLUE=${_CALDERA_KEY_BLUE:-$(openssl rand -hex 20)}
BAS_ADMIN_PASSWORD=${ADMIN_PASSWORD}
BAS_ADMIN_EMAIL=${ADMIN_EMAIL}
BAS_RECOVERY_PASSPHRASE=${RECOVERY_PASSPHRASE}
LICENSE_FILE=${LICENSE_FILE:-bas.lic}
BAS_PORT=${BAS_PORT}
BAS_ENROLL_PORT=${BAS_ENROLL_PORT}
BAS_LEGACY_PORT=${BAS_LEGACY_PORT}
BAS_DASHBOARD_PORT=${BAS_DASHBOARD_PORT}
DNS_SINK_BIND_IP=${DNS_SINK_BIND_IP}
BAS_SERVER_SANS=${BAS_SERVER_SANS}
BAS_TLS=${BAS_TLS}
BAS_CSP_MODE=${BAS_CSP_MODE}
AUDSPECT_PHISH_IDENTITY_TARGET_USERS=${AUDSPECT_PHISH_IDENTITY_TARGET_USERS}
AUDSPECT_PHISH_OAUTH_SP_OBJECT_IDS=${AUDSPECT_PHISH_OAUTH_SP_OBJECT_IDS}
AUDSPECT_EMAILGW_TENANT_ENVIRONMENT=${AUDSPECT_EMAILGW_TENANT_ENVIRONMENT:-lab}
AUDSPECT_EMAILGW_DEFENDER_TENANT_ID=${AUDSPECT_EMAILGW_DEFENDER_TENANT_ID}
AUDSPECT_EMAILGW_DEFENDER_CLIENT_ID=${AUDSPECT_EMAILGW_DEFENDER_CLIENT_ID}
AUDSPECT_EMAILGW_DEFENDER_CLIENT_SECRET=${AUDSPECT_EMAILGW_DEFENDER_CLIENT_SECRET}
AUDSPECT_EMAILGW_INJECTION_HELO_DOMAIN=${AUDSPECT_EMAILGW_INJECTION_HELO_DOMAIN}
AUDSPECT_EMAILGW_INJECTION_TARGET_MX=${AUDSPECT_EMAILGW_INJECTION_TARGET_MX}
AUDSPECT_EMAILGW_INJECTION_RELAY_HOST=${AUDSPECT_EMAILGW_INJECTION_RELAY_HOST}
KUBE_SCENARIO_ENABLED=${KUBE_SCENARIO_ENABLED:-false}
KUBE_SCENARIO_API=${KUBE_SCENARIO_API:-}
KUBE_SCENARIO_CLUSTER=${KUBE_SCENARIO_CLUSTER:-kind-bas-lab}
KUBE_SCENARIO_NAMESPACE=${KUBE_SCENARIO_NAMESPACE:-bas-sandbox}
KUBE_DISCOVERY_API=${KUBE_DISCOVERY_API:-}
KUBE_DISCOVERY_CLUSTER=${KUBE_DISCOVERY_CLUSTER:-kind-bas-lab}
BAS_OTLP_ENDPOINT=${BAS_OTLP_ENDPOINT}
BAS_ALERT_WEBHOOK=${BAS_ALERT_WEBHOOK}
BAS_REMOTE_WRITE_URL=${BAS_REMOTE_WRITE_URL}
TLS_CERT=${TLS_CERT:-}
TLS_KEY=${TLS_KEY:-}
TLS_CERT_CONTAINER_PATH=${tls_cert_container_path}
TLS_KEY_CONTAINER_PATH=${tls_key_container_path}
DATA_DIR=${DATA_DIR}
LOG_RETENTION_DAYS=${LOG_RETENTION_DAYS}
SHARPHOUND_DIR=${DATA_DIR}/sharphound
BACKUP_RETENTION_DAILY=${BACKUP_RETENTION_DAILY}
BACKUP_RETENTION_WEEKLY=${BACKUP_RETENTION_WEEKLY}
BACKUP_RETENTION_MONTHLY=${BACKUP_RETENTION_MONTHLY}
BACKUP_SCHEDULE_TIME=${BACKUP_SCHEDULE_TIME}
REMOTE_BACKUP_ENABLED=${REMOTE_BACKUP_ENABLED}
REMOTE_BACKUP_TYPE=${REMOTE_BACKUP_TYPE:-}
REMOTE_BACKUP_PATH=${REMOTE_BACKUP_PATH:-}
REMOTE_BACKUP_RETENTION=${REMOTE_BACKUP_RETENTION}
VALIDATION_LAB_AGENT_ID=${VALIDATION_LAB_AGENT_ID}
VALIDATION_LAB_POLL_MINUTES=${VALIDATION_LAB_POLL_MINUTES}
SPRAY_LAB_AGENT_ID=${SPRAY_LAB_AGENT_ID:-}
EOF
  chmod 600 "$env_file"
}

# ── Backup & Recovery engine ──────────────────────────────────────────────────
# Shared by `--backup` (run directly) and `--backup-worker` (polls
# backup_jobs for a 'requested' row and calls this same code). See
# docs/superpowers/specs/2026-08-17-backup-recovery-design.md.

_run_pg_dump() {
  local out_file="$1"
  docker exec audspect-postgres pg_dump -U bas_user -Fc bas_platform > "$out_file"
}

_package_config() {
  local out_file="$1" stage
  # LIC_PATH is never set in a backup context (no --config file is loaded
  # here) -- _resolve_license_file falls back to reading the already-
  # installed .env's own LICENSE_FILE, which is exactly what's on disk.
  _resolve_license_file
  tar -cf "$out_file" -C "${DATA_DIR}"     --ignore-failed-read     .env "${LICENSE_FILE}" certs scenarios docker-compose.yml signing 2>/dev/null || true
  # pki is staged: the CA private key is wrapped under the database encryption
  # key and never archived in plaintext (P0.2, ca-backup.sh).
  if [[ -d "${DATA_DIR}/pki" ]]; then
    stage=$(mktemp -d) || return 1
    if ! ca_backup_stage "${DATA_DIR}/pki" "${stage}/pki"; then rm -rf "$stage"; return 1; fi
    tar -rf "$out_file" -C "$stage" pki || { rm -rf "$stage"; return 1; }
    rm -rf "$stage"
  fi
  return 0
}

_write_backup_manifest() {
  local out_file="$1" pg_version
  pg_version=$(docker exec audspect-postgres psql -U bas_user -d bas_platform -tAc "SHOW server_version" 2>/dev/null | tr -d '[:space:]')
  cat > "$out_file" << EOF
{
  "basVersion": "${BAS_VERSION}",
  "postgresVersion": "${pg_version}",
  "createdAt": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "contents": ["postgres/audspect.dump", "config/.env", "config/${LICENSE_FILE}", "config/certs", "config/scenarios", "config/docker-compose.yml"],
  "retention": {
    "dailyDays": ${BACKUP_RETENTION_DAILY},
    "weeklyWeeks": ${BACKUP_RETENTION_WEEKLY},
    "monthlyMonths": ${BACKUP_RETENTION_MONTHLY}
  }
}
EOF
}

_encrypt_backup_archive() {
  local in_file="$1" out_file="$2"
  backup_key_encrypt "$in_file" "$out_file"
}

# _push_remote_backup copies the finished local archive to REMOTE_BACKUP_PATH.
# REMOTE_BACKUP_TYPE=mount assumes the operator already mounted the remote
# filesystem (NFS/SMB) at that path -- this function only copies into it.
# REMOTE_BACKUP_TYPE=rsync treats REMOTE_BACKUP_PATH as an rsync destination
# (local path or user@host:/path). Returns non-zero on failure; callers must
# not report "protected" unless this returns 0.
_push_remote_backup() {
  local archive="$1"
  [[ "$REMOTE_BACKUP_ENABLED" == "true" ]] || return 1
  [[ -n "$REMOTE_BACKUP_PATH" ]] || return 1
  case "$REMOTE_BACKUP_TYPE" in
    mount) cp "$archive" "${REMOTE_BACKUP_PATH}/" ;;
    rsync) rsync -a "$archive" "${REMOTE_BACKUP_PATH}/" ;;
    *) return 1 ;;
  esac
}

# _prune_backups keeps every archive within BACKUP_RETENTION_DAILY days,
# thins to one-per-week for BACKUP_RETENTION_WEEKLY weeks after that, one-
# per-month for BACKUP_RETENTION_MONTHLY months after that, deletes the rest.
_prune_backups() {
  local dir="${DATA_DIR}/backups"
  local daily_cutoff weekly_cutoff monthly_cutoff
  daily_cutoff=$(date -d "-${BACKUP_RETENTION_DAILY} days" +%s 2>/dev/null || date -v-"${BACKUP_RETENTION_DAILY}"d +%s)
  weekly_cutoff=$(date -d "-$((BACKUP_RETENTION_WEEKLY * 7)) days" +%s 2>/dev/null || date -v-"$((BACKUP_RETENTION_WEEKLY * 7))"d +%s)
  monthly_cutoff=$(date -d "-$((BACKUP_RETENTION_MONTHLY * 30)) days" +%s 2>/dev/null || date -v-"$((BACKUP_RETENTION_MONTHLY * 30))"d +%s)

  local seen_weeks="" seen_months=""
  # shellcheck disable=SC2012  # names are audspect-backup-<UTC ts>.tar.enc (no whitespace); ls -t is the newest-first mtime sort
  while IFS= read -r f; do
    local mtime week_key month_key
    mtime=$(stat -c %Y "$f" 2>/dev/null || stat -f %m "$f")
    [[ "$mtime" -ge "$daily_cutoff" ]] && continue
    week_key=$(date -d "@$mtime" +%G-%V 2>/dev/null || date -r "$mtime" +%G-%V)
    month_key=$(date -d "@$mtime" +%Y-%m 2>/dev/null || date -r "$mtime" +%Y-%m)
    if [[ "$mtime" -ge "$weekly_cutoff" ]]; then
      if [[ "$seen_weeks" == *"|${week_key}|"* ]]; then rm -f "$f"; else seen_weeks="${seen_weeks}|${week_key}|"; fi
    elif [[ "$mtime" -ge "$monthly_cutoff" ]]; then
      if [[ "$seen_months" == *"|${month_key}|"* ]]; then rm -f "$f"; else seen_months="${seen_months}|${month_key}|"; fi
    else
      rm -f "$f"
    fi
  done < <(ls -1t "${dir}"/audspect-backup-*.tar.enc 2>/dev/null)
}

# _run_backup_engine performs one full backup and prints the result as
# "STATUS|filename|size_bytes|sha256|local_path|remote_path|error" so both
# mode_backup (human-readable) and mode_backup_worker (writes to
# backup_jobs) can consume the same run.
_run_backup_engine() {
  local ts archive_dir work_dir tar_path enc_path status="protected" error=""
  ts=$(date -u +%Y%m%d-%H%M%S)
  archive_dir="${DATA_DIR}/backups"
  work_dir=$(mktemp -d)
  mkdir -p "${work_dir}/postgres" "${work_dir}/config"

  if ! _run_pg_dump "${work_dir}/postgres/audspect.dump"; then
    echo "FAILED|||||pg_dump failed"; rm -rf "$work_dir"; return 1
  fi
  if ! _package_config "${work_dir}/config.tar"; then
    echo "FAILED|||||CA key backup could not be staged (database encryption key missing or unusable)"; rm -rf "$work_dir"; return 1
  fi
  _write_backup_manifest "${work_dir}/manifest.json"

  tar_path="${work_dir}/audspect-backup-${ts}.tar"
  tar -cf "$tar_path" -C "$work_dir" postgres/audspect.dump config.tar manifest.json

  enc_path="${archive_dir}/audspect-backup-${ts}.tar.enc"
  if ! _encrypt_backup_archive "$tar_path" "$enc_path"; then
    echo "FAILED|||||encryption failed"; rm -rf "$work_dir"; return 1
  fi

  local size sha
  size=$(stat -c %s "$enc_path" 2>/dev/null || stat -f %z "$enc_path")
  sha=$(sha256sum "$enc_path" 2>/dev/null | awk '{print $1}' || shasum -a 256 "$enc_path" | awk '{print $1}')
  echo "$sha" > "${enc_path}.sha256"

  local remote_path=""
  if [[ "$REMOTE_BACKUP_ENABLED" == "true" ]]; then
    if _push_remote_backup "$enc_path"; then
      remote_path="${REMOTE_BACKUP_PATH}/$(basename "$enc_path")"
    else
      status="local_success"
      error="local backup succeeded, remote replication failed"
    fi
  else
    status="local_success"
  fi

  _prune_backups
  rm -rf "$work_dir"
  echo "${status}|$(basename "$enc_path")|${size}|${sha}|${enc_path}|${remote_path}|${error}"
}

mode_backup() {
  [[ -f "${DATA_DIR}/docker-compose.yml" ]] || { err "No installation found at ${DATA_DIR}."; exit 1; }
  step "Running backup..."
  local result
  result=$(_run_backup_engine)
  IFS='|' read -r status filename size sha local_path remote_path error <<< "$result"
  if [[ "$status" == "FAILED" ]]; then
    err "Backup failed: ${error}"
    exit 1
  fi
  log "Backup complete: ${filename} (${size} bytes, status=${status})"
  [[ -n "$error" ]] && info "$error"
}

# mode_backup_request inserts one 'requested' row and exits -- it never
# performs a backup itself. Called by audspect-backup-schedule.timer (daily)
# and directly for CLI-triggered scheduling tests.
mode_backup_request() {
  local trigger="${TRIGGER:-cli}"
  docker exec audspect-postgres psql -U bas_user -d bas_platform -tAc \
    "INSERT INTO backup_jobs (job_type, trigger) VALUES ('backup', '${trigger}')" >/dev/null
}

# mode_backup_worker performs exactly one poll-and-execute pass: claim the
# oldest 'requested' backup row (if any), run the same engine as --backup,
# write the result back. Called every 60s by audspect-backup-worker.timer --
# this is what makes console-requested, scheduled, and CLI-requested backups
# all execute through one path.
mode_backup_worker() {
  local id
  id=$(docker exec audspect-postgres psql -U bas_user -d bas_platform -tAc \
    "SELECT id FROM backup_jobs WHERE status = 'requested' AND job_type = 'backup' ORDER BY requested_at LIMIT 1" 2>/dev/null | tr -d '[:space:]')
  [[ -z "$id" ]] && return 0

  local claimed
  claimed=$(docker exec audspect-postgres psql -U bas_user -d bas_platform -tAc \
    "UPDATE backup_jobs SET status = 'running', started_at = now() WHERE id = '${id}' AND status = 'requested' RETURNING id" 2>/dev/null | tr -d '[:space:]')
  [[ -z "$claimed" ]] && return 0  # lost the race to another worker instance

  local result status filename size sha local_path remote_path error
  result=$(_run_backup_engine)
  IFS='|' read -r status filename size sha local_path remote_path error <<< "$result"
  if [[ "$status" == "FAILED" ]]; then status="failed"; fi

  docker exec audspect-postgres psql -U bas_user -d bas_platform -c "
    UPDATE backup_jobs SET
      status = '${status}',
      finished_at = now(),
      archive_filename = NULLIF('${filename}', ''),
      archive_size_bytes = NULLIF('${size}', '')::bigint,
      sha256 = NULLIF('${sha}', ''),
      local_path = NULLIF('${local_path}', ''),
      remote_path = NULLIF('${remote_path}', ''),
      error_message = NULLIF('${error}', '')
    WHERE id = '${claimed}'
  " >/dev/null
}

# mode_restore is the only place a restore ever actually executes. Requires
# root, an existing archive under DATA_DIR/backups (or an absolute path),
# and the literal word RESTORE typed at the confirmation prompt -- mirrors
# this script's other destructive-op confirmations (see mode_uninstall).
mode_restore() {
  local archive="$1"
  [[ -z "$archive" ]] && { err "Usage: sudo bash install.sh --restore <archive-filename-or-path>"; exit 1; }
  [[ "$archive" != /* ]] && archive="${DATA_DIR}/backups/${archive}"
  [[ -f "$archive" ]] || { err "Archive not found: ${archive}"; exit 1; }

  step "1/8  Verifying archive integrity"
  if [[ -f "${archive}.sha256" ]]; then
    local expected actual
    expected=$(cat "${archive}.sha256")
    actual=$(sha256sum "$archive" 2>/dev/null | awk '{print $1}' || shasum -a 256 "$archive" | awk '{print $1}')
    [[ "$expected" == "$actual" ]] || { err "Checksum mismatch -- archive may be corrupt. Refusing to restore."; exit 1; }
  else
    info "No .sha256 sidecar found for this archive -- skipping integrity check."
  fi

  if [[ ! -s "$BACKUP_KEY_FILE" ]]; then
    info "No backup key on this host. Restoring it from the recovery copy."
    backup_key_prompt_inputs || exit 1
    backup_key_import "${BAS_BACKUP_KEY_RECOVERY_PATH:-}"       || { err "Restore stopped before any change: the backup key could not be imported."; _bk_options "Your options:" "Run: sudo bash install.sh --import-backup-key <recovery file>, then run the restore again." "Non-interactive: set BAS_BACKUP_KEY_RECOVERY_PATH and BAS_BACKUP_KEY_PASSPHRASE, then run the restore again." "Stop. Nothing has been changed."; exit 1; }
  fi

  step "2/8  Decrypting and reading manifest"
  local work_dir tar_path
  work_dir=$(mktemp -d)
  tar_path="${work_dir}/archive.tar"
  backup_key_decrypt "$archive" "$tar_path" \
    || { err "Decryption failed: no available backup key opens this archive, or the archive is corrupt. Nothing has been changed."; _bk_options "Your options:" "If the backup key is missing on this host: run sudo bash install.sh --import-backup-key <recovery file>, then restore again." "Try another archive from your backup location." "Stop."; rm -rf "$work_dir"; exit 1; }
  tar -xf "$tar_path" -C "$work_dir"
  [[ -f "${work_dir}/manifest.json" ]] || { err "Archive missing manifest.json -- refusing to restore."; rm -rf "$work_dir"; exit 1; }
  # Check the archive's CA key can be unwrapped BEFORE anything is changed (P0.2).
  mkdir -p "${work_dir}/cfg" "${work_dir}/pkicheck"
  tar -xf "${work_dir}/config.tar" -C "${work_dir}/cfg" || { err "Configuration archive unreadable -- refusing to restore."; rm -rf "$work_dir"; exit 1; }
  if [[ -f "${work_dir}/cfg/pki/ca-key.pem.wrapped" ]]; then
    cp "${work_dir}/cfg/pki/ca-key.pem.wrapped" "${work_dir}/pkicheck/"
    ca_backup_unwrap "${work_dir}/pkicheck"       || { err "Restore stopped before any change: the CA key in this archive does not unwrap with this host's database encryption key."; _bk_options "Your options:" "If this is a fresh host: the installer generated a new database key, which cannot open the archive. Move /etc/audspect/secrets/db-encryption.key aside, run: sudo bash install.sh --import-db-key <recovery file>, then run the restore again." "Restore a different archive whose key this host can open." "Stop. Nothing has been changed."; rm -rf "$work_dir"; exit 1; }
  fi
  local archive_version
  archive_version=$(grep -o '"basVersion"[^,]*' "${work_dir}/manifest.json" | grep -o '"[^"]*"$' | tr -d '"')
  info "Archive BAS version: ${archive_version:-unknown}. Installed: ${BAS_VERSION}."

  echo
  echo "  This will STOP Audspect, REPLACE the current database and configuration"
  echo "  with the contents of ${archive}, then restart."
  echo
  read -r -p "  Type RESTORE to continue: " confirm
  [[ "$confirm" == "RESTORE" ]] || { info "Aborted -- no changes made."; rm -rf "$work_dir"; exit 0; }

  step "3/8  Taking a pre-restore safety snapshot"
  TRIGGER=pre_restore _run_backup_engine >/dev/null || info "Pre-restore snapshot failed -- continuing anyway (you typed RESTORE)."

  step "4/8  Stopping services"
  (cd "${DATA_DIR}" && docker compose -p "$COMPOSE_PROJECT" stop orchestrator caldera chrome)

  step "5/8  Restoring PostgreSQL"
  docker exec -i audspect-postgres pg_restore -U bas_user -d bas_platform --clean --if-exists < "${work_dir}/postgres/audspect.dump" \
    || { err "pg_restore failed -- database may be in a partial state. The pre-restore snapshot is at ${DATA_DIR}/backups/ if you need to recover from before this attempt."; rm -rf "$work_dir"; exit 1; }

  step "6/8  Restoring configuration"
  tar -xf "${work_dir}/config.tar" -C "${DATA_DIR}"
  if [[ -f "${DATA_DIR}/pki/ca-key.pem.wrapped" ]]; then
    # The archive's CA replaces the live one. The live key is held aside until the archived key is in place.
    local live_ca_bak="${work_dir}/live-ca-key.pem"
    [[ -f "${DATA_DIR}/pki/ca-key.pem" ]] && mv "${DATA_DIR}/pki/ca-key.pem" "$live_ca_bak"
    if ! ca_backup_unwrap "${DATA_DIR}/pki"; then
      [[ -f "$live_ca_bak" ]] && mv "$live_ca_bak" "${DATA_DIR}/pki/ca-key.pem"
      err "CA key restore failed; the previous CA key was put back. Services have not started."; _bk_options "Your options:" "Check the error above, then run the restore again. The archive is unchanged." "Stop and keep the pre-restore snapshot listed under ${DATA_DIR}/backups."; rm -rf "$work_dir"; exit 1
    fi
    rm -f "$live_ca_bak"
    if [[ "$(id -u)" == "0" ]]; then chown 65532:65532 "${DATA_DIR}/pki/ca-key.pem"; fi
  fi

  step "7/8  Starting services"
  (cd "${DATA_DIR}" && docker compose -p "$COMPOSE_PROJECT" up -d --pull never --remove-orphans)
  _wait_healthy

  step "8/8  Health check"
  if curl -fsSk "https://localhost:${BAS_ENROLL_PORT:-9444}/health" >/dev/null 2>&1; then
    log "Restore complete and healthy."
  else
    err "Restore finished but health check failed -- inspect 'docker compose logs orchestrator'."
  fi
  rm -rf "$work_dir"
}

_wait_healthy() {
  local max=60 elapsed=0
  info "Waiting for orchestrator to become healthy..."
  while [[ $elapsed -lt $max ]]; do
    local st
    st=$(docker inspect --format '{{.State.Health.Status}}' audspect-orchestrator 2>/dev/null || echo "starting")
    if [[ "$st" == "healthy" ]]; then
      log "Orchestrator healthy"
      return
    fi
    sleep 3; elapsed=$(( elapsed + 3 ))
  done
  warn "Orchestrator health check timed out after ${max}s -- running diagnostics..."
  _diagnose_orchestrator_failure
}

# _diagnose_orchestrator_failure runs targeted checks for the failure mode
# hit in production 2026-08-20 AND AGAIN 2026-08-24 (both HDFC, both port
# 53/udp): a port-bind conflict left the orchestrator container with NO
# network attached at all (not a DNS/config problem -- Docker aborts the
# whole network setup when a published port fails to bind), which just
# looked like a generic DB-connect crash-loop until someone manually worked
# through `docker inspect`/`journalctl` by hand.
#
# 2026-08-24 root-caused the RECURRING trigger: the port was published as
# "53:53/udp" (the 0.0.0.0 wildcard), which conflicts at the kernel level
# with systemd-resolved's stub listener (127.0.0.53/.54:53, loopback-only --
# Linux won't let a wildcard and a specific-address bind coexist on one
# port). Fixed structurally: the port is now published against a specific
# host IP (DNS_SINK_BIND_IP, auto-detected in load_config, see
# setup.conf.template) instead of the wildcard, so it can never overlap
# with a loopback-scoped listener again -- this also removes the 2026-08-20
# "stale reservation" case's actual trigger, since that was a stale
# reservation FOR THE WILDCARD BIND specifically; a differently-addressed
# bind request doesn't reuse the same stale entry. This function stays as
# defense-in-depth (e.g. DNS_SINK_BIND_IP genuinely colliding with a real
# service on that IP), not the primary line of defense anymore.
#
# Deliberately does NOT restart the Docker daemon automatically -- that was
# the 2026-08-20 workaround for a stale port reservation, but it briefly
# stops every container on the host, including anything else sharing it;
# that's an operator decision, not something this script should do
# unattended.
_diagnose_orchestrator_failure() {
  echo ""
  echo "  --  Orchestrator diagnostics  -----------------------------------"

  local state
  state=$(docker inspect --format '{{.State.Status}}' audspect-orchestrator 2>/dev/null || echo "missing")
  echo "  Container state : ${state}"

  # Named failure: the orchestrator cannot resolve the database host "postgres" (the
  # bas-internal alias was lost). docker-compose.yml pins it; a stack not redeployed from
  # that file, or a recreated database container, needs the alias reattached.
  if docker logs audspect-orchestrator 2>&1 | grep -q "lookup postgres"; then
    echo "  Cause           : the orchestrator cannot resolve the database host 'postgres'."
    echo "  Fix (no data loss):"
    echo "    docker network connect --alias postgres ${COMPOSE_PROJECT}_bas-internal audspect-postgres"
    echo "    docker restart audspect-orchestrator"
  fi

  if [[ "$state" == "created" ]]; then
    echo "  - Container never started (stuck in 'created') -- its network"
    echo "    setup likely failed. Removing it so the next attempt gets a"
    echo "    clean slate:"
    if docker rm audspect-orchestrator >/dev/null 2>&1; then
      echo "    Removed -- re-run this command to try again."
    fi
  fi

  local networks
  networks=$(docker inspect --format '{{json .NetworkSettings.Networks}}' audspect-orchestrator 2>/dev/null || echo "{}")
  if [[ "$networks" == "{}" || "$networks" == "null" ]]; then
    echo "  - Container has NO network attached (NetworkSettings.Networks"
    echo "    is empty). Docker failed to attach networking entirely --"
    echo "    usually because a published port failed to bind. Checking"
    echo "    the Docker daemon log for a port conflict..."
    if journalctl -u docker --since "5 minutes ago" 2>/dev/null | grep -q "address already in use"; then
      echo ""
      echo "  - CONFIRMED: Docker failed to bind a published port:"
      journalctl -u docker --since "5 minutes ago" 2>/dev/null | grep "address already in use" | tail -3 | sed 's/^/      /' || true
      echo ""
      echo "    This exact failure hit HDFC prod 2026-08-20 on port 53/udp"
      echo "    (the DNS-tunneling exfiltration listener) with nothing"
      echo "    visible in 'ss -ulnp' or 'lsof' holding it -- a stale"
      echo "    Docker-level port reservation can survive even after the"
      echo "    process that held it is gone. Restarting the Docker daemon"
      echo "    clears it, but that briefly stops EVERY container on this"
      echo "    host -- not something to do unattended. To do it manually:"
      echo "      sudo systemctl restart docker"
      echo "      docker compose -p ${COMPOSE_PROJECT} up -d --pull never"
      echo "    If you can't take that downtime right now, temporarily drop"
      echo "    the conflicting port from the orchestrator service's"
      echo "    'ports:' list in ${DATA_DIR}/docker-compose.yml and re-run"
      echo "    this command -- everything except that one feature keeps"
      echo "    working."
    fi
  fi

  echo "  Recent orchestrator logs:"
  docker compose -p "$COMPOSE_PROJECT" logs --tail=15 orchestrator 2>/dev/null | sed 's/^/    /' || true
  echo "  -------------------------------------------------------------------"
  echo ""
  warn "Orchestrator did not become healthy -- see diagnostics above, or: docker compose -p ${COMPOSE_PROJECT} logs orchestrator"
}

_create_admin() {
  # Give the orchestrator a moment then POST the admin user via its internal API.
  # Dashboard listener (Task 2/4 of the deployment-topology plan) is always
  # TLS, self-signed against the deployment CA by default -- -k skips
  # verification, same reasoning as the enrollment-listener health probe.
  local url="https://localhost:${BAS_DASHBOARD_PORT:-9543}/api/auth/setup"
  local attempts=0
  while [[ $attempts -lt 5 ]]; do
    local http
    http=$(curl -sfk -o /dev/null -w "%{http_code}" -X POST "$url" \
      -H "Content-Type: application/json" \
      -d "{\"email\":\"${ADMIN_EMAIL}\",\"password\":\"${ADMIN_PASSWORD}\"}" 2>/dev/null || echo "000")
    if [[ "$http" == "200" || "$http" == "201" || "$http" == "409" ]]; then
      log "Admin user ready: ${ADMIN_EMAIL}"
      return
    fi
    sleep 3; attempts=$(( attempts + 1 ))
  done
  warn "Could not create admin automatically -log in and create manually if needed"
}

_write_install_log() {
  local log_file="$1"
  local docker_note="pre-existing"
  $DOCKER_AUTO_INSTALLED && docker_note="auto-installed by installer"
  {
    echo "Audspect BAS -Install Log"
    echo "Timestamp : $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
    echo "Version   : ${BAS_VERSION}"
    echo "Host      : $(hostname -f 2>/dev/null || hostname)"
    echo "Data dir  : ${DATA_DIR}"
    echo "mTLS port (agents)     : ${BAS_PORT}"
    echo "Enroll port (agents)   : ${BAS_ENROLL_PORT}"
    echo "Legacy port (agents)   : ${BAS_LEGACY_PORT}"
    echo "Dashboard port         : ${BAS_DASHBOARD_PORT}"
    echo "TLS       : ${BAS_TLS}"
    echo "Admin     : ${ADMIN_EMAIL}"
    echo "Docker CE : ${docker_note}"
  } >> "$log_file"
  chmod 640 "$log_file"
}

_print_access_info() {
  local host
  host=$(hostname -f 2>/dev/null || hostname)
  echo ""
  echo "  Access dashboard : https://${host}:${BAS_DASHBOARD_PORT:-9543}"
  if [[ "$BAS_TLS" != "true" ]]; then
    echo "                     (your browser will show a certificate warning on first"
    echo "                     visit -- the dashboard uses a self-signed certificate by"
    echo "                     default; this is expected. Set TLS_CERT/TLS_KEY in"
    echo "                     setup.conf to use a properly-trusted certificate instead.)"
  fi
  echo "  Admin login      : ${ADMIN_EMAIL}"
  if [[ -n "${RECOVERY_PASSPHRASE:-}" ]]; then
    echo "  Forgot password  : use \"Forgot password?\" on the login page with the RECOVERY_PASSPHRASE from setup.conf"
  fi
  echo "  Install log      : ${DATA_DIR}/install.log"
  echo ""
  echo "  Status check     : sudo bash install.sh --status"
  echo "  Upgrade          : sudo bash install.sh --upgrade --config setup.conf"
  echo "  Uninstall        : sudo bash install.sh --uninstall"
  echo ""
}

# ═════════════════════════════════════════════════════════════════════════════
# Dispatch
# ═════════════════════════════════════════════════════════════════════════════
echo ""
echo -e "${BOLD}${CYAN}===  ${PRODUCT} v${BAS_VERSION}  ===${NC}"
echo ""

case "$MODE" in
  check|install|upgrade) _resolve_cosign_pub || exit 1 ;;
esac

case "$MODE" in
  check)     mode_check     ;;
  install)   mode_install   ;;
  upgrade)   mode_upgrade   ;;
  rollback)  mode_rollback  ;;
  status)    mode_status    ;;
  uninstall) mode_uninstall ;;
  backup)         mode_backup         ;;
  backup-request) mode_backup_request ;;
  backup-worker)  mode_backup_worker  ;;
  restore)        mode_restore "$RESTORE_ARCHIVE" ;;
  export-db-key) db_key_export "$DB_KEY_RECOVERY_PATH" ;;
  import-db-key) db_key_import "$DB_KEY_RECOVERY_PATH" ;;
  import-backup-key) backup_key_prompt_inputs && backup_key_import "$BAS_BACKUP_KEY_RECOVERY_PATH" || exit 1 ;;
  export-backup-key) backup_key_prompt_inputs && backup_key_export "$BAS_BACKUP_KEY_RECOVERY_PATH" && backup_key_verify_recovery "$BAS_BACKUP_KEY_RECOVERY_PATH" && echo "Recovery copy verified." || exit 1 ;;
esac
