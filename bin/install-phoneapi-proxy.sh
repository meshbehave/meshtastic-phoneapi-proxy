#!/usr/bin/env bash
# install-phoneapi-proxy.sh
#
# Install, roll back or remove the phoneapi-proxy release binary and its systemd unit.
# Styled after upgrade-meshtasticd-sniffer.sh in meshbehave/meshtastic-firmware.
#
# This script never starts, stops or restarts the service. It prints the command to run.
#
# Usage:
#   bash install-phoneapi-proxy.sh --tag v0.1.0 --dry-run      # download and verify only
#   sudo bash install-phoneapi-proxy.sh --tag v0.1.0 --yes      # install
#   sudo bash install-phoneapi-proxy.sh --rollback --yes        # put phoneapi-proxy.prev back
#   sudo bash install-phoneapi-proxy.sh --uninstall --yes       # remove binary, .prev and unit
#
set -euo pipefail

REPO="${PHONEAPI_PROXY_REPO:-meshbehave/meshtastic-phoneapi-proxy}"
API="https://api.github.com/repos/${REPO}"
BIN_PATH="${PHONEAPI_PROXY_BIN:-/usr/local/bin/phoneapi-proxy}"
UNIT_PATH="${PHONEAPI_PROXY_UNIT:-/etc/systemd/system/phoneapi-proxy.service}"
SERVICE="phoneapi-proxy"
UNIT_SRC_PATH="deploy/phoneapi-proxy.service"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/phoneapi-proxy-install.XXXXXX")"

TAG=""
DRY_RUN=0
YES=0
ROLLBACK=0
UNINSTALL=0

log()  { printf '%s\n' "$*" >&2; }
info() { printf '==> %s\n' "$*" >&2; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

cleanup() { rm -rf "$WORKDIR" 2>/dev/null || true; }
trap cleanup EXIT

usage() {
  cat <<EOF
Usage: $(basename "$0") [options]

Install the phoneapi-proxy release binary and systemd unit from GitHub Releases.

Options:
  --tag TAG     Release tag, for example v0.1.0. Default: the latest release of ${REPO}.
  --dry-run     Download and verify only. Change nothing.
  --yes, -y     Apply. Required for install, --rollback and --uninstall.
  --rollback    Restore ${BIN_PATH}.prev as ${BIN_PATH}.
  --uninstall   Remove the binary, the .prev copy and the unit. Refuses while the service runs.
  -h, --help    Show this help.

The installer never starts or stops ${SERVICE}.service.

Environment:
  PHONEAPI_PROXY_REPO, PHONEAPI_PROXY_BIN, PHONEAPI_PROXY_UNIT,
  PHONEAPI_PROXY_BASE_URL (release download base, for mirrors and tests),
  PHONEAPI_PROXY_RAW_URL  (base for the unit file, for mirrors and tests)
EOF
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --tag) [[ $# -ge 2 ]] || die "--tag needs a value"; TAG="$2"; shift 2 ;;
      --yes|-y) YES=1; shift ;;
      --dry-run) DRY_RUN=1; shift ;;
      --rollback) ROLLBACK=1; shift ;;
      --uninstall) UNINSTALL=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown argument: $1 (try --help)" ;;
    esac
  done
  [[ $((ROLLBACK + UNINSTALL)) -le 1 ]] || die "--rollback and --uninstall cannot be combined"
  [[ -z "$TAG" || "$TAG" =~ ^[A-Za-z0-9._-]+$ ]] || die "bad tag: $TAG"
}

need_cmd() { command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"; }

sudo_run() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    log "DRY-RUN: $*"
  elif [[ "$(id -u)" -eq 0 || -w "$(dirname "$BIN_PATH")" && -w "$(dirname "$UNIT_PATH")" ]]; then
    "$@"
  else
    sudo "$@"
  fi
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

require_yes() {
  [[ "$DRY_RUN" -eq 1 || "$YES" -eq 1 ]] || die "refusing to modify the system without --yes (use --dry-run to preview)"
}

service_active() {
  command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$SERVICE" 2>/dev/null
}

daemon_reload() {
  if command -v systemctl >/dev/null 2>&1; then
    sudo_run systemctl daemon-reload
  else
    warn "systemctl not found, skipped daemon-reload"
  fi
}

detect_asset() {
  local arch
  if command -v dpkg >/dev/null 2>&1; then
    arch=$(dpkg --print-architecture)
  else
    case "$(uname -m)" in
      x86_64) arch=amd64 ;;
      armv7l) arch=armhf ;;
      *) arch=unknown ;;
    esac
  fi
  case "$arch" in
    armhf) echo "phoneapi-proxy-armhf" ;;
    amd64) echo "phoneapi-proxy-x86_64" ;;
    *) die "unsupported architecture '${arch}' (need armhf or amd64)" ;;
  esac
}

resolve_tag() {
  if [[ -n "$TAG" ]]; then
    printf '%s\n' "$TAG"
    return
  fi
  info "Resolving the latest release tag"
  local tag
  tag=$(curl -fsSL "${API}/releases/latest" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)
  [[ -n "$tag" ]] || die "could not resolve the latest release tag for ${REPO}"
  printf '%s\n' "$tag"
}

precheck() {
  info "Precheck"
  need_cmd curl
  need_cmd install
  need_cmd file
  command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 \
    || die "required command not found: sha256sum or shasum"
  log "host=$(hostname 2>/dev/null || echo unknown)"
  log "uname=$(uname -m)"
  log "bin_path=${BIN_PATH}"
  log "unit_path=${UNIT_PATH}"
  if [[ -x "$BIN_PATH" ]]; then
    log "installed_sha256=$(sha256_of "$BIN_PATH")"
  else
    log "installed=none"
  fi
  [[ -f "${BIN_PATH}.prev" ]] && log "prev_sha256=$(sha256_of "${BIN_PATH}.prev")"
  if command -v systemctl >/dev/null 2>&1; then
    log "service_active=$(systemctl is-active "$SERVICE" 2>/dev/null || true)"
  fi
  return 0
}

# Downloads the asset and the unit into WORKDIR, verifies them, prints nothing on stdout.
download_and_verify() {
  local tag="$1" asset="$2"
  local base="${PHONEAPI_PROXY_BASE_URL:-https://github.com/${REPO}/releases/download}/${tag}"
  local raw="${PHONEAPI_PROXY_RAW_URL:-https://raw.githubusercontent.com/${REPO}}/${tag}/${UNIT_SRC_PATH}"

  info "Downloading ${asset} and SHA256SUMS from ${tag}"
  curl -fL --retry 3 --retry-delay 2 -o "${WORKDIR}/${asset}" "${base}/${asset}"
  curl -fL --retry 3 --retry-delay 2 -o "${WORKDIR}/SHA256SUMS" "${base}/SHA256SUMS"

  local want got
  want=$(awk -v a="$asset" '$2 == a || $2 == "*" a {print $1}' "${WORKDIR}/SHA256SUMS" | head -1)
  [[ -n "$want" ]] || die "SHA256SUMS has no line for ${asset}"
  got=$(sha256_of "${WORKDIR}/${asset}")
  [[ "$got" == "$want" ]] || die "sha256 mismatch for ${asset}: expected ${want}, got ${got}"
  log "sha256_ok=${got}"

  local ft
  ft=$(file "${WORKDIR}/${asset}")
  log "file=${ft}"
  case "$asset" in
    phoneapi-proxy-armhf)
      printf '%s' "$ft" | grep -Eiq 'ELF 32-bit.*ARM' || die "not an ELF 32-bit ARM binary: ${ft}" ;;
    phoneapi-proxy-x86_64)
      printf '%s' "$ft" | grep -Eiq 'ELF 64-bit.*x86-64' || die "not an ELF 64-bit x86-64 binary: ${ft}" ;;
  esac

  chmod +x "${WORKDIR}/${asset}"
  info "Smoke: --help"
  "${WORKDIR}/${asset}" --help >/dev/null 2>&1 || die "the downloaded binary failed to run with --help"
  log "smoke=ok"

  info "Downloading the unit file from ${tag}"
  curl -fL --retry 3 --retry-delay 2 -o "${WORKDIR}/phoneapi-proxy.service" "$raw"
  grep -q '^ExecStart=' "${WORKDIR}/phoneapi-proxy.service" || die "the unit file has no ExecStart"
}

# Copy SRC to DEST through a temp file in DEST's directory, then rename it over DEST.
atomic_install() {
  local mode="$1" src="$2" dest="$3"
  local tmp="${dest}.new.$$"
  sudo_run install -m "$mode" "$src" "$tmp"
  sudo_run mv -f "$tmp" "$dest"
}

install_binary() {
  local newbin="$1"
  if [[ -f "$BIN_PATH" && "$(sha256_of "$BIN_PATH")" == "$(sha256_of "$newbin")" ]]; then
    log "binary already installed, nothing to do"
    return 0
  fi
  if [[ -f "$BIN_PATH" ]]; then
    info "Keeping the current binary as ${BIN_PATH}.prev"
    atomic_install 755 "$BIN_PATH" "${BIN_PATH}.prev"
  fi
  info "Installing ${BIN_PATH}"
  atomic_install 755 "$newbin" "$BIN_PATH"
  if service_active; then
    log "NOTE: ${SERVICE} is running the old binary. Restart it when ready: sudo systemctl restart ${SERVICE}"
  fi
}

install_unit() {
  local unit="$1"
  if [[ -f "$UNIT_PATH" ]] && cmp -s "$unit" "$UNIT_PATH"; then
    log "unit already installed, nothing to do"
  else
    info "Installing ${UNIT_PATH}"
    atomic_install 644 "$unit" "$UNIT_PATH"
  fi
  daemon_reload
}

do_install() {
  precheck
  local tag asset
  tag=$(resolve_tag)
  asset=$(detect_asset)
  info "Target tag=${tag} asset=${asset}"
  download_and_verify "$tag" "$asset"

  if [[ "$DRY_RUN" -eq 1 ]]; then
    info "Dry run complete, nothing was changed"
    log "would install ${BIN_PATH} (keeping ${BIN_PATH}.prev) and ${UNIT_PATH}, then daemon-reload"
    return 0
  fi
  require_yes
  install_binary "${WORKDIR}/${asset}"
  install_unit "${WORKDIR}/phoneapi-proxy.service"
  info "Installed ${tag}. The service was not started."
  log "next: sudo systemctl enable --now ${SERVICE}"
  log "version=$("$BIN_PATH" --version 2>&1 | head -1 || true)"
}

do_rollback() {
  precheck
  [[ -f "${BIN_PATH}.prev" ]] || die "no previous binary at ${BIN_PATH}.prev"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    log "would restore ${BIN_PATH}.prev as ${BIN_PATH}"
    return 0
  fi
  require_yes
  if [[ -f "$BIN_PATH" && "$(sha256_of "$BIN_PATH")" == "$(sha256_of "${BIN_PATH}.prev")" ]]; then
    log "binary already matches ${BIN_PATH}.prev, nothing to do"
    return 0
  fi
  info "Restoring ${BIN_PATH}.prev"
  atomic_install 755 "${BIN_PATH}.prev" "$BIN_PATH"
  if service_active; then
    log "NOTE: restart to run the restored binary: sudo systemctl restart ${SERVICE}"
  fi
  log "version=$("$BIN_PATH" --version 2>&1 | head -1 || true)"
}

do_uninstall() {
  if service_active; then
    die "${SERVICE} is running. Stop it first: sudo systemctl disable --now ${SERVICE}"
  fi
  if [[ "$DRY_RUN" -eq 0 ]]; then
    require_yes
  fi
  info "Removing ${BIN_PATH}, ${BIN_PATH}.prev and ${UNIT_PATH}"
  sudo_run rm -f "$BIN_PATH" "${BIN_PATH}.prev" "$UNIT_PATH"
  daemon_reload
}

main() {
  parse_args "$@"
  info "install-phoneapi-proxy.sh repo=${REPO}"
  if [[ "$ROLLBACK" -eq 1 ]]; then
    do_rollback
  elif [[ "$UNINSTALL" -eq 1 ]]; then
    do_uninstall
  else
    do_install
  fi
}

main "$@"
