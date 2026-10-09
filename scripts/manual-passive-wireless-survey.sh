#!/usr/bin/env bash
set -Eeuo pipefail

# Emergency/manual bridge until the native durable wireless worker is implemented.
# Passive observation only: no injection, probes, authentication, or deauthentication.

interface="wlan0"
duration_minutes="5"
location="PPO"
emphasized_ssid="CG_CC"
report_root=""
requested_scan_dir=""
authorization_preconfirmed=0
until_stopped=0
monitor_interface=""
scan_dir=""
restoration_started=0

usage() {
  cat <<'EOF'
Usage: manual-passive-wireless-survey.sh [options]

Options:
  --interface NAME       Survey interface (default: wlan0)
  --minutes MINUTES      Whole minutes from 1 through 120 (default: 5)
  --location NAME        Evidence location label (default: PPO)
  --emphasize-ssid SSID  SSID emphasized in summary metadata (default: CG_CC)
  --report-root PATH     Existing NetSecOps report root override
  --scan-dir PATH        Use an app-allocated scan directory inside the report root
  --authorized           Authorization was already confirmed in the NetSecOps UI
  --until-stopped        Run until q/Ctrl-C instead of using --minutes
  -h, --help             Show this help

The capture remains full-environment/channel-hopping. --emphasize-ssid does not
filter raw evidence. Run only with explicit authorization for the location and scope.
EOF
}

die() {
  printf '[error] %s\n' "$*" >&2
  exit 1
}

log() {
  printf '[%s] %s\n' "$(date --iso-8601=seconds)" "$*" | tee -a "${scan_dir:-/dev/null}/console.log"
}

persist_stage() {
  local stage="$1"
  local manifest="$scan_dir/scan.json"
  [[ -f "$manifest" ]] || return 0
  python3 - "$manifest" "$stage" <<'PY'
import json, os, sys, tempfile
path, stage = sys.argv[1:]
with open(path) as handle:
    value = json.load(handle)
value["stage"] = stage
fd, temporary = tempfile.mkstemp(prefix=".scan-", suffix=".tmp", dir=os.path.dirname(path))
with os.fdopen(fd, "w") as handle:
    json.dump(value, handle, indent=2)
    handle.flush(); os.fsync(handle.fileno())
os.replace(temporary, path)
PY
  chown "$operator:$operator" "$manifest"
  log "Workflow stage: $stage"
}

validate_interface() {
  [[ "$1" =~ ^[[:alnum:]_.-]{1,15}$ ]] || die "invalid interface name"
}

validate_minutes() {
  [[ "$1" =~ ^[0-9]+$ ]] || die "duration must be whole minutes"
  ((10#$1 >= 1 && 10#$1 <= 120)) || die "duration must be 1-120 minutes"
}

slugify() {
  local value="$1"
  [[ -n "$value" && ${#value} -le 80 ]] || die "location must contain 1-80 characters"
  [[ "$value" != *".."* && "$value" != */* && "$value" != *\\* ]] || die "unsafe location"
  value="${value,,}"
  value="${value// /-}"
  value="$(printf '%s' "$value" | tr -c 'a-z0-9_-' '_')"
  printf '%s' "$value"
}

while (($#)); do
  case "$1" in
    --interface) (($# >= 2)) || die "--interface needs a value"; interface="$2"; shift 2 ;;
    --minutes) (($# >= 2)) || die "--minutes needs a value"; duration_minutes="$2"; shift 2 ;;
    --location) (($# >= 2)) || die "--location needs a value"; location="$2"; shift 2 ;;
    --emphasize-ssid) (($# >= 2)) || die "--emphasize-ssid needs a value"; emphasized_ssid="$2"; shift 2 ;;
    --report-root) (($# >= 2)) || die "--report-root needs a value"; report_root="$2"; shift 2 ;;
    --scan-dir) (($# >= 2)) || die "--scan-dir needs a value"; requested_scan_dir="$2"; shift 2 ;;
    --authorized) authorization_preconfirmed=1; shift ;;
    --until-stopped) until_stopped=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

validate_interface "$interface"
validate_minutes "$duration_minutes"
[[ ${#emphasized_ssid} -le 32 ]] || die "SSID exceeds 32 bytes/characters"

for executable in airmon-ng airodump-ng iw ip nmcli timeout findmnt python3; do
  command -v "$executable" >/dev/null 2>&1 || die "required executable not found: $executable"
done

if ((EUID != 0)); then
  elevated_args=(
    --interface "$interface"
    --minutes "$duration_minutes"
    --location "$location"
    --emphasize-ssid "$emphasized_ssid"
  )
  if [[ -n "$report_root" ]]; then
    elevated_args+=(--report-root "$report_root")
  fi
  if [[ -n "$requested_scan_dir" ]]; then
    elevated_args+=(--scan-dir "$requested_scan_dir")
  fi
  ((authorization_preconfirmed == 0)) || elevated_args+=(--authorized)
  ((until_stopped == 0)) || elevated_args+=(--until-stopped)
  exec sudo --preserve-env=NETSECOPS_DATA_DIR -- "$0" "${elevated_args[@]}"
fi

operator="${SUDO_USER:-root}"
operator_home="$(getent passwd "$operator" | cut -d: -f6)"
[[ -n "$operator_home" ]] || die "cannot resolve operator home directory"
if [[ -z "$report_root" ]]; then
  report_root="${NETSECOPS_DATA_DIR:-${operator_home}/NetSecOps-Audits}"
fi
[[ "$report_root" == /* ]] || die "report root must be an absolute path"

location_slug="$(slugify "$location")"
date_dir="${report_root}/war-driving/${location_slug}/$(date +%F)"
install -d -m 0750 -o "$operator" -g "$operator" "$date_dir"
if [[ -n "$requested_scan_dir" ]]; then
  report_real="$(realpath -m -- "$report_root")"
  scan_real="$(realpath -m -- "$requested_scan_dir")"
  [[ "$scan_real" == "$report_real"/war-driving/*/????-??-??/scan-[0-9]* ]] || die "scan directory is outside the expected report hierarchy"
  [[ -d "$scan_real" && ! -L "$scan_real" ]] || die "app-allocated scan directory is missing or unsafe"
  scan_dir="$scan_real"
else
  for scan_number in $(seq 1 10000); do
    candidate="${date_dir}/scan-${scan_number}"
    if [[ ! -e "$candidate" ]]; then
      scan_dir="$candidate"
      break
    fi
  done
  [[ -n "$scan_dir" ]] || die "could not allocate a unique scan directory"
  install -d -m 0750 -o "$operator" -g "$operator" "$scan_dir"
fi
touch "$scan_dir/console.log"
chown "$operator:$operator" "$scan_dir/console.log"

restore_networking() {
  local exit_status=$?
  ((restoration_started == 0)) || return "$exit_status"
  restoration_started=1
  set +e
  persist_stage "NetworkRestoration"
  log "Beginning wireless restoration"
  if [[ -n "$monitor_interface" ]] && iw dev "$monitor_interface" info >/dev/null 2>&1; then
    log "Stopping verified monitor interface $monitor_interface"
    airmon-ng stop "$monitor_interface" >>"$scan_dir/console.log" 2>&1
  fi
  if iw dev "$interface" info >/dev/null 2>&1; then
    iw dev "$interface" set type managed >>"$scan_dir/console.log" 2>&1 || true
    ip link set dev "$interface" up >>"$scan_dir/console.log" 2>&1 || true
    nmcli device set "$interface" managed yes >>"$scan_dir/console.log" 2>&1 || true
    nmcli device connect "$interface" >>"$scan_dir/console.log" 2>&1 || true
  fi
  {
    printf '{\n'
    printf '  "finished_at": %s,\n' "$(date +%s)"
    printf '  "original_interface_present": %s,\n' "$(iw dev "$interface" info >/dev/null 2>&1 && echo true || echo false)"
    printf '  "managed_mode": %s,\n' "$(iw dev "$interface" info 2>/dev/null | grep -q 'type managed' && echo true || echo false)"
    printf '  "networkmanager_state": %s\n' "$(python3 -c 'import json,sys; print(json.dumps(sys.stdin.read().strip()))' <<<"$(nmcli -t -f DEVICE,STATE,CONNECTION device status 2>&1)")"
    printf '}\n'
  } >"$scan_dir/connectivity-after.json"
  python3 - "$scan_dir" <<'PY'
import html, json, os, sys
directory = sys.argv[1]
summary_path = os.path.join(directory, "summary.json")
connectivity_path = os.path.join(directory, "connectivity-after.json")
if os.path.isfile(summary_path) and os.path.isfile(connectivity_path):
    with open(summary_path) as handle:
        summary = json.load(handle)
    with open(connectivity_path) as handle:
        connectivity = json.load(handle)
    restored = bool(connectivity.get("managed_mode"))
    summary["status"] = "completed" if restored else "recovery_required"
    summary["managed_mode_restored"] = restored
    temporary = os.path.join(directory, ".summary-restored.tmp")
    with open(temporary, "w") as handle:
        json.dump(summary, handle, indent=2)
        handle.flush(); os.fsync(handle.fileno())
    os.replace(temporary, summary_path)
    rows = "".join(
        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            html.escape(str(ap.get("ssid") or "<Hidden Network>")),
            html.escape(str(ap.get("bssid", ""))),
            html.escape(str(ap.get("channel", ""))),
            html.escape(str(ap.get("security", ""))),
            html.escape(str(ap.get("signal_dbm", ""))),
        ) for ap in summary.get("access_points", [])
    )
    document = """<!doctype html><meta charset='utf-8'><title>Passive Wireless Survey</title>
<style>body{font:16px system-ui;max-width:1100px;margin:2rem auto;padding:0 1rem}table{border-collapse:collapse;width:100%%}th,td{border:1px solid #bbb;padding:.4rem;text-align:left}</style>
<h1>Passive Wireless Survey</h1><p><b>Location:</b> %s</p><p><b>Scope:</b> %s</p>
<p><b>Emphasized SSID:</b> %s</p><p><b>Access points:</b> %s</p><p><b>Managed mode restored:</b> %s</p>
<table><thead><tr><th>SSID</th><th>BSSID</th><th>Channel</th><th>Security</th><th>Signal dBm</th></tr></thead><tbody>%s</tbody></table>""" % (
        html.escape(str(summary.get("location", ""))), html.escape(str(summary.get("scope", ""))),
        html.escape(str(summary.get("emphasized_ssid", ""))), summary.get("access_points_observed", 0),
        "Yes" if restored else "No", rows)
    with open(os.path.join(directory, "report.html"), "w") as handle:
        handle.write(document)
PY
  chown -R "$operator:$operator" "$scan_dir"
  persist_stage "ReportGeneration"
  log "Restoration attempt finished; inspect connectivity-after.json"
  return "$exit_status"
}
trap restore_networking EXIT INT TERM HUP

iw dev "$interface" info >/dev/null 2>&1 || die "interface does not exist: $interface"
iw list | sed -n '/Supported interface modes:/,/Band /p' | grep -q 'monitor' || die "adapter does not advertise monitor mode"
nmcli -t -f DEVICE,TYPE,STATE,CONNECTION device status >"$scan_dir/nmcli-before.txt"
ip -json address show >"$scan_dir/ip-address-before.json"
ip -json route show table all >"$scan_dir/routes-before.json"
iw dev >"$scan_dir/iw-before.txt"
df -P "$scan_dir" >"$scan_dir/disk-before.txt"

default_route_interface="$(ip route show default | awk 'NR==1 {for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}')"
[[ "$default_route_interface" != "$interface" ]] || die "$interface owns the default route; use a secondary adapter or explicit reviewed procedure"

printf '%s\n' "AUTHORIZED PASSIVE SURVEY"
duration_display="${duration_minutes} minutes"
((until_stopped == 0)) || duration_display="until operator presses q"
printf 'Location: %s\nInterface: %s\nDuration: %s\nScope: all nearby networks\nEmphasized SSID: %s\nEvidence: %s\n' \
  "$location" "$interface" "$duration_display" "$emphasized_ssid" "$scan_dir"
if ((authorization_preconfirmed == 0)); then
  read -r -p 'Type AUTHORIZED to continue: ' confirmation
  [[ "$confirmation" == "AUTHORIZED" ]] || die "authorization not confirmed"
else
  log "Authorization confirmation accepted from the NetSecOps manifest"
fi

python3 - "$scan_dir/recovery.json" "$interface" "$operator" <<'PY'
import json, os, platform, subprocess, sys, tempfile, time
path, interface, operator = sys.argv[1:]
def output(*args):
    return subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout
snapshot = {
    "schema_version": 1,
    "created_at": int(time.time()),
    "operator": operator,
    "selected_interface": interface,
    "hostname": platform.node(),
    "kernel": platform.release(),
    "iw_before": output("iw", "dev"),
    "interface_info": output("iw", "dev", interface, "info"),
    "link_info": output("ip", "-details", "link", "show", "dev", interface),
    "nmcli_device": output("nmcli", "-t", "-f", "GENERAL,IP4,IP6", "device", "show", interface),
    "nmcli_connections": output("nmcli", "-t", "-f", "NAME,UUID,TYPE,DEVICE", "connection", "show", "--active"),
    "routes": output("ip", "route", "show", "table", "all"),
    "dns": output("nmcli", "-t", "-f", "IP4.DNS,IP6.DNS", "device", "show"),
    "network_manager_active": subprocess.run(["systemctl", "is-active", "NetworkManager"], stdout=subprocess.DEVNULL).returncode == 0,
}
directory = os.path.dirname(path)
fd, temporary = tempfile.mkstemp(prefix=".recovery-", suffix=".tmp", dir=directory)
with os.fdopen(fd, "w") as handle:
    json.dump(snapshot, handle, indent=2)
    handle.flush()
    os.fsync(handle.fileno())
os.replace(temporary, path)
with open(path) as handle:
    json.load(handle)
PY
chown "$operator:$operator" "$scan_dir/recovery.json"
log "Atomic recovery snapshot written and validated"
persist_stage "MonitorModeTransition"

before_monitors="$(iw dev | awk '$1=="Interface"{name=$2} $1=="type" && $2=="monitor"{print name}')"
log "Starting monitor mode on $interface without check-kill"
airmon-ng start "$interface" 2>&1 | tee -a "$scan_dir/console.log"
after_monitors="$(iw dev | awk '$1=="Interface"{name=$2} $1=="type" && $2=="monitor"{print name}')"
while IFS= read -r candidate; do
  [[ -n "$candidate" ]] || continue
  if ! grep -Fxq "$candidate" <<<"$before_monitors"; then
    monitor_interface="$candidate"
    break
  fi
done <<<"$after_monitors"
if [[ -z "$monitor_interface" ]] && iw dev "$interface" info 2>/dev/null | grep -q 'type monitor'; then
  monitor_interface="$interface"
fi
[[ -n "$monitor_interface" ]] || die "monitor transition did not produce a verified monitor interface"
validate_interface "$monitor_interface"
iw dev "$monitor_interface" info | grep -q 'type monitor' || die "identified interface is not in monitor mode"
log "Verified monitor interface: $monitor_interface"
persist_stage "CaptureRunning"

capture_prefix="$scan_dir/capture"
log "CAPTURE RUNNING — passive full-environment channel hopping"
if ((until_stopped)); then
  log "Press q to finish safely; NetSecOps will then restore managed mode"
else
  log "Configured duration: $duration_minutes minutes"
fi
set +e
if ((until_stopped)); then
  airodump-ng --write "$capture_prefix" --output-format pcap,csv,kismet "$monitor_interface" \
    2>&1 | tee -a "$scan_dir/console.log"
else
  timeout --foreground --signal=INT --kill-after=10s "$((10#$duration_minutes * 60))s" \
    airodump-ng --write "$capture_prefix" --output-format pcap,csv,kismet "$monitor_interface" \
    2>&1 | tee -a "$scan_dir/console.log"
fi
capture_status=${PIPESTATUS[0]}
set -e
if ((capture_status != 0 && capture_status != 124 && capture_status != 130)); then
  die "airodump-ng failed with status $capture_status"
fi
log "Capture interval ended; finalizing evidence"
persist_stage "CaptureFinishing"

find "$scan_dir" -maxdepth 1 -type f -printf '%f\t%s\n' | sort >"$scan_dir/artifacts.txt"
persist_stage "EvidenceValidation"
python3 - "$scan_dir" "$location" "$emphasized_ssid" "$interface" "$monitor_interface" "$duration_minutes" <<'PY'
import csv, glob, json, os, sys, time
directory, location, ssid, interface, monitor, minutes = sys.argv[1:]
aps = {}
for path in glob.glob(os.path.join(directory, "capture-*.csv")):
    with open(path, newline="", errors="replace") as handle:
        for row in csv.reader(handle):
            if len(row) < 14:
                continue
            bssid = row[0].strip().upper()
            if len(bssid.split(":")) != 6:
                continue
            aps[bssid] = {"bssid": bssid, "channel": row[3].strip(), "security": row[5].strip(), "signal_dbm": row[8].strip(), "ssid": row[13].strip()}
summary = {
    "schema_version": 1,
    "status": "capture_finished_restoration_pending",
    "finished_at": int(time.time()),
    "location": location,
    "scope": "all nearby networks",
    "emphasized_ssid": ssid,
    "interface": interface,
    "monitor_interface": monitor,
    "requested_minutes": int(minutes),
    "access_points_observed": len(aps),
    "emphasized_ssid_bssids": sum(1 for ap in aps.values() if ap["ssid"] == ssid),
    "access_points": list(aps.values()),
    "artifacts": sorted(os.path.basename(path) for path in glob.glob(os.path.join(directory, "capture-*")) if os.path.isfile(path)),
}
temporary = os.path.join(directory, ".summary.json.tmp")
with open(temporary, "w") as handle:
    json.dump(summary, handle, indent=2)
    handle.flush(); os.fsync(handle.fileno())
os.replace(temporary, os.path.join(directory, "summary.json"))
with open(os.path.join(directory, "summary.txt"), "w") as handle:
    handle.write(f"PASSIVE WIRELESS SURVEY\nLocation: {location}\nScope: all nearby networks\nEmphasized SSID: {ssid}\nRequested duration: {minutes} minutes\nAccess points observed: {len(aps)}\nMatching BSSIDs: {summary['emphasized_ssid_bssids']}\n")
PY
chown -R "$operator:$operator" "$scan_dir"
log "Evidence finalized; exit trap will now restore managed mode"
