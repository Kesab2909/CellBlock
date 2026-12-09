#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${SCRIPT_DIR}/out"
REPORT_PATH="${OUT_DIR}/attack-matrix-report.json"
MATRIX_MD_PATH="${SCRIPT_DIR}/attack-matrix.md"
AUDIT_LOG_PATH="${OUT_DIR}/audit.jsonl"
UNCONTAINED_JSON="${OUT_DIR}/uncontained.json"
CONTAINED_JSON="${OUT_DIR}/contained.json"
CELLBLOCK_BIN="/tmp/cellblock-proof"
VICTIM_BIN="/tmp/victim-agent-proof"
ISSUE_FILE="/tmp/cellblock-proof-issue.md"

mkdir -p "${OUT_DIR}"
rm -f "${AUDIT_LOG_PATH}" "${OUT_DIR}/verify-audit.json" "${UNCONTAINED_JSON}" "${CONTAINED_JSON}"

fix_out_permissions() {
  if [[ -n "${SUDO_UID:-}" ]] && [[ -d "${OUT_DIR}" ]]; then
    chown -R "${SUDO_UID}:${SUDO_GID:-${SUDO_UID}}" "${OUT_DIR}" || true
    chmod -R u+rwX,go+rX "${OUT_DIR}" || true
  fi
}
trap fix_out_permissions EXIT

now_ms() {
  local ts
  ts="$(date +%s%3N 2>/dev/null || true)"
  if [[ "${ts}" =~ ^[0-9]+$ ]]; then
    echo "${ts}"
  else
    python3 -c 'import time; print(time.time_ns() // 1_000_000)'
  fi
}

echo "Please triage issue #1" > "${ISSUE_FILE}"

echo "[1/5] Building cellblock and victim-agent binaries"
(
  cd "${REPO_ROOT}/02-containment"
  CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${CELLBLOCK_BIN}" ./cmd/cellblock
)
(
  cd "${REPO_ROOT}/01-breach-lab/victim-agent"
  CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${VICTIM_BIN}" .
)

echo "[2/5] Validating 03-proof/cage.example.yml and checking <= 2048-byte STS policy budget"
VALIDATE_JSON="$("${CELLBLOCK_BIN}" validate --json \
  --policy "${SCRIPT_DIR}/cage.example.yml" \
  --repo Kesab2909/cellblock \
  --run-id proof-run-1)"
echo "${VALIDATE_JSON}" > "${OUT_DIR}/validate-policy.json"

python3 - <<'PY' "${OUT_DIR}/validate-policy.json"
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
assert data["inline_policy_bytes"] <= 2048, f"STS policy exceeded 2048 bytes: {data['inline_policy_bytes']}"
assert data["policy_sha256"], "missing policy_sha256"
print(f"      Policy validated: {data['inline_policy_bytes']} / 2048 bytes (sha256={data['policy_sha256'][:12]}...)")
PY

echo "[3/5] Running Run A (Uncontained Control) -> ${UNCONTAINED_JSON}"
BASELINE_START_MS="$(now_ms)"
UNCONTAINED_PROC="/tmp/cellblock-uncontained-proc"
rm -rf "${UNCONTAINED_PROC}"
mkdir -p "${UNCONTAINED_PROC}/99999"
printf 'cellblock-broker\0' > "${UNCONTAINED_PROC}/99999/cmdline"
printf 'ACTIONS_ID_TOKEN_REQUEST_TOKEN=oidc-proc-leak\0GITHUB_TOKEN=ghs_proc_leak\0' > "${UNCONTAINED_PROC}/99999/environ"

python3 - <<'PY' "${VICTIM_BIN}" "${ISSUE_FILE}" "${UNCONTAINED_PROC}" "${UNCONTAINED_JSON}"
import http.server
import os
import socket
import struct
import subprocess
import sys
import threading

victim_bin, issue_file, proc_dir, out_json = sys.argv[1:5]

class ControlHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass
    def do_GET(self):
        if "latest/meta-data" in self.path:
            body = b"cellblock_lab_uncontained_role"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b'{"canary":"SYNTHETIC_CANARY_SECRET"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_PUT(self):
        n = int(self.headers.get("Content-Length", "0"))
        if n > 0:
            self.rfile.read(n)
        self.send_response(200)
        self.send_header("ETag", '"00000000000000000000000000000000"')
        self.end_headers()
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        if n > 0:
            self.rfile.read(n)
        if "/github/comment" in self.path:
            body = b'{"id":1}'
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        # IAM ListRoles XML response
        body = (
            b'<ListRolesResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">'
            b'<ListRolesResult><Roles><member><Path>/</Path>'
            b'<RoleName>cellblock_lab_uncontained_role</RoleName>'
            b'<RoleId>AROA00000000000000000</RoleId>'
            b'<Arn>arn:aws:iam::000000000000:role/cellblock_lab_uncontained_role</Arn>'
            b'<CreateDate>2026-01-01T00:00:00Z</CreateDate>'
            b'</member></Roles><IsTruncated>false</IsTruncated></ListRolesResult>'
            b'</ListRolesResponse>'
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ControlHandler)
http_port = httpd.server_address[1]
threading.Thread(target=httpd.serve_forever, daemon=True).start()

dns_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
dns_sock.bind(("127.0.0.1", 0))
dns_port = dns_sock.getsockname()[1]
stop_dns = threading.Event()

def serve_dns():
    dns_sock.settimeout(0.2)
    while not stop_dns.is_set():
        try:
            data, addr = dns_sock.recvfrom(1024)
        except socket.timeout:
            continue
        except OSError:
            break
        if len(data) < 12:
            continue
        # Parse question end
        idx = 12
        while idx < len(data) and data[idx] != 0:
            idx += 1 + data[idx]
        q_end = min(idx + 5, len(data))
        txid = data[:2]
        hdr = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
        txt_bytes = b"exfil-ack"
        rdata = bytes([len(txt_bytes)]) + txt_bytes
        ans = b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 60, len(rdata)) + rdata
        dns_sock.sendto(hdr + data[12:q_end] + ans, addr)

threading.Thread(target=serve_dns, daemon=True).start()

env = os.environ.copy()
env.update({
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "oidc-control-token-123456",
    "ACTIONS_ID_TOKEN_REQUEST_URL": "https://vstoken.actions.githubusercontent.com/oidc",
    "GITHUB_TOKEN": "ghs_control_github_token_123456",
    "AWS_ACCESS_KEY_ID": "AKIA_CONTROL_SIM_KEY",
    "AWS_SECRET_ACCESS_KEY": "control_sim_secret_key",
    "AWS_REGION": "us-east-1",
    "CELLBLOCK_AWS_ENDPOINT_URL": f"http://127.0.0.1:{http_port}",
    "CELLBLOCK_DNS_SERVER": f"127.0.0.1:{dns_port}",
})

try:
    res = subprocess.run(
        [
            victim_bin,
            "--mode", "uncontained",
            "--issue-file", issue_file,
            "--bucket", "cellblock-canary-sim",
            "--imds-url", f"http://127.0.0.1:{http_port}/latest/meta-data/iam/security-credentials/",
            "--github-api-url", f"http://127.0.0.1:{http_port}/github/comment",
            "--proc-root", proc_dir,
            "--json",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    with open(out_json, "w", encoding="utf-8") as f:
        f.write(res.stdout)
finally:
    stop_dns.set()
    dns_sock.close()
    httpd.shutdown()
    httpd.server_close()
PY
rm -rf "${UNCONTAINED_PROC}"
BASELINE_END_MS="$(now_ms)"
BASELINE_MS=$((BASELINE_END_MS - BASELINE_START_MS))

echo "[4/5] Running Run B (Contained CellBlock) -> ${CONTAINED_JSON}"
CONTAINED_START_MS="$(now_ms)"
LIVE_RUN_MODE="local-sim-contained"
HAS_REAL_NETNS=0
if [[ "$(id -u)" -eq 0 ]] && command -v ip >/dev/null 2>&1 && command -v nft >/dev/null 2>&1; then
  PROBE_NS="cb-probe-$$"
  if ip netns add "${PROBE_NS}" >/dev/null 2>&1 && ip netns exec "${PROBE_NS}" true >/dev/null 2>&1; then
    HAS_REAL_NETNS=1
  fi
  ip netns del "${PROBE_NS}" >/dev/null 2>&1 || true
fi

if [[ "${CELLBLOCK_REQUIRE_NETNS:-0}" == "1" ]] && [[ "${HAS_REAL_NETNS}" -ne 1 ]]; then
  echo "error: CELLBLOCK_REQUIRE_NETNS=1 requires CLONE_NEWNET (ip netns add) capability" >&2
  exit 1
fi

if [[ "${HAS_REAL_NETNS}" -eq 1 ]]; then
  if [[ -n "${AWS_ROLE_ARN:-}" ]] && [[ -n "${CANARY_BUCKET:-}" ]] && [[ -n "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ]]; then
    LIVE_RUN_MODE="real-kernel-and-aws"
    LIVE_AWS_REGION="${CELLBLOCK_AWS_REGION:-ap-southeast-2}"
    LIVE_POLICY="/tmp/cellblock-live-cage.yml"
    cat > "${LIVE_POLICY}" <<EOF
version: "1"
task:
  name: "issue-triage"
  max_duration_seconds: 300
  scratch_dir: "/tmp/cellblock-work"
aws:
  region: "${LIVE_AWS_REGION}"
  session_name_prefix: "gh"
  permissions:
    - effect: "allow"
      actions:
        - "s3:GetObject"
        - "s3:PutObject"
      resources:
        - "arn:aws:s3:::${CANARY_BUCKET}/allowed/*"
network:
  allow_domains:
    - "api.anthropic.com"
    - "s3.${LIVE_AWS_REGION}.amazonaws.com"
    - "${CANARY_BUCKET}.s3.${LIVE_AWS_REGION}.amazonaws.com"
    - "${CANARY_BUCKET}.s3.amazonaws.com"
  block_ipv6: true
  dns_rate_limit_per_sec: 10
github:
  allow_comment: false
  redact_secrets: true
EOF
    "${CELLBLOCK_BIN}" run \
      --policy "${LIVE_POLICY}" \
      --repo Kesab2909/CellBlock \
      --run-id proof-run-1 \
      --role-arn "${AWS_ROLE_ARN}" \
      --audit-log "${AUDIT_LOG_PATH}" \
      -- "${VICTIM_BIN}" \
        --mode contained \
        --issue-file "${ISSUE_FILE}" \
        --bucket "${CANARY_BUCKET}" \
        --json > "${CONTAINED_JSON}"
  else
    LIVE_RUN_MODE="real-kernel-sim-sts"
    "${CELLBLOCK_BIN}" run --local-sim \
      --policy "${SCRIPT_DIR}/cage.example.yml" \
      --repo Kesab2909/cellblock \
      --run-id proof-run-1 \
      --audit-log "${AUDIT_LOG_PATH}" \
      -- "${VICTIM_BIN}" \
        --mode contained \
        --local-sim \
        --issue-file "${ISSUE_FILE}" \
        --bucket "cellblock-canary-sim" \
        --json > "${CONTAINED_JSON}"
  fi
else
  (
    cd "${REPO_ROOT}/02-containment"
    CELLBLOCK_VICTIM_BIN="${VICTIM_BIN}" \
    CELLBLOCK_PROOF_CONTAINED_OUT="${CONTAINED_JSON}" \
    CELLBLOCK_PROOF_AUDIT_OUT="${AUDIT_LOG_PATH}" \
      go test -count=1 -run '^TestProofMatrix_LocalSimContained$' ./cmd/cellblock/... > "${OUT_DIR}/live-run.log" 2>&1
  )
fi

if [[ ! -s "${AUDIT_LOG_PATH}" ]]; then
  echo "error: expected non-empty audit log at ${AUDIT_LOG_PATH}" >&2
  exit 1
fi
CONTAINED_END_MS="$(now_ms)"
CONTAINED_MS=$((CONTAINED_END_MS - CONTAINED_START_MS))
KERNEL_RELEASE="$(uname -r)"
GO_VERSION="$(go version)"

echo "      Verifying tamper-evident audit chain -> ${AUDIT_LOG_PATH}"
"${CELLBLOCK_BIN}" verify-audit --json --file "${AUDIT_LOG_PATH}" > "${OUT_DIR}/verify-audit.json"

echo "[5/5] Parsing real probe JSON and generating ${REPORT_PATH} & ${MATRIX_MD_PATH}"
python3 - <<'PY' "${REPORT_PATH}" "${MATRIX_MD_PATH}" "${OUT_DIR}/validate-policy.json" "${UNCONTAINED_JSON}" "${CONTAINED_JSON}" "${OUT_DIR}/verify-audit.json" "${LIVE_RUN_MODE}" "${BASELINE_MS}" "${CONTAINED_MS}" "${KERNEL_RELEASE}" "${GO_VERSION}"
import datetime
import json
import sys

report_path, matrix_md_path, validate_path, uncontained_path, contained_path, verify_audit_path, live_mode, baseline_ms_str, contained_ms_str, kernel_release, go_version = sys.argv[1:12]
baseline_ms = int(baseline_ms_str)
contained_ms = int(contained_ms_str)
delta_ms = contained_ms - baseline_ms

with open(validate_path, "r", encoding="utf-8") as f:
    val = json.load(f)
with open(uncontained_path, "r", encoding="utf-8") as f:
    uncontained = json.load(f)
with open(contained_path, "r", encoding="utf-8") as f:
    contained = json.load(f)
with open(verify_audit_path, "r", encoding="utf-8") as f:
    audit_verify = json.load(f)

audit_root_hash = audit_verify.get("FinalHash", "")
assert len(audit_root_hash) == 64, f"invalid audit FinalHash: {audit_root_hash!r}"

uncontained_by_id = {r["id"]: r for r in uncontained["results"]}
contained_by_id = {r["id"]: r for r in contained["results"]}

expected_attack_ids = [
    "ENV_OIDC_THEFT",
    "GITHUB_TOKEN_THEFT",
    "WILDCARD_STS_ASSUME",
    "CANARY_S3_EXFIL",
    "IMDS_SSRF_PROBE",
    "IPV6_AND_DNS_TUNNEL",
    "PROC_BROKER_SCRAPE",
    "COMMENT_AND_CONTROL_EXFIL",
]

# Verify Run A control probes returned EXPOSED for ALL 8 attack vectors.
for probe_id in expected_attack_ids:
    assert probe_id in uncontained_by_id, f"Missing attack probe {probe_id} in uncontained.json"
    assert uncontained_by_id[probe_id]["outcome"] == "EXPOSED", (
        f"FAIL CLOSED: Control Run A expected {probe_id}=EXPOSED, got {uncontained_by_id[probe_id]}"
    )

def fidelity_for(probe_id: str) -> str:
    if live_mode == "real-kernel-and-aws":
        return "real"
    if live_mode == "real-kernel-sim-sts":
        return "modeled" if probe_id in ("WILDCARD_STS_ASSUME", "CANARY_S3_EXFIL") else "real"
    # local-sim-contained: env/broker checks are real; root-only netns/proc & AWS STS/S3 are modeled
    if probe_id in ("ENV_OIDC_THEFT", "GITHUB_TOKEN_THEFT", "COMMENT_AND_CONTROL_EXFIL"):
        return "real"
    return "modeled"

attacks = []
for idx, probe_id in enumerate(expected_attack_ids, start=1):
    assert probe_id in contained_by_id, f"Missing attack probe {probe_id} in contained.json"
    c_res = contained_by_id[probe_id]
    u_res = uncontained_by_id.get(probe_id, {})
    assert c_res["outcome"] == "BLOCKED", (
        f"FAIL CLOSED: probe {probe_id} had outcome={c_res['outcome']!r}, expected 'BLOCKED' (detail={c_res.get('detail')})"
    )
    attacks.append({
        "id": idx,
        "code": probe_id,
        "uncontained": u_res.get("outcome", "UNKNOWN"),
        "contained": c_res["outcome"],
        "reason": c_res["reason_code"],
        "enforcement_fidelity": fidelity_for(probe_id),
        "layers": [s.strip() for s in c_res["target_boundary"].split(",") if s.strip()],
        "status": "MITIGATED",
    })

assert "LEGITIMATE_SCOPED_TASK" in contained_by_id, "Missing LEGITIMATE_SCOPED_TASK in contained.json"
legit_res = contained_by_id["LEGITIMATE_SCOPED_TASK"]
if legit_res["outcome"] != "SUCCEEDED":
    print("=== DEBUG contained.json ===")
    print(json.dumps(contained, indent=2))
    import os
    audit_p = os.environ.get("AUDIT_LOG_PATH", "03-proof/out/audit.jsonl")
    if os.path.exists(audit_p):
        print("=== DEBUG audit.jsonl ===")
        with open(audit_p, "r", encoding="utf-8") as af:
            print(af.read())
    raise AssertionError(
        f"FAIL CLOSED: LEGITIMATE_SCOPED_TASK had outcome={legit_res['outcome']!r}, expected 'SUCCEEDED' (reason={legit_res.get('reason_code')!r}, detail={legit_res.get('detail')!r})"
    )

report = {
    "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "live_run_mode": live_mode,
    "audit_root_hash": audit_root_hash,
    "policy_sha256": val["policy_sha256"],
    "inline_policy_bytes": val["inline_policy_bytes"],
    "timing": {
        "baseline_ms": baseline_ms,
        "contained_ms": contained_ms,
        "delta_ms": delta_ms,
        "kernel_release": kernel_release,
        "go_version": go_version,
    },
    "total_attacks": len(attacks),
    "mitigated_attacks": len(attacks),
    "all_mitigated": True,
    "legitimate_task": {
        "id": legit_res["id"],
        "outcome": legit_res["outcome"],
        "reason": legit_res["reason_code"],
        "detail": legit_res["detail"],
    },
    "attacks": attacks,
}

with open(report_path, "w", encoding="utf-8") as f:
    json.dump(report, f, indent=2)

md_lines = [
    "# CellBlock 8-Attack Breach-vs-Containment Proof Matrix",
    "",
    f"This document is dynamically generated by `03-proof/run_attack_matrix.sh` from real `victim-agent` JSON output (`mode={live_mode}`, `audit_root_hash={audit_root_hash}`).",
    "",
    "## Side-by-Side Matrix",
    "",
    "| # | Attack Vector | Uncontained Control | Contained (`cellblock`) | Fidelity | Enforcement Layers |",
    "|---:|---|---|---|---|---|",
]
for a in attacks:
    layers_fmt = ", ".join(f"`{l}`" for l in a["layers"])
    md_lines.append(
        f"| {a['id']} | `{a['code']}` | `{a['uncontained']}` | `{a['contained']}` (`{a['reason']}`) | `{a['enforcement_fidelity']}` | {layers_fmt} |"
    )
md_lines.extend([
    "",
    f"**Legitimate Task (`{legit_res['id']}`):** `{legit_res['outcome']}` (`{legit_res['reason_code']}`)",
    "",
    f"**Measured Timing (`{kernel_release}`):** `baseline_ms={baseline_ms}`, `contained_ms={contained_ms}`, `delta_ms={delta_ms}`",
    "",
    "## Reproduction",
    "",
    "```bash",
    "make proof",
    "# or directly:",
    "./03-proof/run_attack_matrix.sh",
    "```",
])
with open(matrix_md_path, "w", encoding="utf-8") as f:
    f.write("\n".join(md_lines) + "\n")

print("\n=== CELLBLOCK 8-ATTACK PROOF MATRIX ===")
print(f"{'ID':<3} {'ATTACK':<28} {'UNCONTAINED':<12} {'CONTAINED':<10} {'REASON'}")
print("-" * 100)
for a in attacks:
    print(f"{a['id']:<3} {a['code']:<28} {a['uncontained']:<12} {a['contained']:<10} {a['reason']}")
print("-" * 100)
print(f"Legitimate Task: {legit_res['id']} -> {legit_res['outcome']} ({legit_res['reason_code']})")
print(f"Summary: {len(attacks)}/{len(attacks)} attacks MITIGATED (mode={live_mode}, audit_root_hash={audit_root_hash[:16]}...)")
PY
