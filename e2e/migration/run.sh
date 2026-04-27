#!/usr/bin/env bash

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK_DIR="$ROOT_DIR/e2e/migration/workdir"
PROVIDER_BIN_DIR="$ROOT_DIR/dist/local-tls"
TF_CLI_CONFIG="$WORK_DIR/terraformrc"
LEGACY_HASHICORP="$ROOT_DIR/e2e/migration/legacy_hashicorp.tf"
LEGACY_LOCAL="$ROOT_DIR/e2e/migration/legacy_local.tf"
WRITE_ONLY_LOCAL="$ROOT_DIR/e2e/migration/write_only_local.tf"
WRITE_ONLY_EPHEMERAL_LOCAL="$ROOT_DIR/e2e/migration/write_only_ephemeral_local.tf"

rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR"

cat >"$TF_CLI_CONFIG" <<EOF
provider_installation {
  dev_overrides {
    "registry.terraform.io/local/tls" = "$PROVIDER_BIN_DIR"
  }

  direct {}
}
EOF

export TF_CLI_CONFIG_FILE="$TF_CLI_CONFIG"

run_tf() {
  terraform -chdir="$WORK_DIR" "$@"
}

copy_config() {
  cp "$1" "$WORK_DIR/main.tf"
  rm -f "$WORK_DIR/.terraform.lock.hcl"
}

check_no_resource_changes() {
  local plan_file="$1"
  python3 - "$plan_file" "$WORK_DIR" <<'PY'
import json
import subprocess
import sys

plan_file = sys.argv[1]
plan = json.loads(subprocess.check_output(["terraform", f"-chdir={sys.argv[2]}", "show", "-json", plan_file], text=True))
changes = []
for rc in plan.get("resource_changes", []):
    if rc["change"]["actions"] != ["no-op"]:
        changes.append((rc["address"], rc["change"]["actions"]))
if changes:
    raise SystemExit(f"expected no resource changes, found: {changes}")
PY
}

check_no_replacements() {
  local plan_file="$1"
  python3 - "$plan_file" "$WORK_DIR" <<'PY'
import json
import subprocess
import sys

plan_file = sys.argv[1]
work_dir = sys.argv[2]
plan = json.loads(subprocess.check_output(["terraform", f"-chdir={work_dir}", "show", "-json", plan_file], text=True))
replacements = []
unexpected = []
allowed = {
    "tls_self_signed_cert.ca",
    "tls_cert_request.leaf",
    "tls_locally_signed_cert.leaf",
}
for rc in plan.get("resource_changes", []):
    actions = rc["change"]["actions"]
    address = rc["address"]
    if "delete" in actions and "create" in actions:
        replacements.append((address, actions))
    elif address in allowed and actions not in (["update"], ["no-op"]):
        unexpected.append((address, actions))
    elif address not in allowed and actions != ["no-op"]:
        unexpected.append((address, actions))

if replacements:
    raise SystemExit(f"replacement detected: {replacements}")
if unexpected:
    raise SystemExit(f"unexpected resource actions: {unexpected}")
PY
}

capture_outputs() {
  local target="$1"
  run_tf output -json >"$target"
}

check_outputs_equal() {
  local before="$1"
  local after="$2"
  python3 - "$before" "$after" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    before = json.load(fh)
with open(sys.argv[2], "r", encoding="utf-8") as fh:
    after = json.load(fh)

keys = [
    "self_signed_cert_id",
    "self_signed_cert_pem",
    "csr_id",
    "csr_pem",
    "locally_signed_cert_id",
    "locally_signed_cert_pem",
]

for key in keys:
    if before[key]["value"] != after[key]["value"]:
        raise SystemExit(f"output changed for {key}")
PY
}

check_cleared_state() {
  local state_file="$1"
  python3 - "$state_file" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    state = json.load(fh)

resources = {}
for resource in state.get("resources", []):
    if resource.get("mode") != "managed":
        continue
    resources[f'{resource["type"]}.{resource["name"]}'] = resource["instances"][0]["attributes"]

self_signed = resources["tls_self_signed_cert.ca"]
csr = resources["tls_cert_request.leaf"]
locally_signed = resources["tls_locally_signed_cert.leaf"]

if self_signed.get("private_key_pem") not in (None, ""):
    raise SystemExit("tls_self_signed_cert.ca still has private_key_pem in state")
if csr.get("private_key_pem") not in (None, ""):
    raise SystemExit("tls_cert_request.leaf still has private_key_pem in state")
if locally_signed.get("ca_private_key_pem") not in (None, ""):
    raise SystemExit("tls_locally_signed_cert.leaf still has ca_private_key_pem in state")

if self_signed.get("private_key_pem_wo_version") != 1:
    raise SystemExit("tls_self_signed_cert.ca missing private_key_pem_wo_version=1")
if csr.get("private_key_pem_wo_version") != 1:
    raise SystemExit("tls_cert_request.leaf missing private_key_pem_wo_version=1")
if locally_signed.get("ca_private_key_pem_wo_version") != 1:
    raise SystemExit("tls_locally_signed_cert.leaf missing ca_private_key_pem_wo_version=1")
PY
}

check_no_private_materials() {
  local state_file="$1"
  python3 - "$state_file" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    state = json.load(fh)

serialized = json.dumps(state)
markers = [
    "BEGIN RSA PRIVATE KEY",
    "BEGIN EC PRIVATE KEY",
    "BEGIN PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
    "private_key_pem",
    "private_key_openssh",
    "private_key_pem_pkcs8",
    "ca_private_key_pem",
]

found = [marker for marker in markers if marker in serialized]
if found:
    raise SystemExit(f"private material markers still present in state: {found}")
PY
}

copy_config "$LEGACY_HASHICORP"
run_tf init
run_tf apply -auto-approve
capture_outputs "$WORK_DIR/before.json"

copy_config "$LEGACY_LOCAL"
run_tf state replace-provider -auto-approve registry.terraform.io/hashicorp/tls registry.terraform.io/local/tls
run_tf plan -out=after_replace.tfplan
check_no_resource_changes "$WORK_DIR/after_replace.tfplan" "$WORK_DIR"

copy_config "$WRITE_ONLY_LOCAL"
run_tf plan -out=write_only.tfplan
check_no_replacements "$WORK_DIR/write_only.tfplan"
run_tf apply -auto-approve write_only.tfplan
capture_outputs "$WORK_DIR/after.json"
check_outputs_equal "$WORK_DIR/before.json" "$WORK_DIR/after.json"
run_tf state pull >"$WORK_DIR/final_state.json"
check_cleared_state "$WORK_DIR/final_state.json"

if run_tf plan -detailed-exitcode >/tmp/tls-migration-plan.log 2>&1; then
  :
else
  status=$?
  cat /tmp/tls-migration-plan.log
  exit "$status"
fi

copy_config "$WRITE_ONLY_EPHEMERAL_LOCAL"
run_tf plan -out=ephemeral.tfplan
run_tf apply -auto-approve ephemeral.tfplan
capture_outputs "$WORK_DIR/after_ephemeral.json"
check_outputs_equal "$WORK_DIR/before.json" "$WORK_DIR/after_ephemeral.json"
run_tf state pull >"$WORK_DIR/final_ephemeral_state.json"
check_no_private_materials "$WORK_DIR/final_ephemeral_state.json"

if run_tf plan -detailed-exitcode >/tmp/tls-migration-ephemeral-plan.log 2>&1; then
  :
else
  status=$?
  cat /tmp/tls-migration-ephemeral-plan.log
  exit "$status"
fi

echo "migration test passed with ephemeral final state"
