#!/usr/bin/env bash
# Render and create the bastion CloudFormation stack in us-east-2.
# bash 3.2 compatible (macOS default /bin/bash).
#
# Usage:
#   ./scripts/create-aws.sh --dry-run   # render locally and print sizes (no AWS calls)
#   ./scripts/create-aws.sh             # validate and create stack "bastion"
set -euo pipefail

REGION="us-east-2"
STACK_NAME="bastion"
AMI_SSM_PARAM="/aws/service/canonical/ubuntu/server/24.04/stable/current/arm64/hvm/ebs-gp3/ami-id"
PLACEHOLDER='"__CLOUD_INIT_CONFIG__"'
TEMPLATE_LIMIT_BYTES=51200
USERDATA_LIMIT_BYTES=16384

DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    *)
      echo "Usage: $0 [--dry-run]" >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
TEMPLATE_SRC="$REPO_ROOT/deploy/aws/bastion.yaml"
CLOUD_INIT_SRC="$REPO_ROOT/deploy/aws/cloud-init.yaml"

command -v python3 >/dev/null 2>&1 || { echo "python3 is required" >&2; exit 1; }
if [ "$DRY_RUN" -eq 0 ]; then
  command -v aws >/dev/null 2>&1 || { echo "aws CLI is required" >&2; exit 1; }
fi

umask 077
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/bastion-aws.XXXXXX")"
TS_KEY=""
ALERT_EMAIL=""
cleanup() {
  rm -rf "$WORK_DIR"
  unset TS_KEY ALERT_EMAIL
}
trap cleanup EXIT
trap 'exit 130' INT TERM   # without the exit, bash would clean up and carry on

render_files() {
  local ami_id="$1"
  local tpl_out="$WORK_DIR/bastion.yaml"
  local params_out="$WORK_DIR/params.json"

  TS_KEY="$TS_KEY" ALERT_EMAIL="$ALERT_EMAIL" python3 - \
    "$TEMPLATE_SRC" "$CLOUD_INIT_SRC" "$tpl_out" "$params_out" \
    "$ami_id" "$PLACEHOLDER" "$TEMPLATE_LIMIT_BYTES" "$USERDATA_LIMIT_BYTES" <<'PY'
import json
import os
import sys

(
    tpl_src,
    ci_src,
    tpl_out,
    params_out,
    ami_id,
    placeholder,
    tpl_limit_s,
    ud_limit_s,
) = sys.argv[1:]

tpl_limit = int(tpl_limit_s)
ud_limit = int(ud_limit_s)

with open(tpl_src, encoding="utf-8") as f:
    tpl = f.read()
with open(ci_src, encoding="utf-8") as f:
    cloud_init = f.read()

count = tpl.count(placeholder)
if count != 1:
    raise SystemExit(f"expected exactly 1 {placeholder} placeholder, found {count}")

rendered = tpl.replace(placeholder, json.dumps(cloud_init, ensure_ascii=True), 1)
rendered_bytes = rendered.encode("utf-8")
if len(rendered_bytes) > tpl_limit:
    raise SystemExit(f"rendered template is {len(rendered_bytes)} bytes (limit {tpl_limit})")

# Estimate raw UserData size with the actual key (or dummy key during --dry-run).
ts_key = os.environ["TS_KEY"]
marker = "            - |\n"
start = rendered.index(marker) + len(marker)
end = rendered.index("\n            - CloudInitConfig:", start)
body_lines = [
    line[14:] if line.startswith("              ") else line
    for line in rendered[start:end].splitlines()
]
ud_raw = (
    "\n".join(body_lines)
    .replace("${TailscaleAuthKey}", ts_key)
    .replace("${CloudInitConfig}", cloud_init)
    .encode("utf-8")
)
if len(ud_raw) >= ud_limit:
    raise SystemExit(f"rendered UserData is {len(ud_raw)} bytes (limit {ud_limit})")

with open(tpl_out, "wb") as f:
    f.write(rendered_bytes)

params = [
    {"ParameterKey": "AmiId", "ParameterValue": ami_id},
    {"ParameterKey": "TailscaleAuthKey", "ParameterValue": ts_key},
    {"ParameterKey": "BudgetAlertEmail", "ParameterValue": os.environ.get("ALERT_EMAIL", "")},
]
with open(params_out, "w", encoding="utf-8") as f:
    json.dump(params, f)

print(f"cloud-init.yaml:   {len(cloud_init.encode('utf-8'))} bytes")
print(f"rendered template: {len(rendered_bytes)} / {tpl_limit} bytes")
print(f"rendered UserData: {len(ud_raw)} / {ud_limit} bytes")
PY
}

if [ "$DRY_RUN" -eq 1 ]; then
  TS_KEY="tskey-auth-dryrun-placeholder"
  ALERT_EMAIL=""
  render_files "ami-00000000000000000"
  echo "Would create stack '$STACK_NAME' in $REGION (with termination protection):"
  echo "  - IPv6-only VPC /56 + /64 subnet + egress-only internet gateway"
  echo "  - security group with no inbound rules, outbound IPv6 only"
  echo "  - t4g.small (standard credits), encrypted 12 GB gp3 root disk, no IAM role or key pair"
  echo "  - optional \$5 monthly AWS Budget alert when an email is entered"
  echo "Dry run complete; no AWS calls were made."
  exit 0
fi

ACCOUNT_ID="$(aws sts get-caller-identity --region "$REGION" --query Account --output text)"
echo "AWS account: $ACCOUNT_ID (region: $REGION)"
echo "WARNING: This creates an EC2 server that costs money (t4g.small + 12 GB gp3 disk)."
printf "Type the account ID (%s) to continue (default stops): " "$ACCOUNT_ID"
read -r CONFIRM_ACCOUNT || CONFIRM_ACCOUNT=""
if [ "$CONFIRM_ACCOUNT" != "$ACCOUNT_ID" ]; then
  echo "Account ID did not match; stopping without creating anything." >&2
  exit 1
fi

DESCRIBE_ERR="$WORK_DIR/describe.err"
if aws cloudformation describe-stacks --region "$REGION" --stack-name "$STACK_NAME" \
  >/dev/null 2>"$DESCRIBE_ERR"; then
  echo "Stack '$STACK_NAME' already exists in $REGION; refusing to overwrite." >&2
  exit 1
fi
if ! grep -qi "does not exist" "$DESCRIBE_ERR"; then
  cat "$DESCRIBE_ERR" >&2
  exit 1
fi

printf "Tailscale auth key (hidden): "
read -r -s TS_KEY || TS_KEY=""
printf "\n"
case "$TS_KEY" in
  tskey-auth-*) ;;
  *)
    echo "Tailscale auth key must start with tskey-auth-." >&2
    exit 1
    ;;
esac

printf "Budget alert email (blank to skip): "
read -r ALERT_EMAIL || ALERT_EMAIL=""

AMI_ID="$(aws ssm get-parameter --region "$REGION" --name "$AMI_SSM_PARAM" \
  --query 'Parameter.Value' --output text)"
echo "Resolved Ubuntu 24.04 arm64 AMI: $AMI_ID"

render_files "$AMI_ID"

aws cloudformation validate-template \
  --region "$REGION" \
  --template-body "file://$WORK_DIR/bastion.yaml" >/dev/null

aws cloudformation create-stack \
  --region "$REGION" \
  --stack-name "$STACK_NAME" \
  --enable-termination-protection \
  --template-body "file://$WORK_DIR/bastion.yaml" \
  --parameters "file://$WORK_DIR/params.json" >/dev/null

echo "Waiting for stack '$STACK_NAME' to finish creating..."
aws cloudformation wait stack-create-complete \
  --region "$REGION" \
  --stack-name "$STACK_NAME"

aws cloudformation describe-stacks \
  --region "$REGION" \
  --stack-name "$STACK_NAME" \
  --query 'Stacks[0].Outputs' \
  --output table

echo "Reminder: once bastion-vm appears in Tailscale, revoke the single-use auth key."
