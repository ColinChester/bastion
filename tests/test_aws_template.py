import email
import json
import os
import re
import stat
import subprocess
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
TEMPLATE_PATH = REPO / "deploy" / "aws" / "bastion.yaml"
CLOUD_INIT_PATH = REPO / "deploy" / "aws" / "cloud-init.yaml"
CREATE_SCRIPT_PATH = REPO / "scripts" / "create-aws.sh"

TEMPLATE_LIMIT_BYTES = 51200
USERDATA_LIMIT_BYTES = 16 * 1024
PLACEHOLDER = '"__CLOUD_INIT_CONFIG__"'

# CloudFormation resource types in bastion.yaml that accept a Tags property.
TAGGABLE_TYPES = {
    "AWS::EC2::VPC",
    "AWS::EC2::Subnet",
    "AWS::EC2::RouteTable",
    "AWS::EC2::SecurityGroup",
    "AWS::EC2::NetworkInterface",
    "AWS::EC2::Instance",
}


class _CfnLoader(yaml.SafeLoader):
    pass


def _cfn_tag(loader, tag_suffix, node):
    if isinstance(node, yaml.ScalarNode):
        val = loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode):
        val = loader.construct_sequence(node, deep=True)
    else:
        val = loader.construct_mapping(node, deep=True)
    key = tag_suffix if tag_suffix == "Ref" else f"Fn::{tag_suffix}"
    return {key: val}


_CfnLoader.add_multi_constructor("!", _cfn_tag)


def _render_template():
    tpl = TEMPLATE_PATH.read_text(encoding="utf-8")
    cloud_init = CLOUD_INIT_PATH.read_text(encoding="utf-8")
    assert tpl.count(PLACEHOLDER) == 1
    return tpl.replace(PLACEHOLDER, json.dumps(cloud_init, ensure_ascii=True), 1)


def _load_template():
    rendered = _render_template()
    assert len(rendered.encode("utf-8")) <= TEMPLATE_LIMIT_BYTES
    return yaml.load(rendered, Loader=_CfnLoader)


def _load_cloud_init():
    text = CLOUD_INIT_PATH.read_text(encoding="utf-8")
    assert text.startswith("#cloud-config\n")
    return yaml.safe_load(text)


def _resources_of_type(tpl, rtype):
    return {
        name: res
        for name, res in tpl["Resources"].items()
        if res["Type"] == rtype
    }


def _file_map(cloud_init):
    return {entry["path"]: entry for entry in cloud_init["write_files"]}


def _write_aws_stub(bin_dir: Path, log_path: Path, mode: str = "ok") -> None:
    stub = bin_dir / "aws"
    stub.write_text(
        f"""#!/usr/bin/env python3
import json, sys

args = sys.argv[1:]
with open({str(log_path)!r}, "a", encoding="utf-8") as f:
    f.write(json.dumps(args) + "\\n")

if args[:2] == ["sts", "get-caller-identity"]:
    print("111122223333")
elif args[:2] == ["cloudformation", "describe-stacks"] and "--query" not in args:
    if {mode!r} == "exists":
        print("exists")
        sys.exit(0)
    print("Stack with id bastion does not exist", file=sys.stderr)
    sys.exit(254)
elif args[:2] == ["ssm", "get-parameter"]:
    print("ami-0123456789abcdef0")
elif args[:2] == ["cloudformation", "validate-template"]:
    if {mode!r} == "validate_fail":
        print("bad template", file=sys.stderr)
        sys.exit(255)
    if {mode!r} == "interrupted":
        import os, signal
        os.kill(os.getppid(), signal.SIGTERM)
elif args[:2] == ["cloudformation", "create-stack"]:
    print("arn:aws:cloudformation:us-east-2:111122223333:stack/bastion/id")
elif args[:2] == ["cloudformation", "wait"]:
    pass
elif args[:2] == ["cloudformation", "describe-stacks"] and "--query" in args:
    print("InstanceId i-0123456789abcdef0")
else:
    print(f"unexpected aws call: {{args}}", file=sys.stderr)
    sys.exit(99)
""",
        encoding="utf-8",
    )
    stub.chmod(stub.stat().st_mode | stat.S_IXUSR)


def _run_create_script(tmp_path: Path, args: list[str], stdin: str = "", mode: str = "ok"):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    log_path = tmp_path / "aws.log"
    scratch = tmp_path / "scratch"
    scratch.mkdir(exist_ok=True)
    _write_aws_stub(bin_dir, log_path, mode=mode)

    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    env["TMPDIR"] = str(scratch)
    proc = subprocess.run(
        ["/bin/bash", str(CREATE_SCRIPT_PATH), *args],
        input=stdin,
        text=True,
        capture_output=True,
        env=env,
        check=False,
    )
    calls = (
        [json.loads(line) for line in log_path.read_text().splitlines()]
        if log_path.exists()
        else []
    )
    leftovers = list(scratch.iterdir())
    return proc, calls, leftovers


def test_network_is_ipv6_only_with_no_public_ipv4_or_nat():
    tpl = _load_template()
    types = {res["Type"] for res in tpl["Resources"].values()}
    assert "AWS::EC2::InternetGateway" not in types
    assert "AWS::EC2::VPCGatewayAttachment" not in types
    assert "AWS::EC2::NatGateway" not in types
    assert "AWS::EC2::EIP" not in types

    ipv6_cidrs = _resources_of_type(tpl, "AWS::EC2::VPCCidrBlock")
    assert len(ipv6_cidrs) == 1
    assert next(iter(ipv6_cidrs.values()))["Properties"]["AmazonProvidedIpv6CidrBlock"] is True

    subnets = _resources_of_type(tpl, "AWS::EC2::Subnet")
    assert len(subnets) == 1
    sub = next(iter(subnets.values()))["Properties"]
    assert sub["Ipv6Native"] is True
    assert sub["EnableDns64"] is False
    assert "CidrBlock" not in sub
    assert sub.get("MapPublicIpOnLaunch", False) is False
    dns = sub["PrivateDnsNameOptionsOnLaunch"]
    assert dns["HostnameType"] == "resource-name"
    assert dns["EnableResourceNameDnsAAAARecord"] is True
    assert dns["EnableResourceNameDnsARecord"] is False

    eigws = _resources_of_type(tpl, "AWS::EC2::EgressOnlyInternetGateway")
    assert len(eigws) == 1
    eigw_name = next(iter(eigws))

    routes = _resources_of_type(tpl, "AWS::EC2::Route")
    assert len(routes) == 1
    route = next(iter(routes.values()))["Properties"]
    assert route["DestinationIpv6CidrBlock"] == "::/0"
    assert route["EgressOnlyInternetGatewayId"] == {"Ref": eigw_name}
    assert "DestinationCidrBlock" not in route
    assert "GatewayId" not in route
    assert "NatGatewayId" not in route


def test_security_group_has_no_inbound_and_ipv6_only_outbound():
    tpl = _load_template()
    sgs = _resources_of_type(tpl, "AWS::EC2::SecurityGroup")
    assert len(sgs) == 1
    sg = next(iter(sgs.values()))["Properties"]
    assert not sg.get("SecurityGroupIngress")
    assert not _resources_of_type(tpl, "AWS::EC2::SecurityGroupIngress")

    egress = sg["SecurityGroupEgress"]
    assert len(egress) >= 1
    for rule in egress:
        assert rule.get("CidrIpv6") == "::/0"
        assert "CidrIp" not in rule


def test_instance_sizing_storage_metadata_and_protections():
    tpl = _load_template()
    params = tpl["Parameters"]
    assert "CloudInitConfig" not in params
    assert params["AmiId"]["Type"] == "AWS::EC2::Image::Id"
    assert params["TailscaleAuthKey"]["NoEcho"] is True
    assert params["BudgetAlertEmail"]["NoEcho"] is True
    assert params["BudgetAlertEmail"]["Default"] == ""

    instances = _resources_of_type(tpl, "AWS::EC2::Instance")
    assert len(instances) == 1
    inst_res = next(iter(instances.values()))
    inst = inst_res["Properties"]

    assert inst["InstanceType"] == "t4g.small"
    assert inst["CreditSpecification"] == {"CPUCredits": "standard"}
    assert inst["DisableApiTermination"] is True
    assert inst_res["DeletionPolicy"] == "Retain"
    assert inst_res["UpdateReplacePolicy"] == "Retain"
    assert "IamInstanceProfile" not in inst
    assert "KeyName" not in inst

    meta = inst["MetadataOptions"]
    assert meta == {
        "HttpEndpoint": "enabled",
        "HttpTokens": "required",
        "HttpProtocolIpv6": "enabled",
        "HttpPutResponseHopLimit": 1,
        "InstanceMetadataTags": "disabled",
    }

    bdm = inst["BlockDeviceMappings"]
    assert len(bdm) == 1
    assert bdm[0]["DeviceName"] == "/dev/sda1"
    ebs = bdm[0]["Ebs"]
    assert ebs == {
        "VolumeType": "gp3",
        "VolumeSize": 12,
        "Iops": 3000,
        "Throughput": 125,
        "Encrypted": True,
        "DeleteOnTermination": False,
    }


def test_budget_tags_and_outputs():
    tpl = _load_template()
    budgets = _resources_of_type(tpl, "AWS::Budgets::Budget")
    assert len(budgets) == 1
    budget_res = next(iter(budgets.values()))
    assert budget_res["Condition"] == "EnableBudget"
    assert budget_res["Properties"]["Budget"]["BudgetLimit"] == {"Amount": 5, "Unit": "USD"}
    assert budget_res["Properties"]["Budget"]["TimeUnit"] == "MONTHLY"

    for name, res in tpl["Resources"].items():
        if res["Type"] in TAGGABLE_TYPES:
            tags = {t["Key"]: t["Value"] for t in res["Properties"].get("Tags", [])}
            assert tags.get("Project") == "bastion", f"{name} missing Project=bastion tag"

    outputs = tpl["Outputs"]
    assert "InstanceId" in outputs
    assert "Ipv6Address" in outputs


def test_userdata_uses_sub_map_and_renders_valid_multipart_under_16kb():
    tpl = _load_template()
    inst = next(iter(_resources_of_type(tpl, "AWS::EC2::Instance").values()))["Properties"]
    sub_list = inst["UserData"]["Fn::Base64"]["Fn::Sub"]
    assert isinstance(sub_list, list) and len(sub_list) == 2
    sub_body, sub_map = sub_list
    assert sub_map["CloudInitConfig"] == CLOUD_INIT_PATH.read_text(encoding="utf-8")
    assert "${distro_codename}" in sub_map["CloudInitConfig"]
    assert "${authkey_file}" in sub_map["CloudInitConfig"]

    rendered = sub_body.replace("${TailscaleAuthKey}", "tskey-auth-" + "x" * 48).replace(
        "${CloudInitConfig}", sub_map["CloudInitConfig"]
    )
    raw_bytes = rendered.encode("utf-8")
    assert len(raw_bytes) < USERDATA_LIMIT_BYTES

    msg = email.message_from_bytes(raw_bytes)
    assert msg.is_multipart()
    parts = [p for p in msg.walk() if p.get_content_maintype() != "multipart"]
    assert [p.get_content_type() for p in parts] == ["text/cloud-boothook", "text/cloud-config"]
    assert "/run/bastion-tailscale-authkey" in parts[0].get_payload()
    assert yaml.safe_load(parts[1].get_payload())["hostname"] == "bastion-vm"


def test_cloud_init_packages_security_and_settings():
    cfg = _load_cloud_init()
    files = _file_map(cfg)

    raw_ci = CLOUD_INIT_PATH.read_text(encoding="utf-8")
    assert not re.search(r"(curl|wget)[^\n]*\|\s*(ba)?sh", raw_ci)
    assert 'Acquire::ForceIPv6 "true";' in files["/etc/apt/apt.conf.d/99force-ipv6"]["content"]

    daemon = json.loads(files["/etc/docker/daemon.json"]["content"])
    assert daemon["log-opts"] == {"max-size": "10m", "max-file": "3"}
    assert daemon["live-restore"] is True

    assert "SystemMaxUse=200M" in files["/etc/systemd/journald.conf.d/size.conf"]["content"]

    sysctl = files["/etc/sysctl.d/90-bastion.conf"]["content"]
    assert "vm.swappiness=10" in sysctl
    assert "net.ipv6.conf.all.forwarding=1" in sysctl
    assert "net.ipv6.conf.all.accept_ra=2" in sysctl

    unattended = files["/etc/apt/apt.conf.d/52bastion-unattended-upgrades"]["content"]
    assert 'Unattended-Upgrade::Automatic-Reboot "true";' in unattended
    assert 'Unattended-Upgrade::Automatic-Reboot-Time "04:30";' in unattended
    assert "origin=Tailscale" in unattended

    pkgs = set(cfg["packages"])
    assert {"unattended-upgrades", "docker.io", "docker-compose-v2", "curl", "jq"} <= pkgs

    # Every added apt deb line must use signed-by pointing to /etc/apt/keyrings.
    deb_lines = re.findall(r"deb\s+\[[^\]]*\]\s+\S+\s+\S+\s+\S+|deb\s+https?://\S+", raw_ci)
    assert len(deb_lines) >= 1
    for line in deb_lines:
        assert "signed-by=/etc/apt/keyrings/" in line

    boot = files["/usr/local/sbin/bastion-bootstrap.sh"]["content"]
    assert "set -euo pipefail" in boot
    assert "fallocate -l 1G /swapfile" in boot
    assert "usermod -aG docker ubuntu" in boot
    assert "install -d -m 0700 -o ubuntu -g ubuntu /opt/bastion" in boot
    assert '--auth-key="file:${authkey_file}"' in boot
    assert "--ssh" in boot
    assert "--accept-dns=false" in boot
    assert "--hostname=bastion-vm" in boot
    assert "--advertise-tags=tag:bastion-vm" in boot
    assert 'rm -f "$authkey_file"' in boot
    assert "ssh.socket" not in boot
    assert "systemctl disable" not in boot
    # The console and ntfy ports must match what docker-compose.aws.yml publishes.
    compose = (REPO / "deploy" / "docker-compose.aws.yml").read_text(encoding="utf-8")
    for https, port in (("443", "8787"), ("8443", "8090")):
        # Bounded and not fatal: a refusal must not stop the server from becoming ready.
        serve = (f"timeout 60 tailscale serve --yes --bg --https={https} 'http://[::1]:{port}' \\\n"
                 "  || echo")
        assert f'"[::1]:{port}:' in compose
        assert (boot.index("tailscale status --json") < boot.index(serve)
                < boot.index("/var/lib/bastion-ready"))


def test_create_aws_dry_run_never_calls_aws(tmp_path):
    proc, calls, leftovers = _run_create_script(tmp_path, ["--dry-run"])
    assert proc.returncode == 0, proc.stderr
    assert calls == []
    assert leftovers == []
    assert "rendered template:" in proc.stdout
    assert "rendered UserData:" in proc.stdout


def test_create_aws_wrong_account_stops_before_create(tmp_path):
    proc, calls, leftovers = _run_create_script(tmp_path, [], stdin="999999999999\n")
    assert proc.returncode != 0
    assert leftovers == []
    assert [c[:2] for c in calls] == [["sts", "get-caller-identity"]]


def test_create_aws_refuses_existing_stack(tmp_path):
    proc, calls, leftovers = _run_create_script(
        tmp_path, [], stdin="111122223333\n", mode="exists"
    )
    assert proc.returncode != 0
    assert leftovers == []
    assert all(c[:2] != ["cloudformation", "create-stack"] for c in calls)


def test_create_aws_happy_path_hides_key_and_cleans_up(tmp_path):
    secret = "tskey-auth-supersecretvalue123"
    proc, calls, leftovers = _run_create_script(
        tmp_path, [], stdin=f"111122223333\n{secret}\n\n"
    )
    assert proc.returncode == 0, proc.stderr
    assert leftovers == []
    assert secret not in proc.stdout
    assert secret not in proc.stderr
    assert all(secret not in " ".join(c) for c in calls)
    create_calls = [c for c in calls if c[:2] == ["cloudformation", "create-stack"]]
    assert len(create_calls) == 1
    assert "--enable-termination-protection" in create_calls[0]
    assert "revoke" in proc.stdout.lower()


def test_create_aws_cleans_up_on_validation_failure(tmp_path):
    secret = "tskey-auth-failsecret456"
    proc, calls, leftovers = _run_create_script(
        tmp_path, [], stdin=f"111122223333\n{secret}\n\n", mode="validate_fail"
    )
    assert proc.returncode != 0
    assert leftovers == []
    assert secret not in proc.stdout
    assert secret not in proc.stderr
    assert all(secret not in " ".join(c) for c in calls)
    assert all(c[:2] != ["cloudformation", "create-stack"] for c in calls)


def test_create_aws_stops_when_interrupted(tmp_path):
    proc, calls, leftovers = _run_create_script(
        tmp_path, [], stdin="111122223333\ntskey-auth-abc\n\n", mode="interrupted"
    )
    assert proc.returncode == 130
    assert leftovers == []
    assert all(c[:2] != ["cloudformation", "create-stack"] for c in calls)


def test_no_secrets_account_ids_or_private_details():
    for path in (TEMPLATE_PATH, CLOUD_INIT_PATH, CREATE_SCRIPT_PATH):
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"tskey-auth-[A-Za-z0-9]{12,}", text), f"possible key in {path}"
        assert not re.search(r"\b\d{12}\b", text), f"possible AWS account id in {path}"
        assert not re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text)
        assert ".ts.net" not in text
        assert "/Users/" not in text
        assert "\u2014" not in text
