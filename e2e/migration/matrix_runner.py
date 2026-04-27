#!/usr/bin/env python3

from __future__ import annotations

import json
import os
import shutil
import subprocess
import textwrap
from dataclasses import dataclass
from pathlib import Path


ROOT_DIR = Path(__file__).resolve().parents[2]
MATRIX_ROOT = ROOT_DIR / "e2e" / "migration" / "matrix_workdirs"
PROVIDER_BIN_DIR = ROOT_DIR / "dist" / "local-tls"


@dataclass(frozen=True)
class Scenario:
    name: str
    description: str
    ca_key_block: str
    leaf_key_block: str
    ca_key_attr: str
    leaf_key_attr: str
    self_subject_block: str
    self_extra_attrs: str
    csr_subject_block: str
    csr_extra_attrs: str
    locally_signed_extra_attrs: str


SCENARIOS = [
    Scenario(
        name="basic_rsa_chain",
        description="Basic RSA chain with simple subjects and server auth leaf certificate.",
        ca_key_block="""
resource "tls_private_key" "ca" {
  algorithm = "RSA"
  rsa_bits  = 2048
}
""",
        leaf_key_block="""
resource "tls_private_key" "leaf" {
  algorithm = "RSA"
  rsa_bits  = 2048
}
""",
        ca_key_attr="private_key_pem",
        leaf_key_attr="private_key_pem",
        self_subject_block="""
  subject {
    common_name  = "ca.basic.example.test"
    organization = "Example Corp"
  }
""",
        self_extra_attrs="",
        csr_subject_block="""
  subject {
    common_name  = "leaf.basic.example.test"
    organization = "Example Corp"
  }
""",
        csr_extra_attrs="""
  dns_names = ["leaf.basic.example.test"]
""",
        locally_signed_extra_attrs="""
  allowed_uses = [
    "key_encipherment",
    "digital_signature",
    "server_auth",
  ]
""",
    ),
    Scenario(
        name="rsa_pkcs8_chain",
        description="RSA chain using PKCS8 PEM inputs for CA, CSR, and locally signed certificate.",
        ca_key_block="""
resource "tls_private_key" "ca" {
  algorithm = "RSA"
  rsa_bits  = 3072
}
""",
        leaf_key_block="""
resource "tls_private_key" "leaf" {
  algorithm = "RSA"
  rsa_bits  = 3072
}
""",
        ca_key_attr="private_key_pem_pkcs8",
        leaf_key_attr="private_key_pem_pkcs8",
        self_subject_block="""
  subject {
    common_name  = "ca.pkcs8.example.test"
    organization = "PKCS8 Example Corp"
  }
""",
        self_extra_attrs="""
  set_subject_key_id = true
""",
        csr_subject_block="""
  subject {
    common_name  = "leaf.pkcs8.example.test"
    organization = "PKCS8 Example Corp"
  }
""",
        csr_extra_attrs="""
  dns_names = ["leaf.pkcs8.example.test"]
""",
        locally_signed_extra_attrs="""
  allowed_uses = [
    "key_encipherment",
    "digital_signature",
    "server_auth",
    "client_auth",
  ]
""",
    ),
    Scenario(
        name="ed25519_chain",
        description="ED25519 CA, CSR, and locally signed certificate.",
        ca_key_block="""
resource "tls_private_key" "ca" {
  algorithm = "ED25519"
}
""",
        leaf_key_block="""
resource "tls_private_key" "leaf" {
  algorithm = "ED25519"
}
""",
        ca_key_attr="private_key_pem",
        leaf_key_attr="private_key_pem",
        self_subject_block="""
  subject {
    organization = "ED25519 Example Corp"
  }
""",
        self_extra_attrs="",
        csr_subject_block="""
  subject {
    common_name = "leaf.ed25519.example.test"
  }
""",
        csr_extra_attrs="""
  dns_names = ["leaf.ed25519.example.test"]
""",
        locally_signed_extra_attrs="""
  allowed_uses = [
    "server_auth",
    "client_auth",
  ]
""",
    ),
    Scenario(
        name="ecdsa_p521_chain",
        description="ECDSA P521 CA and leaf setup with subject key identifiers enabled.",
        ca_key_block="""
resource "tls_private_key" "ca" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P521"
}
""",
        leaf_key_block="""
resource "tls_private_key" "leaf" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P521"
}
""",
        ca_key_attr="private_key_pem",
        leaf_key_attr="private_key_pem",
        self_subject_block="""
  subject {
    organization = "ECDSA Example Corp"
  }
""",
        self_extra_attrs="""
  set_subject_key_id   = true
  set_authority_key_id = true
""",
        csr_subject_block="""
  subject {
    common_name = "leaf.ecdsa.example.test"
  }
""",
        csr_extra_attrs="""
  dns_names = ["leaf.ecdsa.example.test"]
""",
        locally_signed_extra_attrs="""
  set_subject_key_id = true
  allowed_uses = [
    "server_auth",
    "client_auth",
  ]
""",
    ),
    Scenario(
        name="mixed_rsa_ca_ecdsa_leaf",
        description="Mixed algorithms with an RSA CA signing an ECDSA P384 leaf CSR.",
        ca_key_block="""
resource "tls_private_key" "ca" {
  algorithm = "RSA"
  rsa_bits  = 4096
}
""",
        leaf_key_block="""
resource "tls_private_key" "leaf" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P384"
}
""",
        ca_key_attr="private_key_pem",
        leaf_key_attr="private_key_pem",
        self_subject_block="""
  subject {
    common_name  = "ca.mixed.example.test"
    organization = "Mixed Example Corp"
  }
""",
        self_extra_attrs="""
  set_subject_key_id = true
""",
        csr_subject_block="""
  subject {
    common_name  = "leaf.mixed.example.test"
    organization = "Mixed Example Corp"
  }
""",
        csr_extra_attrs="""
  dns_names = ["leaf.mixed.example.test"]
  uris      = ["spiffe://example-trust-domain/leaf-mixed"]
""",
        locally_signed_extra_attrs="""
  allowed_uses = [
    "digital_signature",
    "server_auth",
  ]
""",
    ),
    Scenario(
        name="rich_subjects_and_sans",
        description="Rich subject fields, DNS/IP/URI SANs, early renewal, and CA path length.",
        ca_key_block="""
resource "tls_private_key" "ca" {
  algorithm = "RSA"
  rsa_bits  = 2048
}
""",
        leaf_key_block="""
resource "tls_private_key" "leaf" {
  algorithm = "ED25519"
}
""",
        ca_key_attr="private_key_pem",
        leaf_key_attr="private_key_pem_pkcs8",
        self_subject_block="""
  subject {
    common_name         = "ca.rich.example.test"
    organization        = "Example, Inc"
    organizational_unit = "Department of Terraform Testing"
    street_address      = ["5879 Cotton Link"]
    locality            = "Pirate Harbor"
    province            = "CA"
    country             = "US"
    postal_code         = "95559-1227"
    serial_number       = "2"
  }
""",
        self_extra_attrs="""
  dns_names             = ["ca.rich.example.test", "alt-ca.rich.example.test"]
  ip_addresses          = ["127.0.0.10", "127.0.0.11"]
  uris                  = ["spiffe://example-trust-domain/ca", "spiffe://example-trust-domain/ca2"]
  early_renewal_hours   = 24
  set_subject_key_id    = true
  set_authority_key_id  = true
  max_path_length       = 2
""",
        csr_subject_block="""
  subject {
    common_name         = "leaf.rich.example.test"
    organization        = "Example, Inc"
    organizational_unit = "Department of Terraform Testing"
    street_address      = ["5879 Cotton Link"]
    locality            = "Pirate Harbor"
    province            = "CA"
    country             = "US"
    postal_code         = "95559-1227"
    serial_number       = "3"
  }
""",
        csr_extra_attrs="""
  dns_names    = ["leaf.rich.example.test", "leaf2.rich.example.test"]
  ip_addresses = ["127.0.0.20", "127.0.0.21"]
  uris         = ["spiffe://example-trust-domain/workload", "spiffe://example-trust-domain/workload2"]
""",
        locally_signed_extra_attrs="""
  early_renewal_hours = 24
  set_subject_key_id  = true
  allowed_uses = [
    "server_auth",
    "client_auth",
    "content_commitment",
  ]
""",
    ),
    Scenario(
        name="no_subject_with_sans",
        description="Minimal-subject CA and SAN-heavy CSR with no subject identity on the request.",
        ca_key_block="""
resource "tls_private_key" "ca" {
  algorithm = "ED25519"
}
""",
        leaf_key_block="""
resource "tls_private_key" "leaf" {
  algorithm = "ED25519"
}
""",
        ca_key_attr="private_key_pem",
        leaf_key_attr="private_key_pem",
        self_subject_block="""
  subject {
    organization = "No Subject CA"
  }
""",
        self_extra_attrs="""
  dns_names           = ["ca.nosubject.example.test"]
  ip_addresses        = ["127.0.0.30"]
  uris                = ["spiffe://example-trust-domain/nosubject-ca"]
  set_subject_key_id  = true
""",
        csr_subject_block="""
  subject {}
""",
        csr_extra_attrs="""
  dns_names    = ["leaf.nosubject.example.test"]
  ip_addresses = ["127.0.0.31"]
  uris         = ["spiffe://example-trust-domain/nosubject-leaf"]
""",
        locally_signed_extra_attrs="""
  allowed_uses = [
    "server_auth",
    "client_auth",
  ]
""",
    ),
    Scenario(
        name="ca_pathlen_child_ca",
        description="CA certificate with path length 2 signing a child CA certificate with path length 1.",
        ca_key_block="""
resource "tls_private_key" "ca" {
  algorithm = "RSA"
  rsa_bits  = 2048
}
""",
        leaf_key_block="""
resource "tls_private_key" "leaf" {
  algorithm = "RSA"
  rsa_bits  = 2048
}
""",
        ca_key_attr="private_key_pem",
        leaf_key_attr="private_key_pem",
        self_subject_block="""
  subject {
    common_name  = "ca.pathlen.example.test"
    organization = "PathLen Example Corp"
  }
""",
        self_extra_attrs="""
  max_path_length      = 2
  set_subject_key_id   = true
  set_authority_key_id = true
""",
        csr_subject_block="""
  subject {
    common_name = "child-ca.pathlen.example.test"
  }
""",
        csr_extra_attrs="",
        locally_signed_extra_attrs="""
  is_ca_certificate   = true
  max_path_length     = 1
  set_subject_key_id  = true
  allowed_uses = [
    "cert_signing",
    "crl_signing",
  ]
""",
    ),
]


BASE_TERRAFORM = """
terraform {{
  required_version = ">= 1.11.0"

  required_providers {{
    tls = {{
      source  = "{provider_source}"
      version = "4.2.1"
    }}
  }}
}}
"""


def indented(text: str, spaces: int = 0) -> str:
    value = textwrap.dedent(text).strip("\n")
    if not value:
        return ""
    if spaces:
        return textwrap.indent(value, " " * spaces) + "\n"
    return value + "\n"


def build_legacy_config(scenario: Scenario, provider_source: str) -> str:
    return (
        BASE_TERRAFORM.format(provider_source=provider_source)
        + "\n"
        + indented(scenario.ca_key_block)
        + "\n"
        + "resource \"tls_self_signed_cert\" \"ca\" {\n"
        + f"  private_key_pem       = tls_private_key.ca.{scenario.ca_key_attr}\n"
        + indented(scenario.self_subject_block, 0)
        + indented(scenario.self_extra_attrs, 0)
        + "  validity_period_hours = 8760\n"
        + "  is_ca_certificate     = true\n"
        + "  allowed_uses = [\n"
        + "    \"cert_signing\",\n"
        + "    \"crl_signing\",\n"
        + "  ]\n"
        + "}\n\n"
        + indented(scenario.leaf_key_block)
        + "\n"
        + "resource \"tls_cert_request\" \"leaf\" {\n"
        + f"  private_key_pem = tls_private_key.leaf.{scenario.leaf_key_attr}\n"
        + indented(scenario.csr_subject_block, 0)
        + indented(scenario.csr_extra_attrs, 0)
        + "}\n\n"
        + "resource \"tls_locally_signed_cert\" \"leaf\" {\n"
        + "  cert_request_pem      = tls_cert_request.leaf.cert_request_pem\n"
        + "  ca_cert_pem           = tls_self_signed_cert.ca.cert_pem\n"
        + f"  ca_private_key_pem    = tls_private_key.ca.{scenario.ca_key_attr}\n"
        + "  validity_period_hours = 8760\n"
        + indented(scenario.locally_signed_extra_attrs, 0)
        + "}\n\n"
        + outputs_block()
    )


def build_write_only_config(scenario: Scenario, provider_source: str, ephemeral: bool) -> str:
    key_kind = "ephemeral.tls_private_key" if ephemeral else "tls_private_key"
    resource_kind = "ephemeral" if ephemeral else "resource"
    key_block = (
        f'ephemeral "tls_private_key" "ca" {{\n{textwrap.indent(textwrap.dedent(scenario.ca_key_block).split("{",1)[1].rsplit("}",1)[0].strip(), "  ")}\n}}\n\n'
        f'ephemeral "tls_private_key" "leaf" {{\n{textwrap.indent(textwrap.dedent(scenario.leaf_key_block).split("{",1)[1].rsplit("}",1)[0].strip(), "  ")}\n}}\n\n'
        if ephemeral
        else indented(scenario.ca_key_block) + "\n" + indented(scenario.leaf_key_block) + "\n"
    )
    return (
        BASE_TERRAFORM.format(provider_source=provider_source)
        + "\n"
        + key_block
        + "resource \"tls_self_signed_cert\" \"ca\" {\n"
        + f"  private_key_pem_wo         = {key_kind}.ca.{scenario.ca_key_attr}\n"
        + "  private_key_pem_wo_version = 1\n"
        + indented(scenario.self_subject_block, 0)
        + indented(scenario.self_extra_attrs, 0)
        + "  validity_period_hours = 8760\n"
        + "  is_ca_certificate     = true\n"
        + "  allowed_uses = [\n"
        + "    \"cert_signing\",\n"
        + "    \"crl_signing\",\n"
        + "  ]\n"
        + "}\n\n"
        + "resource \"tls_cert_request\" \"leaf\" {\n"
        + f"  private_key_pem_wo         = {key_kind}.leaf.{scenario.leaf_key_attr}\n"
        + "  private_key_pem_wo_version = 1\n"
        + indented(scenario.csr_subject_block, 0)
        + indented(scenario.csr_extra_attrs, 0)
        + "}\n\n"
        + "resource \"tls_locally_signed_cert\" \"leaf\" {\n"
        + "  cert_request_pem             = tls_cert_request.leaf.cert_request_pem\n"
        + "  ca_cert_pem                  = tls_self_signed_cert.ca.cert_pem\n"
        + f"  ca_private_key_pem_wo        = {key_kind}.ca.{scenario.ca_key_attr}\n"
        + "  ca_private_key_pem_wo_version = 1\n"
        + "  validity_period_hours        = 8760\n"
        + indented(scenario.locally_signed_extra_attrs, 0)
        + "}\n\n"
        + outputs_block()
    )


def outputs_block() -> str:
    return textwrap.dedent(
        """
        output "self_signed_cert_id" {
          value = tls_self_signed_cert.ca.id
        }

        output "self_signed_cert_pem" {
          value     = tls_self_signed_cert.ca.cert_pem
          sensitive = true
        }

        output "csr_id" {
          value = tls_cert_request.leaf.id
        }

        output "csr_pem" {
          value     = tls_cert_request.leaf.cert_request_pem
          sensitive = true
        }

        output "locally_signed_cert_id" {
          value = tls_locally_signed_cert.leaf.id
        }

        output "locally_signed_cert_pem" {
          value     = tls_locally_signed_cert.leaf.cert_pem
          sensitive = true
        }
        """
    ).strip() + "\n"


def write_case_configs(case_dir: Path, scenario: Scenario) -> None:
    (case_dir / "legacy_hashicorp.tf").write_text(build_legacy_config(scenario, "hashicorp/tls"), encoding="utf-8")
    (case_dir / "legacy_local.tf").write_text(build_legacy_config(scenario, "local/tls"), encoding="utf-8")
    (case_dir / "write_only_local.tf").write_text(build_write_only_config(scenario, "local/tls", ephemeral=False), encoding="utf-8")
    (case_dir / "write_only_ephemeral_local.tf").write_text(build_write_only_config(scenario, "local/tls", ephemeral=True), encoding="utf-8")


def terraform_env(terraformrc: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["TF_CLI_CONFIG_FILE"] = str(terraformrc)
    return env


def run(cmd: list[str], cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=cwd, env=env, text=True, capture_output=True, check=True)


def terraform(workdir: Path, terraformrc: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return run(["terraform", f"-chdir={workdir}", *args], cwd=ROOT_DIR, env=terraform_env(terraformrc))


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def save_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def assert_no_resource_changes(plan_json: dict) -> None:
    changes = [(rc["address"], rc["change"]["actions"]) for rc in plan_json.get("resource_changes", []) if rc["change"]["actions"] != ["no-op"]]
    if changes:
        raise AssertionError(f"expected no resource changes after replace-provider, found {changes}")


def assert_write_only_plan(plan_json: dict) -> None:
    allowed_updates = {
        "tls_cert_request.leaf",
        "tls_self_signed_cert.ca",
        "tls_locally_signed_cert.leaf",
    }
    bad = []
    for rc in plan_json.get("resource_changes", []):
        actions = rc["change"]["actions"]
        address = rc["address"]
        if address in allowed_updates:
            if actions != ["update"]:
                bad.append((address, actions))
        elif actions != ["no-op"]:
            bad.append((address, actions))
    if bad:
        raise AssertionError(f"unexpected write-only migration actions: {bad}")


def assert_ephemeral_plan(plan_json: dict) -> None:
    allowed_destroy = {
        "tls_private_key.ca",
        "tls_private_key.leaf",
    }
    bad = []
    for rc in plan_json.get("resource_changes", []):
        actions = rc["change"]["actions"]
        address = rc["address"]
        if address in allowed_destroy:
            if actions != ["delete"]:
                bad.append((address, actions))
        elif actions != ["no-op"]:
            bad.append((address, actions))
    if bad:
        raise AssertionError(f"unexpected ephemeral migration actions: {bad}")


def compare_outputs(before: dict, after: dict) -> None:
    for key in [
        "self_signed_cert_id",
        "self_signed_cert_pem",
        "csr_id",
        "csr_pem",
        "locally_signed_cert_id",
        "locally_signed_cert_pem",
    ]:
        if before[key]["value"] != after[key]["value"]:
            raise AssertionError(f"output changed for {key}")


def assert_write_only_state(state: dict) -> None:
    resources = {
        f"{r['type']}.{r['name']}": r["instances"][0]["attributes"]
        for r in state["resources"]
        if r.get("mode") == "managed"
    }
    if resources["tls_cert_request.leaf"].get("private_key_pem") not in (None, ""):
        raise AssertionError("csr private_key_pem still present after write-only migration")
    if resources["tls_self_signed_cert.ca"].get("private_key_pem") not in (None, ""):
        raise AssertionError("self-signed private_key_pem still present after write-only migration")
    if resources["tls_locally_signed_cert.leaf"].get("ca_private_key_pem") not in (None, ""):
        raise AssertionError("locally signed ca_private_key_pem still present after write-only migration")


def assert_final_state_clean(state: dict) -> None:
    resource_names = [f"{r['type']}.{r['name']}" for r in state["resources"] if r.get("mode") == "managed"]
    if "tls_private_key.ca" in resource_names or "tls_private_key.leaf" in resource_names:
        raise AssertionError("managed tls_private_key resources still present in final state")

    serialized = json.dumps(state)
    for marker in [
        "BEGIN RSA PRIVATE KEY",
        "BEGIN EC PRIVATE KEY",
        "BEGIN PRIVATE KEY",
        "BEGIN OPENSSH PRIVATE KEY",
        "BEGIN ENCRYPTED PRIVATE KEY",
    ]:
        if marker in serialized:
            raise AssertionError(f"final state still contains private key material marker {marker}")

    for resource in state["resources"]:
        if resource.get("mode") != "managed":
            continue
        attrs = resource["instances"][0]["attributes"]
        for key, value in attrs.items():
            if key.endswith("_wo_version"):
                continue
            if "private_key" in key and value not in (None, ""):
                raise AssertionError(f"final state has non-null private key attribute {resource['type']}.{resource['name']}.{key}")


def show_plan_json(workdir: Path, terraformrc: Path, plan_name: str) -> dict:
    result = terraform(workdir, terraformrc, "show", "-json", plan_name)
    return json.loads(result.stdout)


def prepare_case_dir(case_dir: Path) -> tuple[Path, Path]:
    if case_dir.exists():
        shutil.rmtree(case_dir)
    case_dir.mkdir(parents=True)
    workdir = case_dir / "workdir"
    workdir.mkdir()
    terraformrc = case_dir / "terraformrc"
    terraformrc.write_text(
        textwrap.dedent(
            f"""
            provider_installation {{
              dev_overrides {{
                "registry.terraform.io/local/tls" = "{PROVIDER_BIN_DIR}"
              }}

              direct {{}}
            }}
            """
        ).strip()
        + "\n",
        encoding="utf-8",
    )
    return workdir, terraformrc


def write_workdir_config(case_dir: Path, workdir: Path, source_name: str) -> None:
    shutil.copy2(case_dir / source_name, workdir / "main.tf")
    lock = workdir / ".terraform.lock.hcl"
    if lock.exists():
        lock.unlink()


def run_case(scenario: Scenario) -> dict[str, str]:
    case_dir = MATRIX_ROOT / scenario.name
    workdir, terraformrc = prepare_case_dir(case_dir)
    write_case_configs(case_dir, scenario)

    write_workdir_config(case_dir, workdir, "legacy_hashicorp.tf")
    terraform(workdir, terraformrc, "init")
    terraform(workdir, terraformrc, "apply", "-auto-approve")
    before_outputs = json.loads(terraform(workdir, terraformrc, "output", "-json").stdout)

    write_workdir_config(case_dir, workdir, "legacy_local.tf")
    terraform(workdir, terraformrc, "state", "replace-provider", "-auto-approve", "registry.terraform.io/hashicorp/tls", "registry.terraform.io/local/tls")
    terraform(workdir, terraformrc, "plan", "-out=after_replace.tfplan")
    assert_no_resource_changes(show_plan_json(workdir, terraformrc, "after_replace.tfplan"))

    write_workdir_config(case_dir, workdir, "write_only_local.tf")
    terraform(workdir, terraformrc, "plan", "-out=write_only.tfplan")
    assert_write_only_plan(show_plan_json(workdir, terraformrc, "write_only.tfplan"))
    terraform(workdir, terraformrc, "apply", "-auto-approve", "write_only.tfplan")
    after_outputs = json.loads(terraform(workdir, terraformrc, "output", "-json").stdout)
    compare_outputs(before_outputs, after_outputs)
    write_only_state = json.loads(terraform(workdir, terraformrc, "state", "pull").stdout)
    assert_write_only_state(write_only_state)
    detailed = subprocess.run(
        ["terraform", f"-chdir={workdir}", "plan", "-detailed-exitcode"],
        cwd=ROOT_DIR,
        env=terraform_env(terraformrc),
        text=True,
        capture_output=True,
    )
    if detailed.returncode != 0:
        raise AssertionError(f"expected clean plan after write-only migration, got exit code {detailed.returncode}")

    write_workdir_config(case_dir, workdir, "write_only_ephemeral_local.tf")
    terraform(workdir, terraformrc, "plan", "-out=ephemeral.tfplan")
    assert_ephemeral_plan(show_plan_json(workdir, terraformrc, "ephemeral.tfplan"))
    terraform(workdir, terraformrc, "apply", "-auto-approve", "ephemeral.tfplan")
    final_outputs = json.loads(terraform(workdir, terraformrc, "output", "-json").stdout)
    compare_outputs(before_outputs, final_outputs)
    final_state = json.loads(terraform(workdir, terraformrc, "state", "pull").stdout)
    assert_final_state_clean(final_state)
    detailed_final = subprocess.run(
        ["terraform", f"-chdir={workdir}", "plan", "-detailed-exitcode"],
        cwd=ROOT_DIR,
        env=terraform_env(terraformrc),
        text=True,
        capture_output=True,
    )
    if detailed_final.returncode != 0:
        raise AssertionError(f"expected clean plan after ephemeral migration, got exit code {detailed_final.returncode}")

    summary = {
        "name": scenario.name,
        "description": scenario.description,
        "result": "PASS",
    }
    save_json(case_dir / "result.json", summary)
    return summary


def main() -> None:
    if not (PROVIDER_BIN_DIR / "terraform-provider-tls").exists():
        raise SystemExit(f"provider binary not found at {PROVIDER_BIN_DIR / 'terraform-provider-tls'}")

    MATRIX_ROOT.mkdir(parents=True, exist_ok=True)
    results = []
    failures = []
    for scenario in SCENARIOS:
        try:
            results.append(run_case(scenario))
        except Exception as exc:  # noqa: BLE001
            failure = {
                "name": scenario.name,
                "description": scenario.description,
                "result": "FAIL",
                "error": str(exc),
            }
            save_json(MATRIX_ROOT / scenario.name / "result.json", failure)
            results.append(failure)
            failures.append(failure)

    save_json(MATRIX_ROOT / "results.json", {"results": results})

    if failures:
        raise SystemExit(f"{len(failures)} scenarios failed")

    print(json.dumps({"results": results}, indent=2))


if __name__ == "__main__":
    main()
