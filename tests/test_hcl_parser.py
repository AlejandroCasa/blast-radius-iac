"""Tests for the offline HCL2 (.tf) fallback parser."""

import json
import re
from typing import Any

import pytest

from app.engine.analyzer import analyze_payload
from app.engine.graph import node_flags
from app.engine.hcl_parser import (
    Lexer,
    Ref,
    Resolver,
    Unknown,
    parse_expression_source,
    parse_hcl,
    parse_hcl_resources,
    parse_terraform_hcl,
)
from app.engine.scenarios import get_scenario, load_payload
from app.engine.terraform_parser import TerraformPlanError, TfResource
from app.schemas import GraphEdge, GraphNode

IndexedGraph = tuple[dict[str, GraphNode], dict[tuple[str, str], GraphEdge]]

LAMBDA_HCL = """
resource "aws_iam_role" "lambda_exec" {
  name = "acme-orders-api-exec"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{
      Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" },
      Action = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "lambda_inline" {
  name = "acme-orders-api-inline"
  role = aws_iam_role.lambda_exec.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "LegacyBroadAccess", Effect = "Allow",
        Action = ["iam:*", "s3:*", "rds:*"], Resource = "*" },
      { Sid = "ReadDbCredentials", Effect = "Allow",
        Action = "secretsmanager:GetSecretValue", Resource = "*" },
    ]
  })
}

resource "aws_lambda_function" "api" {
  function_name = "acme-orders-api"
  runtime       = "python3.12"
  handler       = "app.handler"
  memory_size   = 1024
  timeout       = 30
  architectures = ["x86_64"]
  role          = aws_iam_role.lambda_exec.arn
  environment {
    variables = {
      EXPORT_BUCKET = "acme-orders-exports"
      DB_SECRET_ID  = "prod/orders/db-credentials"
    }
  }
}

resource "aws_lambda_function_url" "api" {
  function_name      = aws_lambda_function.api.function_name
  authorization_type = "NONE"
  cors {
    allow_origins = ["*"]
    allow_methods = ["*"]
  }
}

resource "aws_s3_bucket" "exports" {
  bucket        = "acme-orders-exports"
  force_destroy = false
}

resource "aws_s3_bucket_acl" "exports" {
  bucket = aws_s3_bucket.exports.id
  acl    = "public-read"
}

resource "aws_secretsmanager_secret" "db" {
  name                    = "prod/orders/db-credentials"
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret_version" "db" {
  secret_id     = aws_secretsmanager_secret.db.id
  secret_string = "managed-by-rotation-lambda"
}

resource "aws_db_instance" "orders" {
  identifier          = "acme-orders-prod"
  engine              = "postgres"
  engine_version      = "16.4"
  instance_class      = "db.m5.large"
  allocated_storage   = 200
  multi_az            = true
  publicly_accessible = false
  storage_encrypted   = true
}
"""


def _values(source: str) -> dict[str, Any]:
    resources = parse_hcl_resources(source)
    assert len(resources) == 1
    return next(iter(resources.values())).values


def _one(body: str) -> dict[str, Any]:
    return _values(f'resource "aws_x" "y" {{\n{body}\n}}')


def _index(graph: tuple[list[GraphNode], list[GraphEdge]]) -> IndexedGraph:
    nodes, edges = graph
    return {n.id: n for n in nodes}, {(e.source, e.target): e for e in edges}


# --------------------------------------------------------------------------- #
# Semantic parity with ``terraform show -json``
# --------------------------------------------------------------------------- #


def test_hcl_matches_terraform_json_scores_flags_and_costs() -> None:
    json_result = analyze_payload(
        load_payload(get_scenario("public-s3-overprivileged-lambda"))
    )
    hcl_result = analyze_payload(LAMBDA_HCL)
    assert hcl_result.source_format == "terraform_hcl"
    hcl_nodes = {node.id: node for node in hcl_result.nodes}
    assert len(hcl_nodes) == len(json_result.nodes)
    for node in json_result.nodes:
        twin = hcl_nodes[node.id.removeprefix("module.data.")]
        assert twin.risk_score == node.risk_score, node.id
        assert twin.exposure == node.exposure, node.id
        assert node_flags(twin) == node_flags(node), node.id
        assert twin.monthly_cost_usd == node.monthly_cost_usd, node.id
    hcl_finops, json_finops = hcl_result.finops, json_result.finops
    assert hcl_finops.total_monthly_cost_usd == json_finops.total_monthly_cost_usd
    assert hcl_finops.potential_savings_usd == json_finops.potential_savings_usd
    assert hcl_result.findings_count == json_result.findings_count


def test_hcl_graph_edges_follow_references_and_policies() -> None:
    nodes, edges = _index(parse_terraform_hcl(LAMBDA_HCL))
    role, policy = "aws_iam_role.lambda_exec", "aws_iam_role_policy.lambda_inline"
    assert edges[(role, policy)].relation == "grants"
    assert edges[("aws_lambda_function.api", role)].relation == "assumes"
    url = ("aws_lambda_function_url.api", "aws_lambda_function.api")
    assert edges[url].relation == "exposes"
    assert edges[(policy, "aws_s3_bucket.exports")].relation == "writes"
    assert edges[(policy, "aws_db_instance.orders")].is_attack_vector
    assert "public_bucket" in node_flags(nodes["aws_s3_bucket.exports"])


def test_lambda_environment_block_becomes_list_of_objects() -> None:
    resources = parse_hcl_resources(LAMBDA_HCL)
    function = resources["aws_lambda_function.api"]
    assert function.values["environment"] == [
        {
            "variables": {
                "EXPORT_BUCKET": "acme-orders-exports",
                "DB_SECRET_ID": "prod/orders/db-credentials",
            }
        }
    ]
    assert "role" not in function.values
    assert function.refs == {"aws_iam_role.lambda_exec"}


# --------------------------------------------------------------------------- #
# Syntax coverage
# --------------------------------------------------------------------------- #


def test_comments_and_non_resource_blocks_are_skipped() -> None:
    source = """
    # hash comment
    // slash comment
    /* block
       comment */
    terraform { required_version = ">= 1.6" }
    provider "aws" { region = "us-east-1" }
    variable "name" { default = "x" }
    locals { tags = { a = 1 } }
    data "aws_iam_policy_document" "trust" { statement { actions = ["*"] } }
    module "vpc" { source = "./vpc" }
    output "id" { value = aws_s3_bucket.b.id }
    resource "aws_s3_bucket" "b" { bucket = "kept" } # trailing
    """
    resources = parse_hcl_resources(source)
    assert list(resources) == ["aws_s3_bucket.b"]
    assert resources["aws_s3_bucket.b"].values == {"bucket": "kept"}


def test_scalars_strings_and_escapes() -> None:
    values = _one(r"""
        text    = "say \"hi\"\n\ttab \\ é \U0001F512"
        literal = "keep $${this} and %%{that}"
        int_val = 42
        float_v = 2.5
        exp_val = 1e3
        neg     = -7
        yes     = true
        no      = false
        nothing = null
        """)
    assert values["text"] == 'say "hi"\n\ttab \\ é \U0001f512'
    assert values["literal"] == "keep ${this} and %{that}"
    assert values["int_val"] == 42
    assert values["float_v"] == 2.5
    assert values["exp_val"] == 1000.0
    assert values["neg"] == -7
    assert values["yes"] is True
    assert values["no"] is False
    assert "nothing" not in values


def test_lists_maps_and_nested_blocks_accumulate() -> None:
    values = _one("""
        list   = [1, "two", [3], { four = 4 },]
        empty  = []
        object = { plain = 1, "quoted key" = 2, colon: 3, 4 = "four", (var.k) = 5 }
        ingress {
          from_port   = 5432
          to_port     = 5432
          cidr_blocks = ["0.0.0.0/0"]
        }
        ingress {
          from_port = 22
          to_port   = 22
        }
        """)
    assert values["list"] == [1, "two", [3], {"four": 4}]
    assert values["empty"] == []
    assert values["object"]["quoted key"] == 2
    assert values["object"]["colon"] == 3
    assert values["object"]["4"] == "four"
    assert len(values["object"]) == 5
    assert [rule["from_port"] for rule in values["ingress"]] == [5432, 22]


def test_nested_ingress_blocks_drive_security_group_flags() -> None:
    source = """
    resource "aws_security_group" "db" {
      name = "db-sg"
      ingress {
        from_port   = 5432
        to_port     = 5432
        cidr_blocks = ["0.0.0.0/0"]
      }
      ingress {
        from_port   = 22
        to_port     = 22
        cidr_blocks = ["10.0.0.0/8"]
      }
    }
    """
    nodes, _ = _index(parse_terraform_hcl(source))
    group = nodes["aws_security_group.db"]
    assert group.exposure == "public"
    assert {"open_security_group", "open_database_port"} <= set(node_flags(group))
    assert group.metadata["open_sensitive_ports"] == "5432"


def test_heredocs_plain_and_indented() -> None:
    values = _one("""
        plain = <<EOF
  keep indentation
EOF
        dedented = <<-POLICY
          {
            "bucket": "${aws_s3_bucket.b.bucket}"
          }
          POLICY
        """)
    assert values["plain"] == "  keep indentation\n"
    assert json.loads(values["dedented"]) == {"bucket": "${aws_s3_bucket.b.bucket}"}
    assert values["dedented"].startswith("{\n")


def test_jsonencode_policy_drives_iam_flags() -> None:
    source = """
    resource "aws_iam_policy" "admin" {
      name   = "admin"
      policy = jsonencode({
        Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
      })
    }
    """
    nodes, _ = _index(parse_terraform_hcl(source))
    flags = set(node_flags(nodes["aws_iam_policy.admin"]))
    assert flags == {
        "wildcard_iam_action",
        "wildcard_iam_resource",
        "iam_privilege_escalation",
    }


def test_heredoc_policy_document_is_parsed() -> None:
    source = """
    resource "aws_iam_role_policy" "p" {
      policy = <<EOT
{"Statement":[{"Effect":"Allow","Action":"iam:PassRole","Resource":"*"}]}
EOT
    }
    """
    nodes, _ = _index(parse_terraform_hcl(source))
    assert "iam_privilege_escalation" in node_flags(nodes["aws_iam_role_policy.p"])


# --------------------------------------------------------------------------- #
# References
# --------------------------------------------------------------------------- #

REFERENCE_STACK = """
resource "aws_s3_bucket" "data" {
  bucket = "acme-data"
}
resource "aws_security_group" "db" {
  name = "db-sg"
}
resource "aws_iam_role" "app" {
  name = "app-role"
}
resource "aws_kms_key" "k" {
  description = "no name"
}
resource "aws_iam_role_policy" "app" {
  role   = aws_iam_role.app.id
  policy = jsonencode({
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = ["${aws_s3_bucket.data.arn}/*", "${aws_iam_role.app.arn}"]
    }]
  })
}
resource "aws_instance" "web" {
  vpc_security_group_ids = [aws_security_group.db.id]
  user_data   = "bucket=${aws_s3_bucket.data.bucket} key=${aws_kms_key.k.id}"
  depends_on  = [aws_kms_key.k]
  count       = var.enabled ? 1 : 0
  ami         = data.aws_ami.ubuntu.id
  tags        = { Name = "web-${var.env}" }
  subnet_id   = aws_subnet.missing.id
  first       = aws_s3_bucket.data[0].bucket
  splat       = aws_s3_bucket.data[*].bucket
  flag        = !true
  lifecycle {
    create_before_destroy = true
  }
}
"""


@pytest.fixture(scope="module")
def reference_resources() -> dict[str, TfResource]:
    return parse_hcl_resources(REFERENCE_STACK)


def test_reference_extraction_maps_into_refs(
    reference_resources: dict[str, TfResource],
) -> None:
    policy = reference_resources["aws_iam_role_policy.app"]
    assert policy.refs == {"aws_iam_role.app", "aws_s3_bucket.data"}
    web = reference_resources["aws_instance.web"]
    assert web.refs == {"aws_security_group.db", "aws_s3_bucket.data", "aws_kms_key.k"}


def test_references_resolve_literals_and_computed_attributes(
    reference_resources: dict[str, TfResource],
) -> None:
    policy = reference_resources["aws_iam_role_policy.app"]
    assert policy.values["role"] == "app-role"
    document = json.loads(policy.values["policy"])
    assert document["Statement"][0]["Resource"] == [
        "arn:aws:s3:::acme-data/*",
        "${aws_iam_role.app.arn}",
    ]
    web = reference_resources["aws_instance.web"].values
    assert web["vpc_security_group_ids"] == ["db-sg"]
    assert web["user_data"] == "bucket=acme-data key=${aws_kms_key.k.id}"
    assert web["tags"] == {"Name": "web-${var.env}"}
    assert web["first"] == "acme-data"
    assert web["splat"] == "acme-data"
    for dropped in ("count", "depends_on", "lifecycle", "ami", "subnet_id", "flag"):
        assert dropped not in web


def test_policy_edges_use_resolved_bucket_arn() -> None:
    _, edges = _index(parse_terraform_hcl(REFERENCE_STACK))
    edge = edges[("aws_iam_role_policy.app", "aws_s3_bucket.data")]
    assert edge.relation == "reads"
    assert edge.label == "s3:GetObject"
    assert edges[("aws_iam_role.app", "aws_iam_role_policy.app")].relation == "grants"


def test_dynamic_expressions_are_unknown_but_keep_refs() -> None:
    source = """
    resource "aws_s3_bucket" "a" { bucket = "a" }
    resource "aws_x" "y" {
      cond    = aws_s3_bucket.a.bucket == "a" ? "yes" : "no"
      math    = 1 + 2 * 3
      neg_ref = -aws_s3_bucket.a.bucket
      for_l   = [for b in aws_s3_bucket.a.tags : upper(b)]
      for_m   = { for k, v in var.m : k => v... }
      called  = lookup(aws_s3_bucket.a.tags, "x", "y")
      listed  = tolist(["keep"])
      encoded = jsonencode(1, 2)
      paren   = (aws_s3_bucket.a.bucket)
      member  = aws_s3_bucket.a.tags["env"]
      call_on = upper("x").y
      dynamic "setting" {
        for_each = var.settings
        content { name = setting.value }
      }
    }
    """
    resource = parse_hcl_resources(source)["aws_x.y"]
    assert resource.values == {"listed": ["keep"], "paren": "a"}
    assert resource.refs == {"aws_s3_bucket.a"}


def test_cyclic_references_terminate() -> None:
    source = """
    resource "aws_x" "a" { name = aws_x.b.name }
    resource "aws_x" "b" { name = aws_x.a.name }
    """
    resources = parse_hcl_resources(source)
    assert "name" not in resources["aws_x.a"].values
    assert resources["aws_x.a"].refs == {"aws_x.b"}


def test_resolver_lookup_of_bare_and_unknown_paths() -> None:
    resolver = Resolver({"aws_x.a": {"name": "n", "flag": True}})
    assert resolver.lookup("aws_x.a", 0) is None
    assert resolver.lookup("aws_x.missing.name", 0) is None
    assert resolver.lookup("aws_x.a.arn", 0) is None
    assert resolver.lookup("aws_x.a.other", 0) is None
    assert resolver.lookup("aws_x.a.id", 0) == "n"
    refs: set[str] = set()
    template = parse_expression_source('"${aws_x.a.flag}"', 1)
    assert resolver.resolve(template, refs, 0) == "true"
    assert refs == {"aws_x.a.flag"}


def test_expression_model_for_traversals() -> None:
    assert parse_expression_source("aws_x.a[0].b", 1) == Ref("aws_x.a[0].b")
    assert parse_expression_source('aws_x.a["k"].b', 1) == Ref("aws_x.a[k].b")
    assert parse_expression_source("aws_x.a[*].b", 1) == Ref("aws_x.a[*].b")
    assert parse_expression_source("aws_x.a[var.i].b", 1) == Ref("aws_x.a[*].b")
    assert parse_expression_source("!x", 1) == Unknown((Ref("x"),))
    assert parse_expression_source("-1.5", 1) == -1.5


def test_parse_hcl_exposes_blocks_and_attributes() -> None:
    body = parse_hcl('top = 1\nresource "a" "b" {\n  inner { x = 1 }\n}\n')
    assert body.attributes == {"top": 1}
    block = body.blocks[0]
    assert (block.type, block.labels, block.line) == ("resource", ("a", "b"), 2)
    assert block.body.blocks[0].type == "inner"


def test_lexer_tracks_lines_and_token_kinds() -> None:
    tokens = Lexer('a = "x"\n# c\nb = 2.0').run()
    assert [(t.kind, t.line) for t in tokens] == [
        ("ident", 1),
        ("op", 1),
        ("string", 1),
        ("ident", 3),
        ("op", 3),
        ("number", 3),
        ("eof", 3),
    ]


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("source", "message"),
    [
        ("", "no managed resource blocks"),
        ('variable "x" {}\noutput "y" { value = 1 }', "no managed resource blocks"),
        ('resource "a" "b" {\n  x = 1\n', "unclosed block"),
        ('resource "a" "b" { x = "open }', "unterminated string"),
        ('resource "a" "b" { x = <<EOF\nbody\n}', "unclosed heredoc"),
        ('resource "a" "b" { x = 1 } /* never closed', "unclosed block comment"),
        ('resource "a" { x = 1 }', "need a type and a name"),
        ('resource "a" "b" {}\nresource "a" "b" {}', "duplicate resource 'a.b'"),
        ('resource "a" "b" { x = @ }', "unexpected character '@'"),
        ('resource "a" "b" { x = "\\q" }', "invalid escape"),
        ('resource "a" "b" { x = "\\uZZZZ" }', "invalid unicode escape"),
        ('resource "a" "b" { x = "\\u12" }', "invalid escape"),
        ('resource "a" "b" { x = "${a b}" }', "unexpected token in interpolation"),
        ('resource "a" "b" { x = "${a" }', "unterminated string"),
        ('resource "a" "b" { x = { k 1 } }', "expected '=' or ':'"),
        ('resource "a" "b" { x = { [ = 1 } }', "expected an object key"),
        ('resource "a" "b" { x = [1 2] }', "expected ',' or ']'"),
        ('resource "a" "b" { x = f(1', "expected ',' or ')'"),
        ('resource "a" "b" { x = f(', "expected ')'"),
        ('resource "a" "b" { x = [for v in y : v', "unclosed 'for' expression"),
        ('resource "a" "${b}" { x = 1 }', "labels cannot contain interpolations"),
        ('resource "a" "b" { x = a.( }', "expected an attribute name"),
        ('resource "a" "b" { x = }', "expected an expression"),
        ('resource "a" "b" { x = true ? 1 }', "expected ':'"),
        ('"a" = 1', "expected an attribute or block name"),
        ('resource "a" "b" x', "expected '{'"),
    ],
)
def test_malformed_hcl_raises_terraform_plan_error(source: str, message: str) -> None:
    with pytest.raises(TerraformPlanError, match=re.escape(message)):
        parse_terraform_hcl(source)


def test_syntax_errors_report_line_numbers() -> None:
    with pytest.raises(TerraformPlanError, match=r"line 3"):
        parse_hcl('a = 1\nb = 2\nc = "unterminated\n')


def test_unclosed_interpolation_inside_template_parts() -> None:
    with pytest.raises(TerraformPlanError, match="unclosed template interpolation"):
        Lexer("<<EOF\n${oops\nEOF\n").run()
