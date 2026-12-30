import test from 'node:test';
import assert from 'node:assert/strict';
import { byRule, cpuNow, scanTree } from './helpers.mjs';

const RULE_ID = 'terraform/public-bucket-acl';

test('detects all supported public S3 ACL values', async (t) => {
  const values = ['public-read', 'public-read-write'];

  for (const value of values) {
    const result = await scanTree(t, {
      'main.tf': `resource "aws_s3_bucket" "example" {
  acl = "${value}"
}`,
    });

    const findings = byRule(result, RULE_ID);

    assert.equal(findings.length, 1);
    assert.equal(findings[0].severity, 'critical');
    assert.equal(findings[0].line, 2);
    assert.equal(findings[0].message, `S3 bucket ACL "${value}" grants public access. Remove the public ACL and keep the bucket private.`);
  }
});

test('reports authenticated-read as readable by every AWS account', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_s3_bucket_acl" "example" {
  acl = "authenticated-read"
}`,
  });

  const findings = byRule(result, RULE_ID);

  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 2);
  assert.match(findings[0].message, /every AWS account/);
  assert.doesNotMatch(findings[0].message, /grants public access/);
});

test('does not report ACLs that are not public', async (t) => {
  for (const value of ['"private"', '"log-delivery-write"', '"aws-exec-read"', '"website"', 'var.acl']) {
    const result = await scanTree(t, {
      'main.tf': `resource "aws_s3_bucket_acl" "example" {
  acl = ${value}
}`,
    });

    assert.deepEqual(byRule(result, RULE_ID), [], value);
  }
});

test('detects disabled public ACL blocking', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_s3_bucket_public_access_block" "example" {
  bucket = "example"
  block_public_acls = false
}`,
  });

  const findings = byRule(result, RULE_ID);

  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 3);
});

test('does not flag a private bucket ACL', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_s3_bucket" "example" {
  acl = "private"
}`,
  });

  assert.equal(byRule(result, RULE_ID).length, 0);
});

test('does not flag a public access block with all settings enabled', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_s3_bucket_public_access_block" "example" {
  block_public_acls = true
  block_public_policy = true
  ignore_public_acls = true
  restrict_public_buckets = true
}`,
  });

  assert.equal(byRule(result, RULE_ID).length, 0);
});

test('does not inspect non-Terraform files', async (t) => {
  const result = await scanTree(t, {
    'example.txt': 'acl = "public-read"',
  });

  assert.equal(byRule(result, RULE_ID).length, 0);
});

test('only reads real assignments', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `# acl = "public-read"
/* acl = "public-read"
   acl = "website" */ locals { note = "acl = public-read" }
resource "aws_s3_bucket" "logs" {
  bucket_acl  = "public-read"
  description = "{ acl = \\"public-read\\""
  acl         = var.acl == "public-read" ? "private" : "private"
  policy      = <<-EOT
    acl = "public-read"
  EOT
  acl = "private" // acl = "public-read"
}
`,
  });
  assert.deepEqual(byRule(result, RULE_ID), []);
});

test('ties block_public_acls to its own resource', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_s3_bucket_public_access_block" "a" { block_public_acls = false }
module "bucket" {
  block_public_acls = false
}
resource "aws_s3_bucket_public_access_block" "b"  {
  bucket            = "\${var.name}"
  block_public_acls = false
}
resource "aws_s3_bucket_acl" "c" { acl = "public-read" }
`,
  });
  assert.deepEqual(byRule(result, RULE_ID).map((f) => [f.line, f.column]), [[1, 52], [7, 3], [9, 36]]);
});

test('reports a public ACL that goes to a module or an object', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `module "bucket" {
  source = "terraform-aws-modules/s3-bucket/aws"
  acl    = "public-read"
}
resource "aws_s3_object" "page" {
  acl = "public-read"
}
`,
  });
  assert.deepEqual(byRule(result, RULE_ID).map((f) => f.line), [3, 6]);
});

const ACCESS = 'aws_s3_bucket_public_access_block';

test('reads every way to write the head of a block', async (t) => {
  const heads = [
    `resource "${ACCESS}" "x" {`,
    `resource ${ACCESS} x {`,
    `resource "${ACCESS}" "x"{`,
    `resource/* a */"${ACCESS}" /* b */ "x" /* c */ {`,
    `resource "${ACCESS}" "x" { # comment`,
    `resource "${ACCESS}" "x" /* two\nlines */ {`,
  ];
  for (const head of heads) {
    const result = await scanTree(t, { 'main.tf': `${head}\n  block_public_acls = false\n}\n` });
    assert.equal(byRule(result, RULE_ID).length, 1, head);
  }
  const others = [
    `data "${ACCESS}" "x" {`,
    `resource "aws_other" "${ACCESS}" {`,
    `resource "aws_other" "x" {\n  nested "${ACCESS}" {`,
    `${ACCESS} "x" {`,
  ];
  for (const head of others) {
    const result = await scanTree(t, { 'main.tf': `${head}\n  block_public_acls = false\n}\n` });
    assert.deepEqual(byRule(result, RULE_ID), [], head);
  }
});

test('reads on behind strings with an interpolation', async (t) => {
  const values = [
    '"${file("${path.module}/*.sh")}"',
    '"${join("/*", ["a", "}"])}"',
    '"${{ a = "{" }["a"]}/*"',
    '"%{ if var.a == "/*" }x%{ else }{%{ endif }"',
    '"$${ /* {"',
    '"\\" /* {"',
    '"${\n  var.a /* } */\n}/*"',
    '"${upper("${lower("${var.a}//")}#")}"',
  ];
  for (const value of values) {
    const text = `locals {\n  s = ${value}\n}\nresource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n`;
    const result = await scanTree(t, { 'main.tf': text });
    const line = text.split('\n').length - 2;
    assert.deepEqual(byRule(result, RULE_ID).map((f) => [f.line, f.column]), [[line, 3]], value);
  }
});

test('ignores settings in strings, interpolations and heredocs', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_instance" "x" {
  a = "acl = \\"public-read\\""
  b = "\${jsonencode({ acl = "public-read" })}"
  c = <<-END-TEXT
    acl = "public-read"
    "
    END-TEXT
  d = <<EOT
  EOT acl = "public-read"
EOT
  e      = other.acl == "public-read"
  my-acl = "public-read"
  acl    = var.acl
  acl    = "\${var.a}public-read"
}
`,
  });
  assert.deepEqual(byRule(result, RULE_ID), []);
});

test('reads a value in brackets and one behind a comment', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_s3_bucket" "b" {
  acl = ("public-read")
  acl /* a */ = /* b */ "public-read"
}
module "m" { acl = "public-read" }
`,
  });
  assert.deepEqual(byRule(result, RULE_ID).map((f) => [f.line, f.column]), [[2, 3], [3, 3], [5, 14]]);
});

test('finds settings in the objects of a list', async (t) => {
  const result = await scanTree(t, {
    'main.tf': 'locals {\n  encrypted = [{ acl = "public-read" }]\n  cidr_blocks = [\n    { acl = "public-read" },\n  ]\n}\n',
  });
  assert.deepEqual(byRule(result, RULE_ID).map((f) => [f.line, f.column]), [[2, 18], [4, 7]]);

  const chosen = await scanTree(t, {
    'main.tf': 'resource "aws_s3_bucket_acl" "a" {\n  acl = [{ acl = "public-read" }, { acl = "private" }][1].acl\n}\n',
  });
  assert.deepEqual(byRule(chosen, RULE_ID), []);
});

test('plain and indented heredocs allow an indented delimiter', async (t) => {
  const cases = [
    ['plain spaces', 'resource "aws_s3_bucket" "real" {\n  policy = <<EOT\n  EOT\n  acl = "public-read"\n}\n'],
    ['plain tab and trailing space', 'resource "aws_s3_bucket" "real" {\n  policy = <<EOT\n\tEOT \n  acl = "public-read"\n}\n'],
    ['plain CRLF', 'resource "aws_s3_bucket" "real" {\r\n  policy = <<EOT\r\n  EOT\r\n  acl = "public-read"\r\n}\r\n'],
    ['indented', 'resource "aws_s3_bucket" "real" {\n  policy = <<-EOT\n    EOT\n  acl = "public-read"\n}\n'],
  ];
  for (const [name, text] of cases) {
    const result = await scanTree(t, { 'main.tf': text });
    assert.equal(byRule(result, 'terraform/public-bucket-acl').length, 1, name);
  }
});

// In groups, so that the limit does not depend on how many pieces and rules there are.
const BROKEN_PIECES = [
  '{', '}', '"${', '"', '/*', '/* x', '<<A\n', '<<A', 'resource "a" ', 'a ', 'acl=', 'acl=(', '{acl=x\n', '"${{', '%{', '\\', '<<-A\nB\n', 'acl="${x}"\n',
  'acl=[', 'acl=["a",', 'acl=["a"]\n', 'acl=[[', 'acl=[<<A\n', 'acl=-', 'ingress{cidr_blocks=["::/0"]\n',
];
const GROUP = 7;
for (let from = 0; from < BROKEN_PIECES.length; from += GROUP) {
  test(`stays fast on broken Terraform files, from piece ${from + 1}`, async (t) => {
    const pieces = BROKEN_PIECES.slice(from, from + GROUP);
    const start = cpuNow();
    const result = await scanTree(t, Object.fromEntries(
      pieces.map((piece, index) => [`f${index}.tf`, piece.repeat(Math.floor(900_000 / piece.length))]),
    ));
    assert.ok(!result.diagnostics.some((entry) => entry.code === 'rule-error'));
    assert.ok(cpuNow() - start < 10_000);
  });
}

const EBS_RULE_ID = 'terraform/unencrypted-ebs-volume';

test('flags explicitly unencrypted EBS volumes at the assignment', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_ebs_volume" "data" {
  encrypted = false # explicit opt-out
}
resource "aws_ebs_volume" "other" { encrypted=false }
resource aws_ebs_volume text { encrypted = "false" }
`,
  });
  const findings = byRule(result, EBS_RULE_ID);
  assert.deepEqual(findings.map((f) => [f.line, f.column]), [[2, 3], [4, 37], [5, 32]]);
  assert.equal(findings[0].severity, 'warning');
  assert.equal(findings[0].cwe, 'CWE-311');
  assert.match(findings[0].message, /encrypted = false/);
});

test('keeps encrypted and unspecified EBS volumes clean', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_ebs_volume" "safe" { encrypted = true }
resource "aws_ebs_volume" "default" { size = 10 }
`,
  });
  assert.deepEqual(byRule(result, EBS_RULE_ID), []);
});

test('ignores EBS comments, strings, heredocs, other blocks and expressions', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `# resource "aws_ebs_volume" "comment" { encrypted = false }
/* resource "aws_ebs_volume" "comment" { encrypted = false } */
locals { note = "encrypted = false" }
resource "aws_ebs_volume" "safe" {
  # encrypted = false
  /* encrypted = false */
  encrypted = true // encrypted = false
  note = <<-EOT
    encrypted = false
    resource "aws_ebs_volume" "fake" { encrypted = false }
  EOT
  nested { encrypted = false }
}
resource "aws_instance" "other" { encrypted = false }
module "volume" { encrypted = false }
resource "aws_ebs_volume" "variable" { encrypted = var.encrypted }
data "aws_ebs_volume" "read" { encrypted = false }
resource "aws_ebs_volume" "attribute" { encrypted = false_value }
`,
    'example.txt': 'resource "aws_ebs_volume" "ignored" { encrypted = false }',
  });
  assert.deepEqual(byRule(result, EBS_RULE_ID), []);
});

test('caps EBS findings and preserves direct attributes after nested blocks', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_ebs_volume" "nested" {
  tags = { encrypted = false }
  encrypted = false /* explicit */
}
` + Array.from({ length: 105 }, (_, i) =>
      `resource "aws_ebs_volume" "data_${i}" { encrypted = false }`).join('\n'),
  });
  const findings = byRule(result, EBS_RULE_ID);
  assert.equal(findings.length, 100);
  assert.equal(findings[0].line, 3);
  assert.equal(findings[0].column, 3);
  assert.ok(result.diagnostics.some((d) => d.code === 'finding-limit'));
});

const S3_VERSIONING_RULE_ID = 'terraform/s3-bucket-versioning-disabled';

test('flags S3 buckets and bucket versioning resources that disable versioning', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_s3_bucket" "data" {
  bucket = "my-data-bucket"

  versioning {
    enabled = false
  }
}
resource "aws_s3_bucket" "quoted" { versioning { enabled = "false" } }
resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id

  versioning_configuration {
    status = "Disabled"
  }
}
resource "aws_s3_bucket" "settled" { versioning { enabled = false && var.on } }
`,
  });
  const findings = byRule(result, S3_VERSIONING_RULE_ID);
  assert.deepEqual(findings.map((f) => [f.line, f.column]), [[5, 5], [8, 50], [13, 5], [16, 51]]);
  assert.equal(findings[0].severity, 'warning');
  assert.equal(findings[0].cwe, 'CWE-770');
  assert.match(findings[0].message, /enabled = false/);
  assert.match(findings[2].message, /status = "Disabled"/);
});

test('keeps enabled and unspecified S3 bucket versioning clean', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_s3_bucket" "data" {
  bucket = "my-data-bucket"

  versioning {
    enabled = true
  }
}
resource "aws_s3_bucket" "default" {
  bucket = "no-versioning-block"
}
resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id

  versioning_configuration {
    status = "Enabled"
  }
}
`,
  });
  assert.deepEqual(byRule(result, S3_VERSIONING_RULE_ID), []);
});

test('ignores other blocks, comments, strings, heredocs, data sources and modules', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `# resource "aws_s3_bucket" "comment" { versioning { enabled = false } }
/* resource "aws_s3_bucket" "comment" { versioning { enabled = false } } */
locals { note = "enabled = false" }
resource "aws_s3_bucket" "ttl" {
  bucket = "my-data-bucket"

  versioning {
    enabled = true
  }
  # enabled = false
  ttl {
    enabled = false
  }
  note = <<-EOT
    versioning { enabled = false }
  EOT
}
resource "aws_s3_bucket" "other" {
  lifecycle { enabled = false }
}
resource "aws_s3_bucket" "expression" { versioning { enabled = var.versioning } }
resource "aws_s3_bucket_versioning" "expression" {
  versioning_configuration {
    status = var.status
  }
}
resource "aws_s3_bucket_versioning" "other" {
  versioning_configuration {
    status = "Suspended"
  }
}
resource "aws_instance" "other" { versioning { enabled = false } }
resource "aws_instance" "other" { versioning_configuration { status = "Disabled" } }
module "bucket" { versioning { enabled = false } }
data "aws_s3_bucket" "read" { versioning { enabled = false } }
resource "aws_s3_bucket" "inside_other" { logging { versioning { enabled = false } } }
`,
    'example.txt': 'resource "aws_s3_bucket" "ignored" { versioning { enabled = false } }',
  });
  assert.deepEqual(byRule(result, S3_VERSIONING_RULE_ID), []);
});

test('caps S3 bucket versioning findings at 100 per file', async (t) => {
  const result = await scanTree(t, {
    'main.tf': Array.from({ length: 105 }, (_, i) =>
      `resource "aws_s3_bucket" "data_${i}" { versioning { enabled = false } }`).join('\n'),
  });
  const findings = byRule(result, S3_VERSIONING_RULE_ID);
  assert.equal(findings.length, 100);
  assert.ok(result.diagnostics.some((d) => d.code === 'finding-limit'));
});

const DYNAMODB_PITR_RULE_ID = 'terraform/dynamodb-pitr-disabled';

test('flags DynamoDB tables that explicitly disable point-in-time recovery', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_dynamodb_table" "sessions" {
  name = "sessions"

  point_in_time_recovery {
    enabled = false
  }
}
resource "aws_dynamodb_table" "quoted" { point_in_time_recovery { enabled = "false" } }
`,
  });
  const findings = byRule(result, DYNAMODB_PITR_RULE_ID);
  assert.deepEqual(findings.map((f) => [f.line, f.column]), [[5, 5], [8, 67]]);
  assert.equal(findings[0].severity, 'warning');
  assert.equal(findings[0].cwe, 'CWE-770');
  assert.match(findings[0].message, /enabled = false/);
});

test('keeps enabled and unspecified DynamoDB point-in-time recovery clean', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_dynamodb_table" "safe" {
  name = "safe"

  point_in_time_recovery {
    enabled = true
  }
}
resource "aws_dynamodb_table" "default" {
  name = "default"
}
`,
  });
  assert.deepEqual(byRule(result, DYNAMODB_PITR_RULE_ID), []);
});

test('ignores other blocks, comments, strings, heredocs, data sources and modules', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `# resource "aws_dynamodb_table" "comment" { point_in_time_recovery { enabled = false } }
/* resource "aws_dynamodb_table" "comment" { point_in_time_recovery { enabled = false } } */
locals { note = "enabled = false" }
resource "aws_dynamodb_table" "sessions" {
  name = "sessions"

  # point_in_time_recovery { enabled = false }
  /* point_in_time_recovery { enabled = false } */
  ttl {
    enabled = false
  }
  note = <<-EOT
    point_in_time_recovery { enabled = false }
  EOT
  point_in_time_recovery {
    enabled = true
  }
}
resource "aws_dynamodb_table" "expression" {
  point_in_time_recovery {
    enabled = var.pitr
  }
}
resource "aws_instance" "other" { point_in_time_recovery { enabled = false } }
module "table" { point_in_time_recovery { enabled = false } }
data "aws_dynamodb_table" "read" { point_in_time_recovery { enabled = false } }
resource "aws_dynamodb_table" "inside_other" { replica { point_in_time_recovery { enabled = false } } }
`,
    'example.txt': 'resource "aws_dynamodb_table" "ignored" { point_in_time_recovery { enabled = false } }',
  });
  assert.deepEqual(byRule(result, DYNAMODB_PITR_RULE_ID), []);
});

test('caps DynamoDB point-in-time recovery findings at 100 per file', async (t) => {
  const result = await scanTree(t, {
    'main.tf': Array.from({ length: 105 }, (_, i) =>
      `resource "aws_dynamodb_table" "table_${i}" { point_in_time_recovery { enabled = false } }`).join('\n'),
  });
  const findings = byRule(result, DYNAMODB_PITR_RULE_ID);
  assert.equal(findings.length, 100);
  assert.ok(result.diagnostics.some((d) => d.code === 'finding-limit'));
});

const ELASTICACHE_AT_REST_RULE_ID = 'terraform/elasticache-at-rest-encryption-disabled';

test('flags ElastiCache replication groups that disable at-rest encryption', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_elasticache_replication_group" "cache" {
  replication_group_id = "cache"

  at_rest_encryption_enabled = false
}
resource "aws_elasticache_replication_group" "quoted" { at_rest_encryption_enabled = "false" }
`,
  });
  const findings = byRule(result, ELASTICACHE_AT_REST_RULE_ID);
  assert.equal(findings.length, 2);
  assert.deepEqual(findings.map((f) => [f.line, f.column]), [[4, 3], [6, 57]]);
  assert.equal(findings[0].severity, 'warning');
  assert.equal(findings[0].cwe, 'CWE-311');
  assert.match(findings[0].message, /at_rest_encryption_enabled/);
});

test('keeps enabled, defaulted and unresolved ElastiCache at-rest settings clean', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_elasticache_replication_group" "safe" {
  at_rest_encryption_enabled = true
}
resource "aws_elasticache_replication_group" "defaulted" {
  replication_group_id = "defaulted"
}
resource "aws_elasticache_replication_group" "variable" {
  at_rest_encryption_enabled = var.encrypted
}
`,
  });
  assert.deepEqual(byRule(result, ELASTICACHE_AT_REST_RULE_ID), []);
});

test('ignores ElastiCache at-rest settings in comments, strings, heredocs and other resources', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `# resource "aws_elasticache_replication_group" "comment" { at_rest_encryption_enabled = false }
/* resource "aws_elasticache_replication_group" "comment" { at_rest_encryption_enabled = false } */
locals { note = "at_rest_encryption_enabled = false" }
resource "aws_elasticache_replication_group" "cache" {
  replication_group_id = "cache"

  # at_rest_encryption_enabled = false
  /* at_rest_encryption_enabled = false */
  description = "at_rest_encryption_enabled = false"
  note = <<-EOT
    at_rest_encryption_enabled = false
  EOT
  at_rest_encryption_enabled = true
}
resource "aws_elasticache_cluster" "other" { at_rest_encryption_enabled = false }
resource "aws_elasticache_serverless_cache" "serverless" { at_rest_encryption_enabled = false }
resource "aws_instance" "instance" { at_rest_encryption_enabled = false }
module "cache" { at_rest_encryption_enabled = false }
data "aws_elasticache_replication_group" "read" { at_rest_encryption_enabled = false }
`,
    'example.txt': 'resource "aws_elasticache_replication_group" "ignored" { at_rest_encryption_enabled = false }',
  });
  assert.deepEqual(byRule(result, ELASTICACHE_AT_REST_RULE_ID), []);
});

test('caps ElastiCache at-rest encryption findings at 100 per file', async (t) => {
  const result = await scanTree(t, {
    'main.tf': Array.from({ length: 105 }, (_, i) =>
      `resource "aws_elasticache_replication_group" "cache_${i}" { at_rest_encryption_enabled = false }`).join('\n'),
  });
  const findings = byRule(result, ELASTICACHE_AT_REST_RULE_ID);
  assert.equal(findings.length, 100);
  assert.ok(result.diagnostics.some((d) => d.code === 'finding-limit'));
});

test('reports redis ElastiCache replication groups that leave at-rest encryption out', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_elasticache_replication_group" "cache" {
  replication_group_id = "cache"
  description          = "cache"
  engine               = "redis"
}
`,
  });
  const findings = byRule(result, ELASTICACHE_AT_REST_RULE_ID);
  assert.equal(findings.length, 1);
  assert.deepEqual([findings[0].line, findings[0].column], [1, 1]);
  assert.equal(findings[0].severity, 'warning');
  assert.equal(findings[0].cwe, 'CWE-311');
  assert.match(findings[0].message, /engine "redis"/);
  assert.match(findings[0].message, /at_rest_encryption_enabled/);

  // A written false still stands at the setting, also when the engine is redis.
  const explicit = byRule(await scanTree(t, {
    'main.tf': `resource "aws_elasticache_replication_group" "cache" {
  engine                     = "redis"
  at_rest_encryption_enabled = false
}
`,
  }), ELASTICACHE_AT_REST_RULE_ID);
  assert.equal(explicit.length, 1);
  assert.equal(explicit[0].line, 3);
});

test('keeps redis groups quiet when the engine, the setting or a global group is not sure', async (t) => {
  const cases = [
    ['no engine', '  replication_group_id = "cache"'],
    ['variable engine', '  engine = var.cache_engine'],
    ['valkey engine', '  engine = "valkey"'],
    ['other case', '  engine = "Redis"'],
    ['unquoted engine', '  engine = redis'],
    ['variable setting', '  engine = "redis"\n  at_rest_encryption_enabled = var.encrypt'],
    ['enabled', '  engine = "redis"\n  at_rest_encryption_enabled = true'],
    ['global id', '  engine = "redis"\n  global_replication_group_id = "global"'],
    ['global variable', '  engine = "redis"\n  global_replication_group_id = var.global'],
  ];
  for (const [name, body] of cases) {
    const result = await scanTree(t, {
      'main.tf': `resource "aws_elasticache_replication_group" "cache" {\n${body}\n}\n`,
    });
    assert.deepEqual(byRule(result, ELASTICACHE_AT_REST_RULE_ID), [], name);
  }
});

test('reports only the redis replication group without the setting in a mixed file', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_elasticache_cluster" "memcached" {
  cluster_id = "memcached"
  engine     = "redis"
}
resource "aws_elasticache_replication_group" "safe" {
  replication_group_id = "safe"
  engine               = "valkey"
}
resource "aws_elasticache_replication_group" "cache" {
  replication_group_id = "cache"
  engine               = "redis"
}
`,
  });
  const findings = byRule(result, ELASTICACHE_AT_REST_RULE_ID);
  assert.equal(findings.length, 1);
  assert.deepEqual([findings[0].line, findings[0].column], [9, 1]);
});

test('ignores engine = "redis" in comments, strings and heredocs', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `# resource "aws_elasticache_replication_group" "comment" { engine = "redis" }
resource "aws_elasticache_replication_group" "cache" {
  replication_group_id = "cache"
  # engine = "redis"
  /* engine = "redis" */
  description = "engine = \\"redis\\""
  note = <<-EOT
    engine = "redis"
  EOT
}
`,
  });
  assert.deepEqual(byRule(result, ELASTICACHE_AT_REST_RULE_ID), []);
});

test('caps redis groups without at-rest encryption at 100 per file', async (t) => {
  const result = await scanTree(t, {
    'main.tf': Array.from({ length: 105 }, (_, i) =>
      `resource "aws_elasticache_replication_group" "cache_${i}" { engine = "redis" }`).join('\n'),
  });
  const findings = byRule(result, ELASTICACHE_AT_REST_RULE_ID);
  assert.equal(findings.length, 100);
  assert.ok(result.diagnostics.some((d) => d.code === 'finding-limit'));
});

const MEMORYDB_TLS_RULE_ID = 'terraform/memorydb-tls-disabled';

test('flags MemoryDB clusters that disable TLS with boolean or quoted false', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_memorydb_cluster" "cache" {
  tls_enabled = false
}
resource "aws_memorydb_cluster" "quoted" {
  tls_enabled = "false"
}
`,
  });
  const findings = byRule(result, MEMORYDB_TLS_RULE_ID);
  assert.deepEqual(findings.map((f) => [f.line, f.column]), [[2, 3], [5, 3]]);
  assert.equal(findings[0].severity, 'warning');
  assert.equal(findings[0].cwe, 'CWE-319');
  assert.match(findings[0].message, /tls_enabled = false/);
});

test('keeps enabled, defaulted and unresolved MemoryDB TLS settings clean', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_memorydb_cluster" "safe" { tls_enabled = true }
resource "aws_memorydb_cluster" "defaulted" { name = "defaulted" }
resource "aws_memorydb_cluster" "variable" { tls_enabled = var.enable_tls }
`,
  });
  assert.deepEqual(byRule(result, MEMORYDB_TLS_RULE_ID), []);
});

test('ignores tls_enabled in comments, strings, heredocs and outside MemoryDB cluster resources', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_memorydb_cluster" "cache" {
  # tls_enabled = false
  /* tls_enabled = false */
  description = "tls_enabled = false"
  note = <<-EOT
    tls_enabled = false
  EOT
  nested { tls_enabled = false }
}
resource "aws_instance" "other" { tls_enabled = false }
data "aws_memorydb_cluster" "read" { tls_enabled = false }
module "cache" { tls_enabled = false }
`,
    'example.txt': 'resource "aws_memorydb_cluster" "ignored" { tls_enabled = false }',
  });
  assert.deepEqual(byRule(result, MEMORYDB_TLS_RULE_ID), []);
});

test('caps MemoryDB TLS findings at 100 per file', async (t) => {
  const result = await scanTree(t, {
    'main.tf': Array.from({ length: 105 }, (_, i) =>
      `resource "aws_memorydb_cluster" "cache_${i}" { tls_enabled = false }`).join('\n'),
  });
  const findings = byRule(result, MEMORYDB_TLS_RULE_ID);
  assert.equal(findings.length, 100);
  assert.ok(result.diagnostics.some((d) => d.code === 'finding-limit'));
});

const RDS_RULE_ID = 'terraform/unencrypted-rds-instance';

test('detects explicit unencrypted storage on RDS instances and clusters', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_db_instance" "primary" {
  storage_encrypted = false
}
resource "aws_rds_cluster" "analytics" {
  storage_encrypted = false
}
resource aws_db_instance text { storage_encrypted = "false" }`,
  });

  const findings = byRule(result, RDS_RULE_ID);

  assert.equal(findings.length, 3);
  assert.deepEqual(findings.map((finding) => [finding.line, finding.column]), [[2, 3], [5, 3], [7, 33]]);
  assert.equal(findings[0].severity, 'warning');
  assert.match(findings[0].message, /storage_encrypted/);
});

test('does not flag RDS resources with encrypted storage', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_db_instance" "primary" {
  storage_encrypted = true
}
resource "aws_rds_cluster" "analytics" {
  storage_encrypted = true
}
resource "aws_db_instance" "defaulted" {
  instance_class = "db.t3.micro"
}`,
  });

  assert.deepEqual(byRule(result, RDS_RULE_ID), []);
});

test('ignores unencrypted RDS settings in comments, strings, heredocs and unrelated resources', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_db_instance" "primary" {
  # storage_encrypted = false
  /* storage_encrypted = false */
  description   = "storage_encrypted = false"
  policy        = <<-EOT
    storage_encrypted = false
  EOT
}
resource "aws_s3_bucket" "bucket" {
  storage_encrypted = false
}
resource "aws_ebs_volume" "volume" {
  storage_encrypted = false
}
module "rds" {
  storage_encrypted = false
}
data "aws_db_instance" "read" { storage_encrypted = false }
resource "aws_db_instance" "variable" { storage_encrypted = var.encrypted }
resource "aws_db_instance" "nested" {
  tags = { storage_encrypted = false }
  restore { storage_encrypted = false }
  x_storage_encrypted = false
}`,
  });

  assert.deepEqual(byRule(result, RDS_RULE_ID), []);
});

const REDSHIFT_ENCRYPTION_RULE_ID = 'terraform/redshift-unencrypted-cluster';

test('detects Redshift clusters that turn encryption off', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_redshift_cluster" "warehouse" {
  encrypted = false
}
resource aws_redshift_cluster text { encrypted = "false" }`,
  });

  const findings = byRule(result, REDSHIFT_ENCRYPTION_RULE_ID);

  assert.deepEqual(findings.map((finding) => [finding.line, finding.column]), [[2, 3], [4, 38]]);
  assert.equal(findings[0].severity, 'warning');
  assert.equal(findings[0].cwe, 'CWE-311');
  assert.match(findings[0].message, /encrypted = false/);
  assert.deepEqual(byRule(result, EBS_RULE_ID), []);
});

test('does not flag encrypted or unresolved Redshift settings', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_redshift_cluster" "encrypted" {
  encrypted = true
}
resource "aws_redshift_cluster" "defaulted" {
  node_type = "ra3.large"
}
resource "aws_redshift_cluster" "variable" {
  encrypted = var.encrypted
}
resource "aws_redshift_cluster" "commented" {
  # encrypted = false
  description = "encrypted = false"
  policy = <<-EOT
    encrypted = false
  EOT
  logging { encrypted = false }
}
resource "aws_ebs_volume" "other" { encrypted = false }
resource "aws_redshift_cluster_snapshot" "snapshot" { encrypted = false }
data "aws_redshift_cluster" "read" { encrypted = false }
module "warehouse" { encrypted = false }
`,
  });

  assert.deepEqual(byRule(result, REDSHIFT_ENCRYPTION_RULE_ID), []);
});

test('caps Redshift encryption findings', async (t) => {
  const result = await scanTree(t, {
    'main.tf': Array.from({ length: 105 }, (_, i) =>
      `resource "aws_redshift_cluster" "c${i}" { encrypted = false }`).join('\n'),
  });
  assert.equal(byRule(result, REDSHIFT_ENCRYPTION_RULE_ID).length, 100);
});

const RDS_GLOBAL_CLUSTER_RULE_ID = 'terraform/rds-global-cluster-unencrypted';

test('detects RDS global clusters with explicitly unencrypted storage', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_rds_global_cluster" "global" {
  storage_encrypted = false
}
resource aws_rds_global_cluster text { storage_encrypted = "false" }
`,
  });

  const findings = byRule(result, RDS_GLOBAL_CLUSTER_RULE_ID);

  assert.equal(findings.length, 2);
  assert.equal(findings[0].severity, 'warning');
  assert.equal(findings[0].cwe, 'CWE-311');
  assert.match(findings[0].message, /storage_encrypted/);
});

test('does not flag encrypted or unresolved RDS global cluster settings', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_rds_global_cluster" "encrypted" {
  storage_encrypted = true
}
resource "aws_rds_global_cluster" "variable" {
  storage_encrypted = var.encrypted
}
resource "aws_rds_global_cluster" "unset" {}
# resource "aws_rds_global_cluster" "commented" { storage_encrypted = false }
resource "aws_rds_cluster" "other" { storage_encrypted = false }
data "aws_rds_global_cluster" "lookup" { storage_encrypted = false }
module "global" { storage_encrypted = false }
resource "aws_rds_global_cluster" "string" {
  database_name = "storage_encrypted = false"
}
resource "aws_rds_global_cluster" "heredoc" {
  database_name = <<-EOT
    storage_encrypted = false
  EOT
}
`,
  });

  assert.equal(byRule(result, RDS_GLOBAL_CLUSTER_RULE_ID).length, 0);
});

const DOCDB_RULE_ID = 'terraform/docdb-unencrypted-cluster';

test('detects DocumentDB clusters with explicitly unencrypted storage', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_docdb_cluster" "primary" {
  storage_encrypted = false
}
resource aws_docdb_cluster text { storage_encrypted = "false" }`,
  });

  const findings = byRule(result, DOCDB_RULE_ID);

  assert.equal(findings.length, 2);
  assert.deepEqual(findings.map((finding) => [finding.line, finding.column]), [[2, 3], [4, 35]]);
  assert.equal(findings[0].severity, 'warning');
  assert.equal(findings[0].cwe, 'CWE-311');
  assert.match(findings[0].message, /storage_encrypted/);
});

test('does not flag encrypted or unresolved DocumentDB settings', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_docdb_cluster" "encrypted" {
  storage_encrypted = true
}
resource "aws_docdb_cluster" "defaulted" {
  engine = "docdb"
}
resource "aws_docdb_cluster" "variable" {
  storage_encrypted = var.encrypted
}
resource "aws_docdb_cluster" "commented" {
  # storage_encrypted = false
  description = "storage_encrypted = false"
  policy = <<-EOT
    storage_encrypted = false
  EOT
}
resource "aws_rds_cluster" "other" { storage_encrypted = false }
resource "aws_docdb_cluster_instance" "instance" { storage_encrypted = false }
data "aws_docdb_cluster" "read" { storage_encrypted = false }
module "docdb" { storage_encrypted = false }
`,
  });

  assert.deepEqual(byRule(result, DOCDB_RULE_ID), []);
});

const NEPTUNE_RULE_ID = 'terraform/neptune-unencrypted-cluster';

test('detects Neptune clusters with explicitly unencrypted storage', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_neptune_cluster" "primary" {
  storage_encrypted = false
}
resource aws_neptune_cluster text { storage_encrypted = "false" }`,
  });

  const findings = byRule(result, NEPTUNE_RULE_ID);

  assert.equal(findings.length, 2);
  assert.deepEqual(findings.map((finding) => [finding.line, finding.column]), [[2, 3], [4, 37]]);
  assert.equal(findings[0].severity, 'warning');
  assert.equal(findings[0].cwe, 'CWE-311');
  assert.match(findings[0].message, /storage_encrypted/);
});

test('does not flag encrypted, defaulted, or unresolved Neptune settings', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_neptune_cluster" "encrypted" {
  storage_encrypted = true
}
resource "aws_neptune_cluster" "encrypted_string" {
  storage_encrypted = "true"
}
resource "aws_neptune_cluster" "defaulted" {
  engine = "neptune"
}
resource "aws_neptune_cluster" "variable" {
  storage_encrypted = var.encrypted
}
resource "aws_neptune_cluster" "commented" {
  # storage_encrypted = false
  /* storage_encrypted = false */
  description = "storage_encrypted = false"
  policy = <<-EOT
    storage_encrypted = false
  EOT
}
resource "aws_rds_cluster" "other" { storage_encrypted = false }
resource "aws_docdb_cluster" "other" { storage_encrypted = false }
resource "aws_neptune_cluster_instance" "instance" { storage_encrypted = false }
resource "aws_s3_bucket" "unrelated" { bucket = "example" }
data "aws_neptune_cluster" "read" { storage_encrypted = false }
module "neptune" { storage_encrypted = false }
`,
  });

  assert.deepEqual(byRule(result, NEPTUNE_RULE_ID), []);
});

const RDS_PUBLICLY_ACCESSIBLE_RULE_ID = 'terraform/rds-publicly-accessible';

test('detects RDS instances that are publicly accessible', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_db_instance" "primary" {
  publicly_accessible = true
}
resource aws_db_instance text { publicly_accessible = "true" }
resource "aws_rds_cluster_instance" "aurora" {
  publicly_accessible = true
}
`,
  });

  const findings = byRule(result, RDS_PUBLICLY_ACCESSIBLE_RULE_ID);

  assert.equal(findings.length, 3);
  assert.deepEqual(findings.map((finding) => [finding.line, finding.column]), [[2, 3], [4, 33], [6, 3]]);
  assert.equal(findings[0].severity, 'error');
  assert.equal(findings[0].cwe, 'CWE-284');
  assert.match(findings[0].message, /publicly_accessible/);
});

test('does not flag RDS instances with public access disabled', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_db_instance" "primary" {
  publicly_accessible = false
}
resource "aws_db_instance" "defaulted" {
  instance_class = "db.t3.micro"
}
`,
  });

  assert.deepEqual(byRule(result, RDS_PUBLICLY_ACCESSIBLE_RULE_ID), []);
});

test('ignores publicly_accessible in comments, strings, heredocs and unrelated resources', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_db_instance" "primary" {
  # publicly_accessible = true
  /* publicly_accessible = true */
  description = "publicly_accessible = true"
  policy = <<-EOT
    publicly_accessible = true
  EOT
}
resource "aws_ebs_volume" "volume" {
  publicly_accessible = true
}
resource "aws_rds_cluster" "cluster" {
  publicly_accessible = true
}
module "rds" {
  publicly_accessible = true
}
data "aws_db_instance" "read" { publicly_accessible = true }
resource "aws_db_instance" "variable" { publicly_accessible = var.public }
resource "aws_db_instance" "nested" {
  tags = { publicly_accessible = true }
  x_publicly_accessible = true
}
`,
  });

  assert.deepEqual(byRule(result, RDS_PUBLICLY_ACCESSIBLE_RULE_ID), []);
});

const REDSHIFT_PUBLICLY_ACCESSIBLE_RULE_ID = 'terraform/redshift-publicly-accessible';

test('detects Redshift clusters that are publicly accessible', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_redshift_cluster" "primary" {
  publicly_accessible = true
}
resource aws_redshift_cluster text { publicly_accessible = "true" }
`,
  });

  const findings = byRule(result, REDSHIFT_PUBLICLY_ACCESSIBLE_RULE_ID);

  assert.equal(findings.length, 2);
  assert.deepEqual(findings.map((finding) => [finding.line, finding.column]), [[2, 3], [4, 38]]);
  assert.equal(findings[0].severity, 'error');
  assert.equal(findings[0].cwe, 'CWE-284');
  assert.match(findings[0].message, /publicly_accessible/);
});

test('does not flag Redshift clusters with public access disabled', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_redshift_cluster" "primary" {
  publicly_accessible = false
}
resource "aws_redshift_cluster" "defaulted" {
  cluster_identifier = "example"
}
`,
  });

  assert.deepEqual(byRule(result, REDSHIFT_PUBLICLY_ACCESSIBLE_RULE_ID), []);
});

test('ignores publicly_accessible in comments, strings, heredocs and unrelated resources', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_redshift_cluster" "primary" {
  # publicly_accessible = true
  /* publicly_accessible = true */
  description = "publicly_accessible = true"
  policy = <<-EOT
    publicly_accessible = true
  EOT
}
resource "aws_db_instance" "instance" {
  publicly_accessible = true
}
resource "aws_rds_cluster" "cluster" {
  publicly_accessible = true
}
module "redshift" {
  publicly_accessible = true
}
data "aws_redshift_cluster" "read" { publicly_accessible = true }
resource "aws_redshift_cluster" "variable" { publicly_accessible = var.public }
resource "aws_redshift_cluster" "nested" {
  tags = { publicly_accessible = true }
  x_publicly_accessible = true
}
`,
  });

  assert.deepEqual(byRule(result, REDSHIFT_PUBLICLY_ACCESSIBLE_RULE_ID), []);
});

const DMS_PUBLICLY_ACCESSIBLE_RULE_ID = 'terraform/dms-publicly-accessible';

test('detects DMS replication instances that are publicly accessible', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_dms_replication_instance" "primary" {
  publicly_accessible = true
}
resource aws_dms_replication_instance text { publicly_accessible = "true" }
`,
  });

  const findings = byRule(result, DMS_PUBLICLY_ACCESSIBLE_RULE_ID);

  assert.equal(findings.length, 2);
  assert.deepEqual(findings.map((finding) => [finding.line, finding.column]), [[2, 3], [4, 46]]);
  assert.equal(findings[0].severity, 'error');
  assert.equal(findings[0].cwe, 'CWE-284');
  assert.match(findings[0].message, /publicly_accessible/);
});

test('ignores disabled or nonliteral DMS public access and other contexts', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_dms_replication_instance" "primary" {
  publicly_accessible = false
}
resource "aws_dms_replication_instance" "variable" { publicly_accessible = var.public }
resource "aws_dms_replication_instance" "comments" {
  # publicly_accessible = true
  description = "publicly_accessible = true"
  policy = <<-EOT
    publicly_accessible = true
  EOT
}
resource "aws_db_instance" "unrelated" { publicly_accessible = true }
module "dms" { publicly_accessible = true }
data "aws_dms_replication_instance" "read" { publicly_accessible = true }
`,
  });

  assert.deepEqual(byRule(result, DMS_PUBLICLY_ACCESSIBLE_RULE_ID), []);
});

const KMS_ROTATION_RULE_ID = 'terraform/kms-key-rotation-disabled';

test('flags aws_kms_key resources with key rotation explicitly disabled', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_kms_key" "primary" {
  enable_key_rotation = false
}
resource aws_kms_key text { enable_key_rotation = "false" }
`,
  });

  const findings = byRule(result, KMS_ROTATION_RULE_ID);

  assert.equal(findings.length, 2);
  assert.deepEqual(findings.map((finding) => [finding.line, finding.column]), [[2, 3], [4, 29]]);
  assert.equal(findings[0].severity, 'warning');
  assert.equal(findings[0].cwe, 'CWE-324');
  assert.match(findings[0].message, /enable_key_rotation/);
});

test('does not flag aws_kms_key resources with rotation enabled', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_kms_key" "primary" {
  enable_key_rotation = true
}
resource "aws_kms_key" "defaulted" {
  description = "app key"
}
`,
  });

  assert.deepEqual(byRule(result, KMS_ROTATION_RULE_ID), []);
});

test('ignores KMS rotation settings in comments, heredocs and unrelated resources', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_kms_key" "primary" {
  # enable_key_rotation = false
  /* enable_key_rotation = false */
  description = "enable_key_rotation = false"
  policy = <<-EOT
    enable_key_rotation = false
  EOT
  enable_key_rotation = true
}
resource "aws_ebs_volume" "volume" {
  enable_key_rotation = false
}
module "kms" {
  enable_key_rotation = false
}
`,
  });

  assert.deepEqual(byRule(result, KMS_ROTATION_RULE_ID), []);
});

test('skips KMS keys that cannot rotate because customer_master_key_spec is non-SYMMETRIC_DEFAULT', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_kms_key" "asymmetric" {
  customer_master_key_spec = "RSA_2048"
  key_usage                = "SIGN_VERIFY"
  enable_key_rotation      = false
}
`,
  });

  assert.deepEqual(byRule(result, KMS_ROTATION_RULE_ID), []);
});

test('skips KMS keys that cannot rotate because key_usage is non-ENCRYPT_DECRYPT', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_kms_key" "hmac" {
  key_usage           = "GENERATE_VERIFY_MAC"
  enable_key_rotation = false
}
`,
  });

  assert.deepEqual(byRule(result, KMS_ROTATION_RULE_ID), []);
});

test('skips KMS keys that cannot rotate because custom_key_store_id is set', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_kms_key" "custom_store" {
  custom_key_store_id = aws_cloudhsm_cluster.example.custom_key_store_id
  enable_key_rotation = false
}
`,
  });

  assert.deepEqual(byRule(result, KMS_ROTATION_RULE_ID), []);
});

test('skips KMS keys with variable-configured rotation-relevant attributes', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_kms_key" "spec_from_var" {
  customer_master_key_spec = var.key_spec
  enable_key_rotation      = false
}

resource "aws_kms_key" "usage_from_var" {
  key_usage           = local.key_usage
  enable_key_rotation = false
}

resource "aws_kms_key" "store_from_var" {
  custom_key_store_id = var.custom_key_store_id
  enable_key_rotation = false
}
`,
  });

  assert.deepEqual(byRule(result, KMS_ROTATION_RULE_ID), []);
});

test('reads null as a KMS setting that is not there', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_kms_key" "plain" {
  customer_master_key_spec = null
  key_usage                = null
  custom_key_store_id      = null
  enable_key_rotation      = false
}
resource "aws_kms_key" "empty" {
  custom_key_store_id = ""
  enable_key_rotation = false
}
`,
  });

  assert.deepEqual(byRule(result, KMS_ROTATION_RULE_ID).map((finding) => finding.line), [5, 9]);
});

test('still flags symmetric ENCRYPT_DECRYPT KMS key with rotation disabled', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_kms_key" "primary" {
  customer_master_key_spec = "SYMMETRIC_DEFAULT"
  key_usage                = "ENCRYPT_DECRYPT"
  enable_key_rotation      = false
}
`,
  });

  const findings = byRule(result, KMS_ROTATION_RULE_ID);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 4);
});

const OPEN_SECURITY_GROUP_RULE_ID = 'terraform/open-security-group-ingress';

test('flags public SSH, RDP, all-port and VPC ingress rules', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_security_group" "web" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group_rule" "rdp" {
  type              = "ingress"
  from_port         = 3380
  to_port           = 3390
  protocol          = "tcp"
  ipv6_cidr_blocks  = ["::/0"]
}

resource "aws_vpc_security_group_ingress_rule" "all" {
  ip_protocol = "-1"
  cidr_ipv4   = "0.0.0.0/0"
}

resource "aws_vpc_security_group_ingress_rule" "every" {
  from_port  = 0
  to_port    = 65535
  cidr_ipv6  = "::/0"
}
`,
  });
  const findings = byRule(result, OPEN_SECURITY_GROUP_RULE_ID);
  assert.deepEqual(findings.map((finding) => [finding.line, finding.column]), [[2, 3], [10, 1], [18, 1], [23, 1]]);
  assert.equal(findings[0].severity, 'critical');
  assert.equal(findings[0].cwe, 'CWE-284');
  assert.match(findings[0].message, /SSH \(port 22\)/);
  assert.match(findings[2].message, /all ports/);
});

test('keeps restricted ports, private CIDRs and egress rules clean', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_security_group" "private" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_security_group_rule" "out" {
  type              = "egress"
  from_port         = 0
  to_port           = 0
  protocol          = "-1"
  cidr_blocks       = ["0.0.0.0/0"]
}`,
  });
  assert.deepEqual(byRule(result, OPEN_SECURITY_GROUP_RULE_ID), []);
});

test('ignores open ingress findings in comments, strings and heredocs', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `# resource "aws_security_group_rule" "commented" {
#   type = "ingress"
#   from_port = 22
#   to_port = 22
#   cidr_blocks = ["0.0.0.0/0"]
# }
locals {
  note = "resource \\"aws_vpc_security_group_ingress_rule\\" \\"fake\\" { from_port = 22 to_port = 22 cidr_ipv4 = \\"0.0.0.0/0\\" }"
  policy = <<-EOT
    resource "aws_vpc_security_group_ingress_rule" "fake" {
      from_port = 22
      to_port = 22
      cidr_ipv4 = "0.0.0.0/0"
    }
  EOT
}
resource "aws_security_group" "private" {
  ingress {
    # from_port = 22
    /* from_port = 0
       to_port = 65535 */
    from_port   = 22
    to_port     = 22
    cidr_blocks = ["192.168.0.0/16"]
  }
}`,
    'example.txt': 'resource "aws_security_group_rule" "ignored" { type = "ingress" }',
  });
  assert.deepEqual(byRule(result, OPEN_SECURITY_GROUP_RULE_ID), []);
});

const group = (settings, head = 'ingress') => `resource "aws_security_group" "a" {
  ${head} {
    ${settings.join('\n    ')}
  }
}
`;
const SSH = ['from_port = 22', 'to_port = 22', 'protocol = "tcp"'];
const OPEN = 'cidr_blocks = ["0.0.0.0/0"]';

test('reads every way to write an open ingress', async (t) => {
  const cases = {
    'lines.tf': group([...SSH, 'cidr_blocks = [ # all\n      "10.0.0.0/8",\n      "0.0.0.0/0",\n    ]']),
    'second.tf': group([...SSH, 'cidr_blocks = [var.office, "${var.ip}/32", "0.0.0.0/0"]']),
    'after-heredoc.tf': group([...SSH, 'cidr_blocks = [<<A\n]\nA\n, "0.0.0.0/0"]']),
    'after-call.tf': group([...SSH, 'cidr_blocks = [f("a", ["b"]), "0.0.0.0/0"]']),
    'index.tf': 'resource "aws_vpc_security_group_ingress_rule" "a" {\n  ip_protocol = "-1"\n  cidr_ipv6 = ["::/0"][0]\n}\n',
    'brackets.tf': group([...SSH, 'cidr_blocks = (["0.0.0.0/0"])']),
    'quoted.tf': group(['from_port = "20"', 'to_port = "25"', 'protocol = "6"', OPEN]),
    'number.tf': group(['from_port = 0', 'to_port = 0', 'protocol = -1', OPEN]),
    'all.tf': group(['from_port = 0', 'to_port = 0', 'protocol = "all"', OPEN]),
    'capitals.tf': group(['from_port = 22', 'to_port = 22', 'protocol = "TCP"', OPEN]),
    'udp-all.tf': group(['from_port = 0', 'to_port = 65535', 'protocol = "udp"', OPEN]),
    'dynamic.tf': `resource "aws_security_group" "a" {
  dynamic "ingress" {
    for_each = var.names
    content {
      ${[...SSH, OPEN].join('\n      ')}
    }
  }
}
`,
  };
  const found = byRule(await scanTree(t, cases), OPEN_SECURITY_GROUP_RULE_ID);
  assert.deepEqual(found.map((finding) => finding.file).sort(), Object.keys(cases).sort());
  assert.match(found.find((finding) => finding.file === 'all.tf').message, /exposes all ports to 0\.0\.0\.0\/0\./);
});

test('reads literal ingress object lists and reports each object line', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_security_group" "a" {
  ingress = [
    {
      from_port = 22
      to_port = 22
      protocol = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
      description = <<-EOT
        } ] braces in a heredoc do not end the object or list
      EOT
    },
    # Quoted attribute names and commas both work.
    {
      "from_port" = 3389
      "to_port" = 3389
      "protocol" = "tcp"
      "ipv6_cidr_blocks" = ["::/0"]
    }
  ]
}
`,
  });
  const findings = byRule(result, OPEN_SECURITY_GROUP_RULE_ID);
  assert.deepEqual(findings.map((finding) => finding.line), [3, 13]);
});

test('reads newline-separated literal ingress objects but ignores dynamic and incomplete lists', async (t) => {
  const result = await scanTree(t, {
    'literal.tf': `resource "aws_security_group" "a" {
  ingress = [
    {
      from_port = 22
      to_port = 22
      protocol = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
    {
      from_port = 3389
      to_port = 3389
      protocol = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  ]
}
`,
    'dynamic.tf': `resource "aws_security_group" "a" {
  ingress = [
    for rule in var.rules :
    {
      from_port = 22
      to_port = 22
      protocol = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  ]
}
`,
    'incomplete.tf': `resource "aws_security_group" "a" {
  ingress = [
    {
      from_port = 22
      to_port = 22
      protocol = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
`,
  });
  assert.deepEqual(
    byRule(result, OPEN_SECURITY_GROUP_RULE_ID).map((finding) => [finding.file, finding.line]),
    [['literal.tf', 3], ['literal.tf', 9]],
  );
});

test('reads one line ingress objects and leaves out what has to be worked out', async (t) => {
  const open = 'from_port = 22, to_port = 22, protocol = "tcp", cidr_blocks = ["0.0.0.0/0"]';
  const sg = (value) => `resource "aws_security_group" "a" {\n  ingress = ${value}\n}\n`;
  const result = await scanTree(t, {
    'two.tf': sg(`[{ ${open} }, { ${open.replaceAll('22', '3389')} }]`),
    'colon.tf': sg(`[{ ${open.replaceAll(' =', ':')} }]`),
    'quoted-colon.tf': sg('[{ "from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"] }]'),
    'beside.tf': sg(`[merge({ ${open} }, var.more), { ${open} }]`),
    'private.tf': sg(`[{ ${open.replace('0.0.0.0/0', '10.0.0.0/8')} }]`),
    'https.tf': sg(`[{ ${open.replaceAll('22', '443')} }]`),
    'for.tf': sg(`[for port in var.ports : { ${open} }]`),
    'conditional.tf': sg(`var.open ? [{ ${open} }] : []`),
    'conditional-item.tf': sg(`[var.open ? { ${open} } : { ${open} }]`),
    'concat.tf': sg(`concat([{ ${open} }], var.more)`),
    'variable-port.tf': sg(`[{ ${open.replaceAll('= 22', '= var.port')} }]`),
    'comment.tf': sg(`[ # { ${open} }\n  ]`),
    'egress.tf': sg(`[]\n  egress = [{ ${open} }]`),
    'module.tf': `module "a" {\n  ingress = [{ ${open} }]\n}\n`,
    'nested.tf': `resource "aws_security_group" "a" {\n  other {\n    ingress = [{ ${open} }]\n  }\n}\n`,
  });
  assert.deepEqual(
    byRule(result, OPEN_SECURITY_GROUP_RULE_ID).map((finding) => [finding.file, finding.line]).sort(),
    [['beside.tf', 2], ['colon.tf', 2], ['quoted-colon.tf', 2], ['two.tf', 2], ['two.tf', 2]],
  );
});

test('reads many broken ingress lists and a huge ingress object', async (t) => {
  const open = '  ingress {\n    from_port = 22\n    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n';
  const started = cpuNow();
  const result = await scanTree(t, {
    'broken.tf': 'ingress = ["\n"<<X"]\n'.repeat(25_000) + 'ingress = ["\n"/*"]\n'.repeat(25_000),
    'huge.tf': `resource "aws_security_group" "a" {\n${open}  ingress = [{ ${'type=1,'.repeat(130_000)} }]\n}\n`,
  });
  assert.deepEqual(byRule(result, OPEN_SECURITY_GROUP_RULE_ID).map((finding) => [finding.file, finding.line]), [['huge.tf', 2]]);
  assert.ok(cpuNow() - started < 10_000);
});

test('keeps an ingress clean that is not open, or not known to be open', async (t) => {
  const result = await scanTree(t, {
    'udp.tf': group(['from_port = 22', 'to_port = 22', 'protocol = "udp"', OPEN]),
    'variable-port.tf': group(['from_port = var.port', 'to_port = var.port', 'protocol = "tcp"', OPEN]),
    'variable-address.tf': group([...SSH, 'cidr_blocks = var.addresses']),
    'filter.tf': group([...SSH, 'cidr_blocks = [for x in var.all : x if x != "0.0.0.0/0"]']),
    'argument.tf': group([...SSH, 'cidr_blocks = [lookup(var.a, "0.0.0.0/0"), "10.0.0.0/8"]']),
    'comment.tf': group([...SSH, 'cidr_blocks = ["10.0.0.0/8" /* "0.0.0.0/0" */]']),
    'dynamic-egress.tf': `resource "aws_security_group" "a" {
  dynamic "egress" {
    content {
      ${[...SSH, OPEN].join('\n      ')}
    }
  }
}
`,
    'two.tf': `resource "aws_security_group" "a" {
  ingress {
    ${[...SSH, 'cidr_blocks = ["10.0.0.0/8"]'].join('\n    ')}
  }
  ingress {
    from_port = 443
    to_port = 443
    protocol = "tcp"
    ${OPEN}
  }
}
`,
  });
  assert.deepEqual(byRule(result, OPEN_SECURITY_GROUP_RULE_ID), []);
});

test('reads the blocks after a list', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `${group([...SSH, 'cidr_blocks = ["10.0.0.0/8"]'])}${group([...SSH, OPEN])}`,
  });
  assert.deepEqual(byRule(result, OPEN_SECURITY_GROUP_RULE_ID).map((finding) => finding.line), [10]);
});

test('stops after 100 open ingress rules in one file', async (t) => {
  const result = await scanTree(t, { 'main.tf': group([...SSH, OPEN]).repeat(101) });
  assert.equal(byRule(result, OPEN_SECURITY_GROUP_RULE_ID).length, 100);
  assert.ok(result.diagnostics.some((entry) => entry.code === 'finding-limit'));
});

test('a literal at the start of an expression is not the assigned value', async (t) => {
  const result = await scanTree(t, {
    'main.tf': [
      'resource "aws_s3_bucket" "logs" {',
      '  acl = "public-read" /* compare */ == var.acl ? "private" : var.acl',
      '}',
      'resource "aws_db_instance" "db" {',
      '  publicly_accessible = (true && var.expose)',
      '  storage_encrypted = (false) == var.disable_encryption',
      '}',
      'resource "aws_db_instance" "other" {',
      '  publicly_accessible = (true) # literal',
      '}',
    ].join('\r\n'),
  });
  assert.deepEqual(byRule(result, RULE_ID), []);
  assert.deepEqual(byRule(result, 'terraform/unencrypted-rds-instance'), []);
  assert.deepEqual(byRule(result, 'terraform/rds-publicly-accessible').map((f) => f.line), [9]);
});

test('a literal that decides a whole condition is the assigned value', async (t) => {
  const database = (expose, encrypt) => `resource "aws_db_instance" "db" {\n  publicly_accessible = ${expose}\n  storage_encrypted = ${encrypt}\n}\n`;
  const fixed = await scanTree(t, {
    'main.tf': database('true || var.expose', 'false && var.encrypt') + database('(true || var.expose)', '(false && var.encrypt) # off'),
  });
  assert.deepEqual(byRule(fixed, 'terraform/rds-publicly-accessible').map((f) => f.line), [2, 6]);
  assert.deepEqual(byRule(fixed, 'terraform/unencrypted-rds-instance').map((f) => f.line), [3, 7]);

  const settled = [
    ['true || var.e == "a?b"', 'false && var.x # enable later?'],
    ['(true || var.e == "x")', 'false && (var.a || var.b)'],
    ['true || var.a && "${var.b ? "}" : ")"}" == ""', '(false && var.a && var.b)'],
    ['(true || var.a) || var.b', '((false && var.a) && var.b) // var.c || var.d'],
    ['true || contains(["?"], var.a) /* ? */', '(false &&\n    var.a)'],
    ['"true" || var.a', '("false" && var.a)'],
  ];
  for (const [expose, encrypt] of settled) {
    const result = await scanTree(t, { 'main.tf': database(expose, encrypt) });
    assert.equal(byRule(result, 'terraform/rds-publicly-accessible').length, 1, expose);
    assert.equal(byRule(result, 'terraform/unencrypted-rds-instance').length, 1, encrypt);
  }

  const open = [
    ['true || var.a ? var.b : false', 'false && var.a || var.b'],
    ['(true || var.a) == var.b', '(false && var.a) || var.b'],
    ['(true || var.a) && var.b', '(false && var.a\n  ) ? true : var.b'],
  ];
  for (const [expose, encrypt] of open) {
    const result = await scanTree(t, { 'main.tf': database(expose, encrypt) });
    assert.deepEqual(byRule(result, 'terraform/rds-publicly-accessible'), [], expose);
    assert.deepEqual(byRule(result, 'terraform/unencrypted-rds-instance'), [], encrypt);
  }
});

test('many unfinished Terraform conditions are read quickly', async (t) => {
  const start = cpuNow();
  await scanTree(t, { 'main.tf': `resource "aws_db_instance" "db" {\n${'  publicly_accessible = (true || (\n'.repeat(20000)}` });
  assert.ok(cpuNow() - start < 5000);
});

const CLOUDTRAIL_VALIDATION_RULE_ID = 'terraform/cloudtrail-log-validation-disabled';

test('flags explicitly disabled CloudTrail log validation', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_cloudtrail" "audit" {
  enable_log_file_validation = false
}
resource "aws_cloudtrail" "quoted" {
  enable_log_file_validation = "false"
}
`,
  });
  const findings = byRule(result, CLOUDTRAIL_VALIDATION_RULE_ID);
  assert.deepEqual(findings.map(({ line, column }) => [line, column]), [[2, 3], [5, 3]]);
  assert.equal(findings[0].severity, 'warning');
  assert.equal(findings[0].cwe, 'CWE-778');
  assert.match(findings[0].message, /enable_log_file_validation/);
});

test('ignores enabled, omitted, dynamic and unrelated CloudTrail settings', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_cloudtrail" "enabled" {
  # enable_log_file_validation = false
  description = "enable_log_file_validation = false"
  enable_log_file_validation = true
}
resource "aws_cloudtrail" "omitted" {}
resource "aws_cloudtrail" "dynamic" {
  enable_log_file_validation = var.enabled
}
data "aws_cloudtrail" "read_only" { enable_log_file_validation = false }
module "trail" { enable_log_file_validation = false }
resource "aws_other" "unrelated" { enable_log_file_validation = false }
`,
  });
  assert.deepEqual(byRule(result, CLOUDTRAIL_VALIDATION_RULE_ID), []);
});

test('caps CloudTrail log validation findings', async (t) => {
  const result = await scanTree(t, {
    'main.tf': Array.from({ length: 101 }, (_, i) =>
      `resource "aws_cloudtrail" "trail${i}" { enable_log_file_validation = false }`).join('\n'),
  });
  assert.equal(byRule(result, CLOUDTRAIL_VALIDATION_RULE_ID).length, 100);
});

// --- terraform/imds-v1-allowed ---

const IMDS_RULE = 'terraform/imds-v1-allowed';

test('imds: flags http_tokens = "optional" on aws_instance', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_instance" "web" {
  metadata_options {
    http_tokens = "optional"
  }
}`,
  });
  const findings = byRule(result, IMDS_RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, 'error');
  assert.equal(findings[0].line, 3);
});

test('imds: flags http_tokens = "optional" on aws_launch_template', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_launch_template" "web" {
  metadata_options {
    http_tokens = "optional"
  }
}`,
  });
  assert.equal(byRule(result, IMDS_RULE).length, 1);
});

test('imds: flags http_tokens = "optional" on aws_launch_configuration', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_launch_configuration" "web" {
  metadata_options {
    http_tokens = "optional"
  }
}`,
  });
  assert.equal(byRule(result, IMDS_RULE).length, 1);
});

test('imds: flags http_tokens = "optional" on aws_spot_instance_request', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_spot_instance_request" "web" {
  metadata_options {
    http_tokens = "optional"
  }
}`,
  });
  assert.equal(byRule(result, IMDS_RULE).length, 1);
});

test('imds: flags dynamic "metadata_options" with http_tokens = "optional"', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_instance" "web" {
  dynamic "metadata_options" {
    content {
      http_tokens = "optional"
    }
  }
}`,
  });
  assert.equal(byRule(result, IMDS_RULE).length, 1);
});

test('imds: quiet when http_tokens = "required"', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_instance" "web" {
  metadata_options {
    http_tokens = "required"
  }
}`,
  });
  assert.equal(byRule(result, IMDS_RULE).length, 0);
});

test('imds: quiet when http_endpoint = "disabled" in the same block', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_instance" "web" {
  metadata_options {
    http_endpoint = "disabled"
    http_tokens   = "optional"
  }
}`,
  });
  assert.equal(byRule(result, IMDS_RULE).length, 0);
});

test('imds: quiet when http_endpoint = "disabled" comes after http_tokens', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_instance" "web" {
  metadata_options {
    http_tokens   = "optional"
    http_endpoint = "disabled"
  }
}`,
  });
  assert.equal(byRule(result, IMDS_RULE).length, 0);
});

test('imds: quiet on resource types that are not EC2', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_s3_bucket" "bucket" {
  metadata_options {
    http_tokens = "optional"
  }
}`,
  });
  assert.equal(byRule(result, IMDS_RULE).length, 0);
});

test('imds: quiet when http_tokens is inside a comment', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_instance" "web" {
  # metadata_options {
  #   http_tokens = "optional"
  # }
}`,
  });
  assert.equal(byRule(result, IMDS_RULE).length, 0);
});

test('imds: quiet when http_tokens is inside a string', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_instance" "web" {
  user_data = "metadata_options { http_tokens = \\"optional\\" }"
}`,
  });
  assert.equal(byRule(result, IMDS_RULE).length, 0);
});

test('imds: quiet when http_tokens is inside a heredoc', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_instance" "web" {
  user_data = <<-EOF
    metadata_options {
      http_tokens = "optional"
    }
  EOF
}`,
  });
  assert.equal(byRule(result, IMDS_RULE).length, 0);
});

test('imds: quiet when http_tokens uses a variable', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_instance" "web" {
  metadata_options {
    http_tokens = var.token_setting
  }
}`,
  });
  assert.equal(byRule(result, IMDS_RULE).length, 0);
});

test('imds: two metadata_options blocks in one resource are each checked', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_instance" "web" {
  metadata_options {
    http_tokens = "optional"
  }
  metadata_options {
    http_tokens = "required"
  }
}`,
  });
  assert.equal(byRule(result, IMDS_RULE).length, 1);
});

test('imds: finding cap at 100 per file', async (t) => {
  const blocks = Array.from({ length: 150 }, (_, i) => `resource "aws_instance" "web${i}" {
  metadata_options {
    http_tokens = "optional"
  }
}`).join('\n');
  const result = await scanTree(t, { 'main.tf': blocks });
  const findings = byRule(result, IMDS_RULE);
  assert.equal(findings.length, 100);
});

const LB_HTTP_RULE = 'terraform/lb-listener-http';

test('lb-listener-http: reports explicit HTTP protocol at assignment', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_lb_listener" "public" {
  load_balancer_arn = aws_lb.example.arn
  port              = 80
  protocol          = "HTTP"
}`,
  });
  const findings = byRule(result, LB_HTTP_RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 4);
  assert.equal(findings[0].severity, 'warning');
  assert.equal(findings[0].cwe, 'CWE-319');
});

test('lb-listener-http: reports HTTP listener whose redirect lacks protocol', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_lb_listener" "redirect_incomplete" {
  port     = 80
  protocol = "HTTP"
  default_action {
    type = "redirect"
    redirect {
      port        = "443"
      status_code = "HTTP_301"
    }
  }
}`,
  });
  assert.equal(byRule(result, LB_HTTP_RULE).length, 1);
});

test('lb-listener-http: quiet on HTTPS redirect while still reporting sibling HTTP listener', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_lb_listener" "redirect" {
  port     = 80
  protocol = "HTTP"
  default_action {
    type = "redirect"
    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}

resource "aws_lb_listener" "plain" {
  port     = 8080
  protocol = "HTTP"
}`,
  });
  const findings = byRule(result, LB_HTTP_RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 16);
});

test('lb-listener-http: quiet on HTTPS, TLS, TCP, variable, comment, string, heredoc, other resource, non-.tf', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_lb_listener" "secure" {
  protocol = "HTTPS"
}

resource "aws_lb_listener" "tls" {
  protocol = "TLS"
}

resource "aws_lb_listener" "passthrough" {
  protocol = "TCP"
}

resource "aws_lb_listener" "variable" {
  protocol = var.listener_protocol
}

resource "aws_lb_listener" "comment_and_string" {
  # protocol = "HTTP"
  description = "protocol = \\"HTTP\\""
  notes = <<-EOT
    protocol = "HTTP"
  EOT
}

resource "aws_lb_target_group" "internal" {
  protocol = "HTTP"
}`,
    'main.txt': `resource "aws_lb_listener" "public" {
  protocol = "HTTP"
}`,
  });
  assert.equal(byRule(result, LB_HTTP_RULE).length, 0);
});

test('lb-listener-http: reads redirects in dynamic blocks and to a variable', async (t) => {
  const redirect = (inner) => `resource "aws_lb_listener" "it" {
  protocol = "HTTP"
  default_action {
    type = "redirect"
    ${inner}
  }
}`;
  const cases = [
    [redirect('redirect {\n protocol = var.redirect_protocol\n }'), 0],
    [redirect('redirect {\n protocol = "#{protocol}"\n }'), 1],
    [redirect('dynamic "redirect" {\n for_each = [1]\n content {\n protocol = "HTTPS"\n }\n }'), 0],
    [`resource "aws_lb_listener" "it" {
  protocol = "HTTP"
  dynamic "default_action" {
    for_each = [1]
    content {
      redirect {
        protocol = "HTTPS"
      }
    }
  }
}`, 0],
    [`resource "aws_lb_listener" "it" {
  protocol = "HTTP"
  default_action {
    forward {
      protocol = "HTTPS"
    }
  }
}`, 1],
  ];
  for (const [text, count] of cases) {
    assert.equal(byRule(await scanTree(t, { 'main.tf': text }), LB_HTTP_RULE).length, count, text);
  }
});
