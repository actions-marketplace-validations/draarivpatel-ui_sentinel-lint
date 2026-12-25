import test from 'node:test';
import assert from 'node:assert/strict';
import { byRule, scanTree } from './helpers.mjs';

const RULE_ID = 'terraform/public-bucket-acl';

test('detects all supported public S3 ACL values', async (t) => {
  const values = ['public-read', 'public-read-write', 'website'];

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

const RDS_RULE_ID = 'terraform/unencrypted-rds-instance';

test('detects explicit unencrypted storage on RDS instances and clusters', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_db_instance" "primary" {
  storage_encrypted = false
}
resource "aws_rds_cluster" "analytics" {
  storage_encrypted = false
}`,
  });

  const findings = byRule(result, RDS_RULE_ID);

  assert.equal(findings.length, 2);
  assert.deepEqual(findings.map((finding) => [finding.line, finding.column]), [[2, 3], [5, 3]]);
  assert.equal(findings[0].severity, 'error');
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
}`,
  });

  assert.deepEqual(byRule(result, RDS_RULE_ID), []);
});

test('stays fast on broken Terraform files', async (t) => {
  const pieces = [
    '{', '}', '"${', '"', '/*', '/* x', '<<A\n', '<<A', 'resource "a" ', 'a ', 'acl=', 'acl=(', '{acl=x\n', '"${{', '%{', '\\', '<<-A\nB\n', 'acl="${x}"\n',
  ];
  const start = performance.now();
  const result = await scanTree(t, Object.fromEntries(
    pieces.map((piece, index) => [`f${index}.tf`, piece.repeat(Math.floor(900_000 / piece.length))]),
  ));
  assert.ok(!result.diagnostics.some((entry) => entry.code === 'rule-error'));
  assert.ok(performance.now() - start < 15_000);
});
