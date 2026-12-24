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
