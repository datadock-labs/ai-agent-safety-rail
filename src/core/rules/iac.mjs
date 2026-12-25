import path from 'node:path';
import { getExtension, lineNumberAt, safeSnippet } from '../utils.mjs';

export const IAC_RULES = Object.freeze([
  {
    id: 'IAC_TF_OPEN_INGRESS',
    family: 'iac',
    defaultSeverity: 'error',
    title: 'Terraform ingress open to 0.0.0.0/0',
    description: 'Detects Terraform ingress cidr_blocks exposing services to the entire internet.',
    recommendation: 'Restrict CIDR ranges to trusted VPCs, VPNs, or explicit allowlists.',
  },
  {
    id: 'IAC_IAM_WILDCARD',
    family: 'iac',
    defaultSeverity: 'error',
    title: 'Wildcard IAM permission (*:*)',
    description: 'Detects overly permissive IAM policies granting wildcard actions or resources.',
    recommendation: 'Scope IAM actions and resources to the minimum required ARNs.',
  },
  {
    id: 'IAC_STORAGE_UNENCRYPTED',
    family: 'iac',
    defaultSeverity: 'warning',
    title: 'Unencrypted S3 bucket or EBS volume',
    description: 'Detects EBS encrypted = false or S3 bucket definitions lacking server-side encryption.',
    recommendation: 'Enable AES256 or aws:kms encryption at rest for all storage resources.',
  },
  {
    id: 'IAC_K8S_PRIVILEGED',
    family: 'iac',
    defaultSeverity: 'error',
    title: 'Kubernetes privileged container',
    description: 'Detects securityContext.privileged: true in Kubernetes manifests.',
    recommendation: 'Disable privileged mode and grant only specific Linux capabilities if needed.',
  },
  {
    id: 'IAC_K8S_HOST_NETWORK',
    family: 'iac',
    defaultSeverity: 'warning',
    title: 'Kubernetes hostNetwork enabled',
    description: 'Detects hostNetwork: true which bypasses pod network isolation.',
    recommendation: 'Set hostNetwork: false unless required by low-level CNI or node agents.',
  },
  {
    id: 'IAC_K8S_RUN_AS_ROOT',
    family: 'iac',
    defaultSeverity: 'warning',
    title: 'Kubernetes container running as root (UID 0)',
    description: 'Detects runAsUser: 0 in Kubernetes pod/container securityContext.',
    recommendation: 'Set runAsNonRoot: true and a non-zero runAsUser.',
  },
  {
    id: 'IAC_DOCKER_USER_ROOT',
    family: 'iac',
    defaultSeverity: 'warning',
    title: 'Dockerfile runs as root user',
    description: 'Detects explicit USER root or USER 0 in Dockerfiles.',
    recommendation: 'Create and switch to a dedicated non-root user before CMD/ENTRYPOINT.',
  },
  {
    id: 'IAC_DOCKER_LATEST_TAG',
    family: 'iac',
    defaultSeverity: 'warning',
    title: 'Dockerfile uses mutable :latest base image',
    description: 'Detects FROM statements using :latest or no pinned tag/digest.',
    recommendation: 'Pin base images to an explicit version tag or immutable SHA-256 digest.',
  },
  {
    id: 'IAC_DOCKER_REMOTE_ADD',
    family: 'iac',
    defaultSeverity: 'warning',
    title: 'Dockerfile uses remote ADD URL',
    description: 'Detects ADD with http:// or https:// URLs instead of verified downloads.',
    recommendation: 'Use RUN curl with checksum verification or COPY for local build artifacts.',
  },
]);

function isTerraformFile(filePath) {
  const ext = getExtension(filePath);
  return ext === '.tf' || ext === '.hcl' || filePath.endsWith('.tf.json');
}

function isYamlFile(filePath) {
  const ext = getExtension(filePath);
  return ext === '.yml' || ext === '.yaml';
}

function isDockerfile(filePath) {
  const base = path.basename(String(filePath || '')).toLowerCase();
  return base === 'dockerfile' || base.startsWith('dockerfile.') || base.endsWith('.dockerfile');
}

function isIamJson(filePath, content) {
  if (getExtension(filePath) !== '.json') return false;
  return /"Statement"\s*:/.test(content) && /"Action"\s*:/.test(content);
}

function scanTerraform(filePath, text) {
  const findings = [];

  // Open ingress 0.0.0.0/0 or ::/0
  const ingressBlockRe = /ingress\s*\{[\s\S]*?\}/gi;
  let match;
  while ((match = ingressBlockRe.exec(text)) !== null) {
    if (/0\.0\.0\.0\/0|::\/0/.test(match[0])) {
      findings.push({
        ruleId: 'IAC_TF_OPEN_INGRESS',
        family: 'iac',
        severity: 'error',
        title: 'Terraform ingress open to 0.0.0.0/0',
        message: 'Terraform ingress block permits unrestricted internet traffic (0.0.0.0/0).',
        file: filePath,
        line: lineNumberAt(text, match.index),
        column: 1,
        evidence: safeSnippet(match[0]),
        recommendation: 'Restrict cidr_blocks to explicit trusted IP ranges.',
      });
    }
  }

  // Standalone aws_security_group_rule or cidr_blocks = ["0.0.0.0/0"] outside egress
  if (findings.length === 0) {
    const sgRuleRe = /resource\s+"aws_security_group_rule"[\s\S]*?\{[\s\S]*?\}/gi;
    while ((match = sgRuleRe.exec(text)) !== null) {
      if (/type\s*=\s*"ingress"/i.test(match[0]) && /0\.0\.0\.0\/0|::\/0/.test(match[0])) {
        findings.push({
          ruleId: 'IAC_TF_OPEN_INGRESS',
          family: 'iac',
          severity: 'error',
          title: 'Terraform ingress open to 0.0.0.0/0',
          message: 'aws_security_group_rule ingress permits traffic from 0.0.0.0/0.',
          file: filePath,
          line: lineNumberAt(text, match.index),
          column: 1,
          evidence: safeSnippet(match[0]),
          recommendation: 'Restrict cidr_blocks to explicit trusted IP ranges.',
        });
      }
    }
  }

  // Wildcard IAM *:* in Terraform
  const wildcardRe = /"\*:\*"|\bactions\s*=\s*\[\s*"\*"\s*\]/gi;
  while ((match = wildcardRe.exec(text)) !== null) {
    findings.push({
      ruleId: 'IAC_IAM_WILDCARD',
      family: 'iac',
      severity: 'error',
      title: 'Wildcard IAM permission (*:*)',
      message: 'Terraform IAM policy grants wildcard permissions.',
      file: filePath,
      line: lineNumberAt(text, match.index),
      column: 1,
      evidence: safeSnippet(match[0]),
      recommendation: 'Replace wildcard actions with least-privilege permissions.',
    });
  }

  // Unencrypted EBS volume
  const ebsRe = /resource\s+"aws_ebs_volume"[\s\S]*?\{[\s\S]*?\}/gi;
  while ((match = ebsRe.exec(text)) !== null) {
    if (/encrypted\s*=\s*false/i.test(match[0]) || !/encrypted\s*=\s*true/i.test(match[0])) {
      findings.push({
        ruleId: 'IAC_STORAGE_UNENCRYPTED',
        family: 'iac',
        severity: 'warning',
        title: 'Unencrypted S3 bucket or EBS volume',
        message: 'aws_ebs_volume does not enforce encrypted = true.',
        file: filePath,
        line: lineNumberAt(text, match.index),
        column: 1,
        evidence: safeSnippet(match[0]),
        recommendation: 'Set encrypted = true and configure a KMS key.',
      });
    }
  }

  // S3 bucket without server_side_encryption_configuration
  const s3Re = /resource\s+"aws_s3_bucket"\s+"([^"]+)"/gi;
  while ((match = s3Re.exec(text)) !== null) {
    const bucketLogical = match[1];
    const hasInlineEnc = /server_side_encryption_configuration/.test(text);
    const hasSepEnc = new RegExp(
      `aws_s3_bucket_server_side_encryption_configuration[\\s\\S]*?${bucketLogical}`,
    ).test(text);
    if (!hasInlineEnc && !hasSepEnc) {
      findings.push({
        ruleId: 'IAC_STORAGE_UNENCRYPTED',
        family: 'iac',
        severity: 'warning',
        title: 'Unencrypted S3 bucket or EBS volume',
        message: `aws_s3_bucket.${bucketLogical} lacks server-side encryption configuration.`,
        file: filePath,
        line: lineNumberAt(text, match.index),
        column: 1,
        evidence: safeSnippet(match[0]),
        recommendation: 'Add an aws_s3_bucket_server_side_encryption_configuration resource.',
      });
    }
  }

  return findings;
}

function scanIamPolicyJson(filePath, text) {
  const findings = [];
  const wildcardRe = /"Action"\s*:\s*(?:"\*(?::\*)?"|\[\s*"\*(?::\*)?"\s*\])/g;
  let match;
  while ((match = wildcardRe.exec(text)) !== null) {
    findings.push({
      ruleId: 'IAC_IAM_WILDCARD',
      family: 'iac',
      severity: 'error',
      title: 'Wildcard IAM permission (*:*)',
      message: 'IAM policy JSON grants wildcard Action permissions.',
      file: filePath,
      line: lineNumberAt(text, match.index),
      column: 1,
      evidence: safeSnippet(match[0]),
      recommendation: 'List explicit least-privilege IAM actions instead of * or *:*.',
    });
  }
  return findings;
}

function scanKubernetesYaml(filePath, text) {
  const findings = [];
  const looksLikeK8s =
    /^\s*apiVersion\s*:/m.test(text) && /^\s*kind\s*:/m.test(text);
  const looksLikeCompose = /^\s*services\s*:/m.test(text);
  if (!looksLikeK8s && !looksLikeCompose) return findings;

  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (/^privileged\s*:\s*true\b/i.test(trimmed)) {
      findings.push({
        ruleId: 'IAC_K8S_PRIVILEGED',
        family: 'iac',
        severity: 'error',
        title: 'Kubernetes privileged container',
        message: 'Container runs with privileged: true, granting host-level access.',
        file: filePath,
        line: i + 1,
        column: rawLine.indexOf('privileged') + 1,
        evidence: safeSnippet(trimmed),
        recommendation: 'Set privileged: false and drop unnecessary capabilities.',
      });
    }

    if (/^hostNetwork\s*:\s*true\b/i.test(trimmed)) {
      findings.push({
        ruleId: 'IAC_K8S_HOST_NETWORK',
        family: 'iac',
        severity: 'warning',
        title: 'Kubernetes hostNetwork enabled',
        message: 'Pod uses hostNetwork: true, bypassing pod network isolation.',
        file: filePath,
        line: i + 1,
        column: rawLine.indexOf('hostNetwork') + 1,
        evidence: safeSnippet(trimmed),
        recommendation: 'Set hostNetwork: false unless explicitly required.',
      });
    }

    if (/^runAsUser\s*:\s*0\b/i.test(trimmed)) {
      findings.push({
        ruleId: 'IAC_K8S_RUN_AS_ROOT',
        family: 'iac',
        severity: 'warning',
        title: 'Kubernetes container running as root (UID 0)',
        message: 'Container securityContext configures runAsUser: 0 (root).',
        file: filePath,
        line: i + 1,
        column: rawLine.indexOf('runAsUser') + 1,
        evidence: safeSnippet(trimmed),
        recommendation: 'Run as a non-root UID (e.g. 10001) and set runAsNonRoot: true.',
      });
    }
  }

  return findings;
}

function scanDockerfile(filePath, text) {
  const findings = [];
  const lines = text.split('\n');
  let lastUser = '';

  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const fromMatch = trimmed.match(/^FROM\s+(?:--[^\s]+\s+)?([^\s]+)(?:\s+AS\s+[^\s]+)?/i);
    if (fromMatch) {
      const imageRef = fromMatch[1];
      if (
        imageRef.toLowerCase() !== 'scratch' &&
        !imageRef.includes('@sha256:') &&
        (/:latest$/i.test(imageRef) || !imageRef.includes(':'))
      ) {
        findings.push({
          ruleId: 'IAC_DOCKER_LATEST_TAG',
          family: 'iac',
          severity: 'warning',
          title: 'Dockerfile uses mutable :latest base image',
          message: `Base image '${imageRef}' is not pinned to a specific version or digest.`,
          file: filePath,
          line: i + 1,
          column: 1,
          evidence: safeSnippet(trimmed),
          recommendation: 'Pin the base image to an explicit version tag or @sha256 digest.',
        });
      }
      continue;
    }

    const userMatch = trimmed.match(/^USER\s+([^\s:]+)/i);
    if (userMatch) {
      lastUser = userMatch[1].toLowerCase();
      if (lastUser === 'root' || lastUser === '0') {
        findings.push({
          ruleId: 'IAC_DOCKER_USER_ROOT',
          family: 'iac',
          severity: 'warning',
          title: 'Dockerfile runs as root user',
          message: `Dockerfile explicitly switches to privileged user '${userMatch[1]}'.`,
          file: filePath,
          line: i + 1,
          column: 1,
          evidence: safeSnippet(trimmed),
          recommendation: 'Switch to a dedicated non-root user before CMD/ENTRYPOINT.',
        });
      }
      continue;
    }

    if (/^ADD\s+(?:--[^\s]+\s+)?https?:\/\//i.test(trimmed)) {
      findings.push({
        ruleId: 'IAC_DOCKER_REMOTE_ADD',
        family: 'iac',
        severity: 'warning',
        title: 'Dockerfile uses remote ADD URL',
        message: 'ADD downloads a remote URL without integrity verification.',
        file: filePath,
        line: i + 1,
        column: 1,
        evidence: safeSnippet(trimmed),
        recommendation: 'Use RUN curl with SHA-256 verification instead of remote ADD.',
      });
    }
  }

  return findings;
}

export function scanIac(filePath, content) {
  const text = String(content ?? '');
  if (!text.trim()) return [];
  if (isTerraformFile(filePath)) return scanTerraform(filePath, text);
  if (isDockerfile(filePath)) return scanDockerfile(filePath, text);
  if (isYamlFile(filePath)) return scanKubernetesYaml(filePath, text);
  if (isIamJson(filePath, text)) return scanIamPolicyJson(filePath, text);
  return [];
}
