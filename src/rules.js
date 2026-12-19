// Secret shape rules. Each rule matches a known credential format.
// Kept small on purpose; v0.1 favors precision over recall.
export const RULES = [
  { id: 'aws-access-key-id', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { id: 'github-token', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b/ },
  { id: 'github-fine-grained-pat', re: /\bgithub_pat_[A-Za-z0-9_]{50,}\b/ },
  { id: 'npm-token', re: /\bnpm_[A-Za-z0-9]{36}\b/ },
  { id: 'slack-token', re: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/ },
  { id: 'private-key', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/ },
  { id: 'kubeconfig', re: /\b(?:client-key-data|client-certificate-data|certificate-authority-data):\s*\S{20,}/ },
  { id: 'k8s-secret-manifest', re: /\bkind:\s*Secret\b[\s\S]{0,400}\bdata:/ },
  { id: 'jwt', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  { id: 'google-api-key', re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { id: 'anthropic-key', re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/ },
  { id: 'openai-key', re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/ },
  { id: 'env-assignment', re: /\b[A-Z][A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|ACCESS_KEY)[A-Z0-9_]*=(?!\$)[^\s'"]{8,}/ },
];

export function matchRules(text) {
  const hits = [];
  for (const rule of RULES) {
    const m = rule.re.exec(text);
    if (m) hits.push({ rule: rule.id, sample: m[0] });
  }
  return hits;
}
