---
name: aws
description: AWS cloud security testing covering IMDS/SSRF credential theft, S3 bucket policies, IAM misconfigurations, Cognito, Lambda, and API Gateway
---

# AWS Security Testing

AWS environments expose credentials and data through instance metadata, misconfigured S3 buckets, overly permissive IAM policies, Cognito misconfigurations, and serverless attack surfaces. This skill covers direct AWS testing and application-layer vectors that reach AWS services. For SSRF-mediated metadata access, see the ssrf skill.

## Attack Surface

**Scope**
- EC2 Instance Metadata Service (IMDSv1/v2) at `169.254.169.254`
- ECS/EKS/Fargate task credentials at `169.254.170.2` and container credential endpoints
- S3 buckets: ACLs, bucket policies, public access blocks, presigned URLs
- IAM: users, roles, policies, trust relationships, access keys, STS tokens
- Cognito: User Pools, Identity Pools, OAuth/OIDC flows, JWT validation
- Lambda: function URLs, API Gateway integrations, environment variables, layers
- API Gateway: REST/HTTP APIs, authorizers, resource policies, stage variables
- RDS, DynamoDB, Secrets Manager, SSM Parameter Store exposure
- CloudFront distributions, origin access, cache behaviors
- ECR container registries, public image exposure

**Entry Points**
- SSRF in application fetching attacker-controlled URLs (metadata, internal AWS APIs)
- Public or misconfigured S3 buckets discovered via enumeration or source code references
- Leaked access keys in repos, CI logs, client bundles, mobile apps
- Cognito app client secrets in frontend code; weak User Pool password policies
- Lambda function URLs without authentication
- Overly permissive IAM roles on EC2, Lambda, ECS tasks, CI/CD pipelines
- CloudFormation/Terraform state files with credentials

## High-Value Targets

### Instance & Container Credentials

**EC2 IMDSv1 (unauthenticated GET)**
```
http://169.254.169.254/latest/meta-data/
http://169.254.169.254/latest/meta-data/iam/security-credentials/
http://169.254.169.254/latest/meta-data/iam/security-credentials/{role-name}
http://169.254.169.254/latest/user-data
http://169.254.169.254/latest/dynamic/instance-identity/document
```

**EC2 IMDSv2 (token required)**
```
PUT http://169.254.169.254/latest/api/token
Header: X-aws-ec2-metadata-token-ttl-seconds: 21600
→ returns token

GET http://169.254.169.254/latest/meta-data/iam/security-credentials/{role}
Header: X-aws-ec2-metadata-token: {token}
```

**ECS/Fargate Task Credentials**
```
http://169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI
# Relative URI from container env: AWS_CONTAINER_CREDENTIALS_RELATIVE_URI
```

**EKS Pod Identity / IRSA**
- Projected service account tokens at `/var/run/secrets/eks.amazonaws.com/serviceaccount/token`
- STS `AssumeRoleWithWebIdentity` — test from compromised pod or SSRF with token forwarding

### S3

- Bucket enumeration: `{name}.s3.amazonaws.com`, `{name}.s3.{region}.amazonaws.com`
- Common names: `{company}-backup`, `{company}-dev`, `{company}-assets`, `{company}-logs`
- ListBucket permission exposing object keys
- AuthenticatedUsers / AllUsers ACL grants
- Bucket policy `Principal: "*"` with `s3:GetObject`
- Presigned URL over-permission or excessive expiry
- CORS rules allowing credentialed cross-origin reads from attacker origins

**Test (read-only where possible):**
```
curl -s https://{bucket}.s3.amazonaws.com/
curl -sI https://{bucket}.s3.amazonaws.com/{key}
aws s3 ls s3://{bucket} --no-sign-request
```

### IAM

- Access keys in source code, `.env`, CI variables, CloudTrail-unmonitored users
- Policies with `"Action": "*"` or `"Resource": "*"`
- Trust policies allowing `sts:AssumeRole` from any principal or external accounts
- Overprivileged instance profiles attached to public-facing EC2
- IAM users with console access and no MFA
- PassRole + Lambda/EC2 permissions enabling privilege escalation chains

**Escalation patterns (validate in authorized scope):**
- `iam:CreateAccessKey` on other users
- `iam:AttachUserPolicy` / `iam:PutUserPolicy`
- `lambda:UpdateFunctionCode` + `lambda:InvokeFunction` on privileged functions
- `ec2:RunInstances` with instance profile having higher privileges
- `sts:AssumeRole` on roles with broader permissions

### Cognito

- App client with client secret embedded in SPA/mobile (secret should not be in public clients)
- User Pool with weak password policy, no MFA enforcement
- Identity Pool allowing unauthenticated access to AWS credentials
- OAuth/OIDC: open redirect on callback, missing state/PKCE, token leakage in URL fragments
- JWT validation gaps: missing signature verify, `token_use` not checked, expired token accepted
- Custom auth challenges with bypassable logic
- Admin API (`AdminCreateUser`, `AdminSetUserPassword`) accessible to low-privilege tokens

### Lambda & API Gateway

- Lambda function URLs with `AuthType: NONE`
- API Gateway methods with `authorization: NONE` or misconfigured Cognito/IAM authorizers
- Stage variables leaking secrets in responses or CloudWatch logs
- Lambda environment variables containing credentials (visible via `lambda:GetFunctionConfiguration`)
- Overly permissive Lambda execution roles (S3, DynamoDB, STS, IAM access)
- API Gateway resource policy allowing public invoke on internal APIs

### Other Services

**RDS**
- Publicly accessible instances, default credentials, snapshot sharing
- Connection strings in SSM parameters, Secrets Manager, or env vars

**DynamoDB**
- Tables with resource-based policies allowing anonymous access
- IAM policies granting `dynamodb:Scan` on production tables

**CloudFront**
- Origin pointing to S3 website endpoint without OAC/OAI
- Cache behaviors not forwarding Authorization header but caching personalized content

**Secrets Manager / SSM**
- Parameters named `/prod/db/password`, `/app/api-key` — test IAM read access from compromised role
- Secrets in user-data scripts retrievable via IMDS

## Key Vulnerabilities

### SSRF to Metadata (Application Layer)

When the target application fetches URLs server-side:
1. Probe IMDSv1 with direct GET to metadata paths
2. If blocked, attempt IMDSv2 PUT+GET (requires header-capable SSRF)
3. Try ECS credential endpoint if `169.254.170.2` responds differently than EC2 metadata
4. Follow redirects: external URL → metadata (if redirect not blocked)
5. DNS rebinding against metadata IP if allowlist checks hostname only

Extract temporary credentials (`AccessKeyId`, `SecretAccessKey`, `Token`) and validate scope with read-only API calls.

### S3 Misconfiguration

- **Public list + read**: bucket listing returns XML with keys; direct object GET succeeds
- **AuthenticatedUsers**: any AWS account can read (often overlooked — not fully public but overly broad)
- **Bucket policy vs ACL conflict**: public access block disabled on legacy buckets
- **Subdomain takeover**: dangling CNAME to deleted S3 bucket — attacker claims bucket name
- **Presigned URL abuse**: URLs with write permission, long expiry, or path traversal in key

### IAM Privilege Escalation

Document chains with evidence at each step:
1. Initial credentials (metadata, leaked key, Cognito identity pool)
2. `aws sts get-caller-identity` equivalent scope proof
3. Escalation action (AssumeRole, CreateAccessKey, PassRole+RunInstances)
4. Elevated access demonstration (read secret, invoke admin Lambda — minimal proof)

### Cognito & Application Auth

- Sign up with email/username enumeration via error messages
- Confirm user without verification if `AutoVerifiedAttributes` misconfigured
- ID token accepted where access token required (or vice versa)
- `aud`, `iss`, `token_use` not validated in backend JWT middleware
- Refresh token rotation absent — stolen refresh token persists

### Lambda Exposure

- Function URL or API Gateway exposing admin/debug logic
- Event injection: SQS/SNS/EventBridge triggers processing untrusted payloads with privileged role
- Lambda layer supply chain: malicious layer with elevated permissions

## Bypass Techniques

**IMDSv2 Bypass Attempts**
- SSRF via service that sets headers on outbound requests (PDF renderer, webhook relay)
- Request splitting or method confusion on reverse proxies fronting the app
- Link-local IP variants: `169.254.169.254`, decimal `2852039166`, hex `0xa9fea9fe`, IPv6 mappings

**S3 Enumeration**
- Region guessing: us-east-1, eu-west-1, ap-southeast-1
- Virtual-hosted vs path-style URLs
- Bucket names from JavaScript, mobile apps, Terraform state, job postings

**WAF/Filter Evasion for SSRF**
- URL encoding, double encoding, `@` host tricks, `#` fragments
- Allowed-domain lists bypassed via DNS rebinding or subdomain takeover on allowlisted domain

## Testing Methodology

1. **Discover AWS usage** - Source code for SDK calls, bucket names, ARNs, Cognito pool IDs, region configs
2. **Metadata probe** - From SSRF sink or compromised EC2/container, test IMDS and task credential endpoints
3. **S3 enumeration** - Test candidate bucket names; check list, read, and ACL/policy indicators
4. **Credential validation** - If keys/tokens obtained, `GetCallerIdentity` and enumerate permitted read-only actions
5. **IAM analysis** - Review policies for wildcard actions, PassRole, AssumeRole trust to external principals
6. **Cognito flow test** - OAuth redirect, token validation, unauthenticated identity pool access
7. **Serverless surface** - Function URLs, API Gateway auth settings, env var and layer inspection from accessible roles
8. **Cross-service chain** - Metadata → IAM role → S3/RDS/Secrets Manager → persistence or exfil proof

## Validation Requirements

- Metadata/credential extraction with redacted proof (role name, partial AccessKeyId, expiration)
- S3 access: list or read specific object with evidence (ETag, size, partial content — avoid exfiltrating sensitive data)
- IAM escalation: document each step from initial to elevated principal with minimal API proof
- Cognito: token misuse or flow bypass with side-by-side valid vs attacker request
- Lambda/API Gateway: unauthenticated invoke returning sensitive data or triggering privileged action
- Confirm credentials are temporary STS tokens vs long-term keys (impact differs)

## False Positives

- IMDSv2 enabled with hop limit 1 blocking container-level SSRF (working as intended)
- S3 bucket returns `AccessDenied` for anonymous — not public
- Bucket name exists but is empty and properly locked down
- Cognito app client secret in repo is for a deleted/rotated client
- `aws s3 ls` AccessDenied vs NoSuchBucket — only former confirms bucket existence
- Metadata returns `404` for IAM role on instance with no instance profile (expected)

## Impact

- Full AWS account compromise via overprivileged instance role or IAM escalation chain
- Data breach from public S3 buckets (backups, logs, PII, source code)
- Persistent access via created access keys or backdoored Lambda functions
- Lateral movement from compromised app server to database, secrets, and other accounts via AssumeRole
- Cognito identity pool granting unauthenticated AWS credentials enables direct API abuse

## Pro Tips

1. Always check IMDSv2 first on modern EC2 — but test v1 fallback on legacy instances and some containers
2. S3 bucket names are globally unique — grep source repos for `s3://`, `.s3.amazonaws.com`, and `AWS_S3_BUCKET`
3. ECS task role credentials rotate frequently — exfiltrate and use immediately
4. Cognito Identity Pool unauthenticated access is a critical finding — test `GetId` + `GetCredentialsForIdentity`
5. Lambda env vars often contain database URLs and API keys — `lambda:GetFunctionConfiguration` from overprivileged role
6. CloudTrail may log your enumeration — stay within authorized scope and prefer read-only API calls
7. For SSRF, compare response from metadata vs external URL to detect blind SSRF via timing or error differences
8. EKS IRSA tokens are JWTs — decode to find role ARN, then test STS AssumeRoleWithWebIdentity scope

## Summary

AWS findings often chain: SSRF or container access yields temporary credentials, IAM misconfiguration enables escalation, and broad S3/RDS/Secrets Manager permissions enable data breach. Test the chain from the access you have, validate credential scope with minimal proof, and document trust relationships that enable lateral movement.
