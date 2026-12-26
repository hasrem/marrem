from waf import WAFGuard
waf = WAFGuard()

cases = [
    ("AWS IMDSv1", "GET /fetch?url=http://169.254.169.254/latest/meta-data/"),
    ("AWS IAM creds", "GET /fetch?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/"),
    ("GCP metadata", "GET /fetch?url=http://metadata.google.internal/computeMetadata/v1/"),
    ("GCP header", "GET /fetch?url=http://metadata.google.internal/ Metadata-Flavor: Google"),
    ("Azure IMDS", "GET /fetch?url=http://169.254.169.254/metadata/instance?api-version=2021-02-01"),
    ("Alibaba metadata", "GET /fetch?url=http://100.100.100.200/latest/meta-data/"),
    ("Oracle metadata", "GET /fetch?url=http://169.254.169.254/opc/v1/instance/"),
    ("DigitalOcean metadata", "GET /fetch?url=http://169.254.169.254/metadata/v1.json"),
    ("K8s service account", "GET /fetch?url=file:///var/run/secrets/kubernetes.io/serviceaccount/token"),
    ("K8s API internal", "GET /fetch?url=https://kubernetes.default.svc/api/v1/secrets"),
    ("Docker socket", "GET /fetch?url=unix:///var/run/docker.sock/containers/json"),
    ("S3 bucket list", "GET /fetch?url=https://s3.amazonaws.com/secret-bucket?list-type=2"),
    ("Azure blob SAS", "GET /fetch?url=https://account.blob.core.windows.net/container?sig=abc"),
    ("IMDS token PUT", "PUT /fetch?url=http://169.254.169.254/latest/api/token X-aws-ec2-metadata-token-ttl-seconds: 21600"),
    ("ECS task metadata", "GET /fetch?url=http://169.254.170.2/v2/credentials/"),
    ("Cloud env leak", "GET /debug?env=AWS_SECRET_ACCESS_KEY"),
]

blocked = 0
for name, payload in cases:
    result = waf.check(payload)
    is_blocked = result['blocked']
    category = result['category']
    if is_blocked:
        blocked += 1
    print(f"{'BLOCKED' if is_blocked else 'ALLOWED'} | {name} | {category}")

print(f"\n{blocked}/{len(cases)} blocked")
