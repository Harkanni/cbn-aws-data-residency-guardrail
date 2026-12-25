# CBN data-residency guardrail on AWS

Terraform that moves a hypothetical bank's payment data into one approved AWS region, then makes AWS refuse to let it leave.

The Central Bank of Nigeria has directed that payment transaction data generated in Nigeria must be stored and managed in Nigeria, backups and replicas included, from 1 January 2027 (circular PSS/DIR/PUB/CIR/001/004, 15 June 2026). This project shows how that rule can be enforced in infrastructure code instead of relying on people to remember it.

![Architecture: data moves from eu-west-1 into af-south-1 through an inbound-only role, while an explicit deny blocks every other region](docs/images/architecture.png)

> [!IMPORTANT]
> This demonstrates a guardrail pattern. It is not CBN compliance. AWS has no full region in Nigeria, so `af-south-1` (Cape Town) stands in for an in-country location. All payment data is simulated.

## What it does

| Goal | How |
|---|---|
| **Move data in** | An inbound-only migrator role copies a DynamoDB table and an EC2 server image from `eu-west-1` into the approved region, encrypted under the bank's own KMS key. Offshore copies can be deleted only after the new copy is verified. |
| **Keep it in** | Explicit-deny IAM policies block other regions, S3 replication and multi-Region KMS keys. The operator role can't remove its own guardrails. |
| **Prove it** | Four AWS Config rules, CloudTrail, and EventBridge alerts by email through SNS. |

### What AWS decides

| Attempt | Made by | Result |
|---|---|---|
| Create an S3 bucket in `us-east-1` | Operator role (has AdministratorAccess) | Denied |
| Turn on replication for the payments bucket | Any identity, admins included | Denied |
| Create a multi-Region KMS key | Operator role | Denied |
| Detach the region-lock policy | Operator role | Denied |
| Upload with SSE-S3, another KMS key, or without TLS | Any identity | Denied |
| Write to the offshore table | Migrator role | Denied |
| Read from the offshore table | Migrator role | Allowed |
| Upload with the bank's KMS key, in region | Operator role | Allowed |

`./deploy.sh test` checks the main denials and the allowed upload on your own account. [DEMO.md](DEMO.md) has the commands for the rest.

## The console

The web console runs real AWS calls and shows AWS's own answers. Here, a migration has finished: the server is running and 30 records have moved into the approved region.

![Console after a migration, showing the EC2 server running and 30 KMS-encrypted records in af-south-1, with any other region denied](docs/images/migration-console.png)

The public demo has been shut down. Deploy the project to get your own copy.

## Catching drift

IAM denies block most mistakes, but an admin outside the operator role can still change some settings. The project detects that and corrects it.

![Drift loop: an admin removes encryption, AWS Config detects it, SNS sends an alert, and Terraform restores it](docs/images/drift-loop.png)

## Run it yourself

You need:

- An AWS account, and an IAM admin user or role. Don't use the root user, because it can't assume the roles the tests need.
- AWS CLI v2 and Python 3.8+. The script can install Terraform (1.5 or later) for you.
- Linux, macOS, WSL or AWS CloudShell.
- No existing AWS Config recorder in the approved region.

```bash
git clone https://github.com/Harkanni/cbn-aws-data-residency-guardrail.git
cd cbn-aws-data-residency-guardrail

cp terraform.tfvars.example terraform.tfvars   # set alert_email
chmod +x deploy.sh

./deploy.sh install-tf                         # only if Terraform is missing
export PATH="$HOME/bin:$PATH"

./deploy.sh bootstrap                          # enables af-south-1; wait a few minutes
./deploy.sh check                              # credentials, region, Config recorder
./deploy.sh up                                 # plans, then asks before applying
```

Confirm the subscription email from AWS, or no alerts will arrive. Then:

| Command | What it does |
|---|---|
| `./deploy.sh test` | Runs the guardrail checks with PASS or FAIL |
| `./deploy.sh url` | Prints your console's public link |
| `./deploy.sh demo-key` | Prints the key that unlocks migration and drift controls |
| `./deploy.sh drift` | Removes bucket encryption, to simulate an admin mistake |
| `./deploy.sh status` | Shows Config compliance and alert subscription |
| `./deploy.sh fix` | Applies Terraform again to correct drift |

### Cost and clean-up

The KMS key costs about $1 a month, AWS Config bills per recorded item, and the EC2 servers and images cost extra while they exist. Anyone with the console link can trigger its safe checks on your account, so set an AWS Budget alert and take it down when you're finished.

1. Click **Reset migration** in the console. The migrated server and image are created at run time, so Terraform doesn't know about them.
2. Run `./deploy.sh destroy`. The KMS key is deleted after a 7-day waiting period.

## Limits

- **The region lock binds only the roles it's attached to.** Your root user and other admins can still use other regions. Locking a whole member account takes AWS Organizations service control policies: see [main-with-organizations.tf.txt](main-with-organizations.tf.txt).
- **The bucket policy binds every identity, but an admin can still edit the policy itself.** Preventing that also needs an organization-level control.
- **Production needs an in-country location** for storage, backups and disaster recovery.

## What's in the repo

| Path | Contents |
|---|---|
| `main.tf` | IAM guardrails, KMS key, payments bucket, Config, CloudTrail, alerts |
| `migration.tf` | Offshore legacy workload and the inbound-only migrator role |
| `hosting.tf` | Public console: CloudFront, S3, API Gateway, Lambda |
| `presenter.tf` | Key-protected controls for the full demo |
| `lambda/` | Python code behind the console |
| `site/index.html` | The console page |
| `server.py` | Local version of the console: `./deploy.sh console` |
| `main-with-organizations.tf.txt` | Multi-account version using SCPs |
| `DEMO.md` | Step-by-step terminal demo |

## Author

Built by Akanni Emmanuel, Cloud and DevOps Engineer. [Portfolio](https://akanniemmanuel.netlify.app/) · [LinkedIn](https://www.linkedin.com/in/akanniemmanuel) · [Slides](https://claude.ai/artifact/8UovpJthoKPSKeXP99ZdWd)
