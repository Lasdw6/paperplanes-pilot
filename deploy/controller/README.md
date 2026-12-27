# Pilot controller on AWS

The controller enrolls with Paperplanes from a dedicated management VPC in
`us-east-1` or `us-east-2`. The stack creates one on-demand `t3.nano`, an 8 GiB
encrypted gp3 root disk, and a public IPv4 address. AWS bills for all three and
for applicable data transfer. There are no ingress rules, SSH keys, NAT gateways,
or workload hosts. Bootstrap masks the AMI's SSH and Systems Manager services.
The security group allows outbound TCP 443. The bootstrap
and Pilot client use the pinned `pilot.paperplanes.sh` origin. The AWS VPC
resolver and link-local IMDSv2 are needed to start up.

## Install

Use the account owner's CloudFormation quick-create link. Select **Preserve
successfully provisioned resources** on failure and acknowledge the named IAM
roles. After creation, select the stack and choose **Stack actions → Edit
termination protection → Enable → Save**. For CLI deployments, pass
`--disable-rollback --enable-termination-protection` to `create-stack`. Install
the [stack policy](stack-policy.json) to protect controller resources during
updates. The Terraform entry point in [terraform](terraform/) applies that
policy and manages the same CloudFormation stack, so the console verifies the
same ARN and instance. Follow the same termination protection steps after
Terraform creates the stack. Use the Terraform entry point for new attempts, or import
an existing stack before managing it with Terraform.

The instance profile has no AWS action grants. The separate status role trusts
the designated Paperplanes verifier using the attempt's External ID and can
describe only its own stack. The instance reads its temporary profile
credentials with IMDSv2 and signs a regional AWS STS identity request covering
the setup attempt, instance ID, External ID, and CSR digest. The console
relays the proof to STS and checks the resulting role and instance against the
completed stack. It issues a two-minute token bound to the same fields. The
second signed request also covers that token, which the console consumes
atomically with certificate issuance. The local bootstrap configuration carries
the External ID so both proof requests can bind to the reviewed attempt. If the
mint response is lost, the timer retries when the outstanding token expires.

The controller creates the private key and stable CSR locally. It checks the
returned client certificate against the key, enrollment identity, and signing
CA. Bootstrap retries can recover the original leaf with the same key and
instance. The controller preserves its identity on the encrypted disk and
starts the pinned Pilot release using the existing outbound mTLS protocol and
a local policy granting only `pilot.info`. A replacement instance needs a new
setup attempt and certificate. Use the console to revoke the old enrollment.

## Release and teardown

The rendered [controller template](controller.json) pins
[Pilot v0.1.0-alpha.5](https://github.com/Lasdw6/paperplanes-pilot/releases/tag/v0.1.0-alpha.5).
Deploy the matching gateway first. Run
`python -B deploy/controller/check_artifact.py` from the repository root.
The preflight downloads the exact gateway URL without credentials or
redirects. It checks the length and SHA-256 using the same code as controller
bootstrap. Publish the template as an immutable versioned object after the
preflight passes.
Run `python deploy/controller/render.py` after reviewing changes to the
renderer or bootstrap. `--test-origin` is for disposable local-console fixtures.

After the AWS admin approves teardown, disable termination protection and delete
the stack. CloudFormation removes the instance, root disk, network, and both
stack roles. Verify the recorded physical resource IDs are gone and revoke the
controller enrollment in the console. CloudFormation retains its own deleted
stack history. This stack stores its bootstrap state on the controller disk.
Fleet provisioning, its approval gate, and its Terraform state backend are
additional onboarding work.

### Publish a guided bundle with sandbox backups

Set `sandbox_backups` to `true` in the reviewed release pins for a compatible
bundle. The CloudFormation template and Console preview default to off. Keep
the Console offer unset until rollback to a Console without backup support is
ruled out and the manager's daily cleanup is available. Enable it only for the
exact immutable template URL after validating the runtime AMI, Pilot, manager
and Terraform archive together. Choose another template version if a pin changes.

CloudFormation owns the retained bucket and TLS policy. Those resources can
outlive the manager stack and the Terraform runtime state. Terraform owns the
gateway endpoint in the runtime VPC and the runtime role's scoped inline policy,
which are removed with the server. The [backup setup and removal guide](../../docs/hosted-enrollment.md#optional-s3-state-backup)
describes retention and storage charges.

The backup-enabled stack lets its status role read only the backup bucket's
location. An owner check uses S3's expected bucket owner field. Access denied,
timeouts and region mismatches leave the saved bucket in place. Before removing
a canceled or failed manager stack, record any retained bucket in Console.

### AWS provider calls for backup resources

The table covers the guided same-region S3 gateway and inline IAM role policy
with Terraform AWS provider 6.33.0. Gateway state is read after create and
update and polled during deletion. Tagging uses EC2's shared tag interceptor.

| Resource | Lifecycle phase | AWS calls |
| --- | --- | --- |
| S3 gateway endpoint | Create | `CreateVpcEndpoint`, then endpoint reads |
| S3 gateway endpoint | Read or wait | `DescribeVpcEndpoints`, `DescribePrefixLists`, `DescribeTags` if tags need a separate read |
| S3 gateway endpoint | Update | `ModifyVpcEndpoint` for route-table repair, then endpoint reads. `CreateTags` and `DeleteTags` reconcile tags. |
| S3 gateway endpoint | Delete | `DeleteVpcEndpoints`, then `DescribeVpcEndpoints` |
| Runtime role inline policy | Create, read, update, delete | `PutRolePolicy` on create and update, `GetRolePolicy` on write verification and refresh, `DeleteRolePolicy` on delete. Inline policies have no tagging API. |

The module uses tagged creation, no interface ENIs and no private service
acceptance. The provider's noncommercial post-create tagging fallback,
interface `DescribeNetworkInterfaces`, and private-service
`DescribeVpcEndpointServiceConfigurations` and `AcceptVpcEndpointConnections`
branches are outside that configuration. The local transport also rejects
endpoint policy replacement and network changes outside route-table repair.
Review the [endpoint lifecycle](https://github.com/hashicorp/terraform-provider-aws/blob/v6.33.0/internal/service/ec2/vpc_endpoint.go),
[EC2 tags](https://github.com/hashicorp/terraform-provider-aws/blob/v6.33.0/internal/service/ec2/tags_gen.go),
and [inline policy lifecycle](https://github.com/hashicorp/terraform-provider-aws/blob/v6.33.0/internal/service/iam/role_policy.go)
when updating the provider pin.

```sh
python -B -m unittest discover -s deploy/controller
cfn-lint -r us-east-1 us-east-2 -t deploy/controller/controller.json
```
