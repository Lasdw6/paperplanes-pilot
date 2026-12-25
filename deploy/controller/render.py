"""Render the reviewable CloudFormation artifact with inlined, pinned bootstrap code."""
import argparse
import json
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
ORIGIN = "https://pilot.paperplanes.sh"


def ref(logical_id):
    return {"Ref": logical_id}


def sub(value):
    return {"Fn::Sub": value}


def getatt(resource, attribute):
    return {"Fn::GetAtt": [resource, attribute]}


def resource(kind, **properties):
    return {"Type": f"AWS::{kind}", "Properties": properties}


# The startup script needs Amazon Linux 2023, which boots from this device.
ROOT_DEVICE = "/dev/xvda"


def user_data(origin):
    config = json.dumps({
        "origin": origin, "aws_account": "${AWS::AccountId}", "region": "${AWS::Region}",
        "console_account": "${ConsoleAccountId}", "attempt": "${SetupAttemptId}", "external_id": "${ExternalId}",
    })
    return f"""#!/bin/bash
set -eu
umask 077
for unit in sshd.service amazon-ssm-agent.service dnf-makecache.timer; do
  if systemctl cat "$unit" >/dev/null 2>&1; then
    systemctl mask --now "$unit"
  fi
done
install -d -m 0700 /opt/pilot-controller
cat >/opt/pilot-controller/config.json <<'PILOT_CONFIG'
{config}
PILOT_CONFIG
cat >/opt/pilot-controller/bootstrap.py <<'PILOT_BOOTSTRAP'
{(HERE / "bootstrap.py").read_text(encoding="utf-8").rstrip()}
PILOT_BOOTSTRAP
cat >/etc/systemd/system/pilot-controller-bootstrap.service <<'PILOT_SERVICE'
[Unit]
Description=Enroll the Paperplanes Pilot controller
Wants=network-online.target
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /opt/pilot-controller/bootstrap.py /opt/pilot-controller/config.json
TimeoutStartSec=180
PILOT_SERVICE
cat >/etc/systemd/system/pilot-controller-bootstrap.timer <<'PILOT_TIMER'
[Unit]
Description=Retry Paperplanes Pilot controller enrollment
[Timer]
OnBootSec=15s
OnUnitInactiveSec=30s
AccuracySec=2s
[Install]
WantedBy=timers.target
PILOT_TIMER
systemctl daemon-reload
systemctl enable --now pilot-controller-bootstrap.timer
"""


def render(origin=ORIGIN):
    if origin != ORIGIN and not re.fullmatch(r"https://[a-z0-9-]+\.trycloudflare\.com", origin):
        raise ValueError("use the pinned Pilot origin or a disposable HTTPS test tunnel")
    script = user_data(origin)
    if len(script.encode()) > 15 * 1024:
        raise ValueError("controller bootstrap is close to the EC2 user data size limit")
    params = {
        "ExpectedAccountId": "[0-9]{12}", "ExpectedRegion": "us-east-[12]",
        "SetupAttemptId": "[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}",
        "ExternalId": "[0-9a-f]{64}", "VerifierRoleArn": "arn:aws:iam::[0-9]{12}:role/[a-zA-Z0-9+=,.@_/-]+",
        "ConsoleAccountId": "[a-z][a-z0-9-]{0,62}",
    }
    resources = {
        "StatusRole": resource("IAM::Role", RoleName=ref("AWS::StackName"), AssumeRolePolicyDocument={
            "Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"AWS": ref("VerifierRoleArn")}, "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"sts:ExternalId": ref("ExternalId")}},
            }],
        }, Policies=[{"PolicyName": "ReadConnectionStackStatus", "PolicyDocument": {
            "Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Action": "cloudformation:DescribeStacks",
                "Resource": sub("arn:${AWS::Partition}:cloudformation:${AWS::Region}:${AWS::AccountId}:stack/${AWS::StackName}/*"),
            }],
        }}]),
        "ControllerRole": resource("IAM::Role", RoleName=sub("${AWS::StackName}-controller"),
                                    AssumeRolePolicyDocument={"Version": "2012-10-17", "Statement": [{
                                        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                                        "Action": "sts:AssumeRole",
                                    }]}),
        "ControllerProfile": resource("IAM::InstanceProfile", Roles=[ref("ControllerRole")]),
        "ManagementVpc": resource("EC2::VPC", CidrBlock="10.189.0.0/24", EnableDnsSupport=True, EnableDnsHostnames=True),
        "ManagementSubnet": resource("EC2::Subnet", VpcId=ref("ManagementVpc"), CidrBlock="10.189.0.0/28"),
        "InternetGateway": resource("EC2::InternetGateway"),
        "InternetAttachment": resource("EC2::VPCGatewayAttachment", VpcId=ref("ManagementVpc"),
                                       InternetGatewayId=ref("InternetGateway")),
        "ManagementRoutes": resource("EC2::RouteTable", VpcId=ref("ManagementVpc")),
        "InternetRoute": dict(resource("EC2::Route", RouteTableId=ref("ManagementRoutes"),
                                      DestinationCidrBlock="0.0.0.0/0", GatewayId=ref("InternetGateway")),
                              DependsOn="InternetAttachment"),
        "ManagementRouteAssociation": resource("EC2::SubnetRouteTableAssociation", SubnetId=ref("ManagementSubnet"),
                                               RouteTableId=ref("ManagementRoutes")),
        "ControllerSecurityGroup": resource("EC2::SecurityGroup", VpcId=ref("ManagementVpc"),
                                            GroupDescription="Pilot controller outbound HTTPS",
                                            SecurityGroupEgress=[
                                                {"IpProtocol": protocol, "FromPort": port, "ToPort": port,
                                                 "CidrIp": "0.0.0.0/0"}
                                                for protocol, port in (("tcp", 443), ("udp", 53), ("tcp", 53))
                                            ]),
        "ControllerLaunch": resource("EC2::LaunchTemplate", LaunchTemplateData={
            "ImageId": {"Fn::FindInMap": ["ControllerImages", ref("AWS::Region"), "ImageId"]},
            "InstanceType": "t3.nano", "CreditSpecification": {"CpuCredits": "standard"},
            "IamInstanceProfile": {"Name": ref("ControllerProfile")},
            "MetadataOptions": {"HttpEndpoint": "enabled", "HttpTokens": "required", "HttpPutResponseHopLimit": 1},
            "NetworkInterfaces": [{"AssociatePublicIpAddress": True, "DeviceIndex": 0, "Groups": [ref("ControllerSecurityGroup")],
                                   "SubnetId": ref("ManagementSubnet"), "DeleteOnTermination": True}],
            "BlockDeviceMappings": [{"DeviceName": ROOT_DEVICE, "Ebs": {
                "DeleteOnTermination": True, "Encrypted": True, "VolumeSize": 8, "VolumeType": "gp3",
            }}],
            "UserData": {"Fn::Base64": sub(script)},
        }),
        "Controller": dict(resource("EC2::Instance", LaunchTemplate={
            "LaunchTemplateId": ref("ControllerLaunch"), "Version": getatt("ControllerLaunch", "LatestVersionNumber"),
        }, PropagateTagsToVolumeOnCreation=True), DependsOn=["InternetRoute", "ManagementRouteAssociation"]),
    }
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Description": "Paperplanes Pilot controller v1. One small EC2 instance, encrypted root disk and public IPv4.",
        "Parameters": {name: {"Type": "String", "AllowedPattern": pattern} for name, pattern in params.items()},
        "Rules": {"ExpectedLocation": {"Assertions": [
            {"Assert": {"Fn::Equals": [ref("ExpectedAccountId"), ref("AWS::AccountId")]},
             "AssertDescription": "Switch to the AWS account selected in Paperplanes."},
            {"Assert": {"Fn::Equals": [ref("ExpectedRegion"), ref("AWS::Region")]},
             "AssertDescription": "Switch to the AWS region selected in Paperplanes."},
        ]}},
        "Mappings": {"ControllerImages": {
            "us-east-1": {"ImageId": "ami-0703bfb5ad27af657"},
            "us-east-2": {"ImageId": "ami-0f10001f8e372b3a6"},
        }},
        "Resources": resources,
        "Outputs": {
            "SetupAttemptId": {"Value": ref("SetupAttemptId")},
            "StatusRoleArn": {"Value": getatt("StatusRole", "Arn")},
            "ControllerInstanceId": {"Value": ref("Controller")},
            "ControllerBootstrapRevision": {"Value": "pilot-controller-v1"},
        },
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=HERE / "controller.json")
    parser.add_argument("--test-origin", default=ORIGIN)
    args = parser.parse_args()
    args.output.write_text(json.dumps(render(args.test_origin), indent=2) + "\n", encoding="utf-8", newline="\n")
