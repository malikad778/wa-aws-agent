import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
import shlex
import time
from typing import Any, Dict, List, Optional

from agent.audit import compute_unified_diff
from agent.guardrails import check_command_safety, redact_secrets


class AwsToolkit:
    def __init__(self, default_region: str = "ap-south-1", assume_role_arn: str = ""):
        self.default_region = default_region
        self.assume_role_arn = assume_role_arn

    def _reg(self, region: Optional[str]) -> str:
        return (region or self.default_region).strip()

    def _client(self, service: str, region: Optional[str] = None):
        import boto3
        reg = self._reg(region)
        if self.assume_role_arn:
            sts = boto3.client("sts", region_name=reg)
            creds = sts.assume_role(RoleArn=self.assume_role_arn, RoleSessionName="wa-aws-agent")["Credentials"]
            return boto3.client(
                service,
                region_name=reg,
                aws_access_key_id=creds["AccessKeyId"],
                aws_secret_access_key=creds["SecretAccessKey"],
                aws_session_token=creds["SessionToken"],
            )
        return boto3.client(service, region_name=reg)

    def list_ec2_instances(self, region: Optional[str] = None) -> List[Dict[str, Any]]:
        reg = self._reg(region)
        ec2 = self._client("ec2", reg)
        ssm = self._client("ssm", reg)
        ssm_online = set()
        try:
            for page in ssm.get_paginator("describe_instance_information").paginate():
                for info in page.get("InstanceInformationList", []):
                    if info.get("PingStatus") == "Online":
                        ssm_online.add(info["InstanceId"])
        except Exception:
            pass

        out: List[Dict[str, Any]] = []
        for page in ec2.get_paginator("describe_instances").paginate():
            for res in page.get("Reservations", []):
                for inst in res.get("Instances", []):
                    name = next((t["Value"] for t in inst.get("Tags", []) if t["Key"] == "Name"), "")
                    out.append({
                        "id": inst["InstanceId"],
                        "name": name,
                        "state": inst["State"]["Name"],
                        "ip": inst.get("PublicIpAddress", ""),
                        "type": inst.get("InstanceType", ""),
                        "region": reg,
                        "ssm_online": inst["InstanceId"] in ssm_online,
                    })
        return out

    def scan_all_regions_ec2(self) -> List[Dict[str, Any]]:
        ec2 = self._client("ec2", self.default_region)
        regions = [r["RegionName"] for r in ec2.describe_regions(AllRegions=False).get("Regions", [])]
        results: List[Dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = {pool.submit(self.list_ec2_instances, r): r for r in regions}
            for fut in as_completed(futs):
                try:
                    results.extend(fut.result())
                except Exception:
                    pass
        return results

    def ec2_instance_action(self, instance_id: str, action: str, region: Optional[str] = None) -> Dict[str, Any]:
        reg = self._reg(region)
        ec2 = self._client("ec2", reg)
        act = action.strip().lower()
        if act == "start":
            ec2.start_instances(InstanceIds=[instance_id])
        elif act == "stop":
            ec2.stop_instances(InstanceIds=[instance_id])
        elif act == "reboot":
            ec2.reboot_instances(InstanceIds=[instance_id])
        else:
            return {"error": f"Unsupported EC2 action: {action}. Use start, stop, or reboot."}
        return {"status": "ok", "instance_id": instance_id, "action": act, "region": reg}

    def run_ssm_shell(self, instance_id: str, command: str, region: Optional[str] = None, redact: bool = True) -> Dict[str, Any]:
        blocked = check_command_safety(command)
        if blocked:
            return {"error": blocked}
        reg = self._reg(region)
        ssm = self._client("ssm", reg)
        resp = ssm.send_command(
            InstanceIds=[instance_id],
            DocumentName="AWS-RunShellScript",
            Parameters={"commands": [command]},
        )
        cid = resp["Command"]["CommandId"]
        for _ in range(30):
            time.sleep(1.5)
            inv = ssm.get_command_invocation(CommandId=cid, InstanceId=instance_id)
            st = inv.get("Status")
            if st in ("Success", "Failed", "Cancelled", "TimedOut"):
                out = (inv.get("StandardOutputContent") or "")[-3500:]
                err = (inv.get("StandardErrorContent") or "")[-1500:]
                return {
                    "status": st,
                    "stdout": redact_secrets(out) if redact else out,
                    "stderr": redact_secrets(err) if redact else err,
                }
        return {"status": "TimedOut", "stdout": "", "stderr": "SSM command timed out"}

    def read_file_on_instance(self, instance_id: str, path: str, region: Optional[str] = None) -> Dict[str, Any]:
        qpath = shlex.quote(path)
        cmd = f"if [ -f {qpath} ]; then nl -ba {qpath} | head -n 250; else echo 'FILE_NOT_FOUND'; fi"
        return self.run_ssm_shell(instance_id, cmd, region=region)

    def preview_file_diff(self, instance_id: str, path: str, new_content: str, region: Optional[str] = None) -> str:
        qpath = shlex.quote(path)
        res = self.run_ssm_shell(instance_id, f"if [ -f {qpath} ]; then cat {qpath}; fi", region=region, redact=False)
        old_content = res.get("stdout", "") if res.get("status") == "Success" else ""
        return redact_secrets(compute_unified_diff(old_content, new_content, path))

    def write_file_on_instance(self, instance_id: str, path: str, content: str, region: Optional[str] = None) -> Dict[str, Any]:
        qpath = shlex.quote(path)
        qbak = shlex.quote(f"{path}.bak")
        b64 = base64.b64encode(content.encode("utf-8")).decode("ascii")
        cmd = f"if [ -f {qpath} ]; then cp {qpath} {qbak}; fi && echo '{b64}' | base64 -d > {qpath} && echo 'WROTE_OK'"
        return self.run_ssm_shell(instance_id, cmd, region=region)

    def write_file_with_rollback(self, instance_id: str, path: str, content: str, verify_cmd: str, region: Optional[str] = None) -> Dict[str, Any]:
        wres = self.write_file_on_instance(instance_id, path, content, region=region)
        if wres.get("status") != "Success":
            return wres
        vres = self.run_ssm_shell(instance_id, verify_cmd, region=region)
        if vres.get("status") == "Success":
            return {"status": "Success", "verified": True, "stdout": vres.get("stdout", "")}
        qpath = shlex.quote(path)
        qbak = shlex.quote(f"{path}.bak")
        self.run_ssm_shell(instance_id, f"if [ -f {qbak} ]; then mv {qbak} {qpath}; fi", region=region)
        return {"status": "RolledBack", "verified": False, "verify_stderr": vres.get("stderr", "")}

    def query_cloudwatch_logs(self, log_group: str, filter_pattern: str = "", minutes: int = 30, region: Optional[str] = None) -> Dict[str, Any]:
        reg = self._reg(region)
        logs = self._client("logs", reg)
        start_ms = int((datetime.now(timezone.utc) - timedelta(minutes=minutes)).timestamp() * 1000)
        kwargs: Dict[str, Any] = {"logGroupName": log_group, "startTime": start_ms, "limit": 30}
        if filter_pattern:
            kwargs["filterPattern"] = filter_pattern
        resp = logs.filter_log_events(**kwargs)
        events = [{"ts": e.get("timestamp"), "msg": redact_secrets((e.get("message") or "").strip()[:300])} for e in resp.get("events", [])]
        return {"log_group": log_group, "region": reg, "count": len(events), "events": events}

    def list_lambda_functions(self, region: Optional[str] = None) -> List[Dict[str, Any]]:
        lam = self._client("lambda", region)
        return [
            {"name": f["FunctionName"], "runtime": f.get("Runtime", ""), "memory_mb": f.get("MemorySize"), "last_modified": f.get("LastModified", "")}
            for f in lam.list_functions(MaxItems=50).get("Functions", [])
        ]

    def list_ecs_services(self, region: Optional[str] = None) -> List[Dict[str, Any]]:
        ecs = self._client("ecs", region)
        out: List[Dict[str, Any]] = []
        for c in ecs.list_clusters().get("clusterArns", []):
            svcs = ecs.list_services(cluster=c).get("serviceArns", [])
            if not svcs:
                out.append({"cluster": c.split("/")[-1], "services": []})
                continue
            desc = ecs.describe_services(cluster=c, services=svcs[:10]).get("services", [])
            out.append({
                "cluster": c.split("/")[-1],
                "services": [{"name": s["serviceName"], "status": s["status"], "running": s["runningCount"], "desired": s["desiredCount"]} for s in desc],
            })
        return out

    def list_rds_instances(self, region: Optional[str] = None) -> List[Dict[str, Any]]:
        rds = self._client("rds", region)
        return [
            {"id": d["DBInstanceIdentifier"], "engine": d["Engine"], "status": d["DBInstanceStatus"], "class": d["DBInstanceClass"], "endpoint": (d.get("Endpoint") or {}).get("Address", "")}
            for d in rds.describe_db_instances().get("DBInstances", [])
        ]

    def list_s3_buckets(self) -> List[Dict[str, Any]]:
        s3 = self._client("s3", self.default_region)
        return [{"name": b["Name"], "created": str(b["CreationDate"])} for b in s3.list_buckets().get("Buckets", [])]

    def list_amplify_apps(self, region: Optional[str] = None) -> List[Dict[str, Any]]:
        reg = self._reg(region)
        amp = self._client("amplify", reg)
        out: List[Dict[str, Any]] = []
        for a in amp.list_apps(maxResults=50).get("apps", []):
            domains = []
            try:
                domains = [d.get("domainName", "") for d in amp.list_domain_associations(appId=a["appId"]).get("domainAssociations", [])]
            except Exception:
                pass
            out.append({"app_id": a["appId"], "name": a["name"], "default_domain": a.get("defaultDomain", ""), "custom_domains": domains, "region": reg})
        return out

    def list_route53_and_cloudfront(self) -> Dict[str, Any]:
        r53 = self._client("route53", "us-east-1")
        cf = self._client("cloudfront", "us-east-1")
        zones = [{"name": z["Name"], "id": z["Id"]} for z in r53.list_hosted_zones().get("HostedZones", [])]
        dists = [
            {"id": d["Id"], "domain": d["DomainName"], "aliases": (d.get("Aliases") or {}).get("Items", []), "status": d["Status"]}
            for d in (cf.list_distributions().get("DistributionList") or {}).get("Items", [])
        ]
        return {"route53_zones": zones, "cloudfront_distributions": dists}

    def get_aws_cost_summary(self, days: int = 30) -> Dict[str, Any]:
        ce = self._client("ce", "us-east-1")
        end = datetime.now(timezone.utc).date()
        start = end - timedelta(days=days)
        resp = ce.get_cost_and_usage(
            TimePeriod={"Start": str(start), "End": str(end)},
            Granularity="MONTHLY",
            Metrics=["UnblendedCost"],
            GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}],
        )
        services: Dict[str, float] = {}
        for period in resp.get("ResultsByTime", []):
            for grp in period.get("Groups", []):
                svc = grp["Keys"][0]
                amt = float(grp["Metrics"]["UnblendedCost"]["Amount"])
                services[svc] = round(services.get(svc, 0.0) + amt, 4)
        top = sorted(services.items(), key=lambda x: x[1], reverse=True)[:10]
        return {"period": f"{start} to {end}", "total_usd": round(sum(services.values()), 2), "top_services": top}

    def check_security_posture(self, region: Optional[str] = None) -> Dict[str, Any]:
        reg = self._reg(region)
        ec2 = self._client("ec2", reg)
        open_sgs = []
        for sg in ec2.describe_security_groups().get("SecurityGroups", []):
            for perm in sg.get("IpPermissions", []):
                fp, tp = perm.get("FromPort"), perm.get("ToPort")
                if fp in (22, 3389) or tp in (22, 3389):
                    for rng in perm.get("IpRanges", []):
                        if rng.get("CidrIp") == "0.0.0.0/0":
                            open_sgs.append({"group_id": sg["GroupId"], "name": sg.get("GroupName", ""), "port": fp})
        return {"region": reg, "open_ssh_rdp_groups": open_sgs}

    def run_boto3_api(self, service: str, operation: str, params: Optional[Dict[str, Any]] = None, region: Optional[str] = None) -> Any:
        """Universal AWS API executor: call any boto3 client operation on any AWS service/region."""
        reg = self._reg(region)
        client = self._client(service, reg)
        fn = getattr(client, operation, None)
        if fn is None:
            return {"error": f"Unknown operation '{operation}' on boto3 service '{service}'"}
        resp = fn(**(params or {}))
        if isinstance(resp, dict):
            resp.pop("ResponseMetadata", None)
        return json.loads(json.dumps(resp, default=str))


TOOL_SPECS: List[Dict[str, Any]] = [
    {"name": "list_ec2_instances", "description": "List EC2 instances in a region with IDs, IPs, states, and SSM online status.", "parameters": {"type": "object", "properties": {"region": {"type": "string"}}}},
    {"name": "scan_all_regions_ec2", "description": "Scan all enabled AWS regions in parallel for EC2 instances.", "parameters": {"type": "object", "properties": {}}},
    {"name": "ec2_instance_action", "description": "Start, stop, or reboot an EC2 instance (mutating).", "parameters": {"type": "object", "properties": {"instance_id": {"type": "string"}, "action": {"type": "string", "enum": ["start", "stop", "reboot"]}, "region": {"type": "string"}}, "required": ["instance_id", "action"]}},
    {"name": "run_ssm_shell", "description": "Run a bash command on an SSM-online EC2 instance.", "parameters": {"type": "object", "properties": {"instance_id": {"type": "string"}, "command": {"type": "string"}, "region": {"type": "string"}}, "required": ["instance_id", "command"]}},
    {"name": "read_file_on_instance", "description": "Read a file on an EC2 instance with line numbers.", "parameters": {"type": "object", "properties": {"instance_id": {"type": "string"}, "path": {"type": "string"}, "region": {"type": "string"}}, "required": ["instance_id", "path"]}},
    {"name": "write_file_on_instance", "description": "Write/update a file on an EC2 instance (creates .bak backup first).", "parameters": {"type": "object", "properties": {"instance_id": {"type": "string"}, "path": {"type": "string"}, "content": {"type": "string"}, "region": {"type": "string"}}, "required": ["instance_id", "path", "content"]}},
    {"name": "write_file_with_rollback", "description": "Write a file, run verify_cmd, and auto-restore .bak if verification fails.", "parameters": {"type": "object", "properties": {"instance_id": {"type": "string"}, "path": {"type": "string"}, "content": {"type": "string"}, "verify_cmd": {"type": "string"}, "region": {"type": "string"}}, "required": ["instance_id", "path", "content", "verify_cmd"]}},
    {"name": "query_cloudwatch_logs", "description": "Query recent CloudWatch Logs events for a log group.", "parameters": {"type": "object", "properties": {"log_group": {"type": "string"}, "filter_pattern": {"type": "string"}, "minutes": {"type": "integer"}, "region": {"type": "string"}}, "required": ["log_group"]}},
    {"name": "list_lambda_functions", "description": "List AWS Lambda functions in a region.", "parameters": {"type": "object", "properties": {"region": {"type": "string"}}}},
    {"name": "list_ecs_services", "description": "List ECS clusters and services in a region.", "parameters": {"type": "object", "properties": {"region": {"type": "string"}}}},
    {"name": "list_rds_instances", "description": "List RDS database instances in a region.", "parameters": {"type": "object", "properties": {"region": {"type": "string"}}}},
    {"name": "list_s3_buckets", "description": "List S3 buckets in the AWS account.", "parameters": {"type": "object", "properties": {}}},
    {"name": "list_amplify_apps", "description": "List AWS Amplify apps and custom domains in a region.", "parameters": {"type": "object", "properties": {"region": {"type": "string"}}}},
    {"name": "list_route53_and_cloudfront", "description": "List Route 53 hosted zones and CloudFront distributions.", "parameters": {"type": "object", "properties": {}}},
    {"name": "get_aws_cost_summary", "description": "Get AWS Cost Explorer spend summary and top services.", "parameters": {"type": "object", "properties": {"days": {"type": "integer"}}}},
    {"name": "check_security_posture", "description": "Check for open 0.0.0.0/0 SSH/RDP security groups in a region.", "parameters": {"type": "object", "properties": {"region": {"type": "string"}}}},
    {"name": "run_boto3_api", "description": "Universal AWS API tool: call ANY boto3 client operation on ANY AWS service and region (e.g. service='iam', operation='list_users', or service='amplify', operation='start_job').", "parameters": {"type": "object", "properties": {"service": {"type": "string"}, "operation": {"type": "string"}, "params": {"type": "object"}, "region": {"type": "string"}}, "required": ["service", "operation"]}},
]
