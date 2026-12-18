from typing import Any, Dict, List

from agent.state_io import atomic_write_json, locked_update_json


def capture_snapshot(toolkit: Any) -> Dict[str, Any]:
    ec2 = toolkit.scan_all_regions_ec2()
    amplify = toolkit.list_amplify_apps()
    sec = toolkit.check_security_posture()
    return {
        "ec2": sorted(
            [{"id": i["id"], "state": i["state"], "region": i.get("region", "")} for i in ec2],
            key=lambda x: x["id"],
        ),
        "amplify": sorted(
            [{"app_id": a["app_id"], "name": a["name"], "domains": a.get("custom_domains", [])} for a in amplify],
            key=lambda x: x["app_id"],
        ),
        "open_ssh_rdp": sorted(
            [f"{g['group_id']}:{g['port']}" for g in sec.get("open_ssh_rdp_groups", [])]
        ),
    }


def save_baseline(baseline_path: str, snapshot: Dict[str, Any]) -> None:
    atomic_write_json(baseline_path, snapshot)


def detect_drift(baseline_path: str, current: Dict[str, Any]) -> Dict[str, List[str]]:
    baseline = locked_update_json(baseline_path, dict, lambda d: d)
    if not baseline:
        return {"error": ["No baseline saved yet. Run `!baseline` first."]}

    drifts: Dict[str, List[str]] = {"ec2": [], "amplify": [], "security": []}

    base_ec2 = {i["id"]: i for i in baseline.get("ec2", [])}
    curr_ec2 = {i["id"]: i for i in current.get("ec2", [])}
    for iid in set(base_ec2) | set(curr_ec2):
        if iid not in base_ec2:
            drifts["ec2"].append(f"+ New EC2 instance: {iid} ({curr_ec2[iid]['state']})")
        elif iid not in curr_ec2:
            drifts["ec2"].append(f"- Missing EC2 instance: {iid}")
        elif base_ec2[iid]["state"] != curr_ec2[iid]["state"]:
            drifts["ec2"].append(f"~ EC2 {iid} state changed: {base_ec2[iid]['state']} -> {curr_ec2[iid]['state']}")

    base_amp = {a["app_id"]: a for a in baseline.get("amplify", [])}
    curr_amp = {a["app_id"]: a for a in current.get("amplify", [])}
    for aid in set(base_amp) | set(curr_amp):
        if aid not in base_amp:
            drifts["amplify"].append(f"+ New Amplify app: {curr_amp[aid]['name']} ({aid})")
        elif aid not in curr_amp:
            drifts["amplify"].append(f"- Removed Amplify app: {base_amp[aid]['name']} ({aid})")

    base_sec = set(baseline.get("open_ssh_rdp", []))
    curr_sec = set(current.get("open_ssh_rdp", []))
    for s in sorted(curr_sec - base_sec):
        drifts["security"].append(f"+ New 0.0.0.0/0 SSH/RDP exposure: {s}")
    for s in sorted(base_sec - curr_sec):
        drifts["security"].append(f"- Closed 0.0.0.0/0 SSH/RDP exposure: {s}")

    return drifts
