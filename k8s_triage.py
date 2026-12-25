import json
import sys
from typing import Any, Dict, List

from redact import redact_text

SIGNALS = [
    (
        "OOMKilled",
        "Container exceeded memory limit (exit code 137)",
        "kubectl describe pod <pod> -n <ns> && kubectl top pod -n <ns>",
    ),
    (
        "CrashLoopBackOff",
        "Application exiting repeatedly on startup or failing liveness probe",
        "kubectl logs <pod> -n <ns> --previous --tail=100",
    ),
    (
        "ImagePullBackOff",
        "Registry auth failure, missing tag, or VPC/NAT egress issue",
        "kubectl get events -n <ns> --sort-by=.lastTimestamp",
    ),
    (
        "0 endpoints",
        "Service selector mismatch or pods not Ready (Ingress/Service routing issue)",
        "kubectl get endpoints <svc> -n <ns> && kubectl get pods -n <ns> -o wide",
    ),
]


def build_triage(raw_log: str) -> Dict[str, Any]:
    clean_log, redacted_count = redact_text(raw_log)
    findings: List[Dict[str, str]] = []
    for needle, cause, next_cmd in SIGNALS:
        if needle.lower() in clean_log.lower():
            findings.append(
                {
                    "symptom": needle,
                    "suspected_cause": cause,
                    "next_command": next_cmd,
                }
            )
    if not findings:
        findings.append(
            {
                "symptom": "Unclassified pod/network signal",
                "suspected_cause": "Check pod events, node conditions, and CoreDNS logs",
                "next_command": "kubectl get pods -A -o wide",
            }
        )
    return {
        "mode": "read-only-k8s-triage",
        "redacted_matches": redacted_count,
        "findings": findings,
        "rollback_note": "No mutating kubectl or AWS API changes applied",
    }


if __name__ == "__main__":
    raw = sys.stdin.read()
    print(json.dumps(build_triage(raw), indent=2))
