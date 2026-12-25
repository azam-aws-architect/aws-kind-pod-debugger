# AWS / Kubernetes Pod Crash & Network Debugger

Read-only CLI helper that redacts sensitive tokens, IPs, and emails from pod/service logs before reporting `CrashLoopBackOff`, `OOMKilled`, `ImagePullBackOff`, and `0 endpoints` issues.

## Run
cat sample-crashpod.log | python3 k8s_triage.py
