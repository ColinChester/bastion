"""Bastion: autonomous multi-agent endpoint security for macOS.

The package has three parts: the Mac daemon (`bastiond`: collect telemetry, normalize it
to OCSF, redact secrets, store it locally, run detections) with its posture, triage and
report tools; `bastion.core`, which runs in containers (agents, action gateway, web
console); and `bastion.executor`, the only part that changes the system.
"""

__version__ = "0.1.0"
