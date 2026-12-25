"""Bastion core: the Warden orchestrator and its domain agents.

Runs in containers, separate from bastiond, and reaches the Mac only through bastiond's
edge API. Agents only read and can only name an action. The action gateway (also in this
package) decides and signs it, and the executor on the Mac re-checks it.
"""
