"""A fake redu that answers /v1/sandboxes as the redu API does, for the unit tests.

Its answers follow the redu API as of 1 Dec 2026: each route with its checks in their order, the shapes of its
answers, its error codes, messages and hints, and the requests that answer 202 and are read again until they end. Files
and background commands answer as the sandbox service's own API does, since redu forwards those. The same routes are in
redu-sandbox-sdk-ts test/fake-redu.ts and redu-sandbox-sdk-go fake_test.go.

The fake is reached two ways: as an httpx.MockTransport (``transport()``, in process, for most tests), and as a
local HTTP server (``serve()``, for the README examples, which use the client's real network path).

What it does NOT model: how the platform runs a request (a request is "running" for a number of reads the test
chooses), the sandbox service, billing gates other than an injected answer, and redu's real wait of about 40 s (a 202
comes at once). A read of a request still running can be held for ``request_hold_s``, as the API holds it up to 10 s.
The platform's own protocol names are placeholders here (``fake.terminal.v1``).
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import re
import secrets
import select
import socket
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Pattern, Tuple, Union
from urllib.parse import parse_qs, unquote

import httpx

Answer = Dict[str, Any]

EXEC_RERUN = (
    "A command is sent to its sandbox within 30 seconds of its request or never, "
    "and one already sent may still start later: check its effects with another command before running it again."
)

# the ones the fake answers with
ANSWERS: Dict[str, Answer] = {
    "SANDBOX_NOT_FOUND": {
        "status": 404, "code": "sandbox_not_found", "message": "No such sandbox in your account.",
        "hint": "GET /v1/sandboxes lists your sandboxes. A sandbox is deleted by itself when its timeout_s runs out.",
    },
    "SANDBOX_TEMPLATE_NOT_FOUND": {
        "status": 400, "code": "template_not_found", "message": "No such sandbox template.",
        "hint": "GET /v1/sandboxes/templates lists the templates you can use.",
    },
    "SANDBOX_NOT_RUNNING": {
        "status": 409, "code": "sandbox_not_running", "message": "The sandbox is not running.",
        "hint": "GET /v1/sandboxes/:id shows its status. Create a new sandbox if this one has ended.",
    },
    "SANDBOX_QUOTA_EXCEEDED": {
        "status": 409, "code": "quota_exceeded",
        "message": "Your account has reached its sandbox limits (sandboxes, vCPUs, memory or disk).",
        "hint": "Delete a sandbox you no longer need (DELETE /v1/sandboxes/:id), then try again.",
    },
    "SANDBOX_BUSY": {
        "status": 429, "code": "sandbox_busy", "message": "Too many commands are running in your sandboxes at once.",
        "hint": "Retry in a moment, or run fewer commands at the same time.",
    },
    "SANDBOX_UNAVAILABLE": {
        "status": 503, "code": "sandboxes_unavailable", "message": "Sandboxes are not available right now.",
        "hint": "This is temporary. Try again in a few minutes.",
    },
    "SANDBOX_EXEC_OUTCOME_UNKNOWN": {
        "status": 502, "code": "exec_outcome_unknown",
        "message": "The command may have run, or may still run, but its result was lost.", "hint": EXEC_RERUN,
    },
    "SANDBOX_EXEC_NOT_STARTED": {
        "status": 503, "code": "exec_not_started", "message": "The command was not run: it was never sent to its sandbox.",
        "hint": "Nothing ran, so it is safe to run it again. If this keeps happening, try again in a few minutes.",
    },
    "SANDBOX_RESULT_LOST": {
        "status": 502, "code": "exec_result_lost", "message": "The command ran, but the sandbox could not return its result.",
        "hint": "It ran: check its effects with another command before running it again.",
    },
    "SANDBOX_NOT_PUBLIC": {
        "status": 409, "code": "sandbox_not_public",
        "message": "This sandbox cannot have a public name: it was created without \"public\": true.",
        "hint": "Create a sandbox with \"public\": true (POST /v1/sandboxes), then give it a name with POST /v1/sandboxes/:id/dns.",
    },
    "SANDBOX_ENDING": {
        "status": 409, "code": "sandbox_ending",
        "message": "The sandbox is being deleted or has ended, so it cannot have a new public name.",
        "hint": "Create a new public sandbox (POST /v1/sandboxes with \"public\": true) and name that one.",
    },
    "SANDBOX_DELETING": {
        "status": 409, "code": "sandbox_deleting", "message": "The sandbox is being deleted.",
        "hint": "GET /v1/sandboxes/:id shows it until it is gone.",
    },
    "SANDBOX_SUSPENDED": {
        "status": 409, "code": "sandbox_suspended", "message": "The sandbox is suspended to disk, so it cannot be paused.",
        "hint": "It is not charged for memory while suspended. POST /v1/sandboxes/:id/resume runs it again.",
    },
    "SANDBOX_CANNOT_SUSPEND": {
        "status": 409, "code": "sandbox_cannot_suspend", "message": "The sandbox cannot be suspended right now.",
        "hint": "A command or a file transfer may be running in it, it may be changing state, or it was created a moment ago: try again in a minute. If it keeps answering this, it cannot be suspended: pause it instead (POST /v1/sandboxes/:id/pause).",
    },
    "SANDBOX_RESUME_UNAVAILABLE": {
        "status": 409, "code": "sandbox_resume_unavailable",
        "message": "The sandbox cannot be resumed right now. It stays suspended, with its memory and files kept.",
        "hint": "Try again in a few minutes.",
    },
    "FILE_NOT_FOUND": {"status": 404, "code": "file_not_found", "message": "No such file in the sandbox."},
    "COMMAND_NOT_FOUND": {
        "status": 404, "code": "command_not_found", "message": "No such command in this sandbox.",
        "hint": "GET /v1/sandboxes/:id/commands lists the running commands and the last 32 that ended.",
    },
    "COMMANDS_BUSY": {
        "status": 429, "code": "sandbox_busy", "message": "16 commands are running in this sandbox already.",
        "hint": "Wait for one to end, or stop one (DELETE /v1/sandboxes/:id/commands/:command_id).",
    },
    "TERMINAL_NOT_STARTED": {
        "status": 502, "code": "terminal_not_started", "message": "The terminal did not start in the sandbox.",
    },
    "SANDBOX_FAILED": {
        "status": 500, "code": "sandbox_request_failed", "message": "The sandbox request failed.",
        "hint": "Try again in a moment. If it keeps failing, write to support@redu.cloud.",
    },
    # -- snapshots and fork --
    "SNAPSHOT_NOT_FOUND": {
        "status": 404, "code": "snapshot_not_found", "message": "No such snapshot in your account.",
        "hint": "GET /v1/sandboxes/snapshots lists your snapshots.",
    },
    "SNAPSHOT_LIMIT": {
        "status": 409, "code": "snapshot_limit_reached", "message": "Your account holds the most snapshots it can.",
        "hint": "Delete a snapshot you no longer need (DELETE /v1/sandboxes/snapshots/:snapshot_id), then take this one again.",
    },
    "SNAPSHOT_SANDBOX_BUSY": {
        "status": 409, "code": "sandbox_busy_for_snapshot", "message": "A snapshot cannot be taken while a command runs in the sandbox.",
        "hint": "Take it when its commands and file transfers have ended (GET /v1/sandboxes/:id/commands lists the ones in the background). Nothing was taken.",
    },
    "SNAPSHOT_NOT_POSSIBLE": {
        "status": 409, "code": "snapshot_not_possible",
        "message": "This sandbox cannot be snapshotted now: it is not running, or its template does not support snapshots.",
        "hint": "A snapshot is taken of a running or paused sandbox: resume a suspended one first (POST /v1/sandboxes/:id/resume). GET /v1/sandboxes/:id shows its status.",
    },
    "SNAPSHOT_NOT_TAKEN": {
        "status": 503, "code": "snapshot_not_taken", "message": "The snapshot was not taken. Nothing was kept.",
        "hint": "It is safe to try again.",
    },
    "SNAPSHOT_OUTCOME_UNKNOWN": {
        "status": 503, "code": "snapshot_outcome_unknown",
        "message": "The snapshot may have been taken, but its answer was lost and it could not be confirmed.",
        "hint": "Wait a few minutes before you take another. If it was taken, it counts against your account's snapshot limit without being listed: if snapshot_limit_reached answers while fewer snapshots are listed, write to support@redu.cloud.",
    },
    "SNAPSHOT_UNAVAILABLE": {
        "status": 409, "code": "snapshot_unavailable", "message": "That snapshot cannot be used now: it is being taken, deleted, or failed.",
        "hint": "GET /v1/sandboxes/snapshots shows its status: a sandbox is created from an available one.",
    },
    "SNAPSHOT_SERVER_UNAVAILABLE": {
        "status": 503, "code": "snapshot_server_unavailable",
        "message": "The server that keeps this snapshot cannot start a sandbox from it right now.",
        "hint": "Nothing was made. Try again in a few minutes, or create the sandbox from a template.",
    },
    "SNAPSHOT_DELETING": {
        "status": 409, "code": "snapshot_deleting", "message": "The snapshot is being taken or deleted right now.",
        "hint": "Try again in a minute. GET /v1/sandboxes/snapshots shows its status.",
    },
    "FORK_NOT_NOW": {
        "status": 409, "code": "fork_not_now", "message": "The sandbox cannot be copied right now: a command or a file transfer is running in it.",
        "hint": "Fork it again once that has ended: a sandbox is copied between commands.",
    },
    "FORK_UNSUPPORTED": {
        "status": 409, "code": "fork_unsupported", "message": "This sandbox cannot be copied.",
        "hint": "Its template does not take copies, or no longer takes new sandboxes. Create a new sandbox from GET /v1/sandboxes/templates.",
    },
    "FORK_NO_ROOM": {
        "status": 503, "code": "fork_no_room", "message": "There is no room for a copy of this sandbox right now.",
        "hint": "A copy starts on the same machine as its sandbox, which is full at the moment. Try again in a few minutes, or create a new sandbox.",
    },
    # -- a create's size and network, resize, the logs --
    "RESIZE_NOT_AVAILABLE": {
        "status": 409, "code": "resize_not_available", "message": "This sandbox cannot be resized: its template does not allow resizing. Nothing changed.",
        "hint": "Its size was set when it was created: its template's, or the size its create asked for. Create a new sandbox at the size you need (POST /v1/sandboxes takes vcpus and memory_mb; GET /v1/sandboxes/templates lists each template's own vcpus and memory_mb).",
    },
    "RESIZE_OUT_OF_RANGE": {
        "status": 400, "code": "resize_out_of_range", "message": "That size is outside what this sandbox can be resized to. Nothing changed.",
        "hint": "Its template sets the range: vCPUs from 1 up to a maximum, memory from a floor up to a maximum in 2 MB steps.",
    },
    "RESIZE_REFUSED": {
        "status": 409, "code": "resize_refused", "message": "The sandbox could not be resized right now, and nothing changed.",
        "hint": "The machine it runs on may have no room, or it was created a moment ago. Try again in a minute; if it keeps answering this, create a new sandbox at the size you need.",
    },
    "RESIZE_FAILED": {
        "status": 502, "code": "resize_failed", "message": "The sandbox did not take the new size, and nothing changed.",
        "hint": "Try again in a moment. Resizing again to the same size is safe.",
    },
    "RESIZE_INCOMPLETE": {
        "status": 502, "code": "resize_incomplete", "message": "The sandbox was resized only in part.",
        "hint": "GET /v1/sandboxes/:id shows the size it has now, which is what it is billed at. Memory is given back only as far as the sandbox can free it: free some, then resize again.",
    },
    "RESIZE_OUTCOME_UNKNOWN": {
        "status": 502, "code": "resize_outcome_unknown", "message": "The resize may not have finished: its answer was lost.",
        "hint": "GET /v1/sandboxes/:id shows the size it has now, which is what it is billed at. Resizing again to the same size is safe.",
    },
    "RESIZE_LIMIT": {  # 100 size changes per sandbox
        "status": 429, "code": "resize_limit_reached", "message": "This sandbox has changed size 100 times, the most one sandbox can.",
        "hint": "Create a new sandbox at the size you need; it can be resized again.",
    },
    "SIZE_UNSUPPORTED": {
        "status": 400, "code": "size_unsupported", "message": "This template cannot be made at that size.",
        "hint": "Leave out vcpus, memory_mb and disk_gb for the template's own size (GET /v1/sandboxes/templates), or ask for another size. Nothing was made.",
    },
    "NETWORK_NOT_FOUND": {
        "status": 404, "code": "network_not_found", "message": "No such private network in your account.",
        "hint": "GET /v1/private_networks lists your private networks: give the id of one of them as network_id. Nothing was made.",
    },
    "NETWORK_UNUSABLE": {
        "status": 409, "code": "network_unusable", "message": "That private network has no IPv4 subnet, so a sandbox on it would have no connection.",
        "hint": "Add an IPv4 subnet to it, or pick another of your private networks (GET /v1/private_networks). Nothing was made.",
    },
    # -- a change of egress rules, volumes at create --
    "EGRESS_CHANGE_UNAVAILABLE": {
        "status": 409, "code": "egress_change_unavailable", "message": "A sandbox's egress rules cannot be changed while it runs on this platform yet: that needs a platform update. Nothing changed.",
        "hint": "The sandbox keeps the rules it was created with. To use other rules now, create a sandbox with them (POST /v1/sandboxes with \"egress\").",
    },
    "EGRESS_CHANGE_UNSUPPORTED": {
        "status": 409, "code": "egress_change_unsupported", "message": "This sandbox started before its egress rules could be changed while it runs, so it keeps them until it ends. Nothing changed.",
        "hint": "A sandbox created from now on can have its rules changed: create one with the rules you need (POST /v1/sandboxes with \"egress\").",
    },
    "EGRESS_NOT_FILTERED": {
        "status": 409, "code": "egress_not_filtered", "message": "This sandbox's outbound connections are not filtered, so egress rules would never apply to it. Nothing changed.",
        "hint": "Write to support@redu.cloud with the sandbox id if it needs egress rules.",
    },
    "EGRESS_SUSPENDED": {
        "status": 409, "code": "sandbox_suspended", "message": "The sandbox is suspended to disk, so its egress rules cannot be changed now. Nothing changed.",
        "hint": "Resume it (POST /v1/sandboxes/:id/resume), then change them: a running or paused sandbox's egress rules can be changed.",
    },
    "SANDBOX_CHANGING": {
        "status": 409, "code": "sandbox_changing", "message": "Another change of this sandbox is under way (a resize, a suspend, a resume or a change of its egress rules), so its egress rules were not changed.",
        "hint": "Try again in a moment.",
    },
    "EGRESS_REFUSED": {
        "status": 400, "code": "egress_rules_refused", "message": "These egress rules were refused as written. Nothing changed.",
        "hint": "Keep within the limits: 32 rules, 256 host names and 128 address ranges in all, 32 ports or port ranges per rule. If they are within them, write to support@redu.cloud with the sandbox id.",
    },
    "EGRESS_OUTCOME_UNKNOWN": {
        "status": 502, "code": "egress_change_outcome_unknown", "message": "The egress rules may have been changed, but the answer was lost.",
        "hint": "Send the same rules again: the same rules twice are one change. Until then, GET /v1/sandboxes/:id shows the rules last confirmed.",
    },
    "VOLUME_NOT_FOUND": {
        "status": 404, "code": "volume_not_found", "message": "No such volume in your account.",
        "hint": "GET /v1/volumes/list lists your volumes: give the id of one of them in volumes. Nothing was made.",
    },
    "VOLUME_IN_USE": {
        "status": 409, "code": "volume_in_use", "message": "That volume is attached to something else: a machine or another sandbox.",
        "hint": "Detach it there first (a sandbox lets go of its volumes when it is deleted), or give another volume. Nothing was made.",
    },
    "VOLUME_NOT_AVAILABLE": {
        "status": 409, "code": "volume_not_available", "message": "That volume cannot be attached right now: it is being made, changed or deleted, or it failed.",
        "hint": "GET /v1/volumes/:id shows its status: only an available volume can be attached. Nothing was made.",
    },
    "VOLUME_UNSUPPORTED": {
        "status": 400, "code": "volume_unsupported", "message": "That volume cannot be attached to a sandbox: it is encrypted, or it can be attached to several machines at once.",
        "hint": "Give a plain volume (POST /v1/volumes/create makes one). Nothing was made.",
    },
    "TOO_MANY_VOLUMES": {
        "status": 400, "code": "too_many_volumes", "message": "This sandbox's template cannot take that many volumes.",
        "hint": "Give fewer volumes, or create the sandbox without them. Nothing was made.",
    },
    "VOLUMES_UNAVAILABLE": {
        "status": 409, "code": "volumes_unavailable", "message": "Volumes cannot be attached to sandboxes yet.",
        "hint": "Create the sandbox without volumes, and copy files in with PUT /v1/sandboxes/:id/files. Nothing was made.",
    },
    "VOLUME_ATTACH_FAILED": {
        "status": 502, "code": "volume_attach_failed", "message": "The volumes could not be attached to the new sandbox, so no sandbox was made.",
        "hint": "Your volumes are not changed (except that one with no filesystem or other signature may have been formatted, as format: true does) and stay available for a new sandbox or a machine: GET /v1/volumes/:id shows each one's status. Try again in a few minutes, or create the sandbox without volumes and copy files in with PUT /v1/sandboxes/:id/files.",
    },
    "SANDBOX_HAS_VOLUMES": {
        "status": 409, "code": "sandbox_has_volumes", "message": "This sandbox has volumes attached, so it cannot be snapshotted, forked or suspended: a snapshot, a copy or a suspended sandbox would not keep them.",
        "hint": "Pause it instead of suspending it (POST /v1/sandboxes/:id/pause). Its volumes keep their data when it is deleted, and a new sandbox can attach them.",
    },
    "EVENT_LOG_UNREADABLE": {
        "status": 502, "code": "event_log_unreadable", "message": "The sandbox's log cannot be read past this point.",
        "hint": "Asking again with the same since gets the same answer. Write to support@redu.cloud with the sandbox id and the since you asked with.",
    },
    "AUDIT_LOG_READS": {  # answered with Retry-After: 5
        "status": 429, "code": "too_many_log_reads",
        "message": "Too many logs of your sandboxes are being read at once: at most 2 reads at a time, connection logs and audit logs together.",
        "hint": "Wait for one of them to finish, then try again. Asking again with the same since, limit and kind waits on that read and does not count again.",
    },
    # -- lifecycle, ended sandboxes, template builds, secrets, SSH --
    "IDLE_PAUSE_NOT_CHANGEABLE": {
        "status": 409, "code": "idle_pause_not_changeable",
        "message": "A sandbox's idle pause cannot be changed while it lives on this platform yet: that needs a platform update. Nothing changed.",
        "hint": "Leave idle_pause_s out to change the rest. For another idle pause now, create a sandbox with it (POST /v1/sandboxes with \"idle_pause_s\"), or fork this one with it (POST /v1/sandboxes/:id/fork with \"idle_pause_s\").",
    },
    "IDLE_PAUSE_OUTCOME_UNKNOWN": {
        "status": 502, "code": "idle_pause_outcome_unknown", "message": "The idle pause may have been changed, but the answer was lost.",
        "hint": "Send the same change again: it is safe. GET /v1/sandboxes/:id/lifecycle shows the idle pause the sandbox has.",
    },
    "MAX_SPEND_BELOW_SPEND": {  # the route says both amounts
        "status": 409, "code": "max_spend_below_spend", "message": "That max_spend is not above what the sandbox has cost so far, with a small margin for the usage not yet reported, so it would be deleted at once. Nothing changed.",
        "hint": "GET /v1/sandboxes/:id/lifecycle shows its spend: give a max_spend comfortably above it, or null for no cap. To stop the sandbox now, delete it (DELETE /v1/sandboxes/:id).",
    },
    "USAGE_NOT_CURRENT": {
        "status": 503, "code": "usage_not_current", "message": "This sandbox's usage has not been reported recently enough to change its max_spend safely. Nothing changed.",
        "hint": "Try again in a few minutes: its usage is reported every few minutes.",
    },
    "ENDED_NOT_FOUND": {
        "status": 404, "code": "sandbox_not_found", "message": "No sandbox of your account by this id ended in the last 7 days.",
        "hint": "GET /v1/sandboxes?state=ended lists the sandboxes that ended in the last 7 days; GET /v1/sandboxes lists the live ones.",
    },
    "TEMPLATE_BUILD_IN_PROGRESS": {
        "status": 409, "code": "template_build_in_progress", "message": "Another template build of your account is still running: one runs at a time. Nothing was built.",
        "hint": "GET /v1/sandboxes/templates/builds shows it: wait for it to finish, or cancel it (DELETE /v1/sandboxes/templates/builds/:build_id), then build again.",
    },
    "TEMPLATE_NAME_TAKEN": {
        "status": 409, "code": "template_name_taken", "message": "Your account already has a template with that name. Nothing was built.",
        "hint": "Pick another name, or delete that template first (DELETE /v1/sandboxes/templates/:template_id).",
    },
    "TEMPLATE_BUILD_RATE_LIMITED": {
        "status": 429, "code": "template_build_rate_limited", "message": "Your account has started as many template builds in the last 24 hours as it can. Nothing was started.",
        "hint": "Try again later: builds started in the last 24 hours count, finished, failed or cancelled.",
    },
    "TEMPLATE_BUILD_NOT_FOUND": {
        "status": 404, "code": "template_build_not_found", "message": "No such template build in your account.",
        "hint": "GET /v1/sandboxes/templates/builds lists your builds.",
    },
    "PRIVATE_TEMPLATE_NOT_FOUND": {
        "status": 404, "code": "template_not_found", "message": "No such template of yours: only a template your account built can be deleted.",
        "hint": "GET /v1/sandboxes/templates/builds lists your builds, each with the template_id of the template it made.",
    },
    "TEMPLATE_IN_USE": {  # the route adds the snapshots
        "status": 409, "code": "template_in_use", "message": "Snapshots of your account were made from sandboxes of this template, and need it. Nothing was deleted.",
        "hint": "Delete those snapshots first (DELETE /v1/sandboxes/snapshots/:snapshot_id; snapshots names them), then delete the template.",
    },
    "SECRETS_UNSUPPORTED": {
        "status": 409, "code": "secrets_unsupported", "message": "This sandbox started before it could have secrets bound to hosts. Nothing was set.",
        "hint": "Create a new sandbox with its secrets (POST /v1/sandboxes with \"secrets\").",
    },
    "SECRETS_OUTCOME_UNKNOWN": {
        "status": 502, "code": "secrets_outcome_unknown", "message": "The sandbox's secrets may have been changed, but the answer was lost.",
        "hint": "Send the same secrets again: the same list twice is one change. GET /v1/sandboxes/:id lists the names it has.",
    },
    "SSH_UNAVAILABLE": {
        "status": 409, "code": "ssh_unavailable", "message": "SSH into sandboxes is not available on this platform yet. Nothing changed.",
        "hint": "Run commands with POST /v1/sandboxes/:id/exec, or open a terminal with POST /v1/sandboxes/:id/terminal.",
    },
    "SSH_UNSUPPORTED": {
        "status": 409, "code": "ssh_unsupported", "message": "This sandbox cannot take SSH keys: its template has no SSH server, or the machine it runs on cannot set keys yet. Nothing changed.",
        "hint": "Open a terminal instead (POST /v1/sandboxes/:id/terminal), or create a sandbox from a template with an SSH server (openssh-server).",
    },
    "SSH_OUTCOME_UNKNOWN": {
        "status": 502, "code": "ssh_outcome_unknown", "message": "The sandbox's SSH keys may have been changed, but the answer was lost.",
        "hint": "GET /v1/sandboxes/:id/ssh shows its keys now; send the same change again if it is not made.",
    },
    "SECRETS_NEED_EGRESS_FILTERING": {
        "status": 409, "code": "secrets_need_egress_filtering", "message": "This sandbox's outbound connections do not pass the platform's egress filter, so its secrets could never be put into its requests. Nothing was set.",
        "hint": "Write to support@redu.cloud with the sandbox id.",
    },
    # a sandbox with no end
    "NO_END_NEEDS_CARD": {
        "status": 403, "code": "no_end_needs_card",
        "message": "A sandbox with no end (timeout_s 0) needs a card on the account. Nothing was made or changed.",
        "hint": "Add a payment method on the console billing page (/category/user/payment), or give timeout_s in seconds: a sandbox of an account with no card lives at most 30 days.",
    },
    "NO_END_UNAVAILABLE": {
        "status": 503, "code": "no_end_unavailable",
        "message": "A sandbox with no end cannot be made or kept right now. No sandbox was kept, and an existing one keeps the end it had.",
        "hint": "Try again in a few minutes, or give timeout_s in seconds instead (GET /v1/sandboxes/limits says how long) and extend it later.",
    },
    # the free sandbox, and what it does not take (no end among them)
    "FREE_MCP_ONLY": {
        "status": 403, "code": "free_sandbox_mcp_only", "message": "The free sandbox is created through the redu MCP only.",
        "hint": "Ask your agent to create it with the redu MCP (create_sandbox), or connect a payment method on the console billing page (/category/user/payment) to create paid sandboxes.",
    },
    "FREE_OPTIONS_REFUSED": {
        "status": 403, "code": "free_sandbox_options",
        "message": "The free sandbox is 1 vCPU and 1 GB of memory, made from a template with its template's disk: it takes no snapshot, other vcpus or memory_mb, disk_gb, public, network_id, volumes or max_spend, and no end (timeout_s 0).",
        "hint": "Leave those out (or ask vcpus 1 and memory_mb 1024); or connect a payment method on the console billing page (/category/user/payment) to create paid sandboxes, of any size.",
    },
    # an extend of the free sandbox with timeout_s 0, its resize, a max_spend for it and an account with no free
    # sandbox
    "FREE_NO_END": {
        "status": 403, "code": "free_sandbox_options",
        "message": "The free sandbox takes no end (timeout_s 0): it lives at most 30 days after its create, and its hours are limited each month. Nothing was changed.",
        "hint": "Give timeout_s in seconds, 60 to 2592000; a paid sandbox can have no end where the platform offers it.",
    },
    "FREE_NOT_RESIZABLE": {
        "status": 403, "code": "free_sandbox_size", "message": "The free sandbox stays at 1 vCPU and 1 GB of memory.",
        "hint": "Create a paid sandbox of the size you need (it needs a payment method on the account), or fork this one into a paid copy.",
    },
    "FREE_NO_MAX_SPEND": {
        "status": 403, "code": "free_sandbox_options", "message": "The free sandbox costs nothing, so it takes no max_spend.",
        "hint": "Leave max_spend out; its hours are limited instead (GET /v1/sandboxes/limits free_sandbox).",
    },
    "FREE_UNAVAILABLE": {
        "status": 403, "code": "free_sandbox_unavailable", "message": "This account has no free sandbox: its setup is not complete.",
        "hint": "Complete the account's setup, then try again.",
    },
}

#: the longest finite timeout_s any request carries at once (365 days), and the longest life of a
#: sandbox of an account with no card, whatever the platform's setting (30 days).
LIFETIME_CEILING_S = 365 * 86400
NO_CARD_LIFETIME_S = 30 * 86400
#: Why no end is refused for a sandbox with volumes.
NO_END_WITH_VOLUMES_TEXT = "timeout_s 0 (a sandbox with no end) cannot be given to a sandbox with volumes attached: give timeout_s in seconds instead."

#: the free sandbox's hours a calendar month, and the words of the limits view.
FREE_HOURS_PER_MONTH = 50
FREE_CARD_HINT = "connect a payment method on the console billing page (/category/user/payment) to create paid sandboxes"
FREE_COUNTED_TEXT = "Running and paused time counts (asleep is paused); suspended time does not. 50 hours a calendar month (UTC), across the account's free sandboxes of that month."
FREE_AT_LIMIT_TEXT = "When the month's 50 hours are used, the free sandbox is deleted (within a few minutes) and no new one can be made until the 1st of the next month (UTC)."


def days_text(s: int) -> str:  # "2592000 (30 days)"
    return f"{s} ({round(s / 86400)} days)"


def next_month_start() -> datetime:
    now = datetime.now(timezone.utc)
    return datetime(now.year + (1 if now.month == 12 else 0), now.month % 12 + 1, 1, tzinfo=timezone.utc)


def iso_z(t: datetime) -> str:  # a Date's toISOString()
    return t.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def free_sandbox_exists(sid: str) -> Answer:
    return {
        "status": 403, "code": "free_sandbox_exists", "message": f"This account already has its free sandbox ({sid}): one at a time.",
        "hint": f"Use it, or delete it (DELETE /v1/sandboxes/{sid}) to make another; or {FREE_CARD_HINT}.",
    }


def free_sandbox_creating(wf: str) -> Answer:
    return {
        "status": 409, "code": "free_sandbox_creating", "message": "This account's free sandbox is being created.",
        "hint": f"GET /v1/sandboxes/requests/{wf} answers with it once it is running, or says why the create failed.",
    }


def free_hours_used(hours: float) -> Answer:
    return {
        "status": 402, "code": "free_sandbox_hours_used",
        "message": f"This account's free sandbox has used its {FREE_HOURS_PER_MONTH} hours for this month ({round(hours, 2)} hours counted).",
        "hint": f"A new one can be made from {iso_z(next_month_start())} (the 1st, UTC); or {FREE_CARD_HINT}.",
    }


def egress_change_busy(wf: str) -> Answer:  # one change of a sandbox's rules at a time
    return {
        "status": 409, "code": "egress_change_busy", "message": "A change of this sandbox's egress rules is already under way.",
        "hint": f"Wait for it (GET /v1/sandboxes/requests/{wf}), then send yours again.",
    }


EGRESS_ENDING: Answer = {  # its delete has begun or its end has passed
    "status": 409, "code": "sandbox_ending", "message": "The sandbox is being deleted or has ended, so its egress rules cannot be changed.",
    "hint": "Create a new sandbox with the egress rules you need (POST /v1/sandboxes with \"egress\").",
}


def snapshot_in_progress(wf: str) -> Answer:  # one take per sandbox at a time
    return {
        "status": 409, "code": "snapshot_in_progress", "message": "A snapshot of this sandbox is already being taken.",
        "hint": f"Wait for it (GET /v1/sandboxes/requests/{wf}), then try again.",
    }

# the hint of a keyed run's failure that ran nothing
EXEC_KEYED_RAN_NOTHING_HINT = "Nothing ran, so it is safe to run it again with a new Idempotency-Key: this key keeps this answer for about a day."
# for the codes the fake can end a run with
RAN_NOTHING = {"sandbox_not_found", "sandbox_not_running", "sandbox_busy", "sandboxes_unavailable", "exec_not_started", "sandbox_request_failed"}

REQUEST_NOT_FOUND: Answer = {
    "status": 404, "code": "sandbox_request_not_found", "message": "No such sandbox request in your account.",
    "hint": "Use the workflow_id that a create or a delete answered with 202.",
}
KEY_REUSED: Answer = {
    "status": 409, "code": "idempotency_key_reused", "message": "This Idempotency-Key was already used for a different command.",
    "hint": "Send a new Idempotency-Key with each new command. A retry repeats its first request exactly: the same sandbox, command and options.",
}
PORT_NAMED: Answer = {
    "status": 409, "code": "port_already_named", "message": "That port of the sandbox already has a public name, or one is being added.",
    "hint": "GET /v1/sandboxes/:id lists its names (dns). Remove one with DELETE /v1/sandboxes/:id/dns/:dns_id.",
}
NAME_NOT_FOUND: Answer = {
    "status": 404, "code": "sandbox_dns_not_found", "message": "No such public name on this sandbox.",
    "hint": "GET /v1/sandboxes/:id lists its names (dns), each with its id.",
}

TERMINAL_PORT = 7681  # terminal TERMINAL.port
TERMINAL_USERNAME = "redu"  # terminal TERMINAL.username
TERMINAL_NOTE = (
    "Open the url in a browser and sign in with username and password: a root shell in the sandbox. "
    "The password is shown only now and is not kept anywhere: to get a new one, open the terminal again (the old one stops working, the url stays). "
    "Anyone with the url and the password has the shell. DELETE /v1/sandboxes/:id/terminal closes it."
)
CLOSE_NOTE = {
    "stopped": "The terminal was running and is stopped. Its public name is removed, so its url no longer answers.",
    "none": f"No terminal was running in the sandbox, so none was stopped. Its public name for port {TERMINAL_PORT}, if it had one, is removed.",
    "not_stopped": "The terminal could NOT be stopped: the sandbox is paused or not running, or the stop failed. Its public name is removed, so its url no longer answers, but the terminal may run again with its old password when the sandbox runs.",
}
CLOSE_HINT = "Close it again once the sandbox runs (GET /v1/sandboxes/:id shows its status), or delete the sandbox: that ends the terminal for certain."


def terminal_busy(wf: str) -> Answer:
    return {
        "status": 409, "code": "terminal_busy", "message": "The terminal of this sandbox is being opened or closed already.",
        "hint": f"Wait for that request to finish (GET {request_path(wf)}), then try again.",
    }


def close_answer(v: Mapping[str, Any]) -> Dict[str, Any]:
    t: str = v["terminal"] if v.get("terminal") in ("stopped", "none") else "not_stopped"
    out: Dict[str, Any] = {"id": v.get("id"), "terminal": t, "stopped": t == "stopped", "dns_id": v.get("dns_id"), "note": CLOSE_NOTE[t]}
    out.update(platform_terminals(v.get("engine")))
    if t == "not_stopped":
        out["hint"] = CLOSE_HINT
    return out


ENGINE_TERMINALS_NOT_CLOSED = (
    "This closes the web terminal only. A terminal opened through the platform (kind websocket) is not ended by it: it "
    "ends when its connection closes, after its idle_timeout_s with no byte either way (at most 3600 seconds), or when "
    "the sandbox is deleted. To end every session for certain, delete the sandbox."
)


def platform_terminals(engine: Any) -> Dict[str, Any]:  # what a close says of them
    ended = engine.get("ended") if isinstance(engine, dict) else None
    if isinstance(ended, int):
        return {
            "platform_terminals": "ended", "platform_terminals_ended": ended,
            "platform_terminals_note": "No terminal through the platform was open: none was ended. A token handed out before this no longer opens one."
            if ended == 0 else f"{ended} terminal(s) through the platform ended now; a token handed out before this no longer opens one.",
        }
    return {"platform_terminals": "not_closed", "platform_terminals_note": ENGINE_TERMINALS_NOT_CLOSED}


def pending(wf: str, shows: str) -> Dict[str, Any]:
    return {"status": "pending", "workflow_id": wf, "message": f"Still running. {shows}"}


def exec_pending(wf: str) -> Dict[str, Any]:
    return {
        "status": "pending", "workflow_id": wf,
        "message": f"No result yet. {EXEC_RERUN} Its output cannot be fetched later in this version, so run long work in the background inside the sandbox.",
    }


def request_path(wf: str) -> str:
    return f"/v1/sandboxes/requests/{wf}"


def state_busy(wf: str) -> Answer:
    return {
        "status": 409, "code": "sandbox_state_busy", "message": "A pause, suspend or resume of this sandbox is already under way.",
        "hint": f"Wait for it (GET {request_path(wf)}), then try again.",
    }


SIGNAL_NUMBERS = {"TERM": 15, "KILL": 9, "INT": 2, "HUP": 1, "QUIT": 3, "USR1": 10, "USR2": 12}


UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_U = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
# a request's id; a snapshot's take (sandbox-snapshot-<sandbox id>) and delete, and a fork, are among them
REQUEST_ID = re.compile(
    rf"^sandbox-(create-{_U}|delete-{_U}-{_U}|dns-add-{_U}-\d{{1,5}}|dns-remove-{_U}-\d{{1,10}}-{_U}|terminal-{_U}"
    rf"|extend-{_U}-{_U}|state-{_U}|snapshot-{_U}|snapshot-delete-{_U}-{_U}|fork-{_U}|resize-{_U}|egress-rules-{_U}"
    # a lifecycle change, a template build's start and a template's delete, a change of
    # secrets, a change of SSH keys and a removal of every key
    rf"|lifecycle-{_U}|template-build-{_U}|template-delete-{_U}-{_U}|secrets-{_U}|ssh-keys-{_U}|ssh-revoke-{_U})$", re.I,
)


def allow_all() -> Dict[str, Any]:
    """What every read shows for a sandbox made without rules."""
    return {"default_action": "allow", "rules": [], "updated_at": None}


class EgressRefused(Exception):
    """A policy the API refuses: its message, and where (a zod issue's path under ``egress``)."""

    def __init__(self, message: str, path: Optional[List[Any]] = None) -> None:
        super().__init__(message)
        self.message = message
        self.path = path or []


def normalize_egress(raw: Any) -> Dict[str, Any]:
    """The part the tests need: default_action, rules (strict, an action, hosts or cidrs
    not both, or ports alone), and the normalization every read shows (names lowercased with no trailing dot, a bare
    address as /32, "443" and "443-443" as 443, a range as "a-b", each list without repeats). Its messages are the
    schema's own. The same check as redu-sandbox-sdk-ts test/fake-redu.ts normalizeEgress."""
    if not isinstance(raw, dict):
        raise EgressRefused(f"Expected object, received {type(raw).__name__}")
    extra = [k for k in raw if k not in ("default_action", "rules")]
    if extra:
        raise EgressRefused("Unrecognized key(s) in object: " + ", ".join(f"'{k}'" for k in extra))
    if raw.get("default_action") not in ("allow", "deny"):
        raise EgressRefused('default_action is "allow" or "deny": what happens to a connection no rule matches', ["default_action"])
    rules = raw.get("rules", [])
    if not isinstance(rules, list):
        raise EgressRefused("Expected array", ["rules"])
    if len(rules) > 32:
        raise EgressRefused("At most 32 rules", ["rules"])
    out: List[Dict[str, Any]] = []
    for i, r in enumerate(rules):
        at: List[Any] = ["rules", i]
        if not isinstance(r, dict):
            raise EgressRefused("Expected object", at)
        bad = [k for k in r if k not in ("action", "hosts", "cidrs", "ports")]
        if bad:
            raise EgressRefused("Unrecognized key(s) in object: " + ", ".join(f"'{k}'" for k in bad), at)
        if r.get("action") not in ("allow", "deny"):
            raise EgressRefused('A rule\'s action is "allow" or "deny"', [*at, "action"])
        if "hosts" not in r and "cidrs" not in r and "ports" not in r:
            raise EgressRefused("A rule matches something: give hosts, cidrs or ports", at)
        if "hosts" in r and "cidrs" in r:
            raise EgressRefused("A rule gives hosts or cidrs, not both: write two rules", at)
        rule: Dict[str, Any] = {"action": r["action"]}
        if "hosts" in r:
            if not isinstance(r["hosts"], list) or not r["hosts"]:
                raise EgressRefused("hosts, when given, lists at least one name", [*at, "hosts"])
            hosts: List[str] = []
            for h in r["hosts"]:
                v = re.sub(r"\.$", "", h.strip().lower()) if isinstance(h, str) else ""
                if re.match(r"^[a-z][a-z0-9+.-]*://", v) or "/" in v:
                    raise EgressRefused(f"{h} is a URL: give only its host name, for example pypi.org", [*at, "hosts"])
                if not re.fullmatch(r"(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)+", v):
                    raise EgressRefused(f"{h} is not a host name", [*at, "hosts"])
                if v not in hosts:
                    hosts.append(v)
            rule["hosts"] = hosts
        if "cidrs" in r:
            if not isinstance(r["cidrs"], list) or not r["cidrs"]:
                raise EgressRefused("cidrs, when given, lists at least one range", [*at, "cidrs"])
            cidrs: List[str] = []
            for c in r["cidrs"]:
                m = re.fullmatch(r"(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?", c.strip()) if isinstance(c, str) else None
                if not m:
                    raise EgressRefused(f"{c} is not an IPv4 address or network: for example 203.0.113.7 or 198.51.100.0/24", [*at, "cidrs"])
                v = f"{m.group(1)}/{m.group(2) or '32'}"
                if v not in cidrs:
                    cidrs.append(v)
            rule["cidrs"] = cidrs
        if "ports" in r:
            if not isinstance(r["ports"], list) or not r["ports"]:
                raise EgressRefused("ports, when given, lists at least one port", [*at, "ports"])
            ports: List[Union[int, str]] = []
            for x in r["ports"]:
                pm: Optional[Tuple[str, str]] = None
                if isinstance(x, int) and not isinstance(x, bool):
                    pm = (str(x), str(x))
                elif isinstance(x, str):
                    mm = re.fullmatch(r"\s*(\d{1,5})\s*(?:-\s*(\d{1,5})\s*)?", x)
                    pm = (mm.group(1), mm.group(2) or mm.group(1)) if mm else None
                lo, hi = (int(pm[0]), int(pm[1])) if pm else (0, 0)
                if pm is None or lo < 1 or hi > 65535 or hi < lo:
                    raise EgressRefused(f'{x} is not a port: a number 1 to 65535, or a range such as "8000-8999"', [*at, "ports"])
                pv: Union[int, str] = lo if lo == hi else f"{lo}-{hi}"
                if pv not in ports:
                    ports.append(pv)
            rule["ports"] = ports
        out.append(rule)
    return {"default_action": raw["default_action"], "rules": out, "updated_at": None}

# Test credentials: an API key is 64 hex characters (the API takes only that shape from a Bearer as a key).
KEY_OK = "a" * 64
KEY_OTHER = "b" * 64
KEY_STAR = "c" * 64
KEY_CLOSED = "d" * 64
SESSION_TOKEN = "header.payload.signature"


@dataclass
class Account:
    project: str
    sub: str
    allowed: bool
    scopes: Optional[List[str]] = None


@dataclass
class Row:
    sandbox: Dict[str, Any]
    project: str
    deleted: bool = False
    deleting: bool = False
    terminal_running: bool = False
    #: its SSH server ("running" or "stopped") and its authorized keys, once a key was added.
    ssh: Optional[Dict[str, Any]] = None


@dataclass
class SnapRow:
    """A snapshot as the API answers it, and whose it is."""

    snapshot: Dict[str, Any]
    project: str
    deleted: bool = False


@dataclass
class Workflow:
    """A request the fake keeps: running for ``reads`` more reads, then its value or failure."""

    project: str
    reads: int
    kind: str = ""
    value: Any = None
    failure: Optional[Answer] = None
    on_done: Optional[Callable[[], None]] = None


ExecStep = Union[str, Dict[str, Any]]  # "pending" | {"result": {...}} | {"answer": Answer}


@dataclass
class ExecRun:
    project: str
    digest: str
    steps: List[ExecStep]
    served: int = 0
    keyed: bool = False


CommandStep = Dict[str, Any]  # {"stdout"?, "stderr"?, "exit"?, "lost"?}: applied at each read of the command
StartStep = Union[str, Dict[str, Any]]  # "pending" | "start" | {"answer": Answer}


@dataclass
class FakeCommand:
    id: str
    sandbox: str
    cmdline: str
    script: List[CommandStep]
    status: str = "running"
    pid: Optional[int] = None
    exit_code: Optional[int] = None
    signal: Optional[int] = None
    error: Optional[str] = None
    started_at: str = ""
    ended_at: Optional[str] = None
    duration_ms: Optional[float] = None
    out: Dict[str, bytes] = field(default_factory=lambda: {"stdout": b"", "stderr": b""})
    base: Dict[str, int] = field(default_factory=lambda: {"stdout": 0, "stderr": 0})

    def view(self) -> Dict[str, Any]:
        return {
            "id": self.id, "status": self.status, "cmdline": self.cmdline, "pid": self.pid, "exit_code": self.exit_code,
            "signal": self.signal, "error": self.error, "started_at": self.started_at, "ended_at": self.ended_at,
            "duration_ms": self.duration_ms, "stdout_bytes": self.base["stdout"] + len(self.out["stdout"]),
            "stderr_bytes": self.base["stderr"] + len(self.out["stderr"]),
        }


@dataclass
class StartRun:
    project: str
    digest: str
    steps: List[StartStep]
    served: int = 0
    command: Optional[FakeCommand] = None


@dataclass
class Injection:
    """A one-off answer placed in front of the routes: a dropped connection, a proxy's page, a rate limit, a gate."""

    method: Optional[str] = None
    path: Optional[Pattern[str]] = None
    times: int = 1
    respond: Optional[Dict[str, Any]] = None  # {"status", "json"?, "text"?, "content_type"?, "headers"?}
    drop: bool = False  # close the connection with no answer, before the route runs
    drop_after: bool = False  # let the route run (its effects happen), then close the connection
    timeout_after: bool = False  # let the route run, then no answer within the client's timeout
    replace_after: Optional[Dict[str, Any]] = None  # let the route run, then answer this text instead


@dataclass
class Seen:
    method: str
    path: str
    headers: Dict[str, str]
    body: Any
    query: Dict[str, str] = field(default_factory=dict)
    raw: bytes = b""
    #: The client's read timeout for this request, in seconds (httpx's "timeout" extension; None over a real socket).
    timeout: Optional[float] = None
    #: When it arrived (time.monotonic()).
    at: float = 0.0


class Drop(Exception):
    """The connection closes with no answer."""

    def __init__(self, timeout: bool = False) -> None:
        super().__init__("dropped")
        self.timeout = timeout


def _peer_closed(sock: socket.socket) -> bool:
    """Whether the client has closed its end of the connection: the socket reads as ended (no request pipelined on it,
    since httpx sends one at a time)."""
    try:
        readable, _, _ = select.select([sock], [], [], 0)
        return bool(readable) and sock.recv(1, socket.MSG_PEEK) == b""
    except OSError:
        return True


Reply = Tuple[int, Dict[str, str], bytes]


@dataclass
class Ctx:
    who: Account
    body: Any
    idempotency_key: Optional[str]
    query: Dict[str, str] = field(default_factory=dict)
    raw: bytes = b""
    range: Optional[str] = None


class FakeRedu:
    def __init__(self) -> None:
        self.accounts: Dict[str, Account] = {  # by API key
            KEY_OK: Account("proj-a", "aaaaaaaa-0000-4000-8000-000000000001", True, ["sandbox:*"]),
            KEY_OTHER: Account("proj-b", "aaaaaaaa-0000-4000-8000-000000000002", True, ["sandbox:*"]),
            KEY_STAR: Account("proj-a", "aaaaaaaa-0000-4000-8000-000000000001", True, ["*"]),
            KEY_CLOSED: Account("proj-c", "aaaaaaaa-0000-4000-8000-000000000003", False, ["sandbox:*"]),
        }
        self.tokens: Dict[str, Account] = {SESSION_TOKEN: Account("proj-a", "aaaaaaaa-0000-4000-8000-000000000001", True)}
        self.templates: List[Dict[str, Any]] = [
            {"id": "11111111-1111-4111-8111-111111111111", "name": "ubuntu-node", "vcpus": 1, "memory_mb": 1024, "disk_gb": 4},
        ]
        self.rows: Dict[str, Row] = {}
        self.workflows: Dict[str, Workflow] = {}
        self.runs: Dict[str, ExecRun] = {}
        self.seen: List[Seen] = []
        self.injections: List[Injection] = []
        #: Whether the API has the spend caps of the billing track (max_spend on create, spend on a sandbox).
        self.spend_caps = False
        #: How many reads the next request of each kind stays running for (0: it answers at once).
        self.pending_reads: Dict[str, int] = {
            "create": 0, "delete": 0, "dns_add": 0, "dns_remove": 0, "templates": 0, "list": 0, "get": 0,
            "terminal_open": 0, "terminal_close": 0, "extend": 0, "state": 0,
            # a take, a snapshot's delete and a fork (the next one stays running this many reads), and the
            # reads of the snapshot list, one snapshot and the connection log (that many next reads answer 202)
            "take": 0, "snapshot_delete": 0, "fork": 0, "snapshots": 0, "snapshot": 0, "egress_log": 0,
            # a resize (the next one stays running this many reads), and the reads of the audit log (202 first)
            "resize": 0, "audit_log": 0,
            # a change of egress rules (the next one stays running this many reads)
            "egress": 0,
            # a lifecycle change, a change of secrets, a change of SSH keys, a template build's start and a
            # template's delete (the next one stays running this many reads); and the reads of a lifecycle, the limits
            # and a sandbox's SSH (that many next reads answer 202)
            "lifecycle": 0, "secrets": 0, "ssh": 0, "build": 0, "template_delete": 0,
            "lifecycle_read": 0, "limits": 0, "ssh_read": 0,
        }
        #: how the next change of each kind ends (at once, or at its request's end after a 202), else it succeeds.
        #: An answer's "extra" fields go into its error (a lifecycle's applied, say).
        self.next_change_failure: Dict[str, Optional[Answer]] = {"lifecycle": None, "secrets": None, "ssh": None, "build": None}
        #: Whether a sandbox's idle pause can be changed.
        self.idle_pause_changeable = True
        #: The account's limits as the platform has them.
        self.limits_of: Dict[str, int] = {"sandboxes": 10, "vcpus": 16, "memory_mb": 32768, "disk_gb": 100}
        #: the platform's longest life in days, 30 to 365, or 0 for no
        #: cap, which offers sandboxes with no end (timeout_s 0); unset, 30. And whether the account has a card (R3: an
        #: account with no card keeps 30 days and never has no end).
        self.max_lifetime_days = 30
        self.card = True
        #: whether a request carries the redu MCP's signature (only a free create asks), the
        #: free sandbox's hours counted this month, why the account cannot have it now (None, it can),
        #: the workflow id of a free create under way, and whether the limits answer free_sandbox at all.
        self.mcp_signed = False
        self.free_hours_used = 0.0
        self.free_refusal: Optional[Answer] = None
        self.free_creating: Optional[str] = None
        self.free_sandbox_in_limits = True
        #: Sandboxes that ended, by id, as redu's record keeps them: (sandbox, project).
        self.ended: Dict[str, Tuple[Dict[str, Any], str]] = {}
        #: Template builds, by id: {"build", "project", "log"}; and the templates they made, by id, with the snapshots
        #: that need each one: {"project", "name", "snapshots"}.
        self.builds: Dict[str, Dict[str, Any]] = {}
        self.private_templates: Dict[str, Dict[str, Any]] = {}
        #: A read of a build still under way finds it done (so that a README example's wait ends).
        self.build_finishes_on_read = False
        #: Whether the platform offers sessions through its websocket: terminals for any
        #: sandbox, and SSH.
        self.streams = False
        #: How many 202s the next session opens answer before one is ready.
        self.pending_sessions = 0
        #: The one-time tokens handed out, in order, and the sessions still open (a close of the terminal ends them).
        self.session_tokens: List[str] = []
        self.open_sessions: List[Dict[str, str]] = []
        #: The web terminals' passwords handed out, in order.
        self.passwords: List[str] = []
        #: Whether a running sandbox's egress rules can be changed on this platform (off: 409 egress_change_unavailable).
        self.egress_change_offered = True
        #: How the next change of egress rules ends (at once, or at its request's end after a 202); else it succeeds.
        self.next_egress_failure: Optional[Answer] = None
        #: How many open connections a change of egress rules reports it closed (None: the platform did not say).
        self.connections_closed: Optional[int] = 0
        #: Each project's volumes, by id (lowercase): {"id", "project", "status", "encrypted"?, "multiattach"?}.
        self.volumes: Dict[str, Dict[str, Any]] = {}
        #: Whether volumes at create are on (off: 409 volumes_unavailable).
        self.volumes_offered = True
        #: How many volumes the template takes (fewer than asked: 400 too_many_volumes).
        self.template_volumes_max = 2
        #: The next create with volumes fails to attach them (502 volume_attach_failed): no sandbox is made.
        self.volume_attach_fails = False
        #: The resize range the platform reports for a sandbox it makes (None: none, so the general bounds apply).
        self.resize_range: Optional[Dict[str, int]] = None
        #: The private networks of each project, by id: {"id", "project", "ipv4"} (a create's network_id is checked
        #: against them).
        self.networks: Dict[str, Dict[str, Any]] = {}
        #: The next create from a template is refused 400 size_unsupported (the template cannot be made at that size).
        self.size_unsupported = False
        #: Whether resizing is offered (on for every template by default); off: 409 resize_not_available.
        self.resize_offered = True
        #: How the next resize ends (at once, or at its request's end after a 202); else it succeeds.
        self.next_resize_failure: Optional[Answer] = None
        #: How many times each sandbox changed size (429 at 100).
        self.size_changes: Dict[str, int] = {}
        #: Each sandbox's own event log: each record's text as the sandbox service wrote it (or a withheld entry's).
        self.audit_logs: Dict[str, List[str]] = {}
        #: How many records one read of the audit log scans at most (the same pager as the connection log's).
        self.audit_scan_max = 3000
        #: Records every new sandbox's audit log starts with, so that a README example has some.
        self.audit_seed: List[str] = []
        #: Snapshots, by id; how many the service keeps per project (its max_snapshots_per_project).
        self.snapshots: Dict[str, SnapRow] = {}
        self.snapshot_limit = 10
        #: How the next take, and the next fork, end (at once, or at the request's end after a 202); else they succeed.
        self.next_snapshot_failure: Optional[Answer] = None
        self.next_fork_failure: Optional[Answer] = None
        #: The next take that ends 503 snapshot_outcome_unknown did take its snapshot ("the snapshot may
        #: have been taken, and is then on the server, counted against the limit, with no row of redu's").
        self.outcome_unknown_took = False
        #: The projects of the snapshots the service holds with no row of redu's (one entry per snapshot): such a take
        #: records no row, and only rows are listed or read ("A snapshot is listed and read only when it has a live
        #: row"). Each still counts against the limit.
        self.unlisted_snapshots: List[str] = []
        #: Each sandbox's event log, in seq order: {"seq", "event"?}; a record without an event is one the connection
        #: log scans past and never shows (a command line, say).
        self.egress_logs: Dict[str, List[Dict[str, Any]]] = {}
        #: How many records one read of the log scans at most: 3 pages of 1000 records.
        self.egress_scan_max = 3000
        #: Records every new sandbox's log starts with (log_egress's entries), so that a README example has some.
        self.egress_seed: List[Union[str, Dict[str, Any]]] = []
        #: How long a read of a request still running is held before its 202, in seconds (up to
        #: 10 s), and how many held reads the client cut before their answer (over a real socket, serve()).
        self.request_hold_s = 0.0
        self.cut_reads = 0
        self._local = threading.local()
        #: The next suspend is refused (a command runs in it, say); the next resume of a suspended sandbox finds no room.
        self.cannot_suspend = False
        self.resume_unavailable = False
        #: The files of each sandbox, by path: (bytes, mode).
        self.files: Dict[str, Dict[str, Tuple[bytes, Optional[str]]]] = {}
        #: The most one file read answers with (8 MiB in the API; a test makes it small).
        self.file_read_max = 8 * 1024 * 1024
        #: Answer a ranged read with Content-Range size "*", as the service does while it does not know the size.
        self.unknown_size = False
        #: Background commands by id, the start runs by workflow id, the steps of the next starts, and the scripts of the
        #: next commands.
        self.commands: Dict[str, FakeCommand] = {}
        self.start_runs: Dict[str, StartRun] = {}
        self.start_plans: List[List[StartStep]] = []
        self.command_scripts: List[List[CommandStep]] = []
        self.commands_started = 0
        #: The most one command read answers with per stream, and the most of each stream a command keeps (1 MiB).
        self.max_output_bytes = 1024 * 1024
        self.keep_bytes = 1024 * 1024
        #: How the next create (or terminal open) ends when it does not answer at once; else it succeeds.
        self.next_create_failure: Optional[Answer] = None
        self.next_terminal_failure: Optional[Answer] = None
        #: The steps of the next command runs, one list per run started; a run with no list answers one result.
        self.exec_plans: List[List[ExecStep]] = []
        self.runs_started = 0
        self._next_name_id = 5243
        self._lock = threading.Lock()

    # -- set-up and inspection -----------------------------------------------------------------------------------------

    def inject(self, **kw: Any) -> None:
        self.injections.append(Injection(**kw))

    def add_sandbox(self, project: str = "proj-a", **extra: Any) -> Dict[str, Any]:
        """A running sandbox of the project, as the create workflow records it (every read shows its egress)."""
        now = datetime.now(timezone.utc)
        sandbox: Dict[str, Any] = {
            "id": str(uuid.uuid4()), "name": None, "template": "ubuntu-node", "status": "running",
            "created_at": now.isoformat(), "expires_at": (now + timedelta(hours=1)).isoformat(), "egress": allow_all(),
        }
        sandbox.update(extra)
        self.rows[sandbox["id"]] = Row(sandbox=sandbox, project=project)
        if self.egress_seed:
            self.log_egress(sandbox["id"], self.egress_seed)
        if self.audit_seed:
            self.log_audit(sandbox["id"], self.audit_seed)
        return sandbox

    def add_volume(self, project: str = "proj-a", **extra: Any) -> Dict[str, Any]:
        """A volume of the project's, available unless the test says otherwise."""
        v: Dict[str, Any] = {"id": str(uuid.uuid4()), "project": project, "status": "available"}
        v.update(extra)
        self.volumes[v["id"].lower()] = v
        return v

    def add_network(self, project: str = "proj-a", ipv4: bool = True) -> Dict[str, Any]:
        """A private network of the project's, with or without an IPv4 subnet."""
        nid = str(uuid.uuid4())
        n: Dict[str, Any] = {"id": nid, "project": project, "ipv4": ipv4}
        self.networks[nid] = n
        return n

    def log_audit(self, sandbox_id: str, texts: List[str]) -> None:
        """Records appended to a sandbox's audit log, each its own text as the sandbox service wrote it."""
        self.audit_logs.setdefault(sandbox_id, []).extend(texts)

    def add_snapshot(self, project: str = "proj-a", **extra: Any) -> Dict[str, Any]:
        """A snapshot of the project's, as the take's record keeps it (available, unless the test says otherwise)."""
        snapshot: Dict[str, Any] = {
            "id": str(uuid.uuid4()), "name": None, "sandbox_id": str(uuid.uuid4()), "template": "ubuntu-node",
            "status": "available", "vcpus": 1, "memory_mb": 1024, "disk_gb": 4, "size_bytes": 268435456,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        snapshot.update(extra)
        self.snapshots[snapshot["id"]] = SnapRow(snapshot=snapshot, project=project)
        return snapshot

    def log_egress(self, sandbox_id: str, entries: List[Union[str, Dict[str, Any]]]) -> List[Dict[str, Any]]:
        """Records appended to a sandbox's event log, each with the next seq: a connection event (its seq and ``at``
        filled in), or "other" (a command line, say), which the log scans past and never shows."""
        log = self.egress_logs.setdefault(sandbox_id, [])
        seq = log[-1]["seq"] if log else 0
        added: List[Dict[str, Any]] = []
        for e in entries:
            seq += 1
            if isinstance(e, str):
                added.append({"seq": seq})
            else:
                at = datetime.fromtimestamp(1_763_600_000 + seq / 1000, timezone.utc).isoformat(timespec="milliseconds")
                added.append({"seq": seq, "event": {"at": at.replace("+00:00", "Z"), **e, "seq": seq}})
        log.extend(added)
        return added

    def requests_to(self, method: str, path: str) -> List[Seen]:
        p = re.compile(path)
        return [r for r in self.seen if r.method == method and p.search(r.path)]

    # -- the two ways in -----------------------------------------------------------------------------------------------

    def transport(self) -> httpx.MockTransport:
        def handler(req: httpx.Request) -> httpx.Response:
            t = req.extensions.get("timeout")
            read = t.get("read") if isinstance(t, dict) else None
            try:
                status, headers, content = self.handle(
                    req.method, req.url.raw_path.decode("ascii"), dict(req.headers), req.content,
                    timeout=float(read) if isinstance(read, (int, float)) else None,
                )
            except Drop as d:
                if d.timeout:
                    raise httpx.ReadTimeout("timed out", request=req)
                raise httpx.RemoteProtocolError("Server disconnected without sending a response.", request=req)
            return httpx.Response(status, headers=headers, content=content)

        return httpx.MockTransport(handler)

    @contextlib.contextmanager
    def serve(self) -> Iterator[str]:
        """A local HTTP server on 127.0.0.1 that answers as handle() does. Yields its base URL."""
        fake = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _any(self) -> None:
                n = int(self.headers.get("content-length") or 0)
                raw = self.rfile.read(n) if n else b""
                try:
                    status, headers, content = fake.handle(self.command, self.path, {k.lower(): v for k, v in self.headers.items()}, raw)
                except Drop:
                    self.close_connection = True
                    self.connection.close()
                    return
                if _peer_closed(self.connection):
                    # the client went away before this answer (its timeout cut the request while it was held)
                    with fake._lock:
                        fake.cut_reads += 1
                    self.close_connection = True
                    return
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("content-length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)

            do_GET = do_POST = do_PUT = do_DELETE = _any

            def log_message(self, *args: Any) -> None:
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            yield f"http://127.0.0.1:{server.server_address[1]}"
        finally:
            server.shutdown()
            server.server_close()

    # -- plumbing ------------------------------------------------------------------------------------------------------

    def handle(self, method: str, path: str, headers: Mapping[str, str], raw: bytes, timeout: Optional[float] = None) -> Reply:
        self._local.hold = 0.0
        with self._lock:
            reply = self._handle(method, path, {k.lower(): v for k, v in headers.items()}, raw, timeout)
        # a read of a request still running, held before its 202, outside the lock
        if self._local.hold > 0:
            time.sleep(self._local.hold)
        return reply

    def _handle(self, method: str, target: str, headers: Dict[str, str], raw: bytes, timeout: Optional[float] = None) -> Reply:
        path, _, qs = target.partition("?")
        query = {k: v[0] for k, v in parse_qs(qs, keep_blank_values=True).items()}
        body: Any = None
        bad_json = False
        # express.json() reads a JSON body; the files route reads a raw one (application/octet-stream)
        if raw and not headers.get("content-type", "").lower().startswith("application/octet-stream"):
            try:
                body = json.loads(raw.decode("utf-8"))
            except ValueError:
                bad_json = True
        self.seen.append(Seen(method, path, headers, body, query, raw, timeout, time.monotonic()))

        inj = next((i for i in self.injections if (i.method is None or i.method == method)
                    and (i.path is None or i.path.search(path)) and i.times > 0), None)
        if inj is not None:
            inj.times -= 1
            if inj.drop:
                raise Drop()
            if inj.respond is not None:
                r = inj.respond
                h = dict(r.get("headers") or {})
                if "json" in r:
                    h["content-type"] = "application/json; charset=utf-8"
                    return r["status"], h, json.dumps(r["json"]).encode()
                h["content-type"] = r.get("content_type", "text/html")
                return r["status"], h, str(r.get("text", "")).encode()

        def send(status: int, js: Any = None, extra: Optional[Dict[str, str]] = None) -> Reply:
            if inj is not None and inj.drop_after:
                raise Drop()
            if inj is not None and inj.timeout_after:
                raise Drop(timeout=True)
            if inj is not None and inj.replace_after is not None:
                ra = inj.replace_after
                rh = {"content-type": ra.get("content_type", "text/html")}
                rh.update(ra.get("headers") or {})
                return ra["status"], rh, ra["text"].encode()
            if isinstance(js, bytes):
                return status, {"content-type": "application/octet-stream", **(extra or {})}, js
            if js is None:
                return status, dict(extra or {}), b""
            return status, {"content-type": "application/json; charset=utf-8", **(extra or {})}, json.dumps(js).encode()

        def send_text(status: int, text: str) -> Reply:
            # a JSON answer written as the text given (the audit log's records go in as their own text)
            if inj is not None and (inj.drop_after or inj.timeout_after or inj.replace_after is not None):
                return send(status)
            return status, {"content-type": "application/json; charset=utf-8"}, text.encode("utf-8")

        self._send = send
        self._send_text = send_text
        if bad_json:  # the API body error handler
            return send(400, {"error": {"code": "bad_json", "message": "The request body is not valid JSON."}})

        # -- auth, as the API checks it: the token or API key, the key's scopes, then each route's own check --
        who: Optional[Account] = None
        key = headers.get("x-api-key")
        auth = headers.get("authorization", "")
        bearer = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        if not key and re.fullmatch(r"[0-9a-f]{64}", bearer, re.I):
            key = bearer  # a 64-hex bearer is an API key
        if key:
            who = self.accounts.get(key)
            # res.status(401).json({ error: "Invalid API Key" }); the error envelope gives it the 401's code
            if who is None:
                return send(401, {"error": {"code": "unauthorized", "message": "Invalid API Key"}})
            scopes = who.scopes or ["*"]
            # the sandbox rows are explicitScope
            if path.startswith("/v1/sandboxes") and "sandbox:*" not in scopes:
                return send(403, {"error": {
                    "code": "insufficient_scope", "message": "This API key lacks the 'sandbox:list' scope required for this request.",
                    "required_scope": "sandbox:list", "granted_scopes": scopes,
                    "hint": "Sandboxes are a preview open to some accounts only, and need a key granted 'sandbox:list' or 'sandbox:*': a full-access '*' key does not include them.",
                }})
        else:
            who = self.tokens.get(bearer)

        if path == "/v1/capabilities" and method == "GET":
            return send(200, {"service": "redu.cloud", "base_url": "/v1",
                              "sandboxes": {"enabled": True, "routes": ["GET /v1/sandboxes"]} if who and who.allowed else {"enabled": False}})
        if who is None:
            # a refused session token: a plain-text 403 from the auth layer
            return 403, {"content-type": "text/plain"}, b"Access denied"
        if not path.startswith("/v1/sandboxes"):
            return send(404, {"error": {"code": "not_found", "message": "Not found"}})
        # every sandbox route, after the token check
        if not who.allowed:
            return send(403, {"error": {"code": "sandboxes_not_available", "message": "Sandboxes are not available for this account yet."}})

        rest = path[len("/v1/sandboxes"):].rstrip("/")
        parts = [unquote(p) for p in rest.split("/") if p]
        hk = headers.get("idempotency-key")
        c = Ctx(who=who, body=body, idempotency_key=hk if hk else None, query=query, raw=raw, range=headers.get("range"))

        # in its order (/snapshots before /:id, so that it is never read as an id)
        n = len(parts)
        if method == "GET" and n == 1 and parts[0] == "templates":
            return self.get_templates(c)
        if method == "GET" and n == 1 and parts[0] == "snapshots":
            return self.get_snapshots(c)
        if method == "GET" and n == 2 and parts[0] == "snapshots":
            return self.get_snapshot(c, parts[1])
        if method == "DELETE" and n == 2 and parts[0] == "snapshots":
            return self.delete_snapshot(c, parts[1])
        if method == "GET" and n == 2 and parts[0] == "requests":
            return self.get_request(c, parts[1])
        # /limits, /templates/builds and /templates/:template_id before /:id
        if method == "GET" and n == 1 and parts[0] == "limits":
            return self.get_limits(c)
        if n >= 2 and parts[0] == "templates" and parts[1] == "builds":
            if method == "POST" and n == 2:
                return self.post_build(c)
            if method == "GET" and n == 2:
                return self.get_builds(c)
            if method == "GET" and n == 3:
                return self.get_build(c, parts[2])
            if method == "DELETE" and n == 3:
                return self.delete_build(c, parts[2])
        if method == "DELETE" and n == 2 and parts[0] == "templates":
            return self.delete_private_template(c, parts[1])
        if method == "GET" and n == 2 and parts[1] == "lifecycle":
            return self.get_lifecycle(c, parts[0])
        if method == "PUT" and n == 2 and parts[1] == "lifecycle":
            return self.put_lifecycle(c, parts[0])
        if method in ("PUT", "DELETE") and n == 2 and parts[1] == "secrets":
            return self.change_secrets(c, parts[0], method)
        if method == "GET" and n == 2 and parts[1] == "ssh":
            return self.get_ssh(c, parts[0])
        if method == "POST" and n == 2 and parts[1] == "ssh":
            return self.post_ssh(c, parts[0])
        if method in ("POST", "DELETE") and n == 3 and parts[1] == "ssh" and parts[2] == "keys":
            return self.change_ssh_keys(c, parts[0], method)
        if method == "POST" and n == 2 and parts[1] == "fork":
            return self.post_fork(c, parts[0])
        if method == "POST" and n == 2 and parts[1] == "snapshots":
            return self.post_snapshot(c, parts[0])
        if method == "GET" and n == 3 and parts[1] == "egress" and parts[2] == "log":
            return self.get_egress_log(c, parts[0])
        if method == "GET" and n == 2 and parts[1] == "audit":
            return self.get_audit_log(c, parts[0])
        if method == "POST" and n == 2 and parts[1] == "resize":
            return self.post_resize(c, parts[0])
        if method == "PUT" and n == 2 and parts[1] == "egress":
            return self.put_egress(c, parts[0])
        if method == "GET" and n == 0:
            return self.get_list(c)
        if method == "POST" and n == 0:
            return self.post_create(c)
        if method == "GET" and n == 1:
            return self.get_one(c, parts[0])
        if method == "POST" and n == 2 and parts[1] == "exec":
            return self.post_exec(c, parts[0])
        if method == "POST" and n == 2 and parts[1] == "dns":
            return self.post_dns(c, parts[0])
        if method == "DELETE" and n == 3 and parts[1] == "dns":
            return self.delete_dns(c, parts[0], parts[2])
        if method == "POST" and n == 2 and parts[1] == "terminal":
            return self.post_terminal(c, parts[0])
        if method == "DELETE" and n == 2 and parts[1] == "terminal":
            return self.delete_terminal(c, parts[0])
        if method == "POST" and n == 2 and parts[1] == "extend":
            return self.post_extend(c, parts[0])
        if method == "POST" and n == 2 and parts[1] in ("pause", "resume", "suspend"):
            return self.post_state(c, parts[0], parts[1])
        if method == "GET" and n == 2 and parts[1] == "files":
            return self.get_file(c, parts[0])
        if method == "PUT" and n == 2 and parts[1] == "files":
            return self.put_file(c, parts[0])
        if method == "POST" and n == 2 and parts[1] == "commands":
            return self.post_command(c, parts[0])
        if method == "GET" and n == 2 and parts[1] == "commands":
            return self.list_commands(c, parts[0])
        if method == "GET" and n == 3 and parts[1] == "commands":
            return self.get_command(c, parts[0], parts[2])
        if method == "DELETE" and n == 3 and parts[1] == "commands":
            return self.delete_command(c, parts[0], parts[2])
        if method == "DELETE" and n == 1:
            return self.delete_one(c, parts[0])
        return send(404, {"error": {"code": "not_found", "message": "Not found"}})

    def answer(self, a: Answer) -> Reply:
        err = {"code": a["code"], "message": a["message"]}
        if a.get("hint"):
            err["hint"] = a["hint"]
        # a failure with fields of its own (a template's delete names its snapshots, a lifecycle change its applied)
        err.update(a.get("extra") or {})
        return self._send(a["status"], {"error": err})

    def validation_error(self, message: str, path: Optional[List[Any]] = None) -> Reply:
        # a zod issue without a named code is validation_error, with every issue in details
        return self._send(400, {"error": {"code": "validation_error", "message": message,
                                          "details": [{"code": "custom", "message": message, "path": path or []}]}})

    def _no_fields(self, body: Any) -> bool:
        # z.object({}).strict().optional()
        return body is None or (isinstance(body, dict) and not body)

    def live_row(self, sandbox_id: str, project: str) -> Optional[Row]:
        # the project's row, not deleted
        r = self.rows.get(sandbox_id)
        return r if r is not None and r.project == project and not r.deleted else None

    def snap_view(self, s: Dict[str, Any]) -> Dict[str, Any]:
        """With billing on, its price."""
        return {**s, "price": fake_snapshot_price(s.get("size_bytes"))} if self.spend_caps else s

    def release_volumes(self, s: Dict[str, Any]) -> None:
        """A deleted sandbox's volumes are unmounted and detached, and keep their data."""
        for v in s.get("volumes") or []:
            vol = self.volumes.get(v["volume_id"])
            if vol is not None:
                vol["status"] = "available"

    def shown(self, r: Row) -> Dict[str, Any]:
        s = dict(r.sandbox)
        if not self.spend_caps:
            for k in ("spend", "max_spend", "spend_updated_at"):
                s.pop(k, None)
            return s
        return {"spend": 0, "max_spend": None, "spend_updated_at": None, **s}

    def _pending_read(self, kind: str) -> bool:
        if self.pending_reads[kind] > 0:
            self.pending_reads[kind] -= 1
            return True
        return False

    def _take_reads(self, kind: str) -> int:
        n = self.pending_reads[kind]
        self.pending_reads[kind] = 0
        return n

    # -- how long a sandbox may live ----------------------------------------------------------------------------------

    def platform_max_s(self) -> Optional[int]:
        """The platform's longest life in seconds, None for no cap."""
        return None if self.max_lifetime_days == 0 else self.max_lifetime_days * 86400

    def lifetime_policy(self, free: bool = False) -> Tuple[Optional[int], int, Union[bool, str]]:
        """The lifetime policy of the account, or (``free``) of the account's free sandbox,
        whatever the account: 30 days and never no end. Its longest life (None: none), the largest finite timeout_s it
        may give, and True when it may have no end, else why not."""
        platform = self.platform_max_s()
        offered = platform is None
        if free or not self.card:
            most = NO_CARD_LIFETIME_S if platform is None else min(platform, NO_CARD_LIFETIME_S)
            return most, most, "not_for_free" if free else "needs_card" if offered else "not_offered"
        return platform, LIFETIME_CEILING_S if platform is None else platform, True if offered else "not_offered"

    def timeout_issue(self, t: Any, *, takes_no_end: bool, volumes: bool = False) -> Optional[Reply]:
        """A create's and an extend's timeout_s (0 or the finite rule, takes_no_end), or a fork's and a lifecycle
        change's (finite only), and a create's no end with volumes."""
        platform = self.platform_max_s()
        offered = platform is None
        largest = LIFETIME_CEILING_S if platform is None else platform
        if not isinstance(t, int) or isinstance(t, bool):
            return self.validation_error("Invalid input: expected int", ["timeout_s"])
        if takes_no_end and t == 0:
            if not offered:
                return self.validation_error(f"timeout_s 0 asks for a sandbox with no end, which is not offered yet: give timeout_s in seconds, 60 to {days_text(largest)}.", ["timeout_s"])
            if volumes:
                return self.validation_error(NO_END_WITH_VOLUMES_TEXT, ["timeout_s"])
            return None
        if t < 60:
            no_end = ", or 0 for a sandbox with no end" if takes_no_end and offered else ""
            return self.validation_error(f"timeout_s is at least 60{no_end}.", ["timeout_s"])
        if t > largest:
            return self.validation_error(f"timeout_s is at most {days_text(largest)}", ["timeout_s"])
        return None

    def lifetime_refusal(self, t: int, *, volumes: bool = False, free: bool = False) -> Optional[Reply]:
        """The account's own policy, or the free sandbox's (``free``),
        after the route's validate(); ``volumes``: the sandbox's own (an extend's: a create's were refused by its
        schema)."""
        _, largest, no_end = self.lifetime_policy(free)
        if t == 0:
            if no_end == "not_for_free":  # about the sandbox, never no_end_needs_card
                return self.answer(ANSWERS["FREE_NO_END"])
            if no_end == "needs_card":
                return self.answer(ANSWERS["NO_END_NEEDS_CARD"])
            if volumes:
                return self.validation_error(NO_END_WITH_VOLUMES_TEXT, ["timeout_s"])
            return None
        if t > largest:
            if free:
                return self.validation_error(f"timeout_s is at most {days_text(largest)} for the free sandbox: give a shorter timeout_s, or create a paid sandbox for a longer life.", ["timeout_s"])
            return self.validation_error(f"timeout_s is at most {days_text(largest)} for an account with no card: add a payment method for longer lives, or give a shorter timeout_s.", ["timeout_s"])
        return None

    def max_expires_at_of(self, s: Mapping[str, Any]) -> Optional[str]:
        """max_expires_at: its start plus the platform's longest life; None for a sandbox with
        no end (expires_at None), or where the platform has no cap."""
        platform = self.platform_max_s()
        if s.get("expires_at") is None or platform is None:
            return None
        return (datetime.fromisoformat(s["created_at"]) + timedelta(seconds=platform)).isoformat()

    def later_end(self, s: Dict[str, Any], timeout_s: int) -> Tuple[Optional[str], bool, bool]:
        """As the sandbox service applies it: the later of its end and now + timeout_s, cut at
        its start plus the account's longest life (the free sandbox's own 30 days); 0 takes its end away. (its new
        end, capped, extended). A sandbox with no end keeps none, whatever is asked."""
        before = s["expires_at"]
        if before is None:
            return None, False, False
        if timeout_s == 0:
            return None, False, True
        most_s, _, _ = self.lifetime_policy(s.get("free") is True)
        asked = datetime.now(timezone.utc) + timedelta(seconds=timeout_s)
        most = datetime.fromisoformat(s["created_at"]) + timedelta(seconds=most_s) if most_s is not None else None
        end = max(datetime.fromisoformat(before), min(asked, most) if most is not None else asked)
        return end.isoformat(), most is not None and asked > most, end > datetime.fromisoformat(before)

    # -- the free sandbox -----------------------------------------------------------------------------------------

    def live_free(self, project: str) -> Optional[str]:
        """The project's live free sandbox."""
        return next((sid for sid, r in self.rows.items() if r.project == project and not r.deleted and r.sandbox.get("free") is True), None)

    def free_view(self, project: str) -> Dict[str, Any]:
        """GET /v1/sandboxes/limits free_sandbox (with its own longest life)."""
        r = self.free_refusal
        used = round(self.free_hours_used, 2)
        return {
            "available": r is None,
            "reason": {"code": r["code"], "message": r["message"], **({"hint": r["hint"]} if r.get("hint") else {})} if r else None,
            "size": {"vcpus": 1, "memory_mb": 1024}, "hours_per_month": FREE_HOURS_PER_MONTH, "hours_used": used,
            "hours_left": max(0.0, round(FREE_HOURS_PER_MONTH - used, 2)),
            "month": datetime.now(timezone.utc).strftime("%Y-%m"), "resets_at": iso_z(next_month_start()),
            "sandbox_id": self.live_free(project), "counted": FREE_COUNTED_TEXT, "at_limit": FREE_AT_LIMIT_TEXT,
            "max_lifetime_s": self.lifetime_policy(free=True)[1],
        }

    def free_create_refusal(self, project: str, b: Mapping[str, Any]) -> Optional[Reply]:
        """For a create that is the free sandbox, in its order: the
        account's free tier, the options it takes, the redu MCP's signature, one create at a time, one sandbox, the
        month's hours."""
        if self.free_refusal is not None:
            return self.answer(self.free_refusal)
        # what the free sandbox does not take (never no end, timeout_s 0)
        if ("snapshot" in b or b.get("vcpus", 1) != 1 or b.get("memory_mb", 1024) != 1024 or "disk_gb" in b
                or b.get("public") is True or "network_id" in b or bool(b.get("volumes")) or "max_spend" in b
                or b.get("timeout_s") == 0):
            return self.answer(ANSWERS["FREE_OPTIONS_REFUSED"])
        if not self.mcp_signed:
            return self.answer(ANSWERS["FREE_MCP_ONLY"])
        if self.free_creating is not None:
            return self.answer(free_sandbox_creating(self.free_creating))
        live = self.live_free(project)
        if live is not None:
            return self.answer(free_sandbox_exists(live))
        if self.free_hours_used >= FREE_HOURS_PER_MONTH:
            return self.answer(free_hours_used(self.free_hours_used))
        return None

    # -- routes ----------------------------------------------------------------------------------------------------------

    def get_templates(self, c: Ctx) -> Reply:
        # 200 {templates}, or 202 pending("Ask again in a moment.")
        if self._pending_read("templates"):
            return self._send(202, pending(f"sandbox-templates-{c.who.project}-{uuid.uuid4()}", "Ask again in a moment."))
        if not self.spend_caps:
            return self._send(200, {"templates": self.templates})
        return self._send(200, {"templates": [{**t, "price": fake_template_price(t["vcpus"], t["memory_mb"])} for t in self.templates]})

    def get_list(self, c: Ctx) -> Reply:
        # state live (the default) or ended; limit and cursor with state=ended only
        state = c.query.get("state", "live")
        if state not in ("live", "ended"):
            return self.validation_error("state is live (the default) or ended", ["state"])
        if state != "ended" and ("limit" in c.query or "cursor" in c.query):
            return self.validation_error("limit and cursor page through ended sandboxes: send them with state=ended", ["state"])
        if state == "ended":
            return self.list_ended(c)
        # 200 {sandboxes}, the caller's live sandboxes
        if self._pending_read("list"):
            return self._send(202, pending(f"sandbox-list-{c.who.project}-{uuid.uuid4()}", "Ask again in a moment."))
        return self._send(200, {"sandboxes": [self.shown(r) for r in self.rows.values() if r.project == c.who.project and not r.deleted]})

    def get_one(self, c: Ctx, sid: str) -> Reply:
        if not UUID_RE.match(sid):
            return self.validation_error("A sandbox id is a UUID (see GET /v1/sandboxes)", ["id"])
        state = c.query.get("state", "live")
        if state not in ("live", "ended"):
            return self.validation_error("state is live (the default) or ended", ["state"])
        if state == "ended":
            return self.get_ended_one(c, sid)
        r = self.live_row(sid, c.who.project)
        if r is None:
            return self.answer(ANSWERS["SANDBOX_NOT_FOUND"])
        if self._pending_read("get"):
            return self._send(202, pending(f"sandbox-get-{sid}-{uuid.uuid4()}", "Ask again in a moment."))
        return self._send(200, self.shown(r))

    def post_create(self, c: Ctx) -> Reply:
        # a create's body (strict), plus max_spend once the API has spend caps; snapshot (exactly one of template and
        # snapshot) and egress
        b = c.body
        if not isinstance(b, dict):
            return self.validation_error("Expected object, received undefined")
        known = {"template", "snapshot", "name", "timeout_s", "env", "public", "egress", "vcpus", "memory_mb", "disk_gb",
                 "network_id", "volumes", "idle_pause_s", "secrets", "free"} | ({"max_spend"} if self.spend_caps else set())
        unknown = [k for k in b if k not in known]
        if unknown:
            return self.validation_error("Unrecognized key(s) in object: " + ", ".join(f"'{k}'" for k in unknown))
        if ("template" in b) == ("snapshot" in b):
            return self.validation_error("Give exactly one of template (see GET /v1/sandboxes/templates) or snapshot (see GET /v1/sandboxes/snapshots)")
        if "template" in b and (not isinstance(b["template"], str) or not b["template"].strip()):
            return self.validation_error("String must contain at least 1 character(s)", ["template"])
        if "free" in b and not isinstance(b["free"], bool):  # free: a boolean, optional
            return self.validation_error("Invalid input: expected boolean", ["free"])
        if "snapshot" in b and (not isinstance(b["snapshot"], str) or not UUID_RE.match(b["snapshot"])):
            return self.validation_error("snapshot is a snapshot id (see GET /v1/sandboxes/snapshots)", ["snapshot"])
        # network_id (a UUID, lowercased), and
        # a create's checks
        def whole(v: Any) -> bool:
            return isinstance(v, int) and not isinstance(v, bool)
        if "vcpus" in b and (not whole(b["vcpus"]) or not 1 <= b["vcpus"] <= 4):
            return self.validation_error("vcpus is 1 to 4", ["vcpus"])
        if "memory_mb" in b and (not whole(b["memory_mb"]) or b["memory_mb"] not in (1024, 2048, 4096, 8192)):
            return self.validation_error("memory_mb is one of 1024, 2048, 4096, 8192", ["memory_mb"])
        # idle_pause_s, and secrets (1 to 16 at create, each name once, not in env)
        if "idle_pause_s" in b and not idle_pause_ok(b["idle_pause_s"]):
            return self.validation_error(IDLE_PAUSE_TEXT, ["idle_pause_s"])
        secret_list: Optional[List[Dict[str, Any]]] = None
        if "secrets" in b:
            try:
                secret_list = check_secrets(b["secrets"], allow_empty=False)
            except EgressRefused as e:
                return self.validation_error(e.message, ["secrets", *e.path])
            env_given = b.get("env")
            env_names: Dict[str, Any] = env_given if isinstance(env_given, dict) else {}
            clash = next((i for i, x in enumerate(secret_list) if x["name"] in env_names), None)
            if clash is not None:
                return self.validation_error("A secret's name is its own env variable: leave it out of env", ["secrets", clash, "name"])
        if "disk_gb" in b and (not whole(b["disk_gb"]) or not 1 <= b["disk_gb"] <= 10):
            return self.validation_error("disk_gb is 1 to 10", ["disk_gb"])
        if "network_id" in b and (not isinstance(b["network_id"], str) or not UUID_RE.match(b["network_id"])):
            return self.validation_error("network_id is the id of one of your private networks (see GET /v1/private_networks)", ["network_id"])
        if "snapshot" in b and any(k in b for k in ("vcpus", "memory_mb", "disk_gb")):
            return self.validation_error("A sandbox made from a snapshot has the snapshot's size: leave out vcpus, memory_mb and disk_gb", ["snapshot"])
        if b.get("public") is True and "network_id" in b:
            return self.validation_error("Give public or network_id, not both: public puts the sandbox on your default network, where your machines are", ["network_id"])
        # 1 to 2 volumes, from a template only
        volumes: Optional[List[Dict[str, Any]]] = None
        if "volumes" in b:
            try:
                volumes = normalize_volumes(b["volumes"])
            except EgressRefused as e:
                return self.validation_error(e.message, ["volumes", *e.path])
        if "snapshot" in b and "volumes" in b:
            return self.validation_error("A sandbox made from a snapshot cannot be given volumes at its create: create it from a template", ["volumes"])
        # volumes only while they are on, before anything is started
        if volumes and not self.volumes_offered:
            return self.answer(ANSWERS["VOLUMES_UNAVAILABLE"])
        network_id = b["network_id"].lower() if isinstance(b.get("network_id"), str) else None
        egress: Optional[Dict[str, Any]] = None
        if "egress" in b:
            try:
                egress = normalize_egress(b["egress"])
            except EgressRefused as e:
                return self.validation_error(e.message, ["egress", *e.path])
        # timeout_s (0: no end, where the platform offers it, never with volumes)
        timeout = b.get("timeout_s", 3600)
        issue = self.timeout_issue(timeout, takes_no_end=True, volumes=bool(volumes))
        if issue is not None:
            return issue
        if self.spend_caps and "max_spend" in b:
            ms = b["max_spend"]
            if not isinstance(ms, (int, float)) or isinstance(ms, bool):
                return self.validation_error("Expected number", ["max_spend"])
            if ms < 0.1:
                return self.validation_error("A spend cap is at least GBP 0.10", ["max_spend"])
            if ms > 1000:
                return self.validation_error("A spend cap is at most GBP 1000", ["max_spend"])
        # a create that is the free sandbox ("free": true, or no
        # "free" from an account with no card) meets the free sandbox's own gate instead of the billing gates
        free = b.get("free") is True or ("free" not in b and not self.card)
        if free:
            refused = self.free_create_refusal(c.who.project, b)
            if refused is not None:
                return refused
        # the account's own policy (no end needs a card; 30 days at most without one), or
        # the free sandbox's own (30 days, whatever the account)
        refused = self.lifetime_refusal(timeout, free=free)
        if refused is not None:
            return refused
        # from a snapshot, the caller's live snapshot row first (404), available only (409),
        # and the sandbox is recorded with the snapshot's template
        snap: Optional[Dict[str, Any]] = None
        if "snapshot" in b:
            sr = self.live_snapshot(b["snapshot"], c.who.project)
            if sr is None:
                return self.answer(ANSWERS["SNAPSHOT_NOT_FOUND"])
            if sr.snapshot["status"] != "available":
                return self.answer(ANSWERS["SNAPSHOT_UNAVAILABLE"])
            snap = sr.snapshot
        template = {"name": snap["template"]} if snap else next((t for t in self.templates if b["template"] in (t["name"], t["id"])), None)
        # the create refuses a network that is not the caller's or has no IPv4 subnet, and a size its
        # template cannot be made at, before anything is made
        if network_id is not None:
            net = self.networks.get(network_id)
            if net is None or net["project"] != c.who.project:
                return self.answer(ANSWERS["NETWORK_NOT_FOUND"])
            if not net["ipv4"]:
                return self.answer(ANSWERS["NETWORK_UNUSABLE"])
        if self.size_unsupported and template is not None and snap is None:
            self.size_unsupported = False
            return self.answer(ANSWERS["SIZE_UNSUPPORTED"])
        tpl = next((t for t in self.templates if t["name"] == template["name"]), None) if template and not snap else None
        # the create's workflow checks each volume with the caller's token; nothing is made
        volume_failure = self.volume_refusal(c.who.project, volumes) if volumes else None
        wf = f"sandbox-create-{uuid.uuid4()}"

        def make() -> Dict[str, Any]:
            extra: Dict[str, Any] = {"name": b.get("name") if isinstance(b.get("name"), str) else None,
                                     "template": template["name"] if template else b["template"]}
            if b.get("public") is True:
                extra.update(public=True, dns=[])
            if self.spend_caps and "max_spend" in b:
                extra.update(max_spend=b["max_spend"], spend=0)
            if snap:
                extra["from_snapshot"] = snap["id"]
            if tpl is not None:  # the template's size, or what the create asked for
                extra.update(vcpus=b.get("vcpus", tpl["vcpus"]), memory_mb=b.get("memory_mb", tpl["memory_mb"]),
                             disk_gb=max(tpl["disk_gb"], b.get("disk_gb", 0)))
            if network_id is not None:
                extra["network_id"] = network_id
            # its volumes as the platform reports them, and its own resize range
            if volumes:
                extra["volumes"] = [{"volume_id": v["id"], "mount_path": v.get("mount_path", f"/mnt/volumes/{v['id']}"), "status": "attached"} for v in volumes]
                for v in volumes:
                    self.volumes[v["id"]]["status"] = "in-use"
            if self.resize_range is not None and tpl is not None:
                extra["resize_range"] = dict(self.resize_range)
            # a sandbox with no end reads expires_at and max_expires_at null
            if timeout == 0:
                extra.update(expires_at=None, max_expires_at=None)
            # the free sandbox's own size, and "free": true in its 201 and every read
            if free:
                extra.update(free=True, vcpus=1, memory_mb=1024)
            # its idle pause, and its secrets' names and hosts (the values go to the sandbox, never into a read)
            if isinstance(b.get("idle_pause_s"), int):
                extra["idle_pause_s"] = b["idle_pause_s"]
            if secret_list is not None:
                extra["secrets"] = [{"name": x["name"], "hosts": x["hosts"]} for x in secret_list]
            s = self.add_sandbox(c.who.project, **extra)
            # its rules hold from its created_at, and every read shows them (allow-all without any)
            if egress is not None:
                s["egress"] = {**egress, "updated_at": s["created_at"]}
            return s

        if self.pending_reads["create"] == 0 and self.next_create_failure is not None:
            # a failure answered at once (the create's wait saw its workflow fail), as the route answers it
            at_once, self.next_create_failure = self.next_create_failure, None
            return self.answer(at_once)
        if self.pending_reads["create"] > 0:
            reads = self._take_reads("create")
            failure = self.next_create_failure or volume_failure or (None if template else ANSWERS["SANDBOX_TEMPLATE_NOT_FOUND"])
            self.next_create_failure = None
            w = Workflow(project=c.who.project, reads=reads, kind="create", failure=failure)
            if failure is None:
                def done() -> None:
                    w.value = self.shown(self.rows[make()["id"]])
                w.on_done = done
            self.workflows[wf] = w
            return self._send(202, pending(wf, f"GET {request_path(wf)} answers 201 with the sandbox once it is running, or why the create failed. The sandbox also shows up in GET /v1/sandboxes when it is ready."))
        if template is None:
            return self.answer(ANSWERS["SANDBOX_TEMPLATE_NOT_FOUND"])
        if volume_failure is not None:
            return self.answer(volume_failure)
        s = make()
        return self._send(201, self.shown(self.rows[s["id"]]))

    def post_exec(self, c: Ctx, sid: str) -> Reply:
        if not UUID_RE.match(sid):
            return self.validation_error("A sandbox id is a UUID (see GET /v1/sandboxes)", ["id"])
        b = c.body if isinstance(c.body, dict) else {}
        extra = [k for k in b if k not in ("argv", "command", "env", "cwd", "stdin", "timeout_ms")]
        if extra:
            return self.validation_error("Unrecognized key(s) in object: " + ", ".join(f"'{k}'" for k in extra))
        if ("argv" in b) == ("command" in b):
            return self.validation_error("Send either argv (a program and its arguments) or command (run by /bin/sh -c), not both")
        row = self.live_row(sid, c.who.project)
        if row is None:
            return self.answer(ANSWERS["SANDBOX_NOT_FOUND"])
        # a paused sandbox refuses a command; a suspended one is resumed by it (resumed: true)
        if row.sandbox["status"] == "paused":
            return self.answer(ANSWERS["SANDBOX_NOT_RUNNING"])
        resumed = row.sandbox["status"] == "suspended"
        if resumed:
            row.sandbox["status"] = "running"
        timeout_ms = b.get("timeout_ms", 30000)  # the API's default
        digest = hashlib.sha256(json.dumps([sid, b.get("argv"), b.get("command"), b.get("env"), b.get("cwd"), b.get("stdin"), timeout_ms]).encode()).hexdigest()
        keyed = c.idempotency_key is not None
        # or a random id per request
        wf = ("sandbox-exec-key-" + hashlib.sha256(json.dumps([c.who.project, c.idempotency_key]).encode()).hexdigest()) if keyed else f"sandbox-exec-{sid}-{uuid.uuid4()}"
        run = self.runs.get(wf)
        if run is not None:
            # another project's run, or another command's, is never answered from
            if run.project != c.who.project or run.digest != digest:
                return self.answer(KEY_REUSED if keyed else ANSWERS["SANDBOX_EXEC_OUTCOME_UNKNOWN"])
        else:
            # the command runs once per id
            self.runs_started += 1
            command = " ".join(b["argv"]) if isinstance(b.get("argv"), list) else str(b.get("command"))
            steps = self.exec_plans.pop(0) if self.exec_plans else [{"result": {}}]
            steps = [{"result": {"stdout": f"ran: {command}\n", **s["result"]}} if isinstance(s, dict) and "result" in s else s for s in steps]
            run = ExecRun(project=c.who.project, digest=digest, steps=steps, keyed=keyed)
            self.runs[wf] = run
        step = run.steps[min(run.served, len(run.steps) - 1)]
        run.served += 1
        if step == "pending":
            return self._send(202, exec_pending(wf))
        assert isinstance(step, dict)
        if "answer" in step:
            # the run's own failure; a keyed failure that ran nothing carries the keyed hint
            a = step["answer"]
            return self.answer({**a, "hint": EXEC_KEYED_RAN_NOTHING_HINT} if keyed and a["code"] in RAN_NOTHING else a)
        # 200 with the run's result
        # duration_ms carries a fraction, as production's does (the API passes the service's figure through)
        return self._send(200, {"exit_code": 0, "signal": None, "stdout": "", "stderr": "", "stdout_truncated": False,
                                "stderr_truncated": False, "duration_ms": 12.5, **({"resumed": True} if resumed else {}),
                                **step["result"]})

    def volume_refusal(self, project: str, asks: List[Dict[str, Any]]) -> Optional[Answer]:
        """Why the create's workflow refuses these volumes, or None."""
        if len(asks) > self.template_volumes_max:
            return ANSWERS["TOO_MANY_VOLUMES"]
        for a in asks:
            v = self.volumes.get(a["id"])
            if v is None or v["project"] != project:
                return ANSWERS["VOLUME_NOT_FOUND"]
            if v.get("encrypted") or v.get("multiattach"):
                return ANSWERS["VOLUME_UNSUPPORTED"]
            if v["status"] == "in-use":
                return ANSWERS["VOLUME_IN_USE"]
            if v["status"] != "available":
                return ANSWERS["VOLUME_NOT_AVAILABLE"]
        if self.volume_attach_fails:
            self.volume_attach_fails = False
            return ANSWERS["VOLUME_ATTACH_FAILED"]
        return None

    def delete_one(self, c: Ctx, sid: str) -> Reply:
        # no field allowed
        if not UUID_RE.match(sid):
            return self.validation_error("A sandbox id is a UUID (see GET /v1/sandboxes)", ["id"])
        if not self._no_fields(c.body):
            return self.validation_error("Unrecognized key(s) in object")
        r = self.live_row(sid, c.who.project)
        if r is None:
            return self.answer(ANSWERS["SANDBOX_NOT_FOUND"])
        wf = f"sandbox-delete-{sid}-{uuid.uuid4()}"

        def gone() -> None:
            r.deleted = True
            r.deleting = False
            self.release_volumes(r.sandbox)

        if self.pending_reads["delete"] > 0:
            r.deleting = True
            self.workflows[wf] = Workflow(project=c.who.project, reads=self._take_reads("delete"), kind="delete", on_done=gone)
            return self._send(202, pending(wf, f"GET {request_path(wf)} answers 204 once the sandbox is gone, or why the delete failed. The sandbox disappears from GET /v1/sandboxes when it is gone."))
        gone()
        return self._send(204)

    def get_request(self, c: Ctx, wf: str) -> Reply:
        if not REQUEST_ID.match(wf):
            return self.validation_error("A request id is the workflow_id that a create, a delete, a name's or a terminal's request answered with 202", ["workflow_id"])
        w = self.workflows.get(wf)
        if w is None or w.project != c.who.project:
            return self.answer(REQUEST_NOT_FOUND)
        if w.reads > 0:  # still RUNNING
            w.reads -= 1
            # a request still running is waited for up to 10 s before its 202
            self._local.hold = self.request_hold_s
            return self._send(202, pending(wf, f"Ask again in a moment: GET {request_path(wf)}."))
        if w.on_done is not None and w.failure is None:
            w.on_done()
            w.on_done = None
        if w.failure is not None:  # the failure as the request itself would have been answered
            return self.answer(w.failure)
        if w.kind == "terminal_close":  # a terminal's close: 200 with what the close found, read from the workflow's type
            return self._send(200, close_answer(w.value))
        if w.kind in ("extend", "state", "resize", "egress"):  # extend, state, resize, egress: 200 with the sandbox
            return self._send(200, w.value)
        # a lifecycle change, a change of secrets and a change of SSH keys answer 200 as the change
        # does; a template build's start 201 with the build; a template's delete 204
        if w.kind in ("lifecycle", "secrets", "ssh"):
            return self._send(200, w.value)
        if w.kind == "build":
            return self._send(201, w.value)
        # a fork answers 201 with the copy, a snapshot's take 201 with the snapshot, read from
        # the id (a take and a snapshot's delete share a prefix, so they are told apart by the id's whole shape); a
        # snapshot's delete answers 204, as a delete does
        i = wf.lower()
        is_take = re.fullmatch(r"sandbox-snapshot-[0-9a-f-]{36}", i) is not None
        if w.kind in ("create", "dns_add", "terminal_open") or i.startswith("sandbox-fork-") or is_take:
            return self._send(201, w.value)
        return self._send(204)

    def post_dns(self, c: Ctx, sid: str) -> Reply:
        if not UUID_RE.match(sid):
            return self.validation_error("A sandbox id is a UUID (see GET /v1/sandboxes)", ["id"])
        b = c.body if isinstance(c.body, dict) else {}
        extra = [k for k in b if k not in ("port", "domain")]
        if extra:
            return self.validation_error("Unrecognized key(s) in object: " + ", ".join(f"'{k}'" for k in extra))
        port = b.get("port")
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            return self.validation_error("Number must be less than or equal to 65535", ["port"])
        r = self.live_row(sid, c.who.project)
        if r is None:
            return self.answer(ANSWERS["SANDBOX_NOT_FOUND"])
        if not r.sandbox.get("public"):
            return self.answer(ANSWERS["SANDBOX_NOT_PUBLIC"])
        if r.deleting:
            return self.answer(ANSWERS["SANDBOX_ENDING"])
        wf = f"sandbox-dns-add-{sid}-{port}"
        live = self.workflows.get(wf)
        if any(nm["port"] == port for nm in r.sandbox.get("dns", [])) or (live is not None and live.reads > 0):
            return self.answer(PORT_NAMED)
        domain = b["domain"] if isinstance(b.get("domain"), str) else f"{r.sandbox.get('name') or 'sandbox'}-{port}-x1.redu.cloud"

        def add() -> Dict[str, Any]:
            return self._add_name(r, domain, port)

        if self.pending_reads["dns_add"] > 0:
            w = Workflow(project=c.who.project, reads=self._take_reads("dns_add"), kind="dns_add")

            def done() -> None:
                w.value = add()
            w.on_done = done
            self.workflows[wf] = w
            return self._send(202, pending(wf, f"GET {request_path(wf)} answers 201 with the name once it serves, or why it failed. It also shows in GET /v1/sandboxes/{sid} (dns)."))
        return self._send(201, add())

    def _add_name(self, r: Row, domain: str, port: int) -> Dict[str, Any]:
        name = {"id": str(self._next_name_id), "domain": domain, "port": port, "url": f"https://{domain}"}
        self._next_name_id += 1
        r.sandbox["dns"] = [*r.sandbox.get("dns", []), name]
        r.sandbox.setdefault("public_address", "203.0.113.20")
        return name

    def delete_dns(self, c: Ctx, sid: str, dns_id: str) -> Reply:
        if not UUID_RE.match(sid):
            return self.validation_error("A sandbox id is a UUID (see GET /v1/sandboxes)", ["id"])
        if not re.fullmatch(r"\d{1,10}", dns_id):
            return self.validation_error("A name's id is the `id` GET /v1/sandboxes/:id lists in `dns`", ["dns_id"])
        r = self.rows.get(sid)
        if r is None or r.project != c.who.project:  # a deleted sandbox's names too
            return self.answer(ANSWERS["SANDBOX_NOT_FOUND"])
        nid = str(int(dns_id))
        if not any(nm["id"] == nid for nm in r.sandbox.get("dns", [])):
            return self.answer(NAME_NOT_FOUND)

        def remove() -> None:
            r.sandbox["dns"] = [nm for nm in r.sandbox.get("dns", []) if nm["id"] != nid]

        wf = f"sandbox-dns-remove-{sid}-{nid}-{uuid.uuid4()}"
        if self.pending_reads["dns_remove"] > 0:
            self.workflows[wf] = Workflow(project=c.who.project, reads=self._take_reads("dns_remove"), kind="dns_remove", on_done=remove)
            return self._send(202, pending(wf, f"GET {request_path(wf)} answers 204 once the name is gone, or why the removal failed."))
        remove()
        return self._send(204)

    def post_terminal(self, c: Ctx, sid: str) -> Reply:
        if not UUID_RE.match(sid):
            return self.validation_error("A sandbox id is a UUID (see GET /v1/sandboxes)", ["id"])
        # cols and rows 1 to 1000, idle_timeout_s 60 to 3600 (strict; no body is fine)
        bad = check_stream_body(c.body, ("cols", "rows", "idle_timeout_s"))
        if bad is not None:
            return self.validation_error(bad.message, bad.path)
        r = self.live_row(sid, c.who.project)
        if r is None:
            return self.answer(ANSWERS["SANDBOX_NOT_FOUND"])
        # through the platform's websocket first, any live sandbox, private ones included
        if self.streams:
            if r.deleting:
                return self.answer(ANSWERS["SANDBOX_NOT_RUNNING"])
            return self.open_stream(c, sid, "terminal")
        if not r.sandbox.get("public"):
            return self.answer(ANSWERS["SANDBOX_NOT_PUBLIC"])
        if r.deleting:
            return self.answer(ANSWERS["SANDBOX_ENDING"])
        wf = f"sandbox-terminal-{sid}"  # one id for the open and the close
        live = self.workflows.get(wf)
        if live is not None and live.reads > 0:
            return self.answer(terminal_busy(wf))
        password = secrets.token_urlsafe(24)  # 32 characters
        self.passwords.append(password)

        def start() -> Dict[str, Any]:
            # the terminal's public name (port 7681), reused when it has one
            r.terminal_running = True
            name = next((nm for nm in r.sandbox.get("dns", []) if nm["port"] == TERMINAL_PORT), None)
            if name is None:
                name = self._add_name(r, f"{r.sandbox.get('name') or 'terminal'}-terminal-x1.redu.cloud", TERMINAL_PORT)
            return {"dns_id": name["id"], "domain": name["domain"], "port": TERMINAL_PORT, "url": name["url"], "username": TERMINAL_USERNAME}

        if self.pending_reads["terminal_open"] > 0:
            failure = self.next_terminal_failure
            self.next_terminal_failure = None
            w = Workflow(project=c.who.project, reads=self._take_reads("terminal_open"), kind="terminal_open", failure=failure)
            if failure is None:
                def done() -> None:
                    w.value = start()
                w.on_done = done
            self.workflows[wf] = w
            return self._send(202, {
                **pending(wf, f"GET {request_path(wf)} answers 201 with the terminal's url once it serves, or why it failed. The username and password are here, and only here."),
                "kind": "web", "username": TERMINAL_USERNAME, "password": password, "note": TERMINAL_NOTE,
            })
        return self._send(201, {"kind": "web", **start(), "password": password, "note": TERMINAL_NOTE})

    def delete_terminal(self, c: Ctx, sid: str) -> Reply:
        if not UUID_RE.match(sid):
            return self.validation_error("A sandbox id is a UUID (see GET /v1/sandboxes)", ["id"])
        if not self._no_fields(c.body):
            return self.validation_error("Unrecognized key(s) in object")
        r = self.live_row(sid, c.who.project)
        if r is None:
            return self.answer(ANSWERS["SANDBOX_NOT_FOUND"])
        wf = f"sandbox-terminal-{sid}"
        live = self.workflows.get(wf)
        if live is not None and live.reads > 0:
            return self.answer(terminal_busy(wf))

        def stop() -> Dict[str, Any]:
            found = "not_stopped" if r.sandbox["status"] != "running" else "stopped" if r.terminal_running else "none"
            r.terminal_running = False
            name = next((nm for nm in r.sandbox.get("dns", []) if nm["port"] == TERMINAL_PORT), None)
            r.sandbox["dns"] = [nm for nm in r.sandbox.get("dns", []) if nm["port"] != TERMINAL_PORT]
            out: Dict[str, Any] = {"id": sid, "terminal": found, "dns_id": name["id"] if name else None}
            if self.streams:
                # the sessions through the platform it ended (end_sessions)
                mine = [x for x in self.open_sessions if x["sandbox"] == sid and x["kind"] == "terminal"]
                self.open_sessions = [x for x in self.open_sessions if x not in mine]
                out["engine"] = {"ended": len(mine)}
            return out

        if self.pending_reads["terminal_close"] > 0:
            w = Workflow(project=c.who.project, reads=self._take_reads("terminal_close"), kind="terminal_close")

            def done() -> None:
                w.value = stop()
            w.on_done = done
            self.workflows[wf] = w
            return self._send(202, pending(wf, f"GET {request_path(wf)} answers 200 once the terminal is closed, saying whether a terminal was stopped, or why the close failed."))
        return self._send(200, close_answer(stop()))


    # -- extend -----------------------------------------------------------------------------------------------

    def post_extend(self, c: Ctx, sid: str) -> Reply:
        # the sandbox id, then the body: strict, timeout_s required
        if not UUID_RE.match(sid):
            return self.validation_error("A sandbox id is a UUID (see GET /v1/sandboxes)", ["id"])
        b = c.body
        if not isinstance(b, dict):
            return self.validation_error("Required", ["timeout_s"])
        extra = [k for k in b if k != "timeout_s"]
        if extra:
            return self.validation_error("Unrecognized key(s) in object: " + ", ".join(f"'{k}'" for k in extra))
        issue = self.timeout_issue(b.get("timeout_s"), takes_no_end=True)
        if issue is not None:
            return issue
        t: int = b["timeout_s"]  # a whole number now
        r = self.live_row(sid, c.who.project)
        if r is None:
            return self.answer(ANSWERS["SANDBOX_NOT_FOUND"])
        if r.deleting:
            return self.answer(ANSWERS["SANDBOX_DELETING"])
        # with the sandbox's own volumes; the free sandbox's own policy (its row says free), 403 free_sandbox_options
        # for 0
        refused = self.lifetime_refusal(t, volumes=bool(r.sandbox.get("volumes")), free=r.sandbox.get("free") is True)
        if refused is not None:
            return refused
        wf = f"sandbox-extend-{sid}-{uuid.uuid4()}"

        def apply() -> Dict[str, Any]:
            # the sandbox service's extend: the later of the current end and
            # min(now + timeout_s, its start + the account's longest life); 0 takes its end away
            before = r.sandbox["expires_at"]
            end, capped, extended = self.later_end(r.sandbox, t)
            r.sandbox["expires_at"] = end
            if end is None:
                r.sandbox["max_expires_at"] = None
            return {**self.shown(r), "max_expires_at": self.max_expires_at_of(r.sandbox), "previous_expires_at": before,
                    "capped": capped, "extended": extended}

        if self.pending_reads["extend"] > 0:
            w = Workflow(project=c.who.project, reads=self._take_reads("extend"), kind="extend")

            def done() -> None:
                w.value = apply()
            w.on_done = done
            self.workflows[wf] = w
            return self._send(202, pending(wf, f"GET {request_path(wf)} answers 200 with the sandbox and its new expires_at once the extend is applied, or why it failed. Sending the same extend again is safe: it never shortens the sandbox's life."))
        return self._send(200, apply())

    # -- pause, resume, suspend --------------------------------------------------------------------------

    def post_state(self, c: Ctx, sid: str, action: str) -> Reply:
        if not UUID_RE.match(sid):
            return self.validation_error("A sandbox id is a UUID (see GET /v1/sandboxes)", ["id"])
        if not self._no_fields(c.body):
            return self.validation_error("Unrecognized key(s) in object")
        r = self.live_row(sid, c.who.project)
        if r is None:
            return self.answer(ANSWERS["SANDBOX_NOT_FOUND"])
        if r.deleting:
            return self.answer(ANSWERS["SANDBOX_NOT_RUNNING"])
        wf = f"sandbox-state-{sid}"  # one id per sandbox
        live = self.workflows.get(wf)
        if live is not None and live.reads > 0:
            return self.answer(state_busy(wf))
        before = r.sandbox["status"]
        failure: Optional[Answer] = None
        if action == "pause" and before == "suspended":
            failure = ANSWERS["SANDBOX_SUSPENDED"]
        if action == "suspend" and self.cannot_suspend:
            failure, self.cannot_suspend = ANSWERS["SANDBOX_CANNOT_SUSPEND"], False
        if action == "suspend" and failure is None and r.sandbox.get("volumes"):
            failure = ANSWERS["SANDBOX_HAS_VOLUMES"]
        if action == "resume" and before == "suspended" and self.resume_unavailable:
            failure, self.resume_unavailable = ANSWERS["SANDBOX_RESUME_UNAVAILABLE"], False
        target = {"pause": "paused", "suspend": "suspended", "resume": "running"}[action]

        def apply() -> Dict[str, Any]:
            r.sandbox["status"] = target
            out: Dict[str, Any] = {"id": sid, "action": action, "status": target}
            if before == target:
                out["already"] = True
            if action == "resume" and before == "suspended":
                out["from"] = "disk"
            out["expires_at"] = r.sandbox["expires_at"]
            return out

        if self.pending_reads["state"] > 0:
            w = Workflow(project=c.who.project, reads=self._take_reads("state"), kind="state", failure=failure)
            if failure is None:
                def done() -> None:
                    w.value = apply()
                w.on_done = done
            self.workflows[wf] = w
            return self._send(202, pending(wf, f"GET {request_path(wf)} answers 200 with the sandbox's state once it is done, or why it failed. GET /v1/sandboxes/{sid} shows its status meanwhile."))
        if failure is not None:
            return self.answer(failure)
        return self._send(200, apply())

    # -- files --------------------------------------------------------------------------------------------------------------

    def put_file_of(self, sandbox_id: str, path: str, data: Union[bytes, str]) -> None:
        """A file the test puts in a sandbox."""
        self.files.setdefault(sandbox_id, {})[path] = (data.encode() if isinstance(data, str) else data, None)

    def _file_target(self, c: Ctx, sid: str) -> Union[Reply, Tuple[Row, str]]:
        if not UUID_RE.match(sid):
            return self.validation_error("A sandbox id is a UUID (see GET /v1/sandboxes)", ["id"])
        path = c.query.get("path")
        if path is None or not path.startswith("/") or len(path) > 4096 or "\0" in path:
            return self.validation_error("path is an absolute path of at most 4096 characters", ["path"])
        r = self.live_row(sid, c.who.project)
        if r is None:
            return self.answer(ANSWERS["SANDBOX_NOT_FOUND"])
        if r.sandbox["status"] == "paused":
            return self.answer(ANSWERS["SANDBOX_NOT_RUNNING"])
        if r.sandbox["status"] == "suspended":  # a file call wakes it, as a command does
            r.sandbox["status"] = "running"
        return r, path

    def get_file(self, c: Ctx, sid: str) -> Reply:
        t = self._file_target(c, sid)
        if not isinstance(t[0], Row):
            return t
        path = t[1]
        assert isinstance(path, str)
        f = self.files.get(sid, {}).get(path)
        if f is None:
            return self.answer(ANSWERS["FILE_NOT_FOUND"])
        data = f[0]
        size = len(data)
        accept = {"accept-ranges": "bytes"}
        if c.range is None:
            if size > self.file_read_max:
                return self._send(413, {"error": {"code": "file_too_large", "message": f"The file is {size} bytes, more than one read answers ({self.file_read_max}).", "hint": "Read it in ranges: send a Range header (bytes=0-8388607, then on)."}})
            return self._send(200, data, accept)
        m = re.fullmatch(r"bytes=(\d+)-(\d*)", c.range)
        if not m:
            return self.validation_error("Range is one range: bytes=start-end or bytes=start-", ["range"])
        first = int(m.group(1))
        asked_last = int(m.group(2)) if m.group(2) else size - 1
        if first >= size or (m.group(2) and asked_last < first):
            return self._send(416, {"error": {"code": "range_not_satisfiable", "message": f"The range starts at or after the end of the file ({size} bytes)."}}, {"content-range": f"bytes */{size}"})
        last = min(asked_last, size - 1, first + self.file_read_max - 1)
        return self._send(206, data[first:last + 1], {**accept, "content-range": f"bytes {first}-{last}/{'*' if self.unknown_size else size}"})

    def put_file(self, c: Ctx, sid: str) -> Reply:
        t = self._file_target(c, sid)
        if not isinstance(t[0], Row):
            return t
        path = t[1]
        assert isinstance(path, str)
        mode = c.query.get("mode")
        if mode is not None and not re.fullmatch(r"[0-7]{3,4}", mode):
            return self.validation_error("mode is 3 or 4 octal digits", ["mode"])
        if len(c.raw) > 12517376:
            return self._send(413, {"error": {"code": "file_too_large", "message": "A file is at most 12517376 bytes."}})
        self.files.setdefault(sid, {})[path] = (c.raw, mode)
        return self._send(200, {"path": path, "bytes": len(c.raw)})

    # -- background commands -----------------------------------------------------------------------------------------------

    def post_command(self, c: Ctx, sid: str) -> Reply:
        if not UUID_RE.match(sid):
            return self.validation_error("A sandbox id is a UUID (see GET /v1/sandboxes)", ["id"])
        b = c.body if isinstance(c.body, dict) else {}
        extra = [k for k in b if k not in ("argv", "command", "env", "cwd", "stdin", "timeout_ms")]
        if extra:
            return self.validation_error("Unrecognized key(s) in object: " + ", ".join(f"'{k}'" for k in extra))
        if ("argv" in b) == ("command" in b):
            return self.validation_error("Send either argv (a program and its arguments) or command (run by /bin/sh -c), not both")
        tm = b.get("timeout_ms", 3600000)
        if not isinstance(tm, int) or isinstance(tm, bool) or not 1000 <= tm <= 3600000:
            return self.validation_error("Number must be less than or equal to 3600000", ["timeout_ms"])
        row = self.live_row(sid, c.who.project)
        if row is None:
            return self.answer(ANSWERS["SANDBOX_NOT_FOUND"])
        if row.sandbox["status"] == "paused":
            return self.answer(ANSWERS["SANDBOX_NOT_RUNNING"])
        digest = hashlib.sha256(json.dumps([sid, b.get("argv"), b.get("command"), b.get("env"), b.get("cwd"), b.get("stdin"), tm]).encode()).hexdigest()
        keyed = c.idempotency_key is not None
        wf = ("sandbox-command-key-" + hashlib.sha256(json.dumps([c.who.project, c.idempotency_key]).encode()).hexdigest()) if keyed else f"sandbox-command-{sid}-{uuid.uuid4()}"
        run = self.start_runs.get(wf)
        if run is not None:
            if run.project != c.who.project or run.digest != digest:
                return self.answer(KEY_REUSED if keyed else ANSWERS["SANDBOX_EXEC_OUTCOME_UNKNOWN"])
        else:
            run = StartRun(project=c.who.project, digest=digest, steps=self.start_plans.pop(0) if self.start_plans else ["start"])
            self.start_runs[wf] = run
        step = run.steps[min(run.served, len(run.steps) - 1)]
        run.served += 1
        if step == "pending":
            return self._send(202, exec_pending(wf))
        if isinstance(step, dict):
            a = step["answer"]
            return self.answer({**a, "hint": EXEC_KEYED_RAN_NOTHING_HINT} if keyed and a["code"] in RAN_NOTHING else a)
        if run.command is None:
            # the command starts once per id; 16 running per sandbox at most
            if sum(1 for x in self.commands.values() if x.sandbox == sid and x.status == "running") >= 16:
                return self.answer(ANSWERS["COMMANDS_BUSY"])
            if row.sandbox["status"] == "suspended":
                row.sandbox["status"] = "running"
            self.commands_started += 1
            cmdline = " ".join(b["argv"]) if isinstance(b.get("argv"), list) else str(b.get("command"))
            script = self.command_scripts.pop(0) if self.command_scripts else [{"stdout": f"ran: {cmdline}\n", "exit": 0}]
            run.command = FakeCommand(id=str(uuid.uuid4()), sandbox=sid, cmdline=cmdline, script=list(script),
                                      started_at=datetime.now(timezone.utc).isoformat())
            self.commands[run.command.id] = run.command
        return self._send(202, {"command": run.command.view()})

    def _command_row(self, c: Ctx, sid: str) -> Optional[Reply]:
        if not UUID_RE.match(sid):
            return self.validation_error("A sandbox id is a UUID (see GET /v1/sandboxes)", ["id"])
        if self.live_row(sid, c.who.project) is None:
            return self.answer(ANSWERS["SANDBOX_NOT_FOUND"])
        return None

    def list_commands(self, c: Ctx, sid: str) -> Reply:
        refused = self._command_row(c, sid)
        if refused is not None:
            return refused
        mine = [x for x in self.commands.values() if x.sandbox == sid]
        ended = [x for x in mine if x.status != "running"][-32:]
        return self._send(200, {"commands": [x.view() for x in mine if x.status == "running" or x in ended]})

    def _advance(self, x: FakeCommand) -> None:
        """One step of the command's script: its output so far, and perhaps its end (the time between two reads)."""
        if x.status != "running":
            return
        if x.pid is None:
            x.pid = 4242
        if not x.script:
            return
        step = x.script.pop(0)
        for k in ("stdout", "stderr"):
            if k in step:
                buf = x.out[k] + step[k].encode()
                if len(buf) > self.keep_bytes:  # only the last keep_bytes are kept: what goes before is lost
                    drop = len(buf) - self.keep_bytes
                    x.base[k] += drop
                    buf = buf[drop:]
                x.out[k] = buf
        if "lost" in step:
            x.status, x.error = "lost", step["lost"]
        if "exit" in step:
            x.status, x.exit_code = "exited", step["exit"]
        if x.status != "running":
            x.ended_at = datetime.now(timezone.utc).isoformat()
            x.duration_ms = 1234.5

    def get_command(self, c: Ctx, sid: str, cid: str) -> Reply:
        refused = self._command_row(c, sid)
        if refused is not None:
            return refused
        x = self.commands.get(cid)
        if x is None or x.sandbox != sid:
            return self.answer(ANSWERS["COMMAND_NOT_FOUND"])
        nums: Dict[str, int] = {}
        for k, most in (("stdout_offset", 2**53), ("stderr_offset", 2**53), ("wait_ms", 20000)):
            v = c.query.get(k, "0")
            if not v.isdigit() or int(v) > most:
                return self.validation_error("An offset is a whole number, wait_ms 0 to 20000", ["query"])
            nums[k] = int(v)
        self._advance(x)
        out: Dict[str, Any] = {"command": x.view()}
        for k in ("stdout", "stderr"):
            asked = nums[f"{k}_offset"]
            base = x.base[k]
            end = base + len(x.out[k])
            frm = min(max(asked, base), end)
            upto = min(end, frm + self.max_output_bytes)
            out.update({k: x.out[k][frm - base:upto - base].decode("utf-8", "replace"), f"{k}_offset": frm,
                        f"{k}_next": upto, f"{k}_lost": base - asked if asked < base else 0, f"{k}_more": upto < end})
        return self._send(200, out)

    def delete_command(self, c: Ctx, sid: str, cid: str) -> Reply:
        refused = self._command_row(c, sid)
        if refused is not None:
            return refused
        signal = c.query.get("signal", "TERM").upper()
        signal = signal[3:] if signal.startswith("SIG") else signal
        if signal not in SIGNAL_NUMBERS:
            return self.validation_error("signal is one of TERM, KILL, INT, HUP, QUIT, USR1, USR2", ["signal"])
        x = self.commands.get(cid)
        if x is None or x.sandbox != sid:
            return self.answer(ANSWERS["COMMAND_NOT_FOUND"])
        if x.status == "running":
            x.status, x.signal = "exited", SIGNAL_NUMBERS[signal]
            x.ended_at = datetime.now(timezone.utc).isoformat()
            x.duration_ms = 25.4
            x.script = []
        return self._send(202, {"command": x.view()})

    # -- snapshots --

    def live_snapshot(self, snapshot_id: str, project: str) -> Optional[SnapRow]:
        # the project's row, not deleted
        s = self.snapshots.get(snapshot_id)
        return s if s is not None and s.project == project and not s.deleted else None

    def post_snapshot(self, c: Ctx, sid: str) -> Reply:
        # a take's body (strict, optional: no body is fine)
        if not UUID_RE.match(sid):
            return self.validation_error("A sandbox id is a UUID (see GET /v1/sandboxes)", ["id"])
        b = c.body
        if b is not None and not isinstance(b, dict):
            return self.validation_error(f"Expected object, received {type(b).__name__}")
        body: Dict[str, Any] = b or {}
        extra = [k for k in body if k != "name"]
        if extra:
            return self.validation_error("Unrecognized key(s) in object: " + ", ".join(f"'{k}'" for k in extra))
        name = body.get("name")
        if "name" in body and (not isinstance(name, str) or not name.strip() or len(name) > 255):
            return self.validation_error("String must contain at least 1 character(s)", ["name"])
        r = self.live_row(sid, c.who.project)
        if r is None:
            return self.answer(ANSWERS["SANDBOX_NOT_FOUND"])
        if r.deleting:  # its delete has begun
            return self.answer(ANSWERS["SNAPSHOT_NOT_POSSIBLE"])
        wf = f"sandbox-snapshot-{sid}"  # one take per sandbox at a time
        live = self.workflows.get(wf)
        if live is not None and live.reads > 0:
            return self.answer(snapshot_in_progress(wf))
        # the take's own refusals: injected, a suspended sandbox, or the project's limit
        failure, self.next_snapshot_failure = self.next_snapshot_failure, None
        if failure is None and r.sandbox["status"] == "suspended":
            failure = ANSWERS["SNAPSHOT_NOT_POSSIBLE"]
        if failure is None and r.sandbox.get("volumes"):
            failure = ANSWERS["SANDBOX_HAS_VOLUMES"]
        held = sum(1 for s in self.snapshots.values() if s.project == c.who.project and not s.deleted)
        held += self.unlisted_snapshots.count(c.who.project)
        if failure is None and held >= self.snapshot_limit:
            failure = ANSWERS["SNAPSHOT_LIMIT"]
        if failure is not None and failure["code"] == "snapshot_outcome_unknown" and self.outcome_unknown_took:
            # taken on the server, with its answer and every lookup by its tag lost: no row, so never listed
            self.outcome_unknown_took = False
            self.unlisted_snapshots.append(c.who.project)

        def take() -> Dict[str, Any]:
            return self.add_snapshot(c.who.project, name=name.strip() if isinstance(name, str) else None, sandbox_id=sid,
                                     template=r.sandbox["template"])

        if self.pending_reads["take"] > 0:
            w = Workflow(project=c.who.project, reads=self._take_reads("take"), kind="take", failure=failure)
            if failure is None:
                def done() -> None:
                    w.value = self.snap_view(take())
                w.on_done = done
            self.workflows[wf] = w
            return self._send(202, pending(wf, f"GET {request_path(wf)} answers 201 with the snapshot once it is taken, or why it was not. It also shows in GET /v1/sandboxes/snapshots once it is taken."))
        if failure is not None:
            return self.answer(failure)
        return self._send(201, self.snap_view(take()))

    def get_snapshots(self, c: Ctx) -> Reply:
        # 200 {snapshots}, the caller's, oldest first; 202 "Ask again in a moment."
        if self._pending_read("snapshots"):
            return self._send(202, pending(f"sandbox-snapshots-{c.who.project}-{uuid.uuid4()}", "Ask again in a moment."))
        return self._send(200, {"snapshots": [self.snap_view(s.snapshot) for s in self.snapshots.values() if s.project == c.who.project and not s.deleted]})

    def get_snapshot(self, c: Ctx, snap_id: str) -> Reply:
        if not UUID_RE.match(snap_id):
            return self.validation_error("A snapshot id is a UUID (see GET /v1/sandboxes/snapshots)", ["snapshot_id"])
        s = self.live_snapshot(snap_id, c.who.project)
        if s is None:
            return self.answer(ANSWERS["SNAPSHOT_NOT_FOUND"])
        if self._pending_read("snapshot"):
            return self._send(202, pending(f"sandbox-snapshot-get-{snap_id}-{uuid.uuid4()}", "Ask again in a moment."))
        return self._send(200, self.snap_view(s.snapshot))

    def delete_snapshot(self, c: Ctx, snap_id: str) -> Reply:
        # no field
        if not UUID_RE.match(snap_id):
            return self.validation_error("A snapshot id is a UUID (see GET /v1/sandboxes/snapshots)", ["snapshot_id"])
        if not self._no_fields(c.body):
            return self.validation_error("Unrecognized key(s) in object")
        s = self.live_snapshot(snap_id, c.who.project)
        if s is None:
            return self.answer(ANSWERS["SNAPSHOT_NOT_FOUND"])
        # the service's 409 for a snapshot still being taken, or held by another delete
        failure = ANSWERS["SNAPSHOT_DELETING"] if s.snapshot["status"] in ("creating", "deleting") else None
        wf = f"sandbox-snapshot-delete-{snap_id}-{uuid.uuid4()}"

        def gone() -> None:
            s.deleted = True

        if self.pending_reads["snapshot_delete"] > 0:
            w = Workflow(project=c.who.project, reads=self._take_reads("snapshot_delete"), kind="snapshot_delete", failure=failure)
            if failure is None:
                s.snapshot["status"] = "deleting"
                w.on_done = gone
            self.workflows[wf] = w
            return self._send(202, pending(wf, f"GET {request_path(wf)} answers 204 once the snapshot is gone, or why the delete failed. It disappears from GET /v1/sandboxes/snapshots when it is gone."))
        if failure is not None:
            return self.answer(failure)
        gone()
        return self._send(204)

    # -- fork -----------------------------------------------------------------------------------

    def post_fork(self, c: Ctx, sid: str) -> Reply:
        # a fork's body (strict): name, timeout_s, env, max_spend; no body is every default
        if not UUID_RE.match(sid):
            return self.validation_error("A sandbox id is a UUID (see GET /v1/sandboxes)", ["id"])
        b = c.body
        if b is not None and not isinstance(b, dict):
            return self.validation_error(f"Expected object, received {type(b).__name__}")
        body: Dict[str, Any] = b or {}
        extra = [k for k in body if k not in ("name", "timeout_s", "env", "max_spend", "idle_pause_s")]
        if extra:
            return self.validation_error("Unrecognized key(s) in object: " + ", ".join(f"'{k}'" for k in extra))
        if "idle_pause_s" in body and not idle_pause_ok(body["idle_pause_s"]):
            return self.validation_error(IDLE_PAUSE_TEXT, ["idle_pause_s"])
        # a fork's or a lifecycle change's timeout_s (never 0: a copy is extended for no end), then
        # the account's own longest life
        t = body.get("timeout_s", 3600)
        issue = self.timeout_issue(t, takes_no_end=False) or self.lifetime_refusal(t)
        if issue is not None:
            return issue
        if "max_spend" in body:
            ms = body["max_spend"]
            if not isinstance(ms, (int, float)) or isinstance(ms, bool):
                return self.validation_error("Expected number", ["max_spend"])
            if ms < 0.1:
                return self.validation_error("A spend cap is at least GBP 0.10", ["max_spend"])
            if ms > 1000:
                return self.validation_error("A spend cap is at most GBP 1000", ["max_spend"])
        r = self.live_row(sid, c.who.project)
        if r is None:
            return self.answer(ANSWERS["SANDBOX_NOT_FOUND"])
        if r.deleting:  # its delete has begun, or its end has passed
            return self.answer(ANSWERS["SANDBOX_NOT_RUNNING"])
        failure, self.next_fork_failure = self.next_fork_failure, None
        if failure is None and r.sandbox.get("volumes"):
            failure = ANSWERS["SANDBOX_HAS_VOLUMES"]
        wf = f"sandbox-fork-{uuid.uuid4()}"  # a fresh fork id

        def copy() -> Dict[str, Any]:
            parent = r.sandbox
            extra2: Dict[str, Any] = {"name": body.get("name") if isinstance(body.get("name"), str) else None,
                                      "template": parent["template"], "forked_from": parent["id"]}
            if parent.get("public"):
                extra2.update(public=True, dns=[])
            if "max_spend" in body:
                extra2.update(max_spend=body["max_spend"], spend=0)
            # the copy's own idle pause, else the original's
            if isinstance(body.get("idle_pause_s"), int):
                extra2["idle_pause_s"] = body["idle_pause_s"]
            elif isinstance(parent.get("idle_pause_s"), int):
                extra2["idle_pause_s"] = parent["idle_pause_s"]
            s = self.add_sandbox(c.who.project, **extra2)
            # the copy keeps the original's egress rules, holding from its own start
            pe = parent.get("egress")
            if isinstance(pe, dict) and pe.get("updated_at") is not None:
                s["egress"] = {"default_action": pe["default_action"], "rules": pe["rules"], "updated_at": s["created_at"]}
            return self.shown(self.rows[s["id"]])

        if self.pending_reads["fork"] > 0:
            w = Workflow(project=c.who.project, reads=self._take_reads("fork"), kind="fork", failure=failure)
            if failure is None:
                def done() -> None:
                    w.value = copy()
                w.on_done = done
            self.workflows[wf] = w
            return self._send(202, pending(wf, f"GET {request_path(wf)} answers 201 with the new sandbox once it is running, or why the fork failed. It also shows up in GET /v1/sandboxes when it is ready."))
        if failure is not None:
            return self.answer(failure)
        return self._send(201, copy())

    # -- the connection log ---------------------------------------

    def get_egress_log(self, c: Ctx, sid: str) -> Reply:
        if not UUID_RE.match(sid):
            return self.validation_error("A sandbox id is a UUID (see GET /v1/sandboxes)", ["id"])
        # the log's query (strict): since digits (0 by default), limit 1 to 500 (200 by default)
        extra = [k for k in c.query if k not in ("since", "limit")]
        if extra:
            return self.validation_error("Unrecognized key(s) in object: " + ", ".join(f"'{k}'" for k in extra))
        since_text = c.query.get("since", "0")
        limit_text = c.query.get("limit", "200")
        if not re.fullmatch(r"\d{1,16}", since_text) or int(since_text) > 2**53 - 1:
            return self.validation_error("since is a whole number: 0, or the next_since of the last answer", ["since"])
        if not re.fullmatch(r"\d{1,3}", limit_text) or not 1 <= int(limit_text) <= 500:
            return self.validation_error("limit is a whole number from 1 to 500", ["limit"])
        since, limit = int(since_text), int(limit_text)
        if self.live_row(sid, c.who.project) is None:
            return self.answer(ANSWERS["SANDBOX_NOT_FOUND"])
        if self._pending_read("egress_log"):
            return self._send(202, pending(f"sandbox-egress-log-{sid}-{since}-{limit}", "Ask again in a moment."))
        # the records after `since`, the cursor at the last record scanned, connection
        # events only, at most `limit` of them, at most egress_scan_max records scanned in one read
        after = [rec for rec in self.egress_logs.get(sid, []) if rec["seq"] > since]
        cursor, scanned, more = since, 0, False
        events: List[Dict[str, Any]] = []
        for i, rec in enumerate(after):
            if scanned >= self.egress_scan_max:
                more = True
                break
            scanned += 1
            cursor = rec["seq"]
            if "event" not in rec:
                continue
            events.append(rec["event"])
            if len(events) >= limit:
                more = i < len(after) - 1
                break
        return self._send(200, {"events": events, "next_since": cursor, "more": more})


    # -- resize ------------------------------------------------------

    def post_resize(self, c: Ctx, sid: str) -> Reply:
        if not UUID_RE.match(sid):
            return self.validation_error("A sandbox id is a UUID (see GET /v1/sandboxes)", ["id"])
        b = c.body
        if not isinstance(b, dict):
            return self.validation_error("Expected object, received undefined")
        extra = [k for k in b if k not in ("vcpus", "memory_mb")]
        if extra:
            return self.validation_error("Unrecognized key(s) in object: " + ", ".join(f"'{k}'" for k in extra))
        def whole(v: Any) -> bool:
            return isinstance(v, int) and not isinstance(v, bool)
        if "vcpus" in b and (not whole(b["vcpus"]) or not 1 <= b["vcpus"] <= 4):
            return self.validation_error("vcpus is 1 to 4", ["vcpus"])
        if "memory_mb" in b and (not whole(b["memory_mb"]) or not 1024 <= b["memory_mb"] <= 8192):
            return self.validation_error("memory_mb is 1024 to 8192", ["memory_mb"])
        if "vcpus" not in b and "memory_mb" not in b:
            return self.validation_error("Send vcpus, memory_mb or both")
        r = self.live_row(sid, c.who.project)
        if r is None:
            return self.answer(ANSWERS["SANDBOX_NOT_FOUND"])
        if r.sandbox.get("free") is True:  # the free sandbox keeps its size
            return self.answer(ANSWERS["FREE_NOT_RESIZABLE"])
        if r.deleting:
            return self.answer({"status": 409, "code": "sandbox_ending", "message": "The sandbox is being deleted or has ended, so it cannot be resized.",
                                "hint": "Create a new sandbox."})
        if not self.resize_offered:
            return self.answer(ANSWERS["RESIZE_NOT_AVAILABLE"])
        if self.size_changes.get(sid, 0) >= 100:
            return self.answer(ANSWERS["RESIZE_LIMIT"])
        wf = f"sandbox-resize-{sid}"
        running = self.workflows.get(wf)
        if running is not None and running.reads > 0:
            return self.answer({"status": 409, "code": "resize_busy", "message": "This sandbox is being resized already.",
                                "hint": f"Wait for it (GET {request_path(wf)}), then try again."})
        failure, self.next_resize_failure = self.next_resize_failure, None
        s = r.sandbox
        # a sandbox with its own range refuses a size outside it (400 resize_out_of_range), nothing changed
        rr = s.get("resize_range")
        if failure is None and rr:
            v, m = b.get("vcpus"), b.get("memory_mb")
            if (v is not None and not rr["min_vcpus"] <= v <= rr["max_vcpus"]) or (
                    m is not None and (not rr["min_memory_mb"] <= m <= rr["max_memory_mb"] or (m - rr["min_memory_mb"]) % rr["memory_step_mb"])):
                failure = ANSWERS["RESIZE_OUT_OF_RANGE"]

        def apply() -> Dict[str, Any]:
            before = {"vcpus": s.get("vcpus", 1), "memory_mb": s.get("memory_mb", 1024)}
            after = {"vcpus": b.get("vcpus", before["vcpus"]), "memory_mb": b.get("memory_mb", before["memory_mb"])}
            s.update(after)
            self.size_changes[sid] = self.size_changes.get(sid, 0) + 1
            # the sandbox as GET answers it, resize {from, to}, and price at the new size
            return {**self.shown(r), "resize": {"from": before, "to": after}, "price": fake_template_price(after["vcpus"], after["memory_mb"])}

        reads = self._take_reads("resize")
        if reads > 0:
            w = Workflow(project=c.who.project, reads=reads, kind="resize", failure=failure)
            if failure is None:
                def done() -> None:
                    w.value = apply()
                w.on_done = done
            self.workflows[wf] = w
            return self._send(202, pending(wf, f"GET {request_path(wf)} answers 200 with the sandbox at its new size once it is resized, or why it failed. Do not send another resize of it meanwhile (409 resize_busy)."))
        if failure is not None:
            return self.answer(failure)
        return self._send(200, apply())

    # -- a change of egress rules -------------------------------------------------

    def put_egress(self, c: Ctx, sid: str) -> Reply:
        if not UUID_RE.match(sid):
            return self.validation_error("A sandbox id is a UUID (see GET /v1/sandboxes)", ["id"])
        # the create's own egress rule (strict, rules default to none)
        try:
            policy = normalize_egress(c.body)
        except EgressRefused as e:
            return self.validation_error(e.message, e.path)
        r = self.live_row(sid, c.who.project)
        if r is None:
            return self.answer(ANSWERS["SANDBOX_NOT_FOUND"])
        if r.deleting:
            return self.answer(EGRESS_ENDING)
        wf = f"sandbox-egress-rules-{sid}"  # one change per sandbox at a time
        running = self.workflows.get(wf)
        if running is not None and running.reads > 0:
            return self.answer(egress_change_busy(wf))
        # the change's own refusals: injected, not on this platform, or a suspended sandbox
        failure, self.next_egress_failure = self.next_egress_failure, None
        if failure is None and not self.egress_change_offered:
            failure = ANSWERS["EGRESS_CHANGE_UNAVAILABLE"]
        if failure is None and r.sandbox["status"] == "suspended":
            failure = ANSWERS["EGRESS_SUSPENDED"]

        def apply() -> Dict[str, Any]:
            # the rules every read shows from now on, and the connections closed
            r.sandbox["egress"] = {**policy, "updated_at": datetime.now(timezone.utc).isoformat()}
            return {"id": sid, "egress": r.sandbox["egress"], "connections_closed": self.connections_closed}

        reads = self._take_reads("egress")
        if reads > 0:
            w = Workflow(project=c.who.project, reads=reads, kind="egress", failure=failure)
            if failure is None:
                def done() -> None:
                    w.value = apply()
                w.on_done = done
            self.workflows[wf] = w
            return self._send(202, pending(wf, f"GET {request_path(wf)} answers 200 with the sandbox's egress rules once they are changed, or why the change failed. Do not send another change of them meanwhile (409 egress_change_busy)."))
        if failure is not None:
            return self.answer(failure)
        return self._send(200, apply())

    # -- changes that answer 202 -----------------------------------------------------------------------------------

    def _pending_change(self, c: Ctx, wf: str, reads: int, kind: str, failure: Optional[Answer], apply: Callable[[], Any], shows: str) -> Reply:
        """A change that ran past redu's wait: kept as a request, read at GET /v1/sandboxes/requests/{wf}."""
        w = Workflow(project=c.who.project, reads=reads, kind=kind, failure=failure)
        if failure is None:
            def done() -> None:
                w.value = apply()
            w.on_done = done
        self.workflows[wf] = w
        return self._send(202, pending(wf, shows))

    def _take_change_failure(self, kind: str) -> Optional[Answer]:
        f = self.next_change_failure[kind]
        self.next_change_failure[kind] = None
        return f

    # -- a sandbox's lifecycle -----------

    def lifecycle_view(self, r: Row) -> Dict[str, Any]:
        s = r.sandbox
        return {
            "id": s["id"], "status": s["status"], "idle_pause_s": s.get("idle_pause_s"),
            "idle_pause_changeable": self.idle_pause_changeable, "created_at": s["created_at"], "expires_at": s["expires_at"],
            "max_expires_at": self.max_expires_at_of(s),
            "spend": s.get("spend", 0), "max_spend": s.get("max_spend"), "spend_updated_at": s.get("spend_updated_at"),
            "key_spend_cap": None,
        }

    def get_lifecycle(self, c: Ctx, sid: str) -> Reply:
        if not UUID_RE.match(sid):
            return self.validation_error("A sandbox id is a UUID (see GET /v1/sandboxes)", ["id"])
        r = self.live_row(sid, c.who.project)
        if r is None:
            return self.answer(ANSWERS["SANDBOX_NOT_FOUND"])
        if self._pending_read("lifecycle_read"):
            return self._send(202, pending(f"sandbox-get-{sid}-{uuid.uuid4()}", "Ask again in a moment."))
        return self._send(200, self.lifecycle_view(r))

    def put_lifecycle(self, c: Ctx, sid: str) -> Reply:
        if not UUID_RE.match(sid):
            return self.validation_error("A sandbox id is a UUID (see GET /v1/sandboxes)", ["id"])
        # a lifecycle change's body (strict): timeout_s the extend's, max_spend the create's or null, idle_pause_s
        b = c.body
        if not isinstance(b, dict):
            return self.validation_error(f"Expected object, received {type(b).__name__}")
        extra = [k for k in b if k not in ("timeout_s", "max_spend", "idle_pause_s")]
        if extra:
            return self.validation_error("Unrecognized key(s) in object: " + ", ".join(f"'{k}'" for k in extra))
        # timeout_s the finite rule (never 0: no end is asked of an extend)
        t = b.get("timeout_s")
        if "timeout_s" in b:
            issue = self.timeout_issue(t, takes_no_end=False)
            if issue is not None:
                return issue
        m = b.get("max_spend")
        if m is not None:
            if not isinstance(m, (int, float)) or isinstance(m, bool):
                return self.validation_error("Expected number", ["max_spend"])
            if m < 0.1:
                return self.validation_error("A spend cap is at least GBP 0.10", ["max_spend"])
            if m > 1000:
                return self.validation_error("A spend cap is at most GBP 1000", ["max_spend"])
        if "idle_pause_s" in b and not idle_pause_ok(b["idle_pause_s"]):
            return self.validation_error(IDLE_PAUSE_TEXT, ["idle_pause_s"])
        if not b:
            return self.validation_error("Send timeout_s, max_spend or idle_pause_s (a field left out stays as it is)")
        if "idle_pause_s" in b and not self.idle_pause_changeable:
            return self.answer(ANSWERS["IDLE_PAUSE_NOT_CHANGEABLE"])
        r = self.live_row(sid, c.who.project)
        if r is None:
            return self.answer(ANSWERS["SANDBOX_NOT_FOUND"])
        if r.deleting:
            return self.answer(ANSWERS["SANDBOX_DELETING"])
        # the free sandbox costs nothing, so no cap to set or lift (a number or null)
        free = r.sandbox.get("free") is True
        if free and "max_spend" in b:
            return self.answer(ANSWERS["FREE_NO_MAX_SPEND"])
        # its timeout_s: the account's own longest life (the free sandbox's own 30 days)
        if isinstance(t, int):
            refused = self.lifetime_refusal(t, volumes=bool(r.sandbox.get("volumes")), free=free)
            if refused is not None:
                return refused
        spend = r.sandbox.get("spend", 0)
        if isinstance(m, (int, float)) and m <= spend:
            return self.answer({**ANSWERS["MAX_SPEND_BELOW_SPEND"], "message": f"That max_spend (GBP {m}) is not above what the sandbox has cost so far (GBP {spend}), so it would be deleted at once. Nothing changed."})
        wf = f"sandbox-lifecycle-{sid}"  # one change per sandbox at a time
        running = self.workflows.get(wf)
        if running is not None and running.reads > 0:
            return self.answer(busy_answer("lifecycle_busy", "A change of this sandbox's lifecycle is already under way.", wf))
        failure = self._take_change_failure("lifecycle")

        def apply() -> Dict[str, Any]:
            s = r.sandbox
            changed: Dict[str, Any] = {}
            if "idle_pause_s" in b:
                changed["idle_pause_s"] = {"from": s.get("idle_pause_s"), "to": b["idle_pause_s"]}
                s["idle_pause_s"] = b["idle_pause_s"]
            if "max_spend" in b:
                changed["max_spend"] = {"from": s.get("max_spend"), "to": m}
                s["max_spend"] = m
            if "timeout_s" in b:
                # the extend's own rule: never shorter, never past the account's longest life from its start; a
                # sandbox with no end keeps none
                before = s["expires_at"]
                end, capped, extended = self.later_end(s, b["timeout_s"])
                s["expires_at"] = end
                changed["expires_at"] = {"from": before, "to": end, "capped": capped, "extended": extended}
            return {**self.lifecycle_view(r), "changed": changed}

        reads = self._take_reads("lifecycle")
        if reads > 0:
            return self._pending_change(c, wf, reads, "lifecycle", failure, apply, f"GET {request_path(wf)} answers 200 with the sandbox's lifecycle once the change is made, or why it failed. Do not send another change of it meanwhile (409 lifecycle_busy).")
        if failure is not None:
            return self.answer(failure)
        return self._send(200, apply())

    # -- the account's limits -----------------------------------

    def get_limits(self, c: Ctx) -> Reply:
        if self._pending_read("limits"):
            return self._send(202, pending(f"sandbox-limits-{c.who.project}-{uuid.uuid4()}", "Ask again in a moment."))
        live = [r for r in self.rows.values() if r.project == c.who.project and not r.deleted]
        used = {
            "sandboxes": len(live), "vcpus": sum(r.sandbox.get("vcpus", 1) for r in live),
            "memory_mb": sum(r.sandbox.get("memory_mb", 1024) for r in live), "disk_gb": sum(r.sandbox.get("disk_gb", 4) for r in live),
        }
        lim = self.limits_of

        def count(st: str) -> int:
            return sum(1 for r in live if r.sandbox["status"] == st)

        return self._send(200, {
            "limits": dict(lim), "used": used, "available": {k: max(0, lim[k] - used[k]) for k in used},
            "by_status": {st: count(st) for st in ("starting", "running", "paused", "suspended")},
            "snapshots": {"limit": self.snapshot_limit, "used": sum(1 for s in self.snapshots.values() if s.project == c.who.project and not s.deleted)},
            "counted": "Every sandbox of your account that is starting, running, paused or suspended counts against these limits, with its vCPUs, memory and disk; a sandbox that has ended or been deleted does not. A sandbox asleep (idle_pause_s) still counts.",
            "raise": "To raise a limit, write to support@redu.cloud with your account's email and the limits you need.",
            # the largest timeout_s above 0 the account may give, and whether it may have no end
            "max_lifetime_s": self.lifetime_policy()[1], "no_end": self.lifetime_policy()[2] is True,
            # the account's free sandbox (left out when its read failed)
            **({"free_sandbox": self.free_view(c.who.project)} if self.free_sandbox_in_limits else {}),
        })

    # -- ended sandboxes (a sandbox's read with state=ended) ---------------

    def add_ended(self, project: str = "proj-a", ago_s: float = 60.0, **extra: Any) -> Dict[str, Any]:
        """A sandbox of the project that ended ``ago_s`` seconds ago, as redu's record keeps it."""
        ended = datetime.now(timezone.utc) - timedelta(seconds=ago_s)
        sb: Dict[str, Any] = {
            "id": str(uuid.uuid4()), "name": None, "template": "ubuntu-node", "status": "ended", "vcpus": 1, "memory_mb": 1024,
            "disk_gb": 4, "created_at": (ended - timedelta(hours=1)).isoformat(), "ended_at": ended.isoformat(),
            "end_reason": "deleted", "spend": 0.01, "max_spend": None, "readable_until": (ended + timedelta(days=7)).isoformat(),
        }
        sb.update(extra)
        self.ended[sb["id"]] = (sb, project)
        return sb

    def list_ended(self, c: Ctx) -> Reply:
        limit_text = c.query.get("limit")
        if limit_text is not None and (not re.fullmatch(r"\d{1,3}", limit_text) or not 1 <= int(limit_text) <= 100):
            return self.validation_error("limit is a whole number from 1 to 100", ["limit"])
        limit = 50 if limit_text is None else int(limit_text)
        # newest end first; a cursor names the last sandbox of the page before
        mine = sorted((s for s, p in self.ended.values() if p == c.who.project),
                      key=lambda s: (str(s["ended_at"]), str(s["id"])), reverse=True)
        start = 0
        cursor = c.query.get("cursor")
        if cursor is not None:
            i = next((k for k, s in enumerate(mine) if ended_cursor(s) == cursor), None)
            if i is None:
                return self.validation_error("cursor is the next_cursor of the last page of GET /v1/sandboxes?state=ended", ["cursor"])
            start = i + 1
        page = mine[start:start + limit]
        more = len(mine) > start + limit
        return self._send(200, {"sandboxes": page, "next_cursor": ended_cursor(page[-1]) if more and page else None})

    def get_ended_one(self, c: Ctx, sid: str) -> Reply:
        e = self.ended.get(sid)
        if e is None or e[1] != c.who.project:
            return self.answer(ANSWERS["ENDED_NOT_FOUND"])
        return self._send(200, e[0])

    # -- templates built from container images --

    def build_view(self, b: Dict[str, Any], log: Optional[str] = None) -> Dict[str, Any]:
        out = {**b, "price": fake_snapshot_price(b.get("size_bytes"))}
        if log is not None:
            out["log"] = log
        return out

    def post_build(self, c: Ctx) -> Reply:
        # a template build's body (strict)
        b = c.body
        if not isinstance(b, dict):
            return self.validation_error(f"Expected object, received {type(b).__name__}")
        extra = [k for k in b if k not in ("name", "image", "vcpus", "memory_mb", "disk_gb", "registry_auth")]
        if extra:
            return self.validation_error("Unrecognized key(s) in object: " + ", ".join(f"'{k}'" for k in extra))
        name, image = b.get("name"), b.get("image")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}", name):
            return self.validation_error("name is 1 to 100 letters, digits, '.', '_' and '-', starting with a letter or a digit", ["name"])
        if (not isinstance(image, str) or len(image) > 512 or ".." in image
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._\-/:]*(@sha256:[0-9a-f]{64})?", image)):
            return self.validation_error("image is a container image reference, such as python:3.12, ghcr.io/owner/app:1.0 or one with @sha256:<digest>; registry credentials go in registry_auth, never in image", ["image"])

        def whole(v: Any) -> bool:
            return isinstance(v, int) and not isinstance(v, bool)
        if "vcpus" in b and (not whole(b["vcpus"]) or not 1 <= b["vcpus"] <= 4):
            return self.validation_error("vcpus is 1 to 4", ["vcpus"])
        if "memory_mb" in b and (not whole(b["memory_mb"]) or b["memory_mb"] not in (1024, 2048, 4096, 8192)):
            return self.validation_error("memory_mb is one of 1024, 2048, 4096, 8192", ["memory_mb"])
        if "disk_gb" in b and (not whole(b["disk_gb"]) or not 1 <= b["disk_gb"] <= 10):
            return self.validation_error("disk_gb is 1 to 10", ["disk_gb"])
        if "registry_auth" in b:
            ra = b["registry_auth"]

            def ok_text(v: Any) -> bool:
                return isinstance(v, str) and 1 <= len(v) <= 4096
            if not isinstance(ra, dict) or any(k not in ("username", "password") for k in ra) or not ok_text(ra.get("username")) or not ok_text(ra.get("password")):
                return self.validation_error("registry_auth.username is 1 to 4096 characters", ["registry_auth"])
        # one build at a time per account, and a name the account has once
        mine = [x for x in self.builds.values() if x["project"] == c.who.project]
        if any(x["build"]["status"] in BUILD_ACTIVE for x in mine):
            return self.answer(ANSWERS["TEMPLATE_BUILD_IN_PROGRESS"])
        if any(t["project"] == c.who.project and t["name"] == name for t in self.private_templates.values()):
            return self.answer(ANSWERS["TEMPLATE_NAME_TAKEN"])
        failure = self._take_change_failure("build")
        wf = f"sandbox-template-build-{uuid.uuid4()}"

        def accept() -> Dict[str, Any]:
            build: Dict[str, Any] = {
                "id": str(uuid.uuid4()), "name": name, "image": image, "status": "queued", "template_id": None, "digest": None,
                "error": None, "size_bytes": None, "vcpus": b.get("vcpus"), "memory_mb": b.get("memory_mb", 1024),
                "disk_gb": b.get("disk_gb"), "cancel_requested": False, "created_at": datetime.now(timezone.utc).isoformat(),
                "started_at": None, "finished_at": None,
            }
            self.builds[build["id"]] = {"build": build, "project": c.who.project, "log": ""}
            return self.build_view(build)

        reads = self._take_reads("build")
        if reads > 0:
            return self._pending_change(c, wf, reads, "build", failure, accept, f"GET {request_path(wf)} answers 201 with the build once the platform has accepted it, or why it did not. GET /v1/sandboxes/templates/builds lists it then.")
        if failure is not None:
            return self.answer(failure)
        return self._send(201, accept())

    def finish_build(self, build_id: str, status: str = "done") -> Dict[str, Any]:
        """A build ends: done, with a template of its account's (a create can name it by its id or its name), or failed;
        or it reaches registering, too late to stop."""
        e = self.builds[build_id]
        b: Dict[str, Any] = e["build"]
        now = datetime.now(timezone.utc).isoformat()
        b["status"] = status
        b["started_at"] = b["started_at"] or now
        if status == "registering":
            e["log"] += "pulling\nunpacking\nbuilding\nuploading\nregistering\n"
            return b
        b["finished_at"] = now
        if status == "done":
            tid = str(uuid.uuid4())
            b.update(template_id=tid, digest="sha256:" + "a" * 64, size_bytes=536870912)
            self.private_templates[tid] = {"project": e["project"], "name": b["name"], "snapshots": []}
            self.templates.append({"id": tid, "name": b["name"], "vcpus": b["vcpus"] or 1, "memory_mb": b["memory_mb"] or 1024,
                                   "disk_gb": b["disk_gb"] or 4})
            e["log"] += "pulling\nunpacking\nbuilding\nuploading\nregistering\ndone\n"
        else:
            b["error"] = "The image could not be pulled: no such image."
            e["log"] += "pulling\nfailed\n"
        return b

    def get_builds(self, c: Ctx) -> Reply:
        mine = [x for x in self.builds.values() if x["project"] == c.who.project]
        return self._send(200, {"builds": [self.build_view(x["build"]) for x in reversed(mine)]})

    def get_build(self, c: Ctx, build_id: str) -> Reply:
        if not UUID_RE.match(build_id):
            return self.validation_error("A build id is a UUID (see GET /v1/sandboxes/templates/builds)", ["build_id"])
        e = self.builds.get(build_id)
        if e is None or e["project"] != c.who.project:
            return self.answer(ANSWERS["TEMPLATE_BUILD_NOT_FOUND"])
        if self.build_finishes_on_read and e["build"]["status"] in BUILD_ACTIVE:
            self.finish_build(build_id)
        return self._send(200, self.build_view(e["build"], e["log"]))

    def delete_build(self, c: Ctx, build_id: str) -> Reply:
        if not UUID_RE.match(build_id):
            return self.validation_error("A build id is a UUID (see GET /v1/sandboxes/templates/builds)", ["build_id"])
        if not self._no_fields(c.body):
            return self.validation_error("Unrecognized key(s) in object")
        e = self.builds.get(build_id)
        if e is None or e["project"] != c.who.project:
            return self.answer(ANSWERS["TEMPLATE_BUILD_NOT_FOUND"])
        b = e["build"]
        if b["status"] == "registering":
            return self._send(202, {
                "id": build_id, "status": "finishing",
                "message": "The build was registering its template, which a cancel no longer stops: it will be done in a moment, and its template is billed as stored data until you delete it.",
                "hint": "Read it at GET /v1/sandboxes/templates/builds/:build_id, then delete its template with DELETE /v1/sandboxes/templates/:template_id.",
            })
        if b["status"] in BUILD_ACTIVE:
            b["cancel_requested"] = True
            return self._send(202, {"id": build_id, "status": "cancelling", "message": "The build stops at its next step and cleans up after itself; it then reads failed. Delete it again to forget it."})
        del self.builds[build_id]
        return self._send(204)

    def delete_private_template(self, c: Ctx, template_id: str) -> Reply:
        if not UUID_RE.match(template_id):
            return self.validation_error("A template id is a UUID: the template_id of one of your builds (see GET /v1/sandboxes/templates/builds)", ["template_id"])
        if not self._no_fields(c.body):
            return self.validation_error("Unrecognized key(s) in object")
        t = self.private_templates.get(template_id)
        if t is None or t["project"] != c.who.project:
            return self.answer(ANSWERS["PRIVATE_TEMPLATE_NOT_FOUND"])
        failure = {**ANSWERS["TEMPLATE_IN_USE"], "extra": {"snapshots": [dict(s) for s in t["snapshots"]]}} if t["snapshots"] else None

        def gone() -> None:
            self.private_templates.pop(template_id, None)
            self.templates = [x for x in self.templates if x["id"] != template_id]

        wf = f"sandbox-template-delete-{template_id}-{uuid.uuid4()}"
        reads = self._take_reads("template_delete")
        if reads > 0:
            return self._pending_change(c, wf, reads, "template_delete", failure, gone, f"GET {request_path(wf)} answers 204 once the template is gone, or why the delete failed.")
        if failure is not None:
            return self.answer(failure)
        gone()
        return self._send(204)

    # -- secrets bound to hosts ----------------------------------------------------------

    def change_secrets(self, c: Ctx, sid: str, method: str) -> Reply:
        if not UUID_RE.match(sid):
            return self.validation_error("A sandbox id is a UUID (see GET /v1/sandboxes)", ["id"])
        listed: List[Dict[str, Any]] = []
        if method == "PUT":
            b = c.body
            if not isinstance(b, dict):
                return self.validation_error("Required", ["secrets"])
            extra = [k for k in b if k != "secrets"]
            if extra:
                return self.validation_error("Unrecognized key(s) in object: " + ", ".join(f"'{k}'" for k in extra))
            try:
                listed = check_secrets(b.get("secrets"), allow_empty=True)
            except EgressRefused as e:
                return self.validation_error(e.message, ["secrets", *e.path])
        elif not self._no_fields(c.body):
            return self.validation_error("Unrecognized key(s) in object")
        r = self.live_row(sid, c.who.project)
        if r is None:
            return self.answer(ANSWERS["SANDBOX_NOT_FOUND"])
        if r.deleting:
            return self.answer(ANSWERS["SANDBOX_NOT_RUNNING"])
        wf = f"sandbox-secrets-{sid}"
        running = self.workflows.get(wf)
        if running is not None and running.reads > 0:
            return self.answer(busy_answer("secrets_change_busy", "A change of this sandbox's secrets is already under way.", wf))
        failure = self._take_change_failure("secrets")

        def apply() -> Dict[str, Any]:
            # the names and hosts only: no read answers a value (the values live in the sandbox, never
            # in an answer)
            r.sandbox["secrets"] = [{"name": x["name"], "hosts": x["hosts"]} for x in listed]
            return {"id": sid, "secrets": r.sandbox["secrets"]}

        reads = self._take_reads("secrets")
        if reads > 0:
            return self._pending_change(c, wf, reads, "secrets", failure, apply, f"GET {request_path(wf)} answers 200 with the sandbox's secrets (names and hosts) once they are changed, or why the change failed. Do not send another change of them meanwhile (409 secrets_change_busy).")
        if failure is not None:
            return self.answer(failure)
        return self._send(200, apply())

    # -- SSH ---------------------------------

    def ssh_view(self, r: Row) -> Dict[str, Any]:
        sid = r.sandbox["id"]
        ssh = r.ssh or {"server": "stopped", "keys": []}
        host_key = {"type": "ssh-ed25519", "fingerprint": "SHA256:" + "H" * 43, "key": FAKE_HOST_KEY}
        return {
            "id": sid, "server": ssh["server"], "keys": [dict(k) for k in ssh["keys"]], "host_keys": [host_key],
            "known_hosts": [f"{sid} {FAKE_HOST_KEY}"],
            "connect": {"user": "root", "host_key_alias": sid, "ssh": f"ssh -a -x {sid}",
                        "ssh_config": f"Host {sid}\n  User root\n  HostKeyAlias {sid}\n", "note": SSH_CONNECT_NOTE},
        }

    def get_ssh(self, c: Ctx, sid: str) -> Reply:
        if not UUID_RE.match(sid):
            return self.validation_error("A sandbox id is a UUID (see GET /v1/sandboxes)", ["id"])
        r = self.live_row(sid, c.who.project)
        if r is None:
            return self.answer(ANSWERS["SANDBOX_NOT_FOUND"])
        if not self.streams:
            return self.answer(ANSWERS["SSH_UNAVAILABLE"])
        if self._pending_read("ssh_read"):
            return self._send(202, pending(f"sandbox-ssh-get-{sid}-{uuid.uuid4()}", "Ask again in a moment."))
        return self._send(200, self.ssh_view(r))

    def change_ssh_keys(self, c: Ctx, sid: str, method: str) -> Reply:
        if not UUID_RE.match(sid):
            return self.validation_error("A sandbox id is a UUID (see GET /v1/sandboxes)", ["id"])
        add: Optional[Dict[str, str]] = None
        remove: Optional[str] = None
        every = False
        if method == "POST":
            # one line of a .pub file; a refusal never echoes the line
            b = c.body
            if not isinstance(b, dict):
                return self.validation_error("key is one public key: the one line of a .pub file", ["key"])
            extra = [k for k in b if k != "key"]
            if extra:
                return self.validation_error("Unrecognized key(s) in object: " + ", ".join(f"'{k}'" for k in extra))
            add = parse_public_key(b.get("key"))
            if add is None:
                return self.validation_error("key is one public key: the one line of a .pub file, such as ssh-ed25519 AAAA... me@laptop", ["key"])
        else:
            # fingerprint=SHA256:... or all=true, exactly one
            if not self._no_fields(c.body):
                return self.validation_error("Unrecognized key(s) in object")
            extra = [k for k in c.query if k not in ("fingerprint", "all")]
            if extra:
                return self.validation_error("Unrecognized key(s) in object: " + ", ".join(f"'{k}'" for k in extra))
            fp, a = c.query.get("fingerprint"), c.query.get("all")
            if (fp is None) == (a is None):
                return self.validation_error("Send fingerprint=SHA256:... to remove one key, or all=true to remove every key")
            if a is not None and a != "true":
                return self.validation_error("all=true removes every key", ["all"])
            if fp is not None:
                f = fp.replace(" ", "+")
                if not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", f):
                    return self.validation_error("fingerprint is a key's SHA256 fingerprint (SHA256: and 43 characters), as GET /v1/sandboxes/:id/ssh lists it", ["fingerprint"])
                remove = f
            every = a == "true"
        r = self.live_row(sid, c.who.project)
        if r is None:
            return self.answer(ANSWERS["SANDBOX_NOT_FOUND"])
        if r.deleting:
            return self.answer(ANSWERS["SANDBOX_NOT_RUNNING"])
        if add is not None and not self.streams:
            return self.answer(ANSWERS["SSH_UNAVAILABLE"])
        wf = f"sandbox-ssh-revoke-{sid}" if every else f"sandbox-ssh-keys-{sid}"
        running = self.workflows.get(wf)
        if not every and running is not None and running.reads > 0:
            return self.answer(busy_answer("ssh_keys_busy", "A change of this sandbox's SSH keys is already under way.", wf))
        failure = self._take_change_failure("ssh")

        def apply() -> Dict[str, Any]:
            if r.ssh is None:
                r.ssh = {"server": "stopped", "keys": []}
            ssh = r.ssh
            if add is not None:
                if not any(k["fingerprint"] == add["fingerprint"] for k in ssh["keys"]):
                    ssh["keys"].append(add)
                ssh["server"] = "running"
            elif remove is not None:
                ssh["keys"] = [k for k in ssh["keys"] if k["fingerprint"] != remove]
                if not ssh["keys"]:
                    ssh["server"] = "stopped"
            else:
                ssh["keys"] = []
                ssh["server"] = "stopped"
                self.open_sessions = [x for x in self.open_sessions if not (x["sandbox"] == sid and x["kind"] == "ssh")]
            return self.ssh_view(r)

        reads = self._take_reads("ssh")
        if reads > 0:
            return self._pending_change(c, wf, reads, "ssh", failure, apply, f"GET {request_path(wf)} answers 200 with the sandbox's SSH once its keys are changed, or why the change failed. Do not send another change of them meanwhile (409 ssh_keys_busy).")
        if failure is not None:
            return self.answer(failure)
        return self._send(200, apply())

    def post_ssh(self, c: Ctx, sid: str) -> Reply:
        if not UUID_RE.match(sid):
            return self.validation_error("A sandbox id is a UUID (see GET /v1/sandboxes)", ["id"])
        # idle_timeout_s 60 to 3600 (strict; no body is fine)
        bad = check_stream_body(c.body, ("idle_timeout_s",))
        if bad is not None:
            return self.validation_error(bad.message, bad.path)
        r = self.live_row(sid, c.who.project)
        if r is None:
            return self.answer(ANSWERS["SANDBOX_NOT_FOUND"])
        if r.deleting:
            return self.answer(ANSWERS["SANDBOX_NOT_RUNNING"])
        if not self.streams:
            return self.answer(ANSWERS["SSH_UNAVAILABLE"])
        return self.open_stream(c, sid, "ssh")

    def open_stream(self, c: Ctx, sid: str, kind: str) -> Reply:
        """A session through the platform's websocket, its one-time token answered once
        (no-store), or a 202 that says to open it again (the token is not kept for later)."""
        wf = f"sandbox-stream-{kind}-{sid}-{uuid.uuid4()}"
        if self.pending_sessions > 0:
            self.pending_sessions -= 1
            return self._send(202, pending(wf, f"Its token is good for a minute and opens one session, so it is not kept for you: open it again in a moment (POST /v1/sandboxes/{sid}/{kind} again). A suspended sandbox is woken first, which can take a minute or two."), {"cache-control": "no-store"})
        token = uuid.uuid4().hex + uuid.uuid4().hex
        self.session_tokens.append(token)
        self.open_sessions.append({"sandbox": sid, "token": token, "kind": kind})
        b = c.body if isinstance(c.body, dict) else {}
        # the platform's own protocol names, placeholders here
        protocol = f"fake.{kind}.v1"
        session_id = str(uuid.uuid4())
        base: Dict[str, Any] = {
            "id": sid, "kind": "websocket", "session_id": session_id, "url": f"wss://streams.example.test/v1/sessions/{session_id}",
            "token": token, "protocol": protocol, "subprotocols": [protocol, f"fake.token.{token}"],
            "expires_at": (datetime.now(timezone.utc) + timedelta(seconds=60)).isoformat(),
            "idle_timeout_s": b.get("idle_timeout_s", 900),
        }
        if kind == "terminal":
            return self._send(201, {**base, "note": ENGINE_TERMINAL_NOTE}, {"cache-control": "no-store"})
        return self._send(201, {
            **base, "user": "root", "host_key_alias": sid, "known_hosts": [f"{sid} {FAKE_HOST_KEY}"],
            "ssh": f"ssh -a -x -o HostKeyAlias={sid} -o ProxyCommand=\"websocat --binary --protocol {protocol} -H='Authorization: Bearer {token}' {base['url']}\" root@{sid}",
            "note": ENGINE_SSH_NOTE,
        }, {"cache-control": "no-store"})

    # -- the audit log -------------------

    def get_audit_log(self, c: Ctx, sid: str) -> Reply:
        if not UUID_RE.match(sid):
            return self.validation_error("A sandbox id is a UUID (see GET /v1/sandboxes)", ["id"])
        extra = [k for k in c.query if k not in ("since", "limit", "kind")]
        if extra:
            return self.validation_error("Unrecognized key(s) in object: " + ", ".join(f"'{k}'" for k in extra))
        since_text = c.query.get("since", "0")
        limit_text = c.query.get("limit", "200")
        if not re.fullmatch(r"\d{1,16}", since_text) or int(since_text) > 2**53 - 1:
            return self.validation_error("since is a whole number: 0, or the next_since of the last answer", ["since"])
        if not re.fullmatch(r"\d{1,3}", limit_text) or not 1 <= int(limit_text) <= 500:
            return self.validation_error("limit is a whole number from 1 to 500", ["limit"])
        kinds: List[str] = []
        if "kind" in c.query:
            kind_text = "kind is an event kind or a family of kinds (exec, exec.request, file.write, egress, proc, vm.paused), or up to 10 of them comma-separated"
            ks = [k.strip() for k in c.query["kind"].split(",") if k.strip()]
            if not 1 <= len(ks) <= 10 or any(len(k) > 64 or not re.fullmatch(r"[a-z][a-z0-9_]*(\.[a-z0-9_]+)*", k) for k in ks):
                return self.validation_error(kind_text, ["kind"])
            kinds = sorted(set(ks))
        since, limit = int(since_text), int(limit_text)
        if self.live_row(sid, c.who.project) is None:
            return self.answer(ANSWERS["SANDBOX_NOT_FOUND"])
        if self._pending_read("audit_log"):
            wf = f"sandbox-audit-log-{sid}-{since}-{limit}-{('kind-' + '+'.join(kinds)) if kinds else 'all'}"
            return self._send(202, pending(wf, "Ask again in a moment."))
        # the event log's pager, as the connection log's: records after `since`, the cursor at the last record scanned,
        # the kinds asked for only, at most `limit` of them, at most audit_scan_max records scanned

        def matches(kind: Any) -> bool:
            return not kinds or (isinstance(kind, str) and any(kind == k or kind.startswith(k + ".") for k in kinds))

        after = [(raw, json.loads(raw)) for raw in self.audit_logs.get(sid, [])]
        after = [(raw, rec) for raw, rec in after if rec["seq"] > since]
        cursor, scanned, more = since, 0, False
        events: List[str] = []
        for i, (raw, rec) in enumerate(after):
            if scanned >= self.audit_scan_max:
                more = True
                break
            scanned += 1
            cursor = rec["seq"]
            if not matches(rec.get("kind")):
                continue
            events.append(raw)
            if len(events) >= limit:
                more = i < len(after) - 1
                break
        # each record's own text written in as it is, never parsed and written again
        return self._send_text(200, '{"events":[' + ",".join(events) + '],"next_since":' + str(cursor) + ',"more":' + ("true" if more else "false") + "}")


def fake_template_price(vcpus: Optional[int], memory_mb: Optional[int]) -> Dict[str, Any]:
    """GBP 0.038 per busy vCPU-hour, GBP 0.012 per GB-hour of memory, 10 GB of disk included."""
    v = vcpus if isinstance(vcpus, int) and vcpus > 0 else 0
    m = memory_mb if isinstance(memory_mb, int) and memory_mb > 0 else 0
    mem_micros = (12_000 * m) // 1024
    # paused or suspended, its memory at the storage rate (GBP 0.07 per GB-month, a month 730 hours)
    stopped_hour = (70_000 * m) // (1024 * 730)
    stopped_month = (70_000 * m) // 1024
    return {
        "currency": "GBP", "cpu_per_vcpu_hour_busy": 0.038, "memory_per_gb_hour": 0.012, "included_disk_gb": 10,
        "idle_per_hour": mem_micros / 1_000_000, "busy_per_hour": (38_000 * v + mem_micros) / 1_000_000,
        "storage_per_gb_month": 0.07, "paused_or_suspended_per_hour": stopped_hour / 1_000_000,
        "paused_or_suspended_per_month": stopped_month / 1_000_000,
    }


def fake_snapshot_price(size_bytes: Any) -> Dict[str, Any]:
    """The storage rate, and a month of it at its size (None while the size is not known)."""
    known = isinstance(size_bytes, int) and not isinstance(size_bytes, bool) and size_bytes > 0
    return {"currency": "GBP", "per_gb_month": 0.07,
            "per_month": (size_bytes * 70_000 // 2**30) / 1_000_000 if known else None}


# -- helpers: lifecycle, secrets, SSH, sessions through the platform ------------------------------------------------


def busy_answer(code: str, message: str, wf: str) -> Answer:
    """One change of each per sandbox at a time."""
    return {"status": 409, "code": code, "message": message, "hint": f"Wait for it (GET {request_path(wf)}), then send yours again."}


#: 0 (never) to 86400 seconds.
IDLE_PAUSE_TEXT = "idle_pause_s is a whole number of seconds from 0 (never) to 86400"


def idle_pause_ok(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 86400


_HOST = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")


def check_secrets(raw: Any, allow_empty: bool) -> List[Dict[str, Any]]:
    """At most 16, each name once; ``allow_empty`` for PUT (where [] removes them).
    Raises EgressRefused (the fake's validation refusal) with the schema's own fixed words: a value is never quoted."""
    if not isinstance(raw, list):
        raise EgressRefused("Expected array")
    if not allow_empty and not raw:
        raise EgressRefused("secrets lists at least one secret, or is left out")
    if len(raw) > 16:
        raise EgressRefused("At most 16 secrets")
    out: List[Dict[str, Any]] = []
    seen = set()
    for i, x in enumerate(raw):
        if not isinstance(x, dict) or any(k not in ("name", "value", "hosts") for k in x):
            raise EgressRefused("A secret is { name, value, hosts }", [i])
        name, value = x.get("name"), x.get("value")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Z_][A-Z0-9_]{0,63}", name):
            raise EgressRefused("A secret's name is an env variable name: capitals, digits and _, not starting with a digit, at most 64", [i, "name"])
        if not isinstance(value, str) or not re.fullmatch(r"[\x20-\x7e]{1,8192}", value):
            raise EgressRefused("A secret's value is 1 to 8192 printable ASCII characters (it goes into a request header)", [i, "value"])
        hs = x.get("hosts")
        hosts = [re.sub(r"\.$", "", h.strip().lower()) if isinstance(h, str) else "" for h in hs] if isinstance(hs, list) else []
        if not 1 <= len(hosts) <= 16:
            raise EgressRefused("A secret lists 1 to 16 hosts", [i, "hosts"])
        if any(not _HOST.fullmatch(h) or re.fullmatch(r"[\d.]+", h) for h in hosts):
            raise EgressRefused("A secret's host is a host name such as api.anthropic.com: no wildcards", [i, "hosts"])
        if name in seen:
            raise EgressRefused("Each secret's name may be given once", [i, "name"])
        seen.add(name)
        out.append({"name": name, "value": value, "hosts": list(dict.fromkeys(hosts))})
    return out


def check_stream_body(body: Any, allowed: Tuple[str, ...]) -> Optional[EgressRefused]:
    """Strict, no body is fine. None when it passes."""
    if body is None:
        return None
    if not isinstance(body, dict):
        return EgressRefused("Expected object")
    extra = [k for k in body if k not in allowed]
    if extra:
        return EgressRefused("Unrecognized key(s) in object: " + ", ".join(f"'{k}'" for k in extra))
    for k in ("cols", "rows"):
        v = body.get(k)
        if k in body and (not isinstance(v, int) or isinstance(v, bool) or not 1 <= v <= 1000):
            return EgressRefused(f"{k} is 1 to 1000", [k])
    t = body.get("idle_timeout_s")
    if "idle_timeout_s" in body and (not isinstance(t, int) or isinstance(t, bool) or not 60 <= t <= 3600):
        return EgressRefused("idle_timeout_s is 60 to 3600 seconds", ["idle_timeout_s"])
    return None


_PUB_KEY = re.compile(
    r"(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)"
    r" +([A-Za-z0-9+/]+={0,3})(?: +(.*))?"
)


def parse_public_key(line: Any) -> Optional[Dict[str, str]]:
    """One line of a .pub file: its type, SHA256 fingerprint (as ssh-keygen -lf prints it) and comment; None when it is
    not one."""
    if not isinstance(line, str):
        return None
    m = _PUB_KEY.fullmatch(line.strip())
    if not m:
        return None
    try:
        blob = base64.b64decode(m.group(2), validate=True)
    except ValueError:
        return None
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return {"type": m.group(1), "fingerprint": fp, "comment": m.group(3) or ""}


def ended_cursor(s: Mapping[str, Any]) -> str:
    """A next_cursor: the last ended sandbox of a page."""
    return base64.urlsafe_b64encode(f"{s['ended_at']}|{s['id']}".encode()).decode().rstrip("=")


#: The states of a template build still under way.
BUILD_ACTIVE = frozenset({"queued", "pulling", "unpacking", "building", "uploading", "registering"})

#: A host key of a sandbox's SSH server (public data, made up).
FAKE_HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeHostKeyOfTheSandbox"
#: The API's notes on SSH and sessions (shortened).
SSH_CONNECT_NOTE = "To connect: add your public key (POST /v1/sandboxes/:id/ssh/keys), add the lines of known_hosts to ~/.ssh/known_hosts, add ssh_config to ~/.ssh/config, and run ssh."
ENGINE_SSH_NOTE = "One SSH connection to the sandbox's SSH server, over a websocket: open url within 60 seconds, once."
ENGINE_TERMINAL_NOTE = "A root shell in the sandbox, over a websocket: open url within 60 seconds, once."


MOUNT_SYSTEM_DIRS = ["/proc", "/sys", "/dev", "/run", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/var", "/tmp"]


def normal_mount_path(path: str) -> str:
    """//work, /work/ and /./work are /work."""
    return "/" + "/".join(s for s in path.split("/") if s not in ("", "."))


def mount_path_problem(path: str) -> Optional[str]:
    """Why a mount path is refused, in the schema's words, or None."""
    if len(path) > 255:
        return "mount_path is at most 255 characters"
    if re.search(r"[\x00-\x1f\x7f\\]", path):
        return "mount_path cannot contain control characters or backslashes"
    if not path.startswith("/"):
        return "mount_path is an absolute path (it starts with /)"
    if ".." in path.split("/"):
        return "mount_path cannot contain .."
    norm = normal_mount_path(path)
    if norm == "/" or any(norm == d or norm.startswith(d + "/") for d in MOUNT_SYSTEM_DIRS):
        return f"mount_path must be outside the system's own directories ({', '.join(MOUNT_SYSTEM_DIRS)}) and not /"
    return None


def normalize_volumes(raw: Any) -> List[Dict[str, Any]]:
    """A create's volumes: 1 to 2 strict items (the id lowercased, the mount path normalized), each id
    once, no two mount paths that meet. Raises EgressRefused (the fake's validation refusal) with the schema's words."""
    if not isinstance(raw, list):
        raise EgressRefused(f"Expected array, received {type(raw).__name__}")
    if not raw:
        raise EgressRefused("volumes lists at least one volume, or is left out")
    if len(raw) > 2:
        raise EgressRefused("At most 2 volumes")
    out: List[Dict[str, Any]] = []
    for i, v in enumerate(raw):
        if not isinstance(v, dict):
            raise EgressRefused("Expected object", [i])
        bad = [k for k in v if k not in ("id", "mount_path", "format")]
        if bad:
            raise EgressRefused("Unrecognized key(s) in object: " + ", ".join(f"'{k}'" for k in bad), [i])
        if not isinstance(v.get("id"), str) or not UUID_RE.match(v["id"]):
            raise EgressRefused("Volume ID must be a valid UUID", [i, "id"])
        ask: Dict[str, Any] = {"id": v["id"].lower()}
        if "mount_path" in v:
            mp = v["mount_path"]
            if not isinstance(mp, str):
                raise EgressRefused("Expected string", [i, "mount_path"])
            why = mount_path_problem(mp)
            if why:
                raise EgressRefused(why, [i, "mount_path"])
            ask["mount_path"] = normal_mount_path(mp)
        if "format" in v:
            if not isinstance(v["format"], bool):
                raise EgressRefused("Expected boolean", [i, "format"])
            ask["format"] = v["format"]
        here = ask.get("mount_path", f"/mnt/volumes/{ask['id']}")
        for o in out:
            if o["id"] == ask["id"]:
                raise EgressRefused("Each volume may be given once", [i, "id"])
            there = o.get("mount_path", f"/mnt/volumes/{o['id']}")
            if here == there or there.startswith(here + "/") or here.startswith(there + "/"):
                raise EgressRefused("Two volumes cannot be mounted at the same place, or one inside the other", [i, "mount_path"])
        out.append(ask)
    return out
