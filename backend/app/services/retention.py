"""AEGIS data-retention service (v1.6.2).

Two APScheduler jobs registered on the global `scheduled_scanner.scheduler`:

1. nightly_retention_purge (cron 03:00) — DELETE incidents older than
   AEGIS_RETENTION_DAYS where status IN ('resolved','auto_responded'). Same
   for attacker_profiles and honeypot_interactions older than the cutoff.
2. hourly_stuck_incident_closer (interval 1h) — closes ACTIVE incidents
   (open / investigating / auto_responded) that have shown no activity for
   AEGIS_INCIDENT_AUTOCLOSE_DAYS, setting status='auto_closed' plus a reason
   in ai_analysis.auto_close. It deliberately does not look at threat-feed
   membership: that says nothing about whether an incident is still live (the
   old rule matched 0 of 241 stuck incidents in production).

Both jobs honor AEGIS_RETENTION_DRY_RUN=1 (logs intended changes without
mutating). All deletions are appended to ~/.aegis/retention-audit.jsonl so
operators can replay or audit purges.
"""
import asyncio
import json
import logging
import os
from datetime import datetime, timedelta
from pathlib import Path

from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger
from sqlalchemy import delete, func, select, update

from app.database import async_session
from app.models.incident import Incident
from app.models.action import Action
from app.models.audit_log import AuditLog
from app.models.attacker_profile import AttackerProfile
from app.models.honeypot import HoneypotInteraction
from app.models.endpoint_agent import AgentEvent

from app.services.incident_triage import is_human_triaged

logger = logging.getLogger("aegis.retention")

RETENTION_DAYS = int(os.environ.get("AEGIS_RETENTION_DAYS", "90"))
# 7 days: longer than the 24h dedup window and any weekend, so a campaign that
# pauses for a few days is not closed under the operator's feet, yet short
# enough that August's noise cannot linger. Criticals get twice as long because
# a wrongly closed critical costs far more than a stale one.
# EDR telemetry (agent_events) is high volume (~89 rows/min, 5.8 GB in prod) and
# only has short-horizon consumers: process-tree/chain correlation reads the last
# 24 h (process_tree.WINDOW_HOURS), the parent lookup 12 h, the /edr timeline a
# caller-chosen window of minutes, and the per-agent dashboard feed is paged
# newest-first. Nothing reads beyond a few days except a human scrolling the
# feed, so 30 days keeps a month of forensic context at ~1/3 of the 90 d cost.
# agent_events has no incident_id (events are not linked to incidents; incidents
# copy what they need into their own JSON), so there is nothing to protect.
AGENT_EVENTS_RETENTION_DAYS = int(os.environ.get("AEGIS_AGENT_EVENTS_RETENTION_DAYS", "30"))
AGENT_EVENTS_BATCH_SIZE = int(os.environ.get("AEGIS_AGENT_EVENTS_BATCH_SIZE", "5000"))
# Cap per nightly run so a huge first purge (millions of rows) spreads over a few
# nights instead of holding the DB for the whole window: 800 x 5000 = 4M rows.
AGENT_EVENTS_MAX_BATCHES = int(os.environ.get("AEGIS_AGENT_EVENTS_MAX_BATCHES", "800"))
AGENT_EVENTS_BATCH_PAUSE_S = float(os.environ.get("AEGIS_AGENT_EVENTS_BATCH_PAUSE_S", "0.2"))
AUTOCLOSE_DAYS = int(os.environ.get("AEGIS_INCIDENT_AUTOCLOSE_DAYS", "7"))
AUTOCLOSE_CRITICAL_DAYS = int(os.environ.get("AEGIS_INCIDENT_AUTOCLOSE_CRITICAL_DAYS", "14"))
# incidents.status is VARCHAR(20); "auto_closed" fits (11) and, unlike "resolved",
# can never be mistaken for a human triage decision.
AUTOCLOSED_STATUS = "auto_closed"
ACTIVE_STATUSES = ("open", "investigating", "auto_responded")
PURGEABLE_STATUSES = ("resolved", "auto_responded", AUTOCLOSED_STATUS)
# Cumulative since process start; the closer's per-run summary is also returned.
STATS = {"runs": 0, "auto_closed_total": 0, "last_run": None, "last_closed": 0, "last_kept_active": 0}
# Scans get a tighter window than incidents: the full-scan nmap timeout is 600s,
# so anything still "running" after hours is dead, not slow.
SCAN_STUCK_HOURS = int(os.environ.get("AEGIS_SCAN_STUCK_HOURS", "3"))
PURGE_BATCH_SIZE = int(os.environ.get("AEGIS_RETENTION_BATCH_SIZE", "500"))
DRY_RUN = os.environ.get("AEGIS_RETENTION_DRY_RUN", "0").strip().lower() in {"1", "true", "yes"}
AUDIT_LOG_PATH = Path(os.environ.get(
    "AEGIS_RETENTION_AUDIT_LOG",
    str(Path.home() / ".aegis" / "retention-audit.jsonl"),
))


def _audit(event: dict) -> None:
    """Append a JSONL audit record. Best-effort; never raises."""
    try:
        AUDIT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps({"ts": datetime.utcnow().isoformat(), **event})
        with AUDIT_LOG_PATH.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except Exception as exc:
        logger.debug(f"retention audit log write failed: {exc}")


async def _purge_incidents(db, cutoff: datetime) -> int:
    """Delete expired terminal incidents plus their FK children, in bounded batches.

    actions.incident_id (NOT NULL) and audit_log.incident_id reference
    incidents without ON DELETE, so deleting an incident that still has either
    raises ForeignKeyViolationError and aborts the whole nightly purge.
    Actions are deleted; audit_log rows are kept with incident_id set NULL.
    (ransomware_events / av_detections are ON DELETE SET NULL and need nothing.)
    Children go first, in the same transaction as their parents; the caller commits.
    """
    total = 0
    while True:
        ids = [row[0] for row in (await db.execute(
            select(Incident.id).where(
                Incident.detected_at < cutoff,
                Incident.status.in_(PURGEABLE_STATUSES),
            ).limit(PURGE_BATCH_SIZE)
        )).all()]
        if not ids:
            return total
        await db.execute(delete(Action).where(Action.incident_id.in_(ids)))
        # The audit trail outlives the incident: detach rather than delete.
        await db.execute(update(AuditLog).where(AuditLog.incident_id.in_(ids)).values(incident_id=None))
        result = await db.execute(delete(Incident).where(Incident.id.in_(ids)))
        total += result.rowcount or 0


async def purge_agent_events(
    cutoff: datetime,
    batch_size: "int | None" = None,
    pause_s: "float | None" = None,
    dry_run: "bool | None" = None,
    session_factory=None,
    max_batches: "int | None" = None,
) -> int:
    """Delete agent_events older than `cutoff` in short transactions.

    One transaction per batch (default 5000 rows) with a brief pause between
    batches so the table is never locked for minutes and inserts from agents keep
    flowing. Returns the number of rows deleted (or that would be, in DRY_RUN).
    """
    batch_size = batch_size or AGENT_EVENTS_BATCH_SIZE
    pause_s = AGENT_EVENTS_BATCH_PAUSE_S if pause_s is None else pause_s
    dry_run = DRY_RUN if dry_run is None else dry_run
    factory = session_factory or async_session
    max_batches = AGENT_EVENTS_MAX_BATCHES if max_batches is None else max_batches

    if dry_run:
        async with factory() as db:
            n = (await db.execute(
                select(func.count()).select_from(AgentEvent).where(AgentEvent.timestamp < cutoff)
            )).scalar() or 0
        return int(n)

    total = 0
    batches = 0
    while batches < max_batches:
        batches += 1
        async with factory() as db:
            ids = [r[0] for r in (await db.execute(
                select(AgentEvent.id).where(AgentEvent.timestamp < cutoff).limit(batch_size)
            )).all()]
            if not ids:
                return total
            result = await db.execute(delete(AgentEvent).where(AgentEvent.id.in_(ids)))
            await db.commit()
            total += result.rowcount or 0
        if len(ids) < batch_size:
            return total
        if pause_s:
            await asyncio.sleep(pause_s)
    logger.info("agent_events purge hit the per-run cap (%d batches); the rest goes on the next run", max_batches)
    return total


async def nightly_retention_purge() -> dict:
    """Delete records older than RETENTION_DAYS. Returns count summary."""
    cutoff = datetime.utcnow() - timedelta(days=RETENTION_DAYS)
    summary = {"incidents": 0, "attackers": 0, "honeypot": 0, "dry_run": DRY_RUN, "cutoff": cutoff.isoformat()}
    async with async_session() as db:
        # Incidents — only safely-purgeable terminal states
        if DRY_RUN:
            preview = await db.execute(
                select(Incident.id).where(
                    Incident.detected_at < cutoff,
                    Incident.status.in_(PURGEABLE_STATUSES),
                )
            )
            summary["incidents"] = len(preview.all())
        else:
            summary["incidents"] = await _purge_incidents(db, cutoff)

        # Attacker profiles — last_seen older than cutoff
        if DRY_RUN:
            preview = await db.execute(
                select(AttackerProfile.id).where(AttackerProfile.last_seen < cutoff)
            )
            summary["attackers"] = len(preview.all())
        else:
            result = await db.execute(
                delete(AttackerProfile).where(AttackerProfile.last_seen < cutoff)
            )
            summary["attackers"] = result.rowcount or 0

        # Honeypot interactions
        if DRY_RUN:
            preview = await db.execute(
                select(HoneypotInteraction.id).where(HoneypotInteraction.timestamp < cutoff)
            )
            summary["honeypot"] = len(preview.all())
        else:
            result = await db.execute(
                delete(HoneypotInteraction).where(HoneypotInteraction.timestamp < cutoff)
            )
            summary["honeypot"] = result.rowcount or 0

        if not DRY_RUN:
            await db.commit()

    # agent_events: own (shorter) retention, batched, outside the session above
    # so each batch commits on its own.
    ae_cutoff = datetime.utcnow() - timedelta(days=AGENT_EVENTS_RETENTION_DAYS)
    summary["agent_events_cutoff"] = ae_cutoff.isoformat()
    try:
        summary["agent_events"] = await purge_agent_events(ae_cutoff)
    except Exception as exc:
        summary["agent_events"] = 0
        summary["agent_events_error"] = str(exc)
        logger.error(f"agent_events purge failed: {exc}")

    _audit({"job": "nightly_retention_purge", **summary})
    if DRY_RUN:
        logger.info(f"retention DRY_RUN: would purge {summary}")
    else:
        logger.info(f"retention purge complete: {summary}")
    return summary


def _parse_ts(value) -> "datetime | None":
    try:
        return datetime.fromisoformat(str(value).replace("Z", "")).replace(tzinfo=None)
    except (ValueError, TypeError):
        return None


def _incident_host(incident) -> "str | None":
    raw = incident.raw_alert if isinstance(incident.raw_alert, dict) else {}
    return raw.get("host") or raw.get("hostname")


async def hourly_stuck_incident_closer() -> dict:
    """Close active incidents that have gone quiet.

    An incident is closed when it is open/investigating/auto_responded and
    NOTHING related to it happened inside its window (AUTOCLOSE_DAYS, doubled
    for criticals). "Related activity" is whatever AEGIS can actually join on:
      - ai_analysis.dedup.last_seen: repeat triggers fold into the existing
        incident (correlation_engine._escalate_incident) without touching
        detected_at, so an old incident can still be accumulating hits;
      - any newer incident from the same source_ip, or the same host for
        host-scoped detections (source_ip is NULL there);
      - a newer action or audit_log row on the incident itself.
    Statuses a human set (resolved, false_positive, ...) are never selected.
    """
    now = datetime.utcnow()
    window = timedelta(days=AUTOCLOSE_DAYS)
    crit_window = timedelta(days=max(AUTOCLOSE_CRITICAL_DAYS, AUTOCLOSE_DAYS))
    summary = {"closed": 0, "kept_active": 0, "dry_run": DRY_RUN,
               "cutoff": (now - window).isoformat()}
    async with async_session() as db:
        candidates = (await db.execute(
            select(Incident).where(
                Incident.status.in_(ACTIVE_STATUSES),
                Incident.detected_at < now - window,
            )
        )).scalars().all()
        if not candidates:
            return _finish_closer_run(summary)

        ids = [i.id for i in candidates]
        ips = {i.source_ip for i in candidates if i.source_ip}

        last_by_ip = {ip: ts for ip, ts in (await db.execute(
            select(Incident.source_ip, func.max(Incident.detected_at))
            .where(Incident.source_ip.in_(ips)).group_by(Incident.source_ip)
        )).all()} if ips else {}

        # raw_alert is a plain json column (no operators), so host matching
        # happens in Python over the widest window only.
        last_by_host: dict = {}
        recent = (await db.execute(
            select(Incident.raw_alert, Incident.detected_at)
            .where(Incident.detected_at >= now - crit_window)
        )).all()
        for raw, ts in recent:
            raw = raw if isinstance(raw, dict) else {}
            host = raw.get("host") or raw.get("hostname")
            if host and ts > last_by_host.get(host, datetime.min):
                last_by_host[host] = ts

        last_action = {iid: max(t for t in (c, e) if t) for iid, c, e in (await db.execute(
            select(Action.incident_id, func.max(Action.created_at), func.max(Action.executed_at))
            .where(Action.incident_id.in_(ids)).group_by(Action.incident_id)
        )).all()}
        last_audit = {iid: ts for iid, ts in (await db.execute(
            select(AuditLog.incident_id, func.max(AuditLog.timestamp))
            .where(AuditLog.incident_id.in_(ids)).group_by(AuditLog.incident_id)
        )).all()}

        for inc in candidates:
            # A person set this status (even 'open'/'investigating' is a verdict:
            # "I am on it"). Inactivity is not a reason to overrule them.
            if is_human_triaged(inc):
                summary["kept_active"] += 1
                continue
            days = max(AUTOCLOSE_CRITICAL_DAYS, AUTOCLOSE_DAYS) if inc.severity == "critical" else AUTOCLOSE_DAYS
            dedup = (inc.ai_analysis or {}).get("dedup") or {}
            signals = [
                inc.detected_at,
                _parse_ts(dedup.get("last_seen")),
                last_by_ip.get(inc.source_ip),
                last_by_host.get(_incident_host(inc)),
                last_action.get(inc.id),
                last_audit.get(inc.id),
            ]
            last_activity = max(t for t in signals if t)
            if last_activity >= now - timedelta(days=days):
                summary["kept_active"] += 1
                continue
            summary["closed"] += 1
            if DRY_RUN:
                continue
            analysis = dict(inc.ai_analysis or {})
            analysis["auto_close"] = {
                "reason": f"Auto-closed for inactivity: no activity for {days} days "
                          f"(last activity {last_activity.isoformat()}). Not a human triage decision.",
                "previous_status": inc.status,
                "inactivity_days": days,
                "last_activity": last_activity.isoformat(),
                "closed_at": now.isoformat(),
            }
            inc.ai_analysis = analysis  # reassign so SQLAlchemy sees the JSON change
            inc.status = AUTOCLOSED_STATUS
            inc.resolved_at = now
            _audit({"event": "incident_auto_closed", "incident_id": str(inc.id),
                    "previous_status": analysis["auto_close"]["previous_status"],
                    "severity": inc.severity, "last_activity": last_activity.isoformat()})

        if not DRY_RUN and summary["closed"]:
            await db.commit()

    return _finish_closer_run(summary)


def _finish_closer_run(summary: dict) -> dict:
    STATS["runs"] += 1
    STATS["last_run"] = datetime.utcnow().isoformat()
    STATS["last_closed"] = summary["closed"]
    STATS["last_kept_active"] = summary["kept_active"]
    if not summary["dry_run"]:
        STATS["auto_closed_total"] += summary["closed"]
    _audit({"job": "hourly_stuck_incident_closer", **summary})
    logger.info(
        f"stuck incident closer{' DRY_RUN' if summary['dry_run'] else ''}: "
        f"closed={summary['closed']} kept_active={summary['kept_active']} "
        f"window={AUTOCLOSE_DAYS}d (critical {AUTOCLOSE_CRITICAL_DAYS}d)"
    )
    return summary


async def hourly_stuck_scan_closer() -> dict:
    """Mark scans as failed once they have been 'running' impossibly long.

    A scan row is set to `running` before nmap/nuclei start and only flipped to
    `completed` by the code path that finishes them. If the process dies in
    between — a crash, or simply a `pm2 restart` mid-scan — nothing ever
    revisits the row, so it stays `running` forever. Four had been stuck for
    134-156 hours when this was written.

    That is not just untidy. The Surface console derives "scan in progress" from
    `status == 'running'`, so a zombie row renders as a permanently active scan
    at 50% progress, and an operator watching for their own scan cannot tell it
    apart from a real one. This is the same structural gap the stuck-INCIDENT
    closer above fixes for incidents.

    Uses SCAN_STUCK_HOURS rather than the incident auto-close window: a scan that has run
    longer than the longest legitimate scan is already dead, and the full-scan
    nmap timeout is 600s, so hours of grace is generous by orders of magnitude.
    """
    from app.models.scan import Scan

    summary = {"scanned": 0, "closed": 0, "dry_run": DRY_RUN}
    cutoff = datetime.utcnow() - timedelta(hours=SCAN_STUCK_HOURS)

    async with async_session() as db:
        rows = (await db.execute(
            select(Scan).where(Scan.status == "running", Scan.started_at < cutoff)
        )).scalars().all()
        summary["scanned"] = len(rows)

        for scan in rows:
            age_h = (datetime.utcnow() - scan.started_at).total_seconds() / 3600
            if DRY_RUN:
                logger.info(f"[DRY_RUN] would close stuck scan {scan.id} ({age_h:.1f}h)")
                summary["closed"] += 1
                continue
            scan.status = "failed"
            scan.completed_at = datetime.utcnow()
            scan.error = (
                f"Auto-closed: still 'running' after {age_h:.1f}h "
                f"(threshold {SCAN_STUCK_HOURS}h). The worker did not survive to "
                f"report a result — most likely an API restart mid-scan."
            )
            summary["closed"] += 1
            _audit({
                "event": "stuck_scan_closed",
                "scan_id": str(scan.id),
                "scan_type": scan.scan_type,
                "age_hours": round(age_h, 1),
                "ts": datetime.utcnow().isoformat(),
            })

        if not DRY_RUN and summary["closed"]:
            await db.commit()

    if summary["closed"]:
        logger.info(f"stuck scan closer: closed {summary['closed']} scan(s)")
    return summary


async def expire_provisional_blocks() -> dict:
    """Lift auto-blocks that AEGIS made on an UNCONFIRMED threat, once expired.

    This is the counterweight to running unattended. When the confirmation gate
    cannot confirm an attack, ai_engine still blocks — parking the decision for
    a human would mean not acting at all — but it stamps
    ``parameters.expires_at`` on the Action. This job is what honours that
    stamp, and without it "provisional" would be a lie: the block would be as
    permanent as a confirmed one and false positives would accumulate silently,
    exactly as 66 of them did before this existed.

    Confirmed blocks carry no expires_at and are never touched here. Three
    guards keep a real attacker from being released by this job:

    * AEGIS_BLOCKS_PERMANENT=1 turns the whole job into a no-op.
    * A legacy provisional row whose alert or IP history shows exploit activity
      (block_policy CONFIRMED) is promoted to permanent instead of lifted.
    * An IP is only lifted when no OTHER live block action covers it. Two
      actions for one IP used to race: the older expiry unblocked the address
      while the newer action still read "executed".
    """
    from app.models.action import Action
    from app.models.incident import Incident
    from app.core.firewall_client import firewall_client
    from app.core.ip_blocker import ip_blocker_service
    from app.services import block_policy

    if block_policy.force_permanent():
        return {"scanned": 0, "expired": 0, "failed": 0, "dry_run": DRY_RUN, "disabled": True}

    summary = {"scanned": 0, "expired": 0, "failed": 0, "dry_run": DRY_RUN}
    now = datetime.utcnow()

    async with async_session() as db:
        # Only rows that carry an expires_at can ever be acted on below, so
        # filter on it in SQL instead of hydrating every block_ip action ever
        # made. as_string() is ->> on PostgreSQL and JSON_EXTRACT on SQLite,
        # and is NULL for a missing key or a JSON null, so it is a strict
        # superset of what the Python checks below accept. The remaining
        # conditions (provisional, expired_at, parseable/due date) stay in
        # Python on purpose: provisional may be any truthy JSON value, which
        # has no portable boolean cast.
        stmt = select(Action).where(
            Action.action_type == "block_ip",
            Action.status.in_(("approved", "executed")),
            Action.parameters["expires_at"].as_string().isnot(None),
        )
        rows = (await db.execute(stmt)).scalars().all()

        for action in rows:
            params = action.parameters or {}
            if not params.get("provisional") or params.get("expired_at"):
                continue
            raw_exp = params.get("expires_at")
            if not raw_exp:
                continue
            summary["scanned"] += 1
            try:
                if datetime.fromisoformat(str(raw_exp).replace("Z", "")) > now:
                    continue  # still within its window
            except (ValueError, TypeError):
                logger.warning(
                    f"provisional block {action.id} has unparseable "
                    f"expires_at={raw_exp!r}; leaving it in force"
                )
                continue

            ip = action.target
            if not ip:
                continue
            if DRY_RUN:
                logger.info(f"[DRY_RUN] would expire provisional block on {ip}")
                summary["expired"] += 1
                continue

            try:
                incident = await db.get(Incident, action.incident_id) if action.incident_id else None
                cls = block_policy.classify_alert(incident.raw_alert if incident else None)
                # An explicitly time-boxed block (operator / assistant on his
                # words) expires as asked; promoting it would override a human
                # decision. A genuine repeat attack is re-blocked by detection.
                if params.get("duration_explicit"):
                    confirmed_why = None
                else:
                    confirmed_why = (
                        f"confirmed:{cls.matched}" if cls.kind == block_policy.CONFIRMED
                        else await block_policy.probe_evidence(db, ip)
                    )
                if confirmed_why:
                    block_policy.make_permanent(action, confirmed_why)
                    summary["promoted"] = summary.get("promoted", 0) + 1
                    _audit({
                        "event": "provisional_block_promoted",
                        "ip": ip,
                        "action_id": str(action.id),
                        "why": confirmed_why,
                        "ts": now.isoformat(),
                    })
                    logger.warning(f"Kept block on {ip}: promoted to permanent ({confirmed_why})")
                    continue

                covering = await block_policy.live_block_actions(db, ip, exclude_id=action.id)
                if covering:
                    params["expired_at"] = now.isoformat()
                    params["covered_by"] = str(covering[0].id)
                    action.parameters = dict(params)
                    action.status = "expired"
                    summary["covered"] = summary.get("covered", 0) + 1
                    logger.info(
                        f"Provisional block {action.id} on {ip} lapsed but "
                        f"{covering[0].id} still covers it; IP stays blocked"
                    )
                    continue

                # Lift on the Pi executor first (the enforced layer), then the
                # local 403 blocklist. Order matters: if the remote call fails
                # we keep the local block rather than half-lifting it.
                from app.config import settings as _settings
                remote = await firewall_client.unblock_ip(ip)
                # The answer only binds when a Pi agent is configured; without
                # one there is no remote layer to strand.
                if _settings.AEGIS_FIREWALL_URL:
                    if not (isinstance(remote, dict) and remote.get("success")):
                        # Leave the action as it is: the next cycle retries.
                        # Marking it expired here would strand the DROP rule
                        # on the Pi with nobody left to lift it.
                        summary["failed"] += 1
                        logger.warning(
                            f"provisional block on {ip} is due but the Pi did not lift it "
                            f"({(remote or {}).get('error') if isinstance(remote, dict) else remote}); "
                            f"keeping it in force and retrying next cycle"
                        )
                        continue
                try:
                    ip_blocker_service.unblock_ip(ip)
                except Exception as exc:
                    logger.warning(f"local unblock of {ip} failed: {exc}")

                params["expired_at"] = now.isoformat()
                action.parameters = dict(params)   # reassign so SQLAlchemy sees it
                action.status = "expired"
                summary["expired"] += 1
                _audit({
                    "event": "provisional_block_expired",
                    "ip": ip,
                    "action_id": str(action.id),
                    "ts": now.isoformat(),
                })
                logger.info(f"Expired provisional block on {ip}")
            except Exception as exc:
                summary["failed"] += 1
                logger.error(f"failed to expire provisional block on {ip}: {exc}")

        if not DRY_RUN:
            await db.commit()

    if summary["scanned"]:
        logger.info(
            f"provisional block expiry: scanned={summary['scanned']} "
            f"expired={summary['expired']} failed={summary['failed']}"
        )
    return summary


async def start() -> None:
    """Register retention jobs onto the global scheduled_scanner.scheduler."""
    try:
        from app.services.scheduled_scanner import scheduled_scanner
        sched = scheduled_scanner.scheduler
        sched.add_job(
            nightly_retention_purge,
            CronTrigger(hour=3, minute=0),
            id="nightly_retention_purge",
            replace_existing=True,
            max_instances=1,
        )
        sched.add_job(
            hourly_stuck_incident_closer,
            IntervalTrigger(hours=1),
            id="hourly_stuck_incident_closer",
            replace_existing=True,
            max_instances=1,
        )
        # Every 10 min, not hourly: this bounds how long a false-positive block
        # outlives its TTL, and it is the only thing that un-does an autonomous
        # mistake when nobody is watching.
        sched.add_job(
            hourly_stuck_scan_closer,
            IntervalTrigger(hours=1),
            id="hourly_stuck_scan_closer",
            replace_existing=True,
            max_instances=1,
        )
        sched.add_job(
            expire_provisional_blocks,
            IntervalTrigger(minutes=10),
            id="expire_provisional_blocks",
            replace_existing=True,
            max_instances=1,
        )
        logger.info(
            f"retention service started: RETENTION_DAYS={RETENTION_DAYS}, "
            f"AUTOCLOSE_DAYS={AUTOCLOSE_DAYS}, DRY_RUN={DRY_RUN}, "
            f"audit_log={AUDIT_LOG_PATH}"
        )
    except Exception as exc:
        logger.error(f"retention service failed to start: {exc}")


async def stop() -> None:
    """Remove retention jobs from the global scheduler."""
    try:
        from app.services.scheduled_scanner import scheduled_scanner
        for job_id in ("nightly_retention_purge", "hourly_stuck_incident_closer"):
            try:
                scheduled_scanner.scheduler.remove_job(job_id)
            except Exception:
                pass
        logger.info("retention service stopped")
    except Exception as exc:
        logger.error(f"retention service stop failed: {exc}")
