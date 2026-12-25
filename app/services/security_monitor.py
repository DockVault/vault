"""
Real-time Security Monitoring and Alerting System

Monitors security events and detects suspicious patterns:
- Failed login attempts (brute force), at the web sign-in only (app/api/api_server.py _record_failed_login_bg).
  A password guessed over SFTP counts against the account's own sign-in locks and is kept in the security records,
  but raises no alert here (docs/guides/hardening.md).
- Bulk file deletions

An alert is written to the container log and sent on the live broadcast (the web app's monitor). It is
not delivered anywhere else: there is no email or webhook delivery of alerts.
"""
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple
from collections import defaultdict, deque
import time
import logging
from app.core import redis_guard
from app.core.addresses import address_to_show
import json

from sqlalchemy.orm import Session
from sqlalchemy import and_, desc, text

from app.core.models import AuditLog, User, SecurityAlert, SecurityRecord
from app.core.security_records import ADDRESS_TOKEN, LOGIN, NAME_TOKEN, render_message, shown_details
from app.core.database import redis_client
from app.core.config import settings

# How many open alerts of one key a repeat with ``fold_on`` is compared with. Past it a repeat opens an alert of its
# own: the safe side, more alerts rather than one hidden inside another.
_FOLD_CANDIDATES = 50

# The class of a name's turn at its failed sign-ins (_take_the_names_turn); the classes of the app's advisory locks are
# listed in app/core/one_at_a_time.py. The name's keyed stand-in, hashed, is the key.
NAME_TURN_LOCK = 0x7361
# How long a failure waits for it. One that waits keeps a place for signing in, and a cache that answers late makes each
# turn long: so shorter than the connection's lock_timeout, which bounds every other wait of the failure.
NAME_TURN_WAIT_MS = 1000

logger = logging.getLogger(__name__)

# Process-wide throttle for the "threat detection degraded" alert (see _signal_detection_degraded):
# emit at most once per cooldown window per process during a Redis outage. None = never emitted yet, so
# the FIRST emit always runs (monotonic() can be < the window on a freshly-booted host).
_last_degraded_signal_at = None


def _sanitize_for_log(value: Optional[str], max_len: int = 256) -> Optional[str]:
    """Neutralise a user-controlled value before it is embedded in a persisted SecurityAlert
    message/field (returned by the admin alerts API) or written to a log line. Strips control
    characters — including CR/LF, so a value can't forge log lines (CWE-117) — and bounds the
    length. Angle brackets are rejected at the input boundary (LoginRequest / UserCreate); this is
    the sink-side defence covering every ingress path."""
    if value is None:
        return value
    s = ''.join(ch for ch in str(value) if ch.isprintable())
    if len(s) > max_len:
        s = s[:max_len] + '...'
    return s


def _told_of_places(attempts: int, threshold: int, words: str,
                    seen: Callable[[Any], Optional[Tuple[bool, int]]]) -> Callable[[Any, Dict[str, Any]], str]:
    """For a vault that keeps no addresses, where the failed sign-ins for one name are one open alert wherever they come
    from: what brings that alert up to date with one more of them, the ``attempts``-th of its place, and gives its
    sentence (``words``, with {failures} and {places}). A place is told of from ``threshold`` on, its failures until
    then with it, and each further failure after that: the failures of one name are told one after another
    (_take_the_names_turn). ``seen`` adds the place to those of the alert and says whether it is new there and how many
    there are (_place_seen); once it could not, the alert names no number any more."""
    def told(alert_id, details: Dict[str, Any]) -> str:
        new, places = (seen(alert_id) if details.get('places', 1) else None) or (False, None)
        details['places'] = places
        details['attempts'] = failures = int(details.get('attempts', 0)) + (
            attempts if new or attempts == threshold else 1)
        return words.replace("{failures}", str(failures)).replace(
            "{places}", "one or more places" if places is None else "one place" if places == 1 else f"{places} places")
    return told


# The cache's key of the places an open alert was raised from, as stand-ins (app/core/addresses.py), by the alert's id.
ALERT_PLACES = "security:alert_places:"
# An address nobody connects from. Its stand-in is in the set too, and tells whether the set is there and was begun
# under a key this process still has: after a restart of the web process the same place has another stand-in.
_NOBODY = "0.0.0.0"


class SecurityEventType:
    """Security event type constants."""
    FAILED_LOGIN = "failed_login"
    MULTIPLE_FAILED_LOGINS = "multiple_failed_logins"
    BRUTE_FORCE_ATTEMPT = "brute_force_attempt"
    SUSPICIOUS_DOWNLOAD = "suspicious_download"
    BULK_FILE_DELETION = "bulk_file_deletion"
    ACCOUNT_LOCKOUT = "account_lockout"
    UNUSUAL_ACCESS_PATTERN = "unusual_access_pattern"
    # Raised when the durable Redis event counter is unavailable, so threshold-based detection
    # (brute-force / bulk-operation) is effectively blind -- operators must see this.
    DETECTION_DEGRADED = "detection_degraded"
    # Raised when an admin-authored email payload (template body/subject) contained clearly-
    # malicious content (a script tag, event handler, javascript: URL, etc.) and was rejected at
    # save or before send. Tied to the acting user so it is attributable.
    MALICIOUS_EMAIL_CONTENT = "malicious_email_content"
    # Raised once when a blocking update in a person's browser (app/core/client_tasks.py) failed three times in a row
    # and went on in the background for them: an administrator looks at why.
    CLIENT_TASK_FAILING = "client_task_failing"


class SecurityAlertLevel:
    """Alert severity levels."""
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


class SecurityMonitor:
    """
    Real-time security monitoring and alerting.
    
    Features:
    - Pattern detection
    - Threshold-based alerting
    - Historical analysis
    - Real-time metrics
    """
    
    def __init__(self, db: Session):
        self.db = db
        self.redis = redis_client
        
        # Thresholds (configurable via settings)
        self.failed_login_threshold_warning = getattr(settings, 'security_failed_login_warning', 5)
        self.failed_login_threshold_critical = getattr(settings, 'security_failed_login_critical', 10)
        self.failed_login_window_minutes = getattr(settings, 'security_failed_login_window', 10)
        
        # Alert dedup/cooldown: within this window, repeats of the same (event_type, username,
        # ip_address) collapse into one row (bumping a repeat counter) instead of flooding the table.
        self.alert_cooldown_seconds = getattr(settings, 'security_alert_cooldown_seconds', 300)
        
        self.bulk_deletion_threshold = getattr(settings, 'security_bulk_deletion_threshold', 10)
        self.bulk_deletion_window_seconds = getattr(settings, 'security_bulk_deletion_window', 60)
        
        # In-memory tracking for performance (Redis-outage fallback for the windowed counters)
        self._login_attempts = defaultdict(lambda: deque(maxlen=100))
        self._file_deletions = defaultdict(lambda: deque(maxlen=100))
    
    # ========================================================================
    # Event Recording
    # ========================================================================
    
    def record_failed_login(self, username: str, ip_address: str, reason: str, record_id=None):
        """
        Record a failed login attempt and check for suspicious patterns.

        Args:
            username: Username attempted
            ip_address: Source IP address
            reason: Failure reason
            record_id: the failure's security record, linked to the alert it raises
        """
        now = time.time()
        # The counter's key carries the name's keyed stand-in, never the name as typed, which can be a
        # password typed into the wrong box (app/core/name_keys.py).
        from app.core.name_keys import name_key
        from app.core.addresses import keeps_addresses, throttle_subject
        if not keeps_addresses():
            self._take_the_names_turn(_sanitize_for_log(username))
        identifier = f"{name_key(username)}:{throttle_subject(ip_address)}"

        # Keep an in-memory trail purely as a Redis-outage fallback (see _windowed_count).
        self._login_attempts[identifier].append(now)

        # Threshold decision reads the DURABLE Redis counter (shared across the per-request
        # monitor instances), not the fresh in-memory deque — otherwise it would always see 1.
        recent_attempts = self._windowed_count(
            f"security:failed_login:{identifier}",
            self.failed_login_window_minutes * 60,
            self._login_attempts[identifier],
        )

        # Counting above keyed off the raw values; from here on only embed sanitized copies in the
        # persisted alert record and the logs (a CRLF-carrying username must not forge log lines or
        # ride into the admin alerts JSON).
        username = _sanitize_for_log(username)
        ip_address = _sanitize_for_log(ip_address)

        # The alert's message holds placeholders where the name and the address belong: they are kept in
        # the alert's own fields, cleared after the security record's window, and put back into the text
        # only when it is shown (app/core/security_records.py).
        # A vault that keeps no addresses cannot tell one place's alert from another's: all are counted on the open one,
        # and its sentence says how many places and failures there were (_told_of_places).
        def told(threshold, words):
            return {} if keeps_addresses() else {
                "on_open": self._places_begun,
                "on_repeat": _told_of_places(recent_attempts, threshold, words, self._place_seen)}
        alert = None
        if recent_attempts >= self.failed_login_threshold_critical:
            alert = self._raise_alert(
                event_type=SecurityEventType.BRUTE_FORCE_ATTEMPT,
                severity=SecurityAlertLevel.CRITICAL,
                username=username,
                ip_address=ip_address,
                details={
                    'attempts': recent_attempts,
                    'window_minutes': self.failed_login_window_minutes,
                    'reason': reason
                },
                message=(f"CRITICAL: Brute force attack detected - {recent_attempts} failed login attempts for "
                         f"{NAME_TOKEN} from {ADDRESS_TOKEN} in {self.failed_login_window_minutes} minutes"),
                **told(self.failed_login_threshold_critical,
                       f"CRITICAL: Brute force attack detected - {{failures}} failed login attempts for {NAME_TOKEN} "
                       "from {places}")
            )
        elif recent_attempts >= self.failed_login_threshold_warning:
            alert = self._raise_alert(
                event_type=SecurityEventType.MULTIPLE_FAILED_LOGINS,
                severity=SecurityAlertLevel.WARNING,
                username=username,
                ip_address=ip_address,
                details={
                    'attempts': recent_attempts,
                    'window_minutes': self.failed_login_window_minutes,
                    'reason': reason
                },
                message=(f"WARNING: Multiple failed login attempts - {recent_attempts} failures for {NAME_TOKEN} "
                         f"from {ADDRESS_TOKEN}"),
                **told(self.failed_login_threshold_warning,
                       f"WARNING: Multiple failed login attempts - {{failures}} failures for {NAME_TOKEN} "
                       "from {places}")
            )
        if alert is not None and record_id is not None:
            try:
                from app.core.models import SecurityRecord
                self.db.query(SecurityRecord).filter(SecurityRecord.id == record_id).update(
                    {"alert_id": alert.id}, synchronize_session=False)
                self.db.commit()
            except Exception:  # noqa: BLE001 -- the record stands without its link
                self.db.rollback()
        
        # The container's output never shows the name typed (the security record keeps it, at its recording
        # level), and shows the address only as far as the recording levels record it (app/core/audit_privacy.py).
        from app.core.audit_privacy import ADDRESS, for_output
        logger.info(f"Failed login recorded from {for_output(ADDRESS, ip_address)} "
                    f"({recent_attempts} recent attempts)")
    
    def _take_the_names_turn(self, username) -> None:
        """In a vault that keeps no addresses: wait until every other failed sign-in for this name is counted, and have
        the next one wait until this one is: until its alert is written, which ends the transaction. All of them are
        told on one alert, whatever place they come from, and of several at the same moment each would open one of its
        own, or write over what another had just counted. Taken before the failure is counted, so that a place's
        failures come in the order of their numbers. PostgreSQL only; elsewhere one writer works at a time. Where the
        turn does not come within NAME_TURN_WAIT_MS, the failure is counted without it."""
        try:
            if self.db.get_bind().dialect.name == "postgresql":
                from app.core import settings_store
                from app.core.name_keys import name_key
                from app.services.sign_in import with_a_short_wait
                with_a_short_wait(self.db, lambda: self.db.execute(
                    text("SELECT pg_advisory_xact_lock(:c, hashtext(:k))"),
                    {"c": NAME_TURN_LOCK, "k": name_key(username)}), NAME_TURN_WAIT_MS)
                settings_store.forget(self.db)
        except Exception:  # noqa: BLE001 -- a number that is a little off is better than a failure nobody is told of
            self.db.rollback()

    def _places_begun(self, alert_id) -> None:
        """Begin the set of the places an alert is raised from, with the place this request comes from. It is there for
        as long as the alert is open."""
        from app.core.addresses import throttle_subject
        key = f"{ALERT_PLACES}{alert_id}"

        def begin():
            self.redis.sadd(key, throttle_subject(_NOBODY), throttle_subject())
            self.redis.expire(key, max(1, int(self.alert_cooldown_seconds)))
        redis_guard.best_effort("SecurityMonitor._places_begun", begin)

    def _place_seen(self, alert_id) -> Optional[Tuple[bool, int]]:
        """Add the place this request comes from to those of an open alert: (whether it was not among them, how many
        there are now). None where that cannot be told: the cache is away, or was in the meantime, or the set was begun
        under another key."""
        from app.core.addresses import throttle_subjects
        key = f"{ALERT_PLACES}{alert_id}"
        places = throttle_subjects()             # under today's key and, for an hour, the one before

        def add():
            for n, nobody in enumerate(throttle_subjects(_NOBODY)):
                if self.redis.sismember(key, nobody):
                    new = bool(self.redis.sadd(key, places[n] if n < len(places) else places[0]))
                    return new, int(self.redis.scard(key)) - 1
            return None
        return redis_guard.best_effort("SecurityMonitor._place_seen", add)

    def record_file_deletion(self, user_id: str, vault_id: str, file_count: int = 1):
        """
        Record file deletion and detect bulk deletion patterns. A file replaced by its id counts as one: replacing
        each file of a vault by an empty one leaves as little as deleting them.
        
        Args:
            user_id: User performing deletion
            vault_id: Vault ID
            file_count: Number of files deleted or replaced (default 1)
        """
        now = time.time()
        identifier = f"{user_id}:{vault_id}"

        # In-memory trail is only the Redis-outage fallback (see _windowed_count).
        for _ in range(file_count):
            self._file_deletions[identifier].append(now)

        # Durable, cross-request window count (Redis) — a fresh per-request deque never trips.
        recent_deletions = self._windowed_count(
            f"security:file_deletion:{identifier}",
            self.bulk_deletion_window_seconds,
            self._file_deletions[identifier],
            amount=file_count,
        )

        if recent_deletions >= self.bulk_deletion_threshold:
            try:
                self._raise_alert(
                    event_type=SecurityEventType.BULK_FILE_DELETION,
                    severity=SecurityAlertLevel.WARNING,
                    user_id=user_id,
                    details={
                        'deletions': recent_deletions,
                        'vault_id': vault_id,
                        'window_seconds': self.bulk_deletion_window_seconds
                    },
                    message=(f"WARNING: Bulk file deletion detected - {recent_deletions} files deleted or replaced in "
                             f"vault {vault_id} by user {user_id} in {self.bulk_deletion_window_seconds} seconds")
                )
            except Exception as e:  # noqa: BLE001
                from app.core.safe_log import safe_event
                safe_event('bulk-deletion.alert-failed', e)
                try:
                    self.db.rollback()   # what was done is done: its caller goes on with this session
                except Exception:
                    pass
        
        logger.info(f"File deletion recorded: {file_count} file(s) from vault {vault_id} by user {user_id}")

    def record_malicious_email_content(self, *, user_id=None, username=None, ip_address=None,
                                       surface="email_template", reasons=None):
        """Record a rejected admin-authored email payload that contained clearly-malicious content.

        Raised at SAVE and BEFORE SEND when email_sanitize.detect_malicious flags the raw payload,
        so an injection attempt (or a malicious admin editing a template on a running deployment) is
        attributable to the acting user. Never raises: alerting must not break the reject path."""
        reasons = list(reasons or [])
        try:
            self._raise_alert(
                event_type=SecurityEventType.MALICIOUS_EMAIL_CONTENT,
                severity=SecurityAlertLevel.WARNING,
                username=username,
                user_id=str(user_id) if user_id else None,
                ip_address=ip_address,
                details={"surface": surface, "reasons": reasons},
                message=(f"WARNING: Malicious content blocked in {surface} from "
                         f"{NAME_TOKEN if username else (user_id or 'unknown user')}: "
                         f"{', '.join(reasons) or 'unspecified'}"),
            )
        except Exception:
            logger.exception("failed to record malicious-email-content alert")
            try:
                self.db.rollback()   # keep the shared session usable after a failed alert commit
            except Exception:
                pass

    # ========================================================================
    # Analysis and Detection
    # ========================================================================
    
    def _count_recent_events(self, event_deque: deque, window_seconds: int) -> int:
        """Count events within the time window."""
        now = time.time()
        cutoff = now - window_seconds
        return sum(1 for timestamp in event_deque if timestamp >= cutoff)

    def _windowed_count(self, redis_key: str, window_seconds: int, fallback_deque: deque, amount: int = 1) -> int:
        """Return the count of events in the current window from a shared Redis counter.

        The threshold checks below MUST NOT read the per-instance in-memory deques: the monitor
        is re-instantiated on every request (get_security_monitor returns a fresh SecurityMonitor
        so its DB session stays request-scoped and thread-safe), so those deques only ever hold the
        single event from THIS request and the thresholds could never trip. The durable count lives
        in Redis, incremented once here per event with a window TTL. If Redis is unavailable we fall
        back to the in-memory deque count (degrading to at-most-this-request rather than raising and
        breaking the calling auth/delete path)."""
        # Auth and general API throttling share a process-wide Redis circuit breaker.
        # Once either has observed an outage, do not repeat the same potentially slow
        # DNS/connect attempt from monitoring on the same request.
        # Go through the read-through cache guard, exactly as _broadcast_alert does below — not just
        # the limiter's breaker. redis_circuit_open() alone leaves a gap: it records nothing on
        # failure, so at every cooldown boundary a request reaches incrby with a closed breaker and
        # pays a socket timeout. The guard skips the socket while open; the one re-probe per boundary
        # that does reach the socket opens the private memory so the rest of the cooldown skips again.
        # This is called via run_offloaded from the failed-login path, so that one boundary re-probe
        # runs in the offload pool, OFF the loop — it does not stall the event loop. It reads the
        # limiter's breaker but never writes it.
        from app.services.auth_service import (
            _cache_guard_is_open, _cache_guard_record_failure, _cache_guard_record_success)
        if _cache_guard_is_open(time.time()):
            self._signal_detection_degraded()
            return self._count_recent_events(fallback_deque, window_seconds)

        try:
            count = redis_guard.timed_redis("SecurityMonitor._windowed_count", lambda: self.redis.incrby(redis_key, amount))
            # Set the TTL only when THIS increment created the key (its value equals the amount we
            # just added) -> a true FIXED window that expires window_seconds after the FIRST event.
            # Re-asserting the TTL on every hit would make it a "since the last event" window that
            # over-counts events spaced wider than the window (false-positive alerts).
            if count == amount:
                redis_guard.timed_redis("SecurityMonitor._windowed_count", lambda: self.redis.expire(redis_key, window_seconds))
            _cache_guard_record_success()
            return int(count)
        except Exception as e:
            _cache_guard_record_failure(time.time())
            # Never the key, which names a person's account and the place (an address, or its stand-in), nor the
            # server's own words, which can quote the command with its key.
            logger.warning(
                f"Security monitor Redis counter unavailable ({type(e).__name__}); using in-memory fallback")
            # The in-memory deque only holds THIS request's events (the monitor is per-request), so
            # thresholds can no longer trip -> detection is effectively blind. Surface that to operators.
            self._signal_detection_degraded()
            return self._count_recent_events(fallback_deque, window_seconds)
    
    def analyze_user_activity(self, user_id: str, hours: int = 24, *, viewer) -> Dict[str, Any]:
        """
        Analyze a user's activity for unusual patterns.
        
        Args:
            user_id: User ID to analyze
            hours: Number of hours to analyze
            viewer: The administrator who asks. The rows about a compliance case that concerns them are left out,
                as in the person's list of actions: here they would say which vaults an auditor opened
            
        Returns:
            Analysis results dictionary
        """
        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
        
        # Query audit logs
        query = self.db.query(AuditLog).filter(
            and_(
                AuditLog.user_id == user_id,
                AuditLog.timestamp >= cutoff
            )
        )
        from app.core.cases import hidden_from
        from app.services.activity_events import shown_rows
        hidden = hidden_from(self.db, viewer)
        if hidden:
            query = query.filter(shown_rows(AuditLog, hidden))
        logs = query.all()
        
        # Analyze patterns
        analysis = {
            'user_id': user_id,
            'period_hours': hours,
            'total_actions': len(logs),
            'actions_by_type': defaultdict(int),
            'actions_by_hour': defaultdict(int),
            'failed_actions': 0,
            'ip_addresses': set(),
            'vaults_accessed': set(),
            'anomalies': []
        }
        
        for log in logs:
            analysis['actions_by_type'][log.action] += 1
            analysis['actions_by_hour'][log.timestamp.hour] += 1
            
            if log.status == 'failure':
                analysis['failed_actions'] += 1
            
            address = address_to_show(log.ip_address)
            if address:
                analysis['ip_addresses'].add(address)
            
            if log.resource_type == 'vault' and log.resource_id:
                analysis['vaults_accessed'].add(log.resource_id)
        
        # Convert sets to lists for JSON serialization
        analysis['ip_addresses'] = list(analysis['ip_addresses'])
        analysis['vaults_accessed'] = list(analysis['vaults_accessed'])
        analysis['actions_by_type'] = dict(analysis['actions_by_type'])
        analysis['actions_by_hour'] = dict(analysis['actions_by_hour'])
        
        # Detect anomalies
        if analysis['failed_actions'] > 10:
            analysis['anomalies'].append({
                'type': 'high_failure_rate',
                'severity': 'warning',
                'message': f"High failure rate: {analysis['failed_actions']} failed actions"
            })
        
        if len(analysis['ip_addresses']) > 5:
            analysis['anomalies'].append({
                'type': 'multiple_ips',
                'severity': 'info',
                'message': f"Activity from {len(analysis['ip_addresses'])} different IP addresses"
            })
        
        # Check for unusual activity hours (late night/early morning)
        night_activity = sum(
            count for hour, count in analysis['actions_by_hour'].items()
            if hour < 6 or hour > 22
        )
        if night_activity > analysis['total_actions'] * 0.3:  # More than 30% at night
            analysis['anomalies'].append({
                'type': 'unusual_hours',
                'severity': 'info',
                'message': f"Significant activity during unusual hours ({night_activity} actions)"
            })
        
        return analysis
    
    def get_security_metrics(self, hours: int = 24) -> Dict[str, Any]:
        """
        Get security metrics for dashboard display.
        
        Args:
            hours: Number of hours to analyze
            
        Returns:
            Metrics dictionary
        """
        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
        
        # Failed sign-ins come from the security record, which keeps each one in full whatever the audit
        # log keeps of it (app/core/security_records.py).
        naive_cutoff = cutoff.replace(tzinfo=None)
        failed_logins = self.db.query(SecurityRecord).filter(
            SecurityRecord.kind == LOGIN, SecurityRecord.at >= naive_cutoff).count()
        
        successful_logins = self.db.query(AuditLog).filter(
            and_(
                AuditLog.action == 'login_success',
                AuditLog.timestamp >= cutoff
            )
        ).count()
        
        # Query security alerts
        critical_alerts = self.db.query(SecurityAlert).filter(
            and_(
                SecurityAlert.severity == SecurityAlertLevel.CRITICAL,
                SecurityAlert.timestamp >= cutoff,
                SecurityAlert.resolved == False
            )
        ).count()
        
        warning_alerts = self.db.query(SecurityAlert).filter(
            and_(
                SecurityAlert.severity == SecurityAlertLevel.WARNING,
                SecurityAlert.timestamp >= cutoff,
                SecurityAlert.resolved == False
            )
        ).count()
        
        # Top addresses of failed sign-ins
        ip_failures = defaultdict(int)
        for (address,) in self.db.query(SecurityRecord.address).filter(
                SecurityRecord.kind == LOGIN, SecurityRecord.at >= naive_cutoff).all():
            if address:
                ip_failures[address] += 1
        
        top_failed_ips = sorted(
            ip_failures.items(),
            key=lambda x: x[1],
            reverse=True
        )[:10]
        
        return {
            'period_hours': hours,
            'failed_logins': failed_logins,
            'successful_logins': successful_logins,
            'login_success_rate': round(
                successful_logins / (successful_logins + failed_logins) * 100, 2
            ) if (successful_logins + failed_logins) > 0 else 0,
            'critical_alerts': critical_alerts,
            'warning_alerts': warning_alerts,
            'total_alerts': critical_alerts + warning_alerts,
            'top_failed_ips': [
                {'ip': ip, 'count': count}
                for ip, count in top_failed_ips
            ]
        }
    
    def get_recent_alerts(self, limit: int = 50, severity: Optional[str] = None) -> List[SecurityAlert]:
        """
        Get recent security alerts.
        
        Args:
            limit: Maximum number of alerts to return
            severity: Filter by severity (optional)
            
        Returns:
            List of SecurityAlert objects
        """
        query = self.db.query(SecurityAlert)
        
        if severity:
            query = query.filter(SecurityAlert.severity == severity)
        
        alerts = query.order_by(desc(SecurityAlert.timestamp)).limit(limit).all()
        
        return alerts
    
    # ========================================================================
    # Alert Management
    # ========================================================================
    
    def _raise_alert(
        self,
        event_type: str,
        severity: str,
        message: str,
        username: Optional[str] = None,
        user_id: Optional[str] = None,
        ip_address: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        broadcast: bool = True,
        fold_on: Tuple[str, ...] = (),
        on_repeat: Optional[Callable[[Any, Dict[str, Any]], str]] = None,
        on_open: Optional[Callable[[Any], None]] = None,
    ):
        """
        Raise a security alert.
        
        Args:
            event_type: Type of security event
            severity: Alert severity level
            message: Alert message
            username: Username involved (optional)
            user_id: User ID involved (optional)
            ip_address: IP address involved (optional)
            details: Additional details dictionary
            broadcast: Publish the alert to Redis for live dashboards
            fold_on: Keys of ``details`` a repeat must also share to be counted on an open alert (a key the
                details lack must be absent from the open alert's too)
            on_repeat: Given the open alert's id and details where a repeat is counted on one: brings them up to date
                in place and returns the alert's message as it is to read from then on
            on_open: Given the id of an alert that was not there yet, before another failure can find it
        """
        # Dedup / cooldown: within the cooldown window, collapse a repeat of the SAME
        # (event_type, username, ip_address) into the existing alert -- bump a repeat counter instead
        # of inserting a new row -- so a sustained attack can't flood the alerts table or bury real
        # alerts. WARNING and CRITICAL use distinct event_types, so an escalation still opens its own
        # alert rather than being hidden inside a lower-severity row.
        try:
            since = datetime.now(timezone.utc) - timedelta(seconds=self.alert_cooldown_seconds)
            existing = self.db.query(SecurityAlert).filter(
                SecurityAlert.event_type == event_type,
                SecurityAlert.severity == severity,       # a CRITICAL escalation must open its OWN row,
                                                          # even when a path reuses one event_type for both
                SecurityAlert.username == username,
                SecurityAlert.ip_address == ip_address,
                SecurityAlert.user_id == user_id,         # events keyed by user_id (bulk-delete / rapid
                                                          # vault access) set no username/ip -> without this
                                                          # they'd all share a (type, NULL, NULL) key and
                                                          # collapse DIFFERENT users into one row
                SecurityAlert.resolved == False,          # never fold repeats into an already-resolved
                                                          # alert -> a renewed attack raises a fresh one
                SecurityAlert.timestamp >= since,
            ).order_by(SecurityAlert.timestamp.desc())
            if fold_on:
                # Compared here, not in SQL: the details are JSON, read the same way on every database. The
                # candidates are the open alerts of one key within the cool-down, so a handful.
                wanted = {key: (details or {}).get(key) for key in fold_on}
                existing = next((a for a in existing.limit(_FOLD_CANDIDATES).all()
                                 if all(dict(a.details or {}).get(k) == v for k, v in wanted.items())), None)
            else:
                existing = existing.first()
        except Exception:
            self.db.rollback()
            existing = None
        if existing is not None:
            try:
                d = dict(existing.details or {})
                d['repeat_count'] = int(d.get('repeat_count', 1)) + 1
                d['last_repeat'] = datetime.now(timezone.utc).isoformat()
                if on_repeat is not None:
                    existing.message = on_repeat(existing.id, d)
                existing.details = d
                self.db.commit()
            except Exception:
                self.db.rollback()
            return existing

        # Create alert in database
        alert = SecurityAlert(
            event_type=event_type,
            severity=severity,
            message=message,
            username=username,
            user_id=user_id,
            ip_address=ip_address,
            details=details or {},
            timestamp=datetime.now(timezone.utc),
            resolved=False
        )
        
        self.db.add(alert)
        if on_open is not None:
            self.db.flush()
            on_open(alert.id)
        self.db.commit()
        
        # Log the alert
        log_method = {
            SecurityAlertLevel.INFO: logger.info,
            SecurityAlertLevel.WARNING: logger.warning,
            SecurityAlertLevel.CRITICAL: logger.critical
        }.get(severity, logger.info)
        
        log_method(f"SECURITY ALERT [{severity.upper()}] {event_type}: {message}")
        
        # No delivery beyond the log and the broadcast: there is no email or webhook sending of alerts.
        
        # Broadcast to monitoring dashboard via Redis pub/sub
        if broadcast:
            self._broadcast_alert(alert)
        return alert

    def _signal_detection_degraded(self) -> None:
        """Emit a (deduped) WARNING so operators know threat detection is running BLIND: with the
        Redis event counter unavailable, the per-request in-memory fallback can never reach a
        brute-force / bulk-operation threshold, so those alerts silently stop firing. Best-effort:
        never let the degraded signal break the calling auth/delete path."""
        # Process-wide throttle: during a Redis outage EVERY request hits _windowed_count's fallback,
        # and each call here would be a SELECT+UPDATE+COMMIT contending on one hot alert row. Emit at
        # most once per cooldown window PER PROCESS (the _raise_alert DB dedup still collapses the row
        # across processes) so a high-volume outage doesn't hammer the DB.
        global _last_degraded_signal_at
        now = time.monotonic()  # interval throttle -> monotonic, immune to NTP / wall-clock steps
        if _last_degraded_signal_at is not None and now - _last_degraded_signal_at < self.alert_cooldown_seconds:
            return
        try:
            self._raise_alert(
                event_type=SecurityEventType.DETECTION_DEGRADED,
                severity=SecurityAlertLevel.WARNING,
                message=("Threat detection degraded: the Redis event counter is unavailable, so "
                         "brute-force / bulk-operation thresholds cannot be evaluated. Preventive "
                         "controls (account lockout, rate-limit DB fallback) still apply."),
                details={'reason': 'redis_counter_unavailable'},
                # Redis is already known down; do not make a second blocking Redis call
                # while recording the durable degradation alert.
                broadcast=False,
            )
            # Advance the throttle only AFTER a successful emit, so a transient DB failure during the
            # outage retries on the next fallback request rather than suppressing the operator's
            # "detection blind" signal for a whole cooldown window.
            _last_degraded_signal_at = now
        except Exception:
            try:
                self.db.rollback()
            except Exception:
                pass

    def _broadcast_alert(self, alert: SecurityAlert):
        """Broadcast alert to monitoring dashboard."""
        try:
            alert_data = {
                'id': str(alert.id),
                'event_type': alert.event_type,
                'severity': alert.severity,
                'message': render_message(alert),
                'username': alert.username,
                'ip_address': address_to_show(alert.ip_address),
                'timestamp': alert.timestamp.isoformat(),
                'details': shown_details(alert)
            }
            
            # Behind the read-through cache guard, like the counter above: skip the socket when the
            # guard is open, and record the outcome to the shared private memory. Reads the limiter's
            # breaker, never writes it.
            from app.services.auth_service import (
                _cache_guard_is_open, _cache_guard_record_failure, _cache_guard_record_success)
            if _cache_guard_is_open(time.time()):
                return
            try:
                redis_guard.timed_redis("SecurityMonitor._broadcast_alert", lambda: self.redis.publish('security_alerts', json.dumps(alert_data)))
                _cache_guard_record_success()
            except Exception:
                _cache_guard_record_failure(time.time())
                raise
        except Exception as e:
            logger.error(f"Failed to broadcast security alert: {e}")
    
    def resolve_alert(self, alert_id: str, resolved_by: str, notes: Optional[str] = None) -> bool:
        """
        Mark a security alert as resolved.
        
        Args:
            alert_id: Alert ID
            resolved_by: Username resolving the alert
            notes: Resolution notes (optional)
        """
        alert = self.db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
        
        if alert:
            alert.resolved = True
            alert.resolved_by = resolved_by
            alert.resolved_at = datetime.now(timezone.utc)
            alert.resolution_notes = notes
            
            self.db.commit()
            
            # Who resolved it is in the alert's row and the audit log, never in the container's output.
            logger.info(f"Security alert {alert_id} resolved")
            return True
        return False


# Global security monitor instance (initialized with db session when needed)
_security_monitor_instance = None


def get_security_monitor(db: Session) -> SecurityMonitor:
    """Get or create security monitor instance."""
    return SecurityMonitor(db)
