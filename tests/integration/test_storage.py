from datetime import UTC, datetime, timedelta

import pytest
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from sqlalchemy import insert, inspect, select
from sqlalchemy.exc import IntegrityError

from boru.core.exceptions import NotFoundError
from boru.storage import migrate
from boru.storage.db import create_db_engine
from boru.storage.models import AlertRow, Base, EventRow, InvestigationRow, alert_events
from boru.storage.queries import (
    EventFilter,
    count_events,
    get_incident_detail,
    list_alerts,
    list_incidents,
    query_events,
    resolve_incident_id,
)
from boru.storage.repository import save_analysis

TABLES = {
    "events",
    "detection_rules",
    "alerts",
    "alert_events",
    "incidents",
    "investigations",
    "investigation_notes",
    "investigation_history",
    "reports",
    "users",
    "alembic_version",
}


# ---- migrations ----------------------------------------------------------------


def test_migration_creates_schema(engine):
    assert set(inspect(engine).get_table_names()) == TABLES


def test_migrations_match_models(engine):
    """Fails if someone changes a model without writing a migration."""
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    assert diff == []


def test_migration_revision_is_head(db_url, engine):
    assert migrate.current_revision(db_url) == migrate.head_revision()


def test_downgrade_removes_everything(db_url, engine):
    migrate.downgrade(db_url)
    check = create_db_engine(db_url)
    assert set(inspect(check).get_table_names()) == {"alembic_version"}
    check.dispose()


# ---- save_analysis ---------------------------------------------------------------


@pytest.fixture
def loaded(session, sample_analysis):
    summary = save_analysis(session, sample_analysis)
    session.commit()
    return summary


def test_save_counts(loaded, session, sample_analysis):
    assert loaded.new_events == len(sample_analysis.pipeline.events) == 2335
    assert loaded.new_alerts == len(sample_analysis.alerts) == 20
    assert loaded.new_incidents == len(sample_analysis.incidents) == 9
    assert count_events(session) == 2335


def test_save_is_idempotent(loaded, session, sample_analysis):
    again = save_analysis(session, sample_analysis)
    session.commit()
    assert (again.new_events, again.new_alerts, again.new_incidents) == (0, 0, 0)
    assert again.existing_events == 2335
    assert again.updated_incidents == 9
    assert count_events(session) == 2335


def test_reanalysis_keeps_investigation_state(loaded, session, sample_analysis):
    inv = session.scalars(select(InvestigationRow)).first()
    inv.status = "investigating"
    session.commit()
    save_analysis(session, sample_analysis)
    session.commit()
    assert session.get(InvestigationRow, inv.id).status == "investigating"


def test_every_incident_starts_new_with_history(loaded, session):
    rows = list(session.scalars(select(InvestigationRow)))
    assert len(rows) == 9
    assert {r.status for r in rows} == {"new"}
    assert all(r.history[0].action == "created" for r in rows)


def test_timestamps_round_trip_as_utc(loaded, session):
    row = session.scalars(select(EventRow).limit(1)).one()
    assert row.timestamp.tzinfo is UTC


def test_naive_datetime_rejected(session):
    session.add(
        EventRow(
            event_id="x",
            timestamp=datetime(2026, 1, 1),  # noqa: DTZ001 - deliberately naive
            source="t",
            event_type="t",
            category="t",
            outcome="t",
            severity="t",
            description="d",
            raw_event={},
            source_file="f",
            source_location=1,
            fingerprint="f",
        )
    )
    with pytest.raises(Exception, match="naive datetime"):
        session.flush()


def test_foreign_keys_enforced(loaded, session):
    alert_id = session.scalars(select(AlertRow.alert_id)).first()
    with pytest.raises(IntegrityError):
        session.execute(
            insert(alert_events).values(alert_id=alert_id, event_id="evt_missing", position=99)
        )
        session.flush()


def test_status_check_constraint(loaded, session):
    inv = session.scalars(select(InvestigationRow)).first()
    inv.status = "closed-ish"
    with pytest.raises(IntegrityError):
        session.flush()


# ---- queries ---------------------------------------------------------------------


def test_query_filters(loaded, session):
    by_ip = EventFilter(source_ip="203.0.113.45")
    assert count_events(session, by_ip) == 41
    assert {e.source_ip for e in query_events(session, by_ip, limit=1000)} == {"203.0.113.45"}

    by_user = EventFilter(username="SVC.BACKUP")  # case-insensitive by normalization
    assert count_events(session, by_user) > 40

    by_type = EventFilter(event_types=["auth.account.lockout"])
    (lockout,) = query_events(session, by_type)
    assert lockout.username == "svc.backup"

    start = datetime(2026, 11, 24, tzinfo=UTC)
    window = EventFilter(start=start, end=start + timedelta(hours=1))
    assert all(
        start <= e.timestamp < start + timedelta(hours=1)
        for e in query_events(session, window, limit=1000)
    )


def test_search_is_escaped(loaded, session):
    assert count_events(session, EventFilter(search="domain admins")) == 1
    assert count_events(session, EventFilter(search="%")) == 0  # literal, not a wildcard


def test_pagination_and_ordering(loaded, session):
    first = query_events(session, limit=10)
    second = query_events(session, limit=10, offset=10)
    assert len(first) == len(second) == 10
    assert not {e.event_id for e in first} & {e.event_id for e in second}
    assert [e.timestamp for e in first] == sorted((e.timestamp for e in first), reverse=True)
    assert len(query_events(session, limit=10**6)) == 1000  # page size is capped


def test_list_incidents_by_risk(loaded, session):
    rows = list_incidents(session)
    assert [r.risk_score for r in rows] == sorted((r.risk_score for r in rows), reverse=True)
    assert sum(r.alert_count for r in rows) == 20
    assert list_incidents(session, status="resolved") == []


def test_incident_detail_round_trip(loaded, session, sample_analysis):
    original = sample_analysis.incidents[0]
    detail = get_incident_detail(session, original.incident_id)
    assert detail.incident.alert_ids == original.alert_ids
    assert set(detail.incident.event_ids) == set(original.event_ids)
    assert detail.risk == sample_analysis.risk[original.incident_id]
    stored = {a.alert_id: a for a in detail.alerts}
    for alert in sample_analysis.alerts:
        if alert.alert_id in stored:
            assert stored[alert.alert_id] == alert  # lossless, including event order


def test_list_alerts_filters(loaded, session):
    assert len(list_alerts(session)) == 20
    assert {a.rule_id for a in list_alerts(session, severity="high")} >= {"BORU-AUTH-001"}


def test_resolve_incident_prefix(loaded, session, sample_analysis):
    full = sample_analysis.incidents[0].incident_id
    assert resolve_incident_id(session, full[:10]) == full
    with pytest.raises(NotFoundError, match="ambiguous"):
        resolve_incident_id(session, "inc_")
    with pytest.raises(NotFoundError, match="no incident"):
        resolve_incident_id(session, "inc_zzzz")
    with pytest.raises(NotFoundError):
        get_incident_detail(session, "inc_missing")


def test_sigma_rules_stored_in_catalogue(loaded, session):
    from boru.storage.models import RuleRow

    kinds = {r.rule_id: r.kind for r in session.query(RuleRow)}
    sigma = {rid for rid, kind in kinds.items() if kind == "sigma"}
    # Alerting Sigma rules only; building blocks (generate: false) raise no alerts.
    assert sigma == {
        "SIGMA-8a0985f3",
        "SIGMA-6fa0b384",
        "SIGMA-79d954e9",
        "SIGMA-25592143",
        "SIGMA-09b11652",
    }
    assert kinds["BORU-AUTH-001"] == "detection"
