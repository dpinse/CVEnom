from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text

from tests.conftest import TEST_DATABASE_URL  # noqa: F401  (rootdir import)

SCRATCH = "cvenom_mig_test"
EXPECTED = {"ix_story_published_brin", "ix_story_cve_link_cve_id"}
GEO_EXPECTED = {
    "ix_story_content_hash",
    "ix_geo_event_observed_at_brin",
    "ix_geo_event_country_kind",
    "uq_geo_event_source_external_id",
}


@pytest.fixture
def scratch_url(monkeypatch):
    admin = create_engine(TEST_DATABASE_URL, isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f"DROP DATABASE IF EXISTS {SCRATCH}"))
        c.execute(text(f"CREATE DATABASE {SCRATCH}"))
    url = TEST_DATABASE_URL.rsplit("/", 1)[0] + "/" + SCRATCH
    from cvenom.config import get_settings
    monkeypatch.setenv("DATABASE_URL", url)
    get_settings.cache_clear()
    yield url
    get_settings.cache_clear()
    with admin.connect() as c:
        c.execute(text(f"DROP DATABASE IF EXISTS {SCRATCH}"))
    admin.dispose()


def _indexes(url):
    eng = create_engine(url)
    with eng.connect() as c:
        names = {r[0] for r in c.execute(text("select indexname from pg_indexes where schemaname='public'"))}
    eng.dispose()
    return names


def test_migration_upgrade_and_downgrade(scratch_url):
    backend = Path(__file__).resolve().parents[1]
    cfg = Config(str(backend / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend / "migrations"))
    command.upgrade(cfg, "head")
    assert (EXPECTED | GEO_EXPECTED) <= _indexes(scratch_url)
    command.downgrade(cfg, "0001")
    after = _indexes(scratch_url)
    assert EXPECTED <= after
    assert not (GEO_EXPECTED & after)
    command.downgrade(cfg, "base")
    assert not (EXPECTED & _indexes(scratch_url))


AUTH_TABLES = ["app_user", "invite", "user_session", "user_session_used_refresh", "signing_key", "alert_event",
               "alert_rule", "alert_recipient", "alert_delivery", "mfa_ticket", "mfa_recovery_code"]
AUTH_EXPECTED = {
    "ix_alert_event_processed_created", "ix_alert_event_created_at_brin",
    "ix_alert_delivery_status_next_attempt", "uq_alert_delivery_rule_recipient_cve",
}


def _tables(url):
    eng = create_engine(url)
    with eng.connect() as c:
        names = {r[0] for r in c.execute(text("select tablename from pg_tables where schemaname='public'"))}
    eng.dispose()
    return names


def _cfg():
    backend = Path(__file__).resolve().parents[1]
    cfg = Config(str(backend / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend / "migrations"))
    return cfg


def test_auth_migration_up_down(scratch_url):
    cfg = _cfg()
    command.upgrade(cfg, "head")
    assert set(AUTH_TABLES) <= _tables(scratch_url)
    assert AUTH_EXPECTED <= _indexes(scratch_url)
    eng = create_engine(scratch_url)
    with eng.connect() as c:
        uq = {r[0] for r in c.execute(text("select conname from pg_constraint where contype='u'"))}
    eng.dispose()
    assert "uq_alert_delivery_rule_recipient_cve" in uq
    command.downgrade(cfg, "0002")
    assert not (set(AUTH_TABLES) & _tables(scratch_url))
    assert "geo_event" in _tables(scratch_url)


def test_auth_migration_matches_models(scratch_url):
    from cvenom.models import Base

    command.upgrade(_cfg(), "head")
    eng = create_engine(scratch_url)
    with eng.connect() as c:
        for name in AUTH_TABLES:
            table = Base.metadata.tables[name]
            cols = {
                r[0]: (r[1], r[2], r[3])
                for r in c.execute(text(
                    "select column_name, data_type, is_nullable, column_default "
                    "from information_schema.columns where table_name=:t"), {"t": name})
            }
            assert set(cols) == {col.name for col in table.columns}, name
            for col in table.columns:
                assert (cols[col.name][1] == "YES") == col.nullable, (name, col.name)
                if not col.primary_key:  # serial PKs carry an implicit nextval default
                    assert (cols[col.name][2] is not None) == (col.server_default is not None), (
                        name, col.name)
                dt = col.type.compile(dialect=eng.dialect).lower()
                got = cols[col.name][0]
                if dt.startswith("varchar"):
                    assert got == "character varying", (name, col.name)
                elif dt in ("timestamp with time zone", "jsonb", "uuid", "boolean", "integer",
                            "float", "text"):
                    expect = {"float": "double precision"}.get(dt, dt)
                    assert got == expect, (name, col.name, got)
            mig_idx = {r[0] for r in c.execute(text(
                "select indexname from pg_indexes where tablename=:t"), {"t": name})}
            assert {i.name for i in table.indexes} <= mig_idx, name
            mig_fk = c.execute(text(
                "select count(*) from pg_constraint where contype='f' "
                "and conrelid = cast(:t as regclass)"), {"t": name}).scalar()
            assert mig_fk == len({fk.constraint for fk in table.foreign_keys}), name
            mig_ondelete = sorted(r[0] for r in c.execute(text(
                "select confdeltype from pg_constraint where contype='f' "
                "and conrelid = cast(:t as regclass)"), {"t": name}))
            code = {"CASCADE": "c", "SET NULL": "n"}
            model_ondelete = sorted(code[fk.ondelete] for fk in table.foreign_keys)
            assert mig_ondelete == model_ondelete, name
            mig_ck = {r[0] for r in c.execute(text(
                "select conname from pg_constraint where contype='c' "
                "and conrelid = cast(:t as regclass)"), {"t": name})}
            model_ck = {x.name for x in table.constraints if x.__class__.__name__ == "CheckConstraint"}
            assert model_ck == mig_ck, name
            mig_uq = {r[0] for r in c.execute(text(
                "select conname from pg_constraint where contype='u' "
                "and conrelid = cast(:t as regclass)"), {"t": name})}
            model_uq = {x.name for x in table.constraints
                        if x.__class__.__name__ == "UniqueConstraint" and x.name}
            assert model_uq <= mig_uq, name
    eng.dispose()


def test_geo_migration_matches_model(scratch_url):
    from cvenom.models import GeoEvent

    backend = Path(__file__).resolve().parents[1]
    cfg = Config(str(backend / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend / "migrations"))
    command.upgrade(cfg, "head")
    eng = create_engine(scratch_url)
    with eng.connect() as c:
        cols = {
            r[0]: (r[1], r[2], r[3])
            for r in c.execute(text(
                "select column_name, data_type, is_nullable, column_default from information_schema.columns "
                "where table_name='geo_event'"))
        }
    eng.dispose()
    assert set(cols) == {c.name for c in GeoEvent.__table__.columns}
    for c in GeoEvent.__table__.columns:
        assert (cols[c.name][1] == "YES") == c.nullable, c.name
    assert cols["asn"][0] == "bigint"
    assert "now()" in cols["first_seen"][2]
    assert cols["magnitude"][2].startswith("'1'")
    assert cols["details"][2].startswith("'{}'")


def test_invite_purpose_migration(scratch_url):
    from sqlalchemy.exc import IntegrityError

    cfg = _cfg()
    command.upgrade(cfg, "0003")
    eng = create_engine(scratch_url)
    with eng.begin() as c:
        c.execute(text(
            "insert into invite (email, role, token_hash, expires_at) "
            "values ('old@example.com','member','h1', now())"))
    command.upgrade(cfg, "0004")
    with eng.begin() as c:
        row = c.execute(text("select purpose, created_at is not null from invite")).one()
        assert tuple(row) == ("invite", True)
        c.execute(text(
            "insert into invite (email, role, token_hash, expires_at, purpose) "
            "values ('r@example.com','member','h2', now(), 'reset')"))
    with pytest.raises(IntegrityError):
        with eng.begin() as c:
            c.execute(text(
                "insert into invite (email, role, token_hash, expires_at, purpose) "
                "values ('x@example.com','member','h3', now(), 'bogus')"))
    command.downgrade(cfg, "0003")
    with eng.connect() as c:
        cols = {r[0] for r in c.execute(text(
            "select column_name from information_schema.columns where table_name='invite'"))}
        left = c.execute(text("select email from invite")).scalars().all()
    eng.dispose()
    assert "purpose" not in cols and "created_at" not in cols
    assert left == ["old@example.com"]  # reset invites are dropped on downgrade


def test_kev_alerted_at_migration_backfill_and_model(scratch_url):
    from cvenom.models import Cve

    cfg = _cfg()
    command.upgrade(cfg, "0004")
    eng = create_engine(scratch_url)
    with eng.begin() as c:
        for cid in ("CVE-2026-0001", "CVE-2026-0002"):
            c.execute(text("insert into cve (cve_id, kev) values (:i, true)"), {"i": cid})
        c.execute(text(
            "insert into alert_event (type, cve_id, source) values "
            "('kev_added','CVE-2026-0001','cisa'), ('kev_added','CVE-2026-0001','vulncheck'), "
            "('cvss_min','CVE-2026-0002','nvd')"))
    command.upgrade(cfg, "0005")
    with eng.connect() as c:
        rows = dict(c.execute(text("select cve_id, kev_alerted_at is not null from cve")).all())
        col = c.execute(text(
            "select data_type, is_nullable, column_default from information_schema.columns "
            "where table_name='cve' and column_name='kev_alerted_at'")).one()
        cols = {r[0] for r in c.execute(text(
            "select column_name from information_schema.columns where table_name='cve'"))}
    assert rows == {"CVE-2026-0001": True, "CVE-2026-0002": False}  # only kev_added backfills
    assert tuple(col) == ("timestamp with time zone", "YES", None)
    # At 0005 the cve table is the head model minus the columns later revisions add.
    assert cols == {c.name for c in Cve.__table__.columns} - CVE_0006_COLS - CVE_LATER_COLS
    command.downgrade(cfg, "0004")
    with eng.connect() as c:
        cols = {r[0] for r in c.execute(text(
            "select column_name from information_schema.columns where table_name='cve'"))}
    eng.dispose()
    assert "kev_alerted_at" not in cols


CVE_0006_COLS = {
    "kev_name", "kev_action", "kev_due", "kev_ransomware", "kev_notes",
    "cvss_vector", "cvss_severity", "cwes", "references", "last_modified",
}
# added in 0008, 0012, 0019, 0024, 0025 and 0026
CVE_LATER_COLS = {"affected_versions", "pocs", "vendor_keys", "scored_at", "patched_at", "ssvc", "nuclei_url"}


def _load_0006():
    import importlib.util

    path = Path(__file__).resolve().parents[1] / "migrations" / "versions" / "0006_cve_details_onion_cleanup.py"
    spec = importlib.util.spec_from_file_location("mig_0006", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _columns(conn, table):
    return {
        r[0]: (r[1], r[2], r[3], r[4])
        for r in conn.execute(text(
            "select column_name, data_type, is_nullable, column_default, character_maximum_length "
            "from information_schema.columns where table_name=:t"), {"t": table})
    }


def test_migration_0006_cleanup(scratch_url):
    from cvenom.models import Cve, Story

    mig = _load_0006()
    assert (mig.revision, mig.down_revision) == ("0006", "0005")
    cfg = _cfg()
    command.upgrade(cfg, "0005")
    eng = create_engine(scratch_url)
    stories = {
        "rl_onion": ("ransomware.live", "http://lockbitxyz.onion/post/acme"),
        "rl_site": ("ransomware.live", "https://www.acme-victim.example/"),
        "rl_permalink": ("ransomware.live", "https://www.ransomware.live/id/YWNtZQ==@lockbit"),
        "news_onion": ("THN", "http://newsabc.onion/article"),
        "news_clear": ("THN", "https://thehackernews.com/2026/11/x.html"),
    }
    geo = {
        "g_onion": ("ransomware_live", "http://lockbitxyz.onion/post/acme"),
        "g_site": ("ransomware_live", "https://www.acme-victim.example/"),
        "g_permalink": ("ransomware_live", "https://www.ransomware.live/id/YWNtZQ==@lockbit"),
        "g_other_clear": ("shodan", "https://example.com/scan"),  # not ransomware_live: untouched
        # Not ransomware_live: only the ONION clause can null it (tests that clause alone).
        "g_other_onion": ("shodan", "http://x.onion/p"),
        "g_null": ("ransomware_live", None),
    }
    with eng.begin() as c:
        c.execute(text("insert into cve (cve_id) values ('CVE-2026-0001')"))
        for key, (source, url) in stories.items():
            sid = c.execute(text(
                "insert into story (url, content_hash, source, title, summary, published) "
                "values (:u, :h, :s, :t, '', now()) returning id"),
                {"u": url, "h": key, "s": source, "t": key}).scalar()
            c.execute(text("insert into story_cve_link (story_id, cve_id) values (:i, 'CVE-2026-0001')"),
                      {"i": sid})
        for key, (source, url) in geo.items():
            c.execute(text(
                "insert into geo_event (source, external_id, kind, observed_at, story_url) "
                "values (:s, :e, 'victim', now(), :u)"), {"s": source, "e": key, "u": url})

    command.upgrade(cfg, "0006")
    with eng.connect() as c:
        left = {r[0] for r in c.execute(text("select title from story"))}
        links = c.execute(text("select count(*) from story_cve_link")).scalar()
        geo_rows = dict(c.execute(text("select external_id, story_url from geo_event")).all())
        cve_cols = _columns(c, "cve")
        story_cols = _columns(c, "story")
        # The Postgres ONION regex matches the brief's URL cases (and spares the lookalikes).
        # It is narrower than validate_http_url: a bare "onion" host, multiple trailing dots
        # and percent/IDNA-encoded dots are not matched (the regex is kept verbatim, ruling R2).
        matches = {u: c.execute(text("select cast(:u as text) ~* :r"), {"u": u, "r": mig.ONION}).scalar()
                   for u in ("http://abcdef.onion/", "https://ABC.ONION/x", "http://abc.onion.:80/p",
                             "http://sub.abc.onion", "http://u@x.onion?q", "https://onion.example.com/",
                             "https://example.com/x.onion", "https://x.onionz.example/")}
    assert left == {"rl_permalink", "news_clear"}
    assert links == 2  # links of deleted stories cascade away
    assert geo_rows == {
        "g_onion": None, "g_site": None,
        "g_permalink": "https://www.ransomware.live/id/YWNtZQ==@lockbit",
        "g_other_clear": "https://example.com/scan", "g_other_onion": None, "g_null": None,
    }
    assert matches == {
        "http://abcdef.onion/": True, "https://ABC.ONION/x": True, "http://abc.onion.:80/p": True,
        "http://sub.abc.onion": True, "http://u@x.onion?q": True, "https://onion.example.com/": False,
        "https://example.com/x.onion": False, "https://x.onionz.example/": False,
    }
    # Schema matches the models (names, nullability, server defaults, types).
    assert set(cve_cols) == {col.name for col in Cve.__table__.columns} - CVE_LATER_COLS
    assert set(story_cols) == {col.name for col in Story.__table__.columns}
    for table, cols in ((Cve.__table__, cve_cols), (Story.__table__, story_cols)):
        for col in table.columns:
            if col.name in cols:
                assert (cols[col.name][1] == "YES") == col.nullable, col.name
    expect = {
        "kev_name": ("text", "YES", None, None), "kev_action": ("text", "YES", None, None),
        "kev_due": ("date", "YES", None, None), "kev_ransomware": ("boolean", "YES", None, None),
        "kev_notes": ("text", "YES", None, None),
        "cvss_vector": ("character varying", "YES", None, 255),
        "cvss_severity": ("character varying", "YES", None, 16),
        "last_modified": ("timestamp with time zone", "YES", None, None),
    }
    for name, want in expect.items():
        assert cve_cols[name] == want, name
    for name in ("cwes", "references"):
        assert cve_cols[name][:2] == ("jsonb", "NO") and cve_cols[name][2].startswith("'[]'"), name
    assert story_cols["details"][:2] == ("jsonb", "NO") and story_cols["details"][2].startswith("'{}'")

    command.downgrade(cfg, "0005")
    with eng.connect() as c:
        cve_after = set(_columns(c, "cve"))
        story_after = set(_columns(c, "story"))
        left_after = {r[0] for r in c.execute(text("select title from story"))}
    eng.dispose()
    assert not (CVE_0006_COLS & cve_after) and "details" not in story_after
    assert left_after == {"rl_permalink", "news_clear"}  # deleted rows are not restored


def test_migration_0006_on_empty_db(scratch_url):
    cfg = _cfg()
    command.upgrade(cfg, "0006")
    command.downgrade(cfg, "0005")
    command.upgrade(cfg, "0006")


def test_mfa_migration_revokes_live_sessions_and_round_trips(scratch_url):
    """0007: MFA columns/tables; every live session is revoked so each existing user
    (the first admin included) goes through enrollment at the next sign-in."""
    cfg = _cfg()
    command.upgrade(cfg, "0005")
    eng = create_engine(scratch_url)
    with eng.begin() as c:
        uid = c.execute(text(
            "insert into app_user (email, password_hash, role) values ('a@example.com','h','admin') "
            "returning id")).scalar()
        c.execute(text(
            "insert into user_session (id, user_id, refresh_hash, expires_at) values "
            "('00000000-0000-0000-0000-000000000001', :u, 'r1', now() + interval '1 day'), "
            "('00000000-0000-0000-0000-000000000002', :u, 'r2', now() + interval '1 day')"),
            {"u": uid})
        c.execute(text(
            "update user_session set revoked_at = '2020-01-01T00:00:00Z' where refresh_hash='r2'"))
    command.upgrade(cfg, "0007")
    with eng.connect() as c:
        rows = dict(c.execute(text(
            "select refresh_hash, revoked_at from user_session")).all())
        user = c.execute(text(
            "select mfa_secret_enc, mfa_enabled_at, mfa_last_step from app_user")).one()
        last_step_type = c.execute(text(
            "select data_type from information_schema.columns "
            "where table_name='app_user' and column_name='mfa_last_step'")).scalar()
    assert rows["r1"] is not None  # live session revoked
    assert rows["r2"].year == 2020  # an already-revoked session keeps its timestamp
    assert tuple(user) == (None, None, None)
    assert last_step_type == "bigint"
    assert {"mfa_ticket", "mfa_recovery_code"} <= _tables(scratch_url)
    command.downgrade(cfg, "-1")
    with eng.connect() as c:
        cols = {r[0] for r in c.execute(text(
            "select column_name from information_schema.columns where table_name='app_user'"))}
    eng.dispose()
    assert not ({"mfa_secret_enc", "mfa_enabled_at", "mfa_last_step"} & cols)
    assert not ({"mfa_ticket", "mfa_recovery_code"} & _tables(scratch_url))


def test_migration_0008_backfill_and_model(scratch_url):
    from cvenom.models import CveEvent

    cfg = _cfg()
    command.upgrade(cfg, "0007")
    eng = create_engine(scratch_url)
    with eng.begin() as c:
        c.execute(text(
            "insert into cve (cve_id, published, kev, kev_added, kev_source, poc_badge, affected, summary) "
            "values ('CVE-2026-0001', '2026-10-01T00:00:00Z', true, '2026-10-05', 'cisa', false, '[]', '')"))
        c.execute(text(
            "insert into story (id, url, content_hash, source, title, summary, published, details) values "
            "(1, 'https://x/late', 'h1', 'THN', 'late', 's', '2026-10-09T00:00:00Z', '{}'),"
            "(2, 'https://x/early', 'h2', 'BC', 'early', 's', '2026-10-07T00:00:00Z', '{}')"))
        c.execute(text(
            "insert into story_cve_link (story_id, cve_id) values (1, 'CVE-2026-0001'), (2, 'CVE-2026-0001')"))
    command.upgrade(cfg, "0008")
    with eng.connect() as c:
        rows = {r[0]: (r[1], str(r[2]), r[3]) for r in c.execute(text(
            "select kind, source, occurred_at at time zone 'UTC', detail from cve_event"))}
        cols = {
            r[0]: (r[1], r[2], r[3])
            for r in c.execute(text(
                "select column_name, data_type, is_nullable, column_default from information_schema.columns "
                "where table_name='cve_event'"))
        }
        av = c.execute(text("select column_name, is_nullable, column_default from information_schema.columns "
                            "where table_name='cve' and column_name='affected_versions'")).one()
    assert set(rows) == {"published", "kev_added", "first_news"}
    assert rows["published"][:2] == ("NVD", "2026-10-01 00:00:00")
    assert rows["kev_added"][:2] == ("CISA KEV", "2026-10-05 00:00:00")
    assert rows["first_news"][:2] == ("BC", "2026-10-07 00:00:00")
    assert rows["first_news"][2] == {"title": "early", "url": "https://x/early"}
    assert set(cols) == {c.name for c in CveEvent.__table__.columns}
    for col in CveEvent.__table__.columns:
        assert (cols[col.name][1] == "YES") == col.nullable, col.name
    assert "now()" in cols["created_at"][2]
    assert cols["detail"][2].startswith("'{}'")
    assert av[1] == "NO" and av[2].startswith("'[]'")
    command.downgrade(cfg, "0007")
    with eng.connect() as c:
        assert c.execute(text("select to_regclass('cve_event')")).scalar() is None
        assert not c.execute(text("select 1 from information_schema.columns "
                                  "where table_name='cve' and column_name='affected_versions'")).first()
    eng.dispose()


def test_migration_0009_kev_added_partial_index_round_trips(scratch_url):
    cfg = _cfg()
    command.upgrade(cfg, "0008")
    eng = create_engine(scratch_url)
    q = "select indexdef from pg_indexes where indexname='ix_cve_kev_added'"
    with eng.connect() as c:
        assert c.execute(text(q)).first() is None
    command.upgrade(cfg, "0009")
    with eng.connect() as c:
        d = c.execute(text(q)).scalar()
    assert d and "(kev_added)" in d and "WHERE kev" in d
    command.downgrade(cfg, "0008")
    with eng.connect() as c:
        assert c.execute(text(q)).first() is None
    command.upgrade(cfg, "0009")
    eng.dispose()


def test_migration_0023_indexes_match_the_queries(scratch_url):
    """The old "WHERE kev" partial index was never used: the queries say "kev IS true"."""
    from datetime import UTC, datetime

    from sqlalchemy import select

    from cvenom.models import Cve
    from cvenom.readmodels import exploited_since, fresh_since, kev_due_within

    cfg = _cfg()
    command.upgrade(cfg, "head")
    eng = create_engine(scratch_url)
    now = datetime(2026, 12, 13, tzinfo=UTC)
    try:
        with eng.connect() as c:
            c.execute(text("set enable_seqscan = off"))
            for pred, index in (
                (exploited_since(now, 7), "ix_cve_kev_added"),
                (kev_due_within(now), "ix_cve_kev_added"),
                (fresh_since(now, 7), "ix_cve_published"),
                (text("affected @> '[\"x\"]'"), "ix_cve_affected"),
                (text("affected_versions @> '[\"x\"]'"), "ix_cve_affected_versions"),
                (text("cwes @> '[\"x\"]'"), "ix_cve_cwes"),
            ):
                sql = select(Cve.cve_id).where(pred).compile(eng, compile_kwargs={"literal_binds": True})
                plan = "\n".join(c.exec_driver_sql(f"explain {sql}").scalars())
                assert f"{index} " in plan, plan
    finally:
        eng.dispose()
    command.downgrade(cfg, "0022")
    assert "ix_cve_published_brin" in _indexes(scratch_url)
    command.upgrade(cfg, "head")


def test_migration_0011_patch_from_nvd_refs(scratch_url):
    cfg = _cfg()
    command.upgrade(cfg, "0010")
    eng = create_engine(scratch_url)
    rows = {
        # id: (patch_available before, references)
        "CVE-2026-0001": ("null", '[{"url": "https://v/a", "tags": ["Patch", "Vendor Advisory"]}]'),
        "CVE-2026-0002": ("null", '[{"url": "https://v/b", "tags": ["Third Party Advisory"]}]'),
        "CVE-2026-0003": ("false", '[{"url": "https://v/c", "tags": ["Patch"]}]'),
        "CVE-2026-0004": ("null", '[]'),
        "CVE-2026-0005": ("null", '[{"url": "https://v/e", "tags": "Patch"}, "junk"]'),
    }
    with eng.begin() as c:
        for cve_id, (patch, refs) in rows.items():
            c.execute(text(
                "insert into cve (cve_id, kev, poc_badge, affected, summary, patch_available, \"references\") "
                f"values (:id, false, false, '[]', '', {patch}, cast(:refs as jsonb))"), {"id": cve_id, "refs": refs})
    command.upgrade(cfg, "0011")
    with eng.connect() as c:
        got = dict(c.execute(text("select cve_id, patch_available from cve")).all())
    assert got == {
        "CVE-2026-0001": True,
        "CVE-2026-0002": None,   # no Patch tag: stays unknown
        "CVE-2026-0003": True,   # True wins over False, as in upsert_cve
        "CVE-2026-0004": None,
        "CVE-2026-0005": None,   # malformed tags/entries are skipped, not an error
    }
    command.downgrade(cfg, "0010")
    eng.dispose()


def test_migration_0012_pocs_column_and_poc_github_etag_reset(scratch_url):
    cfg = _cfg()
    command.upgrade(cfg, "0011")
    eng = create_engine(scratch_url)
    with eng.begin() as c:
        c.execute(text("insert into cve (cve_id, kev, poc_badge, affected, summary) "
                       "values ('CVE-2026-0001', false, true, '[]', '')"))
        c.execute(text("insert into collector_run (collector, state) values "
                       "('poc_github', '{\"etag\": \"W/x\", \"seen\": [\"CVE-2026-0001\"]}'),"
                       "('metasploit', '{\"etag\": \"W/y\"}')"))
    command.upgrade(cfg, "0012")
    with eng.connect() as c:
        assert c.execute(text("select pocs from cve")).scalar() == []
        state = dict(c.execute(text("select collector, state from collector_run")).all())
    # Only poc_github forgets its ETag (so it refetches and fills pocs); its seen-set is kept.
    assert state == {"poc_github": {"seen": ["CVE-2026-0001"]}, "metasploit": {"etag": "W/y"}}
    command.downgrade(cfg, "0011")
    with eng.connect() as c:
        assert not c.execute(text("select 1 from information_schema.columns "
                                  "where table_name='cve' and column_name='pocs'")).first()
    eng.dispose()


def test_migration_0013_patch_from_fixed_versions(scratch_url):
    cfg = _cfg()
    command.upgrade(cfg, "0012")
    eng = create_engine(scratch_url)
    rows = {
        "CVE-2026-0001": '[{"product": "camel", "fixed": "4.14.6", "source": "NVD"}]',
        "CVE-2026-0002": '[{"product": ".net", "introduced": "4.8", "last_affected": "4.8", "fixed": null, "source": "NVD"}]',
        "CVE-2026-0003": '[{"product": "x", "fixed": "", "source": "NVD"}, "junk"]',
        "CVE-2026-0004": '[]',
    }
    with eng.begin() as c:
        for cve_id, versions in rows.items():
            c.execute(text("insert into cve (cve_id, kev, poc_badge, affected, summary, affected_versions) "
                           "values (:id, false, false, '[]', '', cast(:v as jsonb))"), {"id": cve_id, "v": versions})
    command.upgrade(cfg, "0013")
    with eng.connect() as c:
        got = dict(c.execute(text("select cve_id, patch_available from cve")).all())
    assert got == {"CVE-2026-0001": True, "CVE-2026-0002": None, "CVE-2026-0003": None, "CVE-2026-0004": None}
    command.downgrade(cfg, "0012")
    eng.dispose()


def test_migration_0014_drops_epss_crossed_events_only(scratch_url):
    cfg = _cfg()
    command.upgrade(cfg, "0013")
    eng = create_engine(scratch_url)
    with eng.begin() as c:
        c.execute(text("insert into cve (cve_id, kev, poc_badge, affected, summary) "
                       "values ('CVE-2021-44228', true, true, '[]', '')"))
        c.execute(text("insert into cve_event (cve_id, kind, occurred_at, source, detail) values "
                       "('CVE-2021-44228', 'epss_crossed', '2026-12-11', 'FIRST EPSS', '{}'),"
                       "('CVE-2021-44228', 'kev_added', '2021-12-10', 'CISA KEV', '{}')"))
    command.upgrade(cfg, "0014")
    with eng.connect() as c:
        assert [r[0] for r in c.execute(text("select kind from cve_event"))] == ["kev_added"]
    command.downgrade(cfg, "0013")
    eng.dispose()


def test_migration_0015_drops_only_pre_publication_poc_in_github_dates(scratch_url):
    cfg = _cfg()
    command.upgrade(cfg, "0014")
    eng = create_engine(scratch_url)
    with eng.begin() as c:
        c.execute(text("insert into cve (cve_id, kev, poc_badge, affected, summary, published) values "
                       "('CVE-2026-0001', true, true, '[]', '', '2026-12-08'),"
                       "('CVE-2026-0002', true, true, '[]', '', '2026-12-08'),"
                       "('CVE-2026-0003', true, true, '[]', '', null)"))
        c.execute(text("insert into cve_event (cve_id, kind, occurred_at, source, detail) values "
                       "('CVE-2026-0001', 'poc_published', '2026-04-18', 'PoC-in-GitHub', '{}'),"  # reused repo
                       "('CVE-2026-0001', 'poc_published', '2026-04-18', 'Metasploit', '{}'),"  # own date: kept
                       "('CVE-2026-0002', 'poc_published', '2026-11-20', 'PoC-in-GitHub', '{}'),"  # within 30 days
                       "('CVE-2026-0003', 'poc_published', '2020-01-01', 'PoC-in-GitHub', '{}')"))  # no anchor
    command.upgrade(cfg, "0015")
    with eng.connect() as c:
        left = sorted(c.execute(text("select cve_id, source from cve_event")).all())
    assert left == [("CVE-2026-0001", "Metasploit"), ("CVE-2026-0002", "PoC-in-GitHub"),
                    ("CVE-2026-0003", "PoC-in-GitHub")]
    command.downgrade(cfg, "0014")
    eng.dispose()


def test_migrations_0017_0018_search_uses_trigram_indexes(scratch_url):
    from datetime import UTC, datetime

    from sqlalchemy import select
    from sqlalchemy.dialects import postgresql

    from cvenom.models import Cve
    from cvenom.readmodels import cve_search_filters

    cfg = _cfg()
    command.upgrade(cfg, "0018")
    trgm = {"ix_cve_id_trgm", "ix_cve_summary_trgm", "ix_cve_kev_name_trgm", "ix_cve_affected_trgm",
            "ix_cve_pocs_trgm", "ix_cve_event_detail_trgm", "ix_story_title_trgm"}
    assert trgm <= _indexes(scratch_url)
    stmt = select(Cve.cve_id).where(*cve_search_filters(datetime.now(UTC), q="log4j", hidden=frozenset()))
    sql = str(stmt.compile(dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True}))
    eng = create_engine(scratch_url)
    with eng.connect() as c:
        c.execute(text("SET enable_seqscan = off"))  # empty table: force the planner to show what it can use
        plan = "\n".join(r[0] for r in c.execute(text("EXPLAIN " + sql)))
    eng.dispose()
    for name in trgm - {"ix_cve_event_detail_trgm"}:
        assert name in plan, plan
    # Either is an index path; the planner may prefer kind='poc_published' on a small table.
    assert "ix_cve_event_detail_trgm" in plan or "ix_cve_event_kind_occurred_at" in plan, plan
    command.downgrade(cfg, "0016")
    assert not (trgm & _indexes(scratch_url))
    command.upgrade(cfg, "head")


def test_migration_0022_adds_package_keys_and_the_chain_reverses(scratch_url):
    backend = Path(__file__).resolve().parents[1]
    cfg = Config(str(backend / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend / "migrations"))
    command.upgrade(cfg, "0021")
    eng = create_engine(scratch_url)
    try:
        with eng.begin() as c:
            c.execute(text(
                "insert into cve (cve_id, vendor_keys, affected_versions) values ('CVE-2026-0001', '{acme}', "
                "'[{\"source\": \"OSV\", \"ecosystem\": \"npm\", \"product\": \"lodash\", \"vendor\": null}]')"))
        command.upgrade(cfg, "0022")
        with eng.connect() as c:
            assert c.scalar(text("select vendor_keys from cve")) == ["acme", "npm:lodash"]
        command.downgrade(cfg, "0018")
        command.upgrade(cfg, "head")
    finally:
        eng.dispose()


def test_migration_0019_backfills_vendor_keys_and_round_trips(scratch_url):
    backend = Path(__file__).resolve().parents[1]
    cfg = Config(str(backend / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend / "migrations"))
    command.upgrade(cfg, "0018")
    eng = create_engine(scratch_url)
    try:
        with eng.begin() as c:
            c.execute(text(
                "insert into cve (cve_id, affected_versions, \"references\") values "
                "('CVE-2026-0001', '[{\"vendor\": \"fortinet\", \"product\": \"fortios\"}]', '[]'), "
                "('CVE-2026-0002', '[]', '[{\"url\": \"https://msrc.microsoft.com/x\", \"tags\": []}]'), "
                "('CVE-2026-0003', '[]', '[]')"))
        command.upgrade(cfg, "0019")
        with eng.connect() as c:
            rows = dict(c.execute(text("select cve_id, vendor_keys from cve")).all())
        assert rows == {
            "CVE-2026-0001": ["fortinet", "fortinet:fortios"], "CVE-2026-0002": ["microsoft"], "CVE-2026-0003": []}
        command.downgrade(cfg, "0018")
        assert "ix_cve_vendor_keys" not in _indexes(scratch_url)
    finally:
        eng.dispose()
