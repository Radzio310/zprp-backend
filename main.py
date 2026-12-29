# main.py

import asyncio
from datetime import datetime, timedelta, timezone
import os
from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from slowapi import Limiter, _rate_limit_exceeded_handler
from jose import JWTError, jwt
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from slowapi.util import get_remote_address
from cryptography.hazmat.primitives import serialization
import logging
from fastapi import Security
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
import base64
import httpx
import re
import unicodedata
from collections import Counter, defaultdict

from app.deps import get_rsa_keys, get_settings
from app.auth import router as auth_router
from app.proxy import router as proxy_router
from app.edit_judge import router as edit_router
from app.proel_token import router as proel_token_router
from app.official_role import router as official_role_router
from app.edit_photo import router as edit_photo_router
from app.offtime import router as offtime_router
from app.zprp_unavailability import (
    admin_router as zprp_unavailability_admin_router,
    public_router as zprp_unavailability_router,
    run_overlap_mail_scheduler,
)
from app.delegate import router as delegate_router
from app.delegate_evaluations import (
    admin_router as delegate_evaluations_admin_router,
    router as delegate_evaluations_router,
)
from app.judge_documents import router as judge_documents_router
from app.national_distances import router as national_distances_router
from app.results import router as results_router
from app.calendar import router as calendar_router
from app.calendar_secondary_routes import router as calendar_secondary_router
from app.calendar_feeds import router as calendar_feeds_router
from app.calendar_auto_sync import router as calendar_auto_sync_router, run_calendar_auto_sync
from app.calendar_refresh_errors import install_google_refresh_handlers
from app.silesia import router as silesia_router
from app.admin import router as admin_router
from app.training import router as training_router
from app.training_runs import router as training_runs_router
from app.scorekeeper import router as scorekeeper_router
from app.training_spk import (
    admin_router as training_spk_admin_router,
    router as training_spk_router,
)
from app.match_market import router as match_market_router
from app.match_market_crew import router as match_market_crew_router
from app.match_market_crew_suggest import router as match_market_crew_suggest_router
from app.match_bombs import router as match_bombs_router
from app.match_bombs import panel_router as match_bombs_panel_router
from app.reports import router as reports_router
from app.login_records import repair_shared_photos, router as login_records_router
from app.privacy_consents import router as privacy_consents_router
from app.proel import router as proel_router
from app.proel_zprp import router as proel_zprp_router, close_upstream_client as close_proel_zprp_client
from app.proel_zprp_batch import router as proel_zprp_batch_router
from app.proel_archive import router as proel_archive_router
from app.proel_journal import router as proel_journal_router
from app.proel_evidence import router as proel_evidence_router
from app.proel_match_history import router as proel_match_history_router
from app.proel_stats import router as proel_stats_router
from app.proel_exam_snapshot import router as proel_exam_snapshot_router
from app.proel_users.users import router as proel_users_router
from app.proel_users.auth_email import router as proel_users_auth_email_router
from app.proel_users.password_reset_email import router as proel_users_password_reset_router
from app.server_matches import router as matches_router
from app.partner_offtimes import router as partner_offtimes_router
from app.short_result_records import router as short_result_records_router
from app.extra_reports import (
    admin_router as extra_report_admin_router,
    router as extra_report_router,
)
from app.young_referees import router as young_referees_router
from app.course_cert import router as course_cert_router
from app.young_rating_drafts import router as young_rating_drafts_router
from app.agent_docs import router as agent_docs_router
from app.agent_chat import router as agent_chat_router
from app.upload_protocol import router as upload_protocol_router
from app.protocol_convert import router as protocol_convert_router
from app.password_change import router as password_change_router
from app.baza_web import router as baza_web_router
from app.referee_onboarding import router as referee_onboarding_router
from app.zprp_report_snapshots import router as zprp_report_snapshots_router
from app.atlas_routes import router as atlas_router
from app.province_judges import router as province_judges_router
from app.badges import router as badges_router
from app.baza_vips import router as baza_vips_router
from app.central_rates import ensure_intl_categories, router as central_rates_router, seed_central_rates
from app.distance_table_seed import promote_official_distance_tables
from app.province_settlements import (
    router as province_settlements_router,
    stats_router as province_stats_router,
)
from app.province_settlement_sync import refresh_province, run_settlement_sync_scheduler
from app.province_settlement_pdf import router as province_settlement_pdf_router
from app.province_settlement_periods import router as province_settlement_periods_router
from app.province_settlement_splits import router as province_settlement_splits_router
from app.province_settlement_register import router as province_settlement_register_router
from app.province_settlement_accounting import router as province_settlement_accounting_router
from app.province_settlement_exclusions import router as province_settlement_exclusions_router
from app.province_settlement_trips import router as province_settlement_trips_router
from app.province_assignments import router as province_assignments_router
from app.province_assignment_auto import router as province_assignment_auto_router
from app.province_assignment_board import router as province_assignment_board_router
from app.obsada_view import router as obsada_view_router
from app.zprp_archive import router as province_archive_router, run_archive_scheduler
from app.assignment_insights import router as province_insights_router, run_insights_scheduler
from app.province_club_budgets import router as province_club_budgets_router, seed_default_budgets
from app.province_club_splits import router as province_club_splits_router
from app.province_clubs import router as province_clubs_router
from app.club_report import router as club_report_router
from app.province_tournament_hosts import router as province_tournament_hosts_router
from app.province_invoices import router as province_invoices_router
from app.province_manual_charges import router as province_manual_charges_router
from app.province_manual_people import router as province_manual_people_router
from app.province_settlement_homes import router as province_settlement_homes_router
from app.province_alerts import router as province_alerts_router, start_alert_scheduler, stop_alert_scheduler
from app.district_alerts import (
    router as district_alerts_router,
    start_district_alert_scheduler,
    stop_district_alert_scheduler,
)
from app.province_clubs_sync import run_clubs_sync_scheduler
from app.province_events import router as province_events_router
from app.province_judge_status import router as province_judge_status_router
from app.exams import router as exams_router
from app.exam_live import router as exam_live_router
from app.exam_web import router as exam_web_router
from app.exam_results import router as exam_results_router
from app.exam_public import router as exam_public_router
from app.district_forms import router as district_forms_router
from app.district_forms_public import router as district_forms_public_router
from app.exam_stats import router as exam_stats_router
from app.event_links import router as event_links_router
from app.province_travel import router as province_travel_router
from app.province_stats_export import router as province_stats_export_router
from app.joomla_tables_sync import router as joomla_tables_router, run_joomla_tables_scheduler
from app.province_manual_matches import (
    router as province_manual_matches_router,
    seed_from_file as seed_manual_matches,
)
from app.mentor_grades import router as mentor_grades_router
from app.game_scores import router as game_scores_router
from app.signatures import router as signatures_router
from app.board import router as board_router
from app.release_stories import router as release_stories_router
from app.public_stats import router as public_stats_router
from app.zprp_public.api import (
    admin_router as handball_sync_admin_router,
    router as handball_public_router,
)
from app.zprp_public.portal import router as handball_portal_router
from app.zprp_public.live import router as handball_live_router
from app.zprp_public.friendly import router as handball_friendly_router
from app.zprp_public.events import router as handball_events_router, admin_router as handball_events_admin_router, run_events_scheduler
from app.zprp_public.extras import router as handball_round3_router
from app.zprp_public.crest import router as handball_crest_router
from app.zprp_public.stats import router as handball_stats_router, run_stats_scheduler
from app.client_errors import admin_router as client_errors_admin_router, router as client_errors_router
from app.backup_status import router as backup_status_router
from app.zprp_public.sync import run_zprp_public_scheduler
from app.zprp_public.history import run_history_scheduler
from app.streams.routes import admin_router as handball_streams_admin_router, router as handball_streams_router
from app.streams.worker import run_streams_scheduler
from app.pod_reka import admin_router as pod_reka_admin_router, ensure_pod_reka_defaults, router as pod_reka_router

from app.zprp.schedule import router as schedule_router
from app.zprp.competitions import router as competitions_router
from app.zprp.officials import router as officials_router
from app.zprp.stats import router as zprp_stats_router
from app.zprp.assignments import router as assignments_router
from app.zprp.round_windows import router as round_windows_router
from app.assignment_drafts import router as assignment_drafts_router

# -------------------------
# BEACH routers
# -------------------------
from app.beach.badges import router as beach_badges_router
from app.beach.users import router as beach_users_router
from app.beach.admins import router as beach_admins_router
from app.beach.tournaments import router as beach_tournaments_router
from app.beach.versions import router as beach_versions_router
from app.beach.teams import router as beach_teams_router, run_beach_teams_sync_scheduler, run_beach_medical_check_scheduler
from app.beach.verification import router as beach_verification_router
from app.beach.availability import router as beach_availability_router
from app.beach.beach_proel import router as beach_proel_router
from app.beach.guidelines import router as beach_guidelines_router
from app.beach.standings import router as beach_standings_router, run_standings_sync_team_names_scheduler
from app.beach.reports import router as beach_reports_router
from app.beach.password_reset import router as beach_password_reset_router
from app.beach.notifications import router as beach_notifications_router
from app.beach.notifications import cleanup_expired_notifications
from app.beach.notification_generator import run_notification_generator
from app.beach.app_settings import router as beach_app_settings_router
from app.beach.schedule_pdf import router as beach_schedule_pdf_router
from app.beach.protocol import router as beach_protocol_router
from app.beach.final_report import router as beach_final_report_router
from app.beach.daily_report import router as beach_daily_report_router
from app.beach.disqualifications_report import router as beach_disq_report_router
from app.beach.announcements_report import router as beach_announcements_report_router
from app.beach.organizational_report import router as beach_organizational_report_router
from app.beach.standings_report import router as beach_standings_report_router
from app.beach.settlements_pdf import router as beach_settlements_pdf_router
from app.beach.season_pdf import router as beach_season_pdf_router
from app.beach.custom_team_templates import router as beach_custom_team_templates_router
from app.beach.activity_log import router as beach_activity_log_router
from app.beach.calendar import router as beach_calendar_router
from app.beach.tutorials import router as beach_tutorials_router
from app.beach.mvp_votes import router as beach_mvp_votes_router
from app.beach.final_survey import router as beach_final_survey_router
from app.beach.auth_email import router as beach_auth_email_router
from app.beach.brevo_webhook import router as beach_brevo_webhook_router
from app.beach.password_reset_email import router as beach_password_reset_email_router
from app.beach.score import router as beach_score_router
from app.beach.mp_appearances import (
    freeze_due_protocol_snapshots,
    router as beach_mp_appearances_router,
    run_mp_historical_backfill,
    run_mp_snapshot_scheduler,
)

# NEW: push router + scheduler
from app.push.push import router as push_router
from app.push.scheduler import run_push_scheduler
from app.push.deploy_test_notifications import run_deploy_test_notifications
from app.province_match_monitor import run_province_match_monitor
from app.province_offtime_sync import run_province_offtime_sync
from app.calendar_feed_sync import run_calendar_feed_sync
from app.proel_snapshots import (
    router as proel_snapshots_router,
    run_snapshot_cleanup,
)

from app.db import database, saved_matches, short_result_records, login_records, province_judges, json_files, push_schedules, signatures, board_posts, assignment_drafts, province_match_events, province_match_sync_runs

app = FastAPI(title="BAZA - API")

# Bramka klucza klienta (app/client_key_guard.py): dodana PRZED CORS, więc CORS
# ją owija - preflight i odpowiedź 401 mają nagłówki CORS. Bez CLIENT_KEYS
# w env jest wyłączona (nic się nie zmienia).
from app.client_key_guard import ClientKeyMiddleware, router as client_key_router
# Tryb prezentacji (app/presentation_middleware.py): dodany PRZED bramką klucza,
# więc leży POD nią - bramka i CORS obsługują też udawane odpowiedzi. Przy
# wyłączonym trybie przepuszcza wszystko bez czytania treści żądania.
from app.presentation_middleware import PresentationMiddleware
app.add_middleware(PresentationMiddleware)
app.add_middleware(ClientKeyMiddleware)

_CORS_ORIGINS = [
        "http://localhost:8081",
        "http://127.0.0.1:8081",
        "https://baza-web-two.vercel.app",
        # Domena BAZA pod Ręką (Vercel, ten sam projekt co panel); apex przekierowuje na www.
        "https://bazapodreka.app",
        "https://www.bazapodreka.app",
        # Strona produktu (Hostinger) czyta `GET /public/baza-stats` z przeglądarki.
        "https://bazaapp.online",
        "https://www.bazaapp.online",
    ]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    # BAZA_web czyta ETag tabeli odległości ZPRP (`/national-distances/pairs`)
    # i odsyła go w If-None-Match - bez tego przeglądarka go nie widzi.
    expose_headers=["ETag"],
)

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_middleware(SlowAPIMiddleware)
from app import loop_lag as _loop_lag
app.add_middleware(_loop_lag.RequestNoteMiddleware)
# Metryki ruchu (app/ops_metrics.py): liczniki w pamięci, zrzut do bazy raz na minutę.
from app import ops_metrics as _ops_metrics
app.add_middleware(_ops_metrics.OpsMetricsMiddleware)
# Odpowiedzi JSON (np. /silesia/offtimes/all) idą skompresowane; małe zostają bez zmian.
app.add_middleware(GZipMiddleware, minimum_size=1024)
app.include_router(_loop_lag.make_router())
app.include_router(_ops_metrics.router)
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
install_google_refresh_handlers(app)

@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    """Koperta błędu.

    Klucz "error" zostaje dokładnie taki, jaki był — BAZA_web i starsze
    ekrany na nim stoją. Dokładamy natomiast PŁASKO zawartość `detail`, gdy
    jest słownikiem, bo bez tego kod błędu jest nieczytelny dla aplikacji:
    `utils/proel.ts:26` robi `payload.detail ?? payload`, więc przy
    `HTTPException(409, detail={"code": "MATCH_EXISTS", ...})` widzi
    `{"error": {...}}`, a `d.code` jest wtedy `undefined` i `error.code`
    ląduje jako CAŁY obiekt. Skutek: każde porównanie
    `err.code === "MATCH_APPROVED"` w aplikacji jest dziś martwe.

    Po tej zmianie `code`/`message` są na wierzchu, więc odzyskują sens także
    aplikacje, których nikt nie zaktualizował.
    """
    content: dict = {"error": exc.detail}
    if isinstance(exc.detail, dict):
        # nie pozwalamy nadpisać samego "error"
        content.update({k: v for k, v in exc.detail.items() if k != "error"})
        # Wyjątek może wprost wskazać kod jako napis w "error" (np. BASTION_AUTH_REQUIRED w Trybunie).
        if isinstance(getattr(exc, "error_code", None), str):
            content["error"] = exc.error_code
    return JSONResponse(status_code=exc.status_code, content=content)

SERVER_ERROR_MESSAGE = "Serwer BAZY ma krótką przerwę. Spróbuj ponownie za chwilę."


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    """Niezłapany wyjątek: czysty JSON zamiast strony awarii platformy.

    Starlette trzyma ten handler w ServerErrorMiddleware, czyli NA ZEWNĄTRZ
    CORSMiddleware, więc nagłówków CORS trzeba dołożyć tu ręcznie (inaczej
    przeglądarka widzi 500 jako błąd sieci). HTTPException i RateLimitExceeded
    mają własne handlery i tu nie trafiają. Traceback idzie tylko do logów.
    """
    logger.error(
        "Niezłapany wyjątek: %s %s", request.method, request.url.path,
        exc_info=(type(exc), exc, exc.__traceback__),
    )
    headers: dict = {}
    origin = request.headers.get("origin")
    if origin and origin in _CORS_ORIGINS:
        headers["Access-Control-Allow-Origin"] = origin
        headers["Access-Control-Allow-Credentials"] = "true"
        headers["Vary"] = "Origin"
    return JSONResponse(
        status_code=500,
        content={"error": SERVER_ERROR_MESSAGE, "code": "SERVER_ERROR", "message": SERVER_ERROR_MESSAGE},
        headers=headers,
    )

# -------------------------
# Static files (Railway Volume)
# -------------------------
RAILWAY_VOLUME_MOUNT_PATH = os.getenv("RAILWAY_VOLUME_MOUNT_PATH")  # np. "/data"
STATIC_DIR = (
    os.path.join(RAILWAY_VOLUME_MOUNT_PATH, "static")
    if RAILWAY_VOLUME_MOUNT_PATH
    else os.path.join(os.path.dirname(__file__), "static")
)

os.makedirs(STATIC_DIR, exist_ok=True)
class _CachedStaticFiles(StaticFiles):
    """Pliki o nazwie UUID (grafiki i miniatury ogłoszeń) nigdy nie są podmieniane
    pod tą samą nazwą (nowa grafika = nowy UUID), więc cache może być wieczny.
    Reszta /static/ zostaje bez zmian."""

    _UUID_NAME = re.compile(
        r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(_thumb)?\.\w+$"
    )

    def file_response(self, full_path, stat_result, scope, status_code=200):
        resp = super().file_response(full_path, stat_result, scope, status_code)
        if self._UUID_NAME.match(os.path.basename(str(full_path))):
            resp.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        return resp


app.mount("/static", _CachedStaticFiles(directory=STATIC_DIR), name="static")


app.include_router(auth_router)
app.include_router(client_key_router)
from app.presentation import router as presentation_router
from app.province_me import router as province_me_router
app.include_router(presentation_router)
app.include_router(province_me_router)
app.include_router(proxy_router)
app.include_router(edit_router)
# Przełącznik tokenu ProEl przy meczu. Stoi przy rodzinie akcji ZPRP
# wykonywanych z poświadczeń sędziego (edycja danych, niedyspozycyjność).
app.include_router(proel_token_router)
from app.zprp_details import public_router as zprp_details_router
app.include_router(zprp_details_router)
app.include_router(official_role_router)
app.include_router(edit_photo_router)
app.include_router(offtime_router)
app.include_router(zprp_unavailability_router)
app.include_router(zprp_unavailability_admin_router)
app.include_router(delegate_router)
app.include_router(delegate_evaluations_router)
app.include_router(delegate_evaluations_admin_router)
app.include_router(judge_documents_router)
app.include_router(national_distances_router)
app.include_router(results_router)
# Kalendarze sędziego PRZED trasami Google: `/calendar/events/{match_id:path}`
# z tamtego routera złapałoby ścieżkę `/calendar/feeds/...`.
app.include_router(calendar_feeds_router)
# Kalendarz w tle (2.1.8) - też przed `/calendar/events/{match_id:path}`.
app.include_router(calendar_auto_sync_router)
app.include_router(calendar_router)
app.include_router(calendar_secondary_router)
app.include_router(silesia_router)
app.include_router(admin_router)
app.include_router(training_router)
app.include_router(training_runs_router)
app.include_router(scorekeeper_router)
app.include_router(training_spk_router)
app.include_router(training_spk_admin_router)
# Giełda meczów. Własny prefiks `/match-market`, więc nie wchodzi pod żaden
# catch-all - kolejność nie ma tu znaczenia, ale trzyma się rodziny modułów BAZA.
app.include_router(match_market_router)
app.include_router(match_market_crew_router)
app.include_router(match_market_crew_suggest_router)
app.include_router(match_bombs_router)
app.include_router(match_bombs_panel_router)
app.include_router(reports_router)
app.include_router(login_records_router)
app.include_router(privacy_consents_router)
# „Wczytaj składy" (02.11.2026): `/matches/lineup/...` - przed `matches_router` i przed catch-allami ProEla.
from app.lineup_read import router as lineup_read_router
app.include_router(lineup_read_router)
# UWAGA na kolejność: app/proel.py ma catch-all `GET /proel/{match_number:path}`,
# więc każdy router ze ścieżkami pod /proel/... MUSI stanąć PRZED proel_router —
# inaczej `/proel/zprp/auth` wpada w `match_number="zprp/auth"`.
app.include_router(proel_zprp_router)
# Pakiet pełnych danych (`/proel/zprp/full-batch`) - też przed catch-allem.
app.include_router(proel_zprp_batch_router)
app.include_router(proel_archive_router)
app.include_router(proel_journal_router)
# Materiał dowodowy (`/proel/evidence/...`) - przed catch-allem z tego samego powodu.
app.include_router(proel_evidence_router)
# Historia meczu oczami osób (`/proel/match-history/...`) - też przed catch-allem.
app.include_router(proel_match_history_router)
# Statystyki PRZED `proel_router`: tamten ma `/proel/{match_number}`
# i zjadłby „stats" jako numer meczu.
app.include_router(proel_stats_router)
# Współdzielona migawka badań również musi stać przed zachłannym
# `GET /proel/{match_number:path}`.
app.include_router(proel_exam_snapshot_router)
# Migawki meczu - z tego samego powodu przed `proel_router`.
app.include_router(proel_snapshots_router)
# Kolejność wewnątrz rodziny users: dłuższe prefiksy najpierw
# (`/proel/users/auth/password-reset` przed `/proel/users/auth` przed
# `/proel/users`), żeby żaden ogólniejszy wzorzec nie połknął szczegółowego.
app.include_router(proel_users_password_reset_router)
app.include_router(proel_users_auth_email_router)
app.include_router(proel_users_router)
app.include_router(proel_router)
app.include_router(matches_router)
app.include_router(partner_offtimes_router)
from app.mentoring import router as mentoring_router
from app.mail_brand import router as mail_brand_router
app.include_router(mentoring_router)
from app.mentor_evaluations import router as mentor_evaluations_router
app.include_router(mentor_evaluations_router)
# Panel „Mentor" pary (web BAZA pod Ręką + aplikacja) - kontrakt `docs/mentor-panel.md`.
from app.mentor_panel import panel_router as mentor_panel_router
app.include_router(mentor_panel_router)
# Panel okręgowy: logowanie komputera kodem QR z aplikacji (`app/panel_web_auth.py`).
from app.panel_web_auth import router as panel_web_auth_router
app.include_router(panel_web_auth_router)
# Mentor x Bastion: „Szukaj w Bastionie” (Archiwista) i nagrania sezonu - `docs/mentor-panel.md` 8.10.
from app.mentor_bastion_search import router as mentor_bastion_search_router
app.include_router(mentor_bastion_search_router)
from app.mentor_vl import router as mentor_vl_router
app.include_router(mentor_vl_router)
from app.mentor_vl_discuss import router as mentor_vl_discuss_router
app.include_router(mentor_vl_discuss_router)
from app.mentor_inbox import router as mentor_inbox_router
app.include_router(mentor_inbox_router)
from app.mentor_race import router as mentor_race_router
app.include_router(mentor_race_router)
from app.mentor_klip import router as mentor_klip_router
app.include_router(mentor_klip_router)
# Handball Bastion na komputerze: parowanie QR/kod/link i sesje urządzeń (bazapodreka.app/bastion).
from app.bastion_device import router as bastion_device_router
app.include_router(bastion_device_router)
from app.mentor_vl_pair import router as mentor_vl_pair_router
app.include_router(mentor_vl_pair_router)
from app.mentor_nudge import router as mentor_nudge_router
app.include_router(mentor_nudge_router)
# Trybuna Mentora: cudze mecze oglądane przez parę, obserwowani, kolejka - `docs/mentor-panel.md` 8.11.
from app.mentor_trybuna import router as mentor_trybuna_router
from app.mentor_trybuna_feed import router as mentor_trybuna_feed_router
app.include_router(mentor_trybuna_router)
app.include_router(mentor_trybuna_feed_router)
from app.mentor_trybuna_thumbs import router as mentor_trybuna_thumbs_router
app.include_router(mentor_trybuna_thumbs_router)
from app.mentor_trybuna_suggest import router as mentor_trybuna_suggest_router
app.include_router(mentor_trybuna_suggest_router)
from app.mentor_trybuna_history import router as mentor_trybuna_history_router
app.include_router(mentor_trybuna_history_router)
from app.mentor_trybuna_people import router as mentor_trybuna_people_router
app.include_router(mentor_trybuna_people_router)
# Automat nagrań w dniu meczu: trasy auto-found (seen/accept/dismiss/undo) - `docs/mentor-panel.md`, § "Automat nagrań".
from app.mentor_auto_found import router as mentor_auto_found_router
app.include_router(mentor_auto_found_router)
# Teczka pary (Dysk Google): trasy /drive, za flagą MENTOR_DRIVE_ENABLED - `docs/mentor-panel.md`, § "Teczka pary".
from app.mentor_drive import router as mentor_drive_router
app.include_router(mentor_drive_router)
# Zrzuty klatek Mentora (02.11.2026): trasy /shots - `docs/mentor-panel.md`, sekcja 13.
from app.mentor_shots import router as mentor_shots_router
app.include_router(mentor_shots_router)
# Miejsce oglądania nagrania (17.11.2026): trasy /watch - zapis i odczyt, moje miejsce per nagranie.
from app.mentor_watch import router as mentor_watch_router
app.include_router(mentor_watch_router)
# Kopia filmu YouTube na serwerze (02.11.2026): trasy /videos/{v}/copy - `docs/mentor-panel.md`, sekcja 14.
from app.mentor_youtube_copy import router as mentor_youtube_copy_router
app.include_router(mentor_youtube_copy_router)
# Mecze ręczne wspólne (31.10.2026) i ręczne podpięcie ProEla w panelu pary - kontrakt `docs/mecze-wspolne-api.md`.
from app.shared_matches import router as shared_matches_router
from app.mentor_proel_link import router as mentor_proel_link_router
app.include_router(shared_matches_router)
app.include_router(mentor_proel_link_router)
app.include_router(short_result_records_router)
# Dodatkowy raport sędziów/delegata: treść, PDF i adresaci.
app.include_router(extra_report_router)
app.include_router(extra_report_admin_router)
# SMS z wynikiem meczu: konfiguracja centralna i per okręg (08.10.2026).
from app.sms_config import router as sms_config_router, admin_router as sms_config_admin_router
app.include_router(sms_config_router)
app.include_router(sms_config_admin_router)
app.include_router(young_referees_router)
app.include_router(young_rating_drafts_router)
app.include_router(course_cert_router)
# Wdrożenie okręgu: bazapodreka.app/okreg/start, sejf haseł, ekran admina (27.11.2026).
from app.district_onboarding import (
    admin_router as district_onboarding_admin_router,
    district_router as district_onboarding_router,
    public_router as district_onboarding_public_router,
)
app.include_router(district_onboarding_public_router)
app.include_router(district_onboarding_router)
app.include_router(district_onboarding_admin_router)
app.include_router(agent_docs_router)
app.include_router(agent_chat_router)
app.include_router(upload_protocol_router)
app.include_router(protocol_convert_router)
app.include_router(password_change_router)
app.include_router(baza_web_router)
# Kreator nowych sędziów na baza.zprp.pl (panel okręgowy BAZA_web, 09.11.2026).
app.include_router(referee_onboarding_router)
# Zapisane stany zakładek Raportów ZPRP (10.11.2026).
app.include_router(zprp_report_snapshots_router)
app.include_router(atlas_router)
app.include_router(province_judges_router)
app.include_router(badges_router)
app.include_router(baza_vips_router)
# Stawki centralne: wlasny prefiks /admin/central_rates, wiec nie koliduje
# z trasami w app/admin.py.
app.include_router(central_rates_router)
# Rozliczenia i statystyki okregowe: wlasne prefiksy /province/settlements
# i /province/stats, wiec nie koliduja z niczym.
# Podział puli sędziego na listy sędziowskie: /province/settlements/splits -
# PRZED routerem rozliczeń, żeby żadna trasa z parametrem go nie połknęła.
app.include_router(province_settlement_splits_router)
app.include_router(province_settlement_register_router)
app.include_router(province_settlement_accounting_router)
app.include_router(province_settlement_exclusions_router)
app.include_router(province_settlement_trips_router)
app.include_router(province_settlement_periods_router)
app.include_router(province_settlements_router)
app.include_router(province_stats_router)
app.include_router(province_settlement_pdf_router)
# Panel klubow: /province/clubs. Wlasny prefiks, wiec nie wchodzi pod catch-all.
# Wspólne budżety klubów: /province/clubs/budgets - PRZED routerem klubów,
# bo tam GET /{club_id} połknąłby „budgets".
app.include_router(province_club_budgets_router)
app.include_router(province_club_splits_router)
# Przed `/province/clubs` - tam `{club_id}` połknąłby `/tournaments`.
app.include_router(province_tournament_hosts_router)
app.include_router(province_clubs_router)
# Kreator raportu finansów klubów (wyciągi PDF, Excel): /province/club-report.
app.include_router(club_report_router)
# Faktury PDF jako wpłaty klubów: własny prefiks /province/invoices.
app.include_router(province_invoices_router)
# Ręczne mecze z rachunkiem (np. SPARING) z karty klubu: /province/manual-charges.
app.include_router(province_manual_charges_router)
app.include_router(province_manual_people_router)
app.include_router(province_settlement_homes_router)
app.include_router(province_alerts_router)
app.include_router(district_alerts_router)
app.include_router(province_assignments_router)
app.include_router(province_assignment_auto_router)
app.include_router(province_assignment_board_router)
app.include_router(obsada_view_router)
app.include_router(province_archive_router)
app.include_router(province_insights_router)
app.include_router(province_events_router)
app.include_router(province_judge_status_router)
app.include_router(exams_router)
app.include_router(exam_live_router)
app.include_router(exam_web_router)
app.include_router(exam_results_router)
app.include_router(exam_public_router)
app.include_router(district_forms_router)
app.include_router(district_forms_public_router)
app.include_router(exam_stats_router)
app.include_router(event_links_router)
app.include_router(province_travel_router)
# Eksport statystyk okregowych (CSV/XLSX/PDF). Wlasny prefiks
# /zprp/statystyki/okreg/..., wiec nie wchodzi pod zaden catch-all.
app.include_router(province_stats_export_router)
app.include_router(joomla_tables_router)
# Mecze dopisane recznie (miedzypanstwowe EHF). Ten sam prefiks rodziny
# /zprp/statystyki/okreg/, wiec kolejnosc rejestracji jest tu bez znaczenia.
app.include_router(province_manual_matches_router)
app.include_router(mentor_grades_router)
app.include_router(game_scores_router)
app.include_router(signatures_router)
app.include_router(board_router, tags=["board"])
app.include_router(release_stories_router)
# Publiczne sumy dla strony bazaapp.online - własny prefiks /public, bez auth.
app.include_router(public_stats_router)

app.include_router(schedule_router, tags=["zprp"])
app.include_router(competitions_router, tags=["zprp"])
app.include_router(officials_router, tags=["zprp"])
app.include_router(zprp_stats_router, tags=["zprp"])
app.include_router(assignments_router, tags=["zprp"])
app.include_router(handball_public_router)
app.include_router(handball_portal_router)
app.include_router(handball_live_router)
app.include_router(handball_friendly_router)
app.include_router(handball_events_router)
app.include_router(handball_events_admin_router)
app.include_router(handball_round3_router)
app.include_router(handball_crest_router)
app.include_router(handball_stats_router)
app.include_router(client_errors_router)
app.include_router(client_errors_admin_router)
app.include_router(backup_status_router)
app.include_router(handball_streams_router)
app.include_router(handball_streams_admin_router)
app.include_router(handball_sync_admin_router)
app.include_router(pod_reka_router)
app.include_router(pod_reka_admin_router)
app.include_router(round_windows_router)
app.include_router(assignment_drafts_router)

# -------------------------
# BEACH routers
# -------------------------
app.include_router(beach_badges_router)
app.include_router(beach_users_router)
app.include_router(beach_admins_router)
app.include_router(beach_tournaments_router)
app.include_router(beach_versions_router)
app.include_router(beach_teams_router)
app.include_router(beach_verification_router)
app.include_router(beach_availability_router)
app.include_router(beach_proel_router)
app.include_router(beach_guidelines_router)
app.include_router(beach_standings_router)
app.include_router(beach_reports_router)
app.include_router(beach_password_reset_router)
app.include_router(beach_notifications_router)
app.include_router(beach_app_settings_router)
app.include_router(beach_schedule_pdf_router)
app.include_router(beach_protocol_router)
app.include_router(beach_final_report_router)
app.include_router(beach_daily_report_router)
app.include_router(beach_disq_report_router)
app.include_router(beach_announcements_report_router)
app.include_router(beach_organizational_report_router)
app.include_router(beach_standings_report_router)
app.include_router(beach_settlements_pdf_router)
app.include_router(beach_season_pdf_router)
app.include_router(beach_custom_team_templates_router)
app.include_router(beach_activity_log_router)
app.include_router(beach_calendar_router)
app.include_router(beach_tutorials_router)
app.include_router(beach_mvp_votes_router)
app.include_router(beach_final_survey_router)
app.include_router(beach_auth_email_router)
app.include_router(beach_brevo_webhook_router)
app.include_router(beach_password_reset_email_router)
app.include_router(beach_score_router)
app.include_router(beach_mp_appearances_router)

# NEW: push router
app.include_router(push_router)
# Grafiki w nagłówkach maili (obsi, bazus) - `app/mail_brand.py`.
app.include_router(mail_brand_router)
# Archiwum arkuszy ocen delegatów zbierane w tle - `app/delegate_evaluation_archive.py`.
from app.delegate_evaluation_archive import router as delegate_archive_router
app.include_router(delegate_archive_router)

logger = logging.getLogger("uvicorn")

# =========================
# Contacts refactor (clubs)
# =========================

# Advisory lock key (stała liczba) — chroni przed równoległym refaktorem w wielu instancjach
_CONTACTS_CLUB_REFACTOR_LOCK_KEY = 987654321

_last_contacts_refactor_utc_day: str | None = None  # np. "2026-01-21"
_last_backup_utc_day: str | None = None
_last_beach_account_report_utc_day: str | None = None


def _norm_text_key(s: str) -> str:
    """Normalizacja tekstu: trim, upper, usuń diakrytyki, spacje wielokrotne."""
    s = (s or "").strip()
    if not s:
        return ""
    s = unicodedata.normalize("NFD", s)
    s = "".join(ch for ch in s if unicodedata.category(ch) != "Mn")  # usuń diakrytyki
    s = s.upper()
    s = re.sub(r"\s+", " ", s).strip()
    return s


_EMAIL_RE = re.compile(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", re.IGNORECASE)


# =========================
# Device dedup helpers
# =========================

def _parse_semver(v: str | None) -> tuple[int, ...]:
    """Parsuje string semver (np. '1.6.3') na krotkę intów do porównania.
    Zwraca (0,) dla None/pustego/nieparsowanego — traktowane jako najstarsze."""
    if not v:
        return (0,)
    try:
        return tuple(int(x) for x in str(v).strip().split(".") if x.isdigit())
    except Exception:
        return (0,)


def _dedup_devices_by_platform(config_json: dict) -> tuple[dict, bool]:
    """Dla każdej platformy w config_json['devices'] zachowuje tylko urządzenie
    z najwyższą app_version (semver). Zwraca (nowy_config_json, czy_coś_usunięto)."""
    if not isinstance(config_json, dict):
        return config_json, False
    devices = config_json.get("devices")
    if not isinstance(devices, dict) or not devices:
        return config_json, False

    # Grupuj klucze instancji po platform
    by_platform: dict[str, list[str]] = {}
    for inst_key, dev in devices.items():
        if not isinstance(dev, dict):
            continue
        plat = (dev.get("platform") or "").strip().lower()
        if not plat:
            continue
        by_platform.setdefault(plat, []).append(inst_key)

    keys_to_remove: set[str] = set()
    for plat, keys in by_platform.items():
        if len(keys) <= 1:
            continue
        # Zachowaj ten z najwyższą app_version
        best_key = max(keys, key=lambda k: _parse_semver(devices[k].get("app_version")))
        for k in keys:
            if k != best_key:
                keys_to_remove.add(k)

    if not keys_to_remove:
        return config_json, False

    new_devices = {k: v for k, v in devices.items() if k not in keys_to_remove}
    new_config = {**config_json, "devices": new_devices}
    return new_config, True


def _extract_emails(raw: str) -> list[str]:
    if not raw:
        return []
    found = _EMAIL_RE.findall(raw)
    out = []
    for e in found:
        ee = e.strip().lower()
        if ee and ee not in out:
            out.append(ee)
    return out


def _normalize_phone_token(tok: str) -> tuple[str, str] | None:
    """
    Normalizuje pojedynczy token telefonu.
    Zwraca (dedupe_key_digits, display_value).
    - dedupe_key_digits: tylko cyfry (np. "48123456789")
    - display_value: "+48123456789" jeśli było +, inaczej "123456789"
    """
    if not tok:
        return None

    t = tok.strip()
    if not t:
        return None

    has_plus = "+" in t
    digits = re.sub(r"\D+", "", t)  # tylko cyfry
    # minimalny sensowny telefon — możesz podnieść do 7/8 jeśli chcesz
    if len(digits) < 6:
        return None

    display = f"+{digits}" if has_plus else digits
    return (digits, display)


def _extract_phones(raw: str) -> list[str]:
    """
    Wyciąga telefony z dowolnego stringa:
    - rozcina po ; , | \n
    - dodatkowo wyciąga sekwencje cyfr z "dziwnych" zapisów
    """
    if not raw:
        return []

    chunks = re.split(r"[;\n,\|]+", raw)
    candidates: list[str] = []

    for ch in chunks:
        c = (ch or "").strip()
        if not c:
            continue

        # jeśli chunk ma dużo "śmieci", spróbuj znaleźć sekwencje które wyglądają jak tel
        # bierzemy fragmenty zawierające co najmniej 6 cyfr łącznie
        # (np. "tel: 123 456 789" albo "123-456-789")
        if re.search(r"\d", c):
            candidates.append(c)

    # normalizacja + dedupe po samych cyfrach
    seen_digits: set[str] = set()
    out: list[str] = []

    for cand in candidates:
        norm = _normalize_phone_token(cand)
        if not norm:
            continue
        digits, display = norm
        if digits in seen_digits:
            continue
        seen_digits.add(digits)
        out.append(display)

    return out


def _pick_best_field(values: list[str]) -> str:
    """
    Wybiera najlepszą wartość pola (np. city) z listy:
    - preferuj najczęściej występującą niepustą,
    - przy remisie preferuj najdłuższą.
    """
    cleaned = [v.strip() for v in values if (v or "").strip()]
    if not cleaned:
        return ""
    cnt = Counter(cleaned)
    best = sorted(cnt.items(), key=lambda x: (-x[1], -len(x[0])))[0][0]
    return best


def _merge_club_group(items: list[dict]) -> dict:
    """
    Łączy rekordy klubu w jeden:
    - name: preferuj najczęściej występującą / najdłuższą niepustą
    - city: jw.
    - phone/email: zbierz, znormalizuj, dedupe, join ";"
    - zachowaj role/isReferee/isTeam jako KLUB/False/True
    - surname: zostaw (zwykle puste), ale jeśli coś jest, wybierz "best"
    """
    names = [str(x.get("name", "") or "").strip() for x in items]
    surnames = [str(x.get("surname", "") or "").strip() for x in items]
    cities = [str(x.get("city", "") or "").strip() for x in items]
    roles = [str(x.get("role", "") or "").strip() for x in items]

    # Telefony i maile zbieramy z całych pól, bo mogą być sklejone ";"
    phones_all: list[str] = []
    emails_all: list[str] = []
    for it in items:
        phones_all.extend(_extract_phones(str(it.get("phone", "") or "")))
        emails_all.extend(_extract_emails(str(it.get("email", "") or "")))

    # dedupe już robiliśmy w extractorach, ale tu defensywnie:
    phones_uniq = []
    seen_p = set()
    for p in phones_all:
        d = re.sub(r"\D+", "", p)
        if not d or d in seen_p:
            continue
        seen_p.add(d)
        phones_uniq.append(p)

    emails_uniq = []
    seen_e = set()
    for e in emails_all:
        ee = (e or "").strip().lower()
        if not ee or ee in seen_e:
            continue
        seen_e.add(ee)
        emails_uniq.append(ee)

    merged = {
        "name": _pick_best_field(names),
        "surname": _pick_best_field(surnames),  # zwykle ""
        "phone": ";".join(phones_uniq),
        "email": ";".join(emails_uniq),
        "city": _pick_best_field(cities),
        "role": "KLUB",        # twardo
        "isReferee": False,    # twardo
        "isTeam": True,        # twardo
    }

    # jeśli role w danych bywa "klub" lub inne — nie przenosimy, bo utrzymujemy "KLUB"
    return merged


async def refactor_club_contacts_once_per_utc_day():
    """
    Raz na dobę (UTC) scala duplikaty klubów o tej samej nazwie (po normalizacji).
    Nie dotyka rekordów sędziów (isTeam==False).
    """
    global _last_contacts_refactor_utc_day

    now_utc = datetime.now(timezone.utc)
    today_key = now_utc.strftime("%Y-%m-%d")

    if _last_contacts_refactor_utc_day == today_key:
        return  # już było dzisiaj w tej instancji

    # Postgres advisory lock (jeśli masz kilka instancji)
    got_lock = False
    try:
        got_lock = bool(
            await database.fetch_val(
                "SELECT pg_try_advisory_lock(:k)",
                {"k": _CONTACTS_CLUB_REFACTOR_LOCK_KEY},
            )
        )
    except Exception:
        logger.exception("[contacts.refactor] advisory lock check failed")
        got_lock = False

    if not got_lock:
        # ktoś inny już robi / zrobił — nie ryzykuj równoległej modyfikacji
        return

    try:
        row = await database.fetch_one(select(json_files).where(json_files.c.key == "kontakty"))
        if not row:
            _last_contacts_refactor_utc_day = today_key
            return

        enabled = bool(row["enabled"])
        raw = row["content"]

        # content może być listą (JSON) albo stringiem
        contacts = raw if isinstance(raw, list) else None
        if contacts is None:
            try:
                import json as _json
                contacts = _json.loads(raw) if isinstance(raw, str) else []
            except Exception:
                logger.warning("[contacts.refactor] contacts content is not valid JSON list")
                _last_contacts_refactor_utc_day = today_key
                return

        if not isinstance(contacts, list):
            logger.warning("[contacts.refactor] contacts content is not a list")
            _last_contacts_refactor_utc_day = today_key
            return

        # Rozdziel: sędziowie bez zmian vs kluby do refaktoru
        judges: list[dict] = []
        clubs: list[dict] = []

        for c in contacts:
            if not isinstance(c, dict):
                continue
            is_team = bool(c.get("isTeam", False))
            # klub: isTeam True; sędzia: isTeam False
            if is_team:
                clubs.append(c)
            else:
                judges.append(c)

        if not clubs:
            _last_contacts_refactor_utc_day = today_key
            return

        # Grupowanie po znormalizowanej nazwie klubu
        by_name: dict[str, list[dict]] = defaultdict(list)
        singles: list[dict] = []

        for c in clubs:
            name = str(c.get("name", "") or "").strip()
            nk = _norm_text_key(name)
            if not nk:
                # brak nazwy → zostaw bez zmian (nie da się sensownie scalać)
                singles.append(c)
                continue
            by_name[nk].append(c)

        merged_clubs: list[dict] = []
        removed_count = 0
        merged_groups = 0

        for nk, group in by_name.items():
            if len(group) <= 1:
                merged_clubs.append(group[0])
                continue

            # Jest duplikat po nazwie → scalać
            merged_groups += 1
            removed_count += (len(group) - 1)
            merged_clubs.append(_merge_club_group(group))

        # Dodaj rekordy bez nazwy (singles)
        merged_clubs.extend(singles)

        # Finalny contacts: sędziowie + nowe kluby
        new_contacts = judges + merged_clubs

        # Zapisz tylko jeśli faktycznie coś się zmieniło (duplikaty)
        if merged_groups > 0:
            stmt = (
                pg_insert(json_files)
                .values(key="kontakty", content=new_contacts, enabled=enabled)
                .on_conflict_do_update(
                    index_elements=[json_files.c.key],
                    set_={"content": new_contacts, "enabled": enabled},
                )
            )
            await database.execute(stmt)

            logger.info(
                f"🧩 Contacts refactor (clubs): merged_groups={merged_groups}, removed={removed_count}, "
                f"clubs_before={len(clubs)}, clubs_after={len(merged_clubs)}, total_after={len(new_contacts)}"
            )

        _last_contacts_refactor_utc_day = today_key

    except Exception:
        logger.exception("[contacts.refactor] failed")
        # nie ustawiamy _last... żeby spróbować kolejnym razem
    finally:
        try:
            await database.execute(
                "SELECT pg_advisory_unlock(:k)",
                {"k": _CONTACTS_CLUB_REFACTOR_LOCK_KEY},
            )
        except Exception:
            # jeśli unlock się nie uda, lock i tak zwolni się po zamknięciu połączenia
            pass

_cleanup_task: asyncio.Task | None = None
_push_task: asyncio.Task | None = None
_notif_generator_task: asyncio.Task | None = None
_beach_sync_task: asyncio.Task | None = None
_beach_medical_task: asyncio.Task | None = None
_standings_sync_task: asyncio.Task | None = None
_email_grace_task: asyncio.Task | None = None
_mp_snapshot_task: asyncio.Task | None = None
_province_match_monitor_task: asyncio.Task | None = None
_exam_promotion_task: asyncio.Task | None = None
_alarm_scan_task: asyncio.Task | None = None
_province_offtime_sync_task: asyncio.Task | None = None
_report_snapshot_task: asyncio.Task | None = None
_zprp_unavailability_mail_task: asyncio.Task | None = None
_zprp_unavailability_watch_task: asyncio.Task | None = None
_deploy_push_test_task: asyncio.Task | None = None
_zprp_public_sync_task: asyncio.Task | None = None
_zprp_history_task: asyncio.Task | None = None


async def _run_deploy_push_test_safely() -> None:
    try:
        await run_deploy_test_notifications()
    except asyncio.CancelledError:
        raise
    except Exception:
        logger.exception("Deploy push test batch failed")


async def _email_grace_cleanup_loop():
    """Daily cleanup of unverified, role-less accounts past their grace deadline."""
    from app.beach.email_verification import run_email_grace_cleanup
    interval_sec = int(os.getenv("EMAIL_GRACE_CLEANUP_INTERVAL_SECONDS", str(24 * 60 * 60)))
    while True:
        try:
            await run_email_grace_cleanup()
        except Exception:
            logger.exception("email grace cleanup loop error")
        await asyncio.sleep(interval_sec)


def _run_backup_sync() -> None:
    """Synchronous wrapper for run_backup() — called via run_in_executor from cleanup_loop."""
    import logging as _log
    _log.getLogger("backup_external").setLevel(_log.INFO)
    from scripts.backup_external import run_backup
    run_backup()


async def _cleanup_loop():
    # PROEL_RETENTION_DAYS celowo nieużywane — mecze ProEl nie są auto-kasowane.
    interval_sec = int(os.getenv("PROEL_CLEANUP_INTERVAL_SECONDS", str(24*60*60)))
    short_result_retention_days = int(os.getenv("SHORT_RESULT_RETENTION_DAYS", "10"))

    while True:
        try:
            # ⚠️ Mecze ProEl (proel_matches) są przechowywane BEZTERMINOWO — NIGDY nie są
            # kasowane automatycznie. Kasowanie wyłącznie ręczne przez DELETE /proel/{nr}.
            # (Dawne auto-kasowanie po PROEL_RETENTION_DAYS zostało celowo usunięte.)

            cutoff_sr = datetime.now(timezone.utc) - timedelta(days=short_result_retention_days)
            stmt_sr = delete(short_result_records).where(short_result_records.c.created_at < cutoff_sr)
            removed_sr = await database.execute(stmt_sr)
            logger.info(
                f"🧹 ShortResult cleanup: removed {int(removed_sr or 0)} rows older than {cutoff_sr.isoformat()} UTC"
            )
                        # 🧹 Push cleanup: usuń sent/failed starsze niż 48h (liczone po send_at_utc)
            cutoff_push = datetime.now(timezone.utc) - timedelta(hours=48)

            stmt_push = (
                delete(push_schedules)
                .where(
                    push_schedules.c.status.in_(["sent", "failed"]),
                    push_schedules.c.send_at_utc < cutoff_push,
                )
                .returning(push_schedules.c.id)
            )

            deleted_push_rows = await database.fetch_all(stmt_push)
            deleted_push = len(deleted_push_rows)

            logger.info(
                f"🧹 PushSchedules cleanup: removed {deleted_push} rows (sent/failed) older than {cutoff_push.isoformat()} UTC"
            )

            # 🧹 Beach notifications cleanup: expired (> 7 days)
            # Trwała skrzynka zmian ma 60 dni historii; same snapshoty meczów
            # zostają. Kaskada usuwa odpowiadające im dostarczenia per urządzenie.
            await database.execute(
                delete(province_match_events).where(
                    province_match_events.c.created_at
                    < datetime.now(timezone.utc) - timedelta(days=60)
                )
            )
            await database.execute(
                delete(province_match_sync_runs).where(
                    province_match_sync_runs.c.started_at
                    < datetime.now(timezone.utc) - timedelta(days=30)
                )
            )

            notif_cleaned = await cleanup_expired_notifications()
            if notif_cleaned:
                logger.info(f"🧹 BeachNotifications cleanup: removed {notif_cleaned} expired rows")

            # 🧹 DeviceDedup: usuń duplikaty urządzeń tej samej platformy z config_json
            dedup_rows = await database.fetch_all(
                select(login_records.c.judge_id, login_records.c.config_json)
            )
            dedup_cleaned = 0
            for dr in dedup_rows:
                raw_cfg = dr["config_json"]
                if not isinstance(raw_cfg, dict):
                    continue
                new_cfg, changed = _dedup_devices_by_platform(raw_cfg)
                if changed:
                    await database.execute(
                        login_records.update()
                        .where(login_records.c.judge_id == dr["judge_id"])
                        .values(config_json=new_cfg)
                    )
                    dedup_cleaned += 1
            logger.info(f"🧹 DeviceDedup cleanup: cleaned {dedup_cleaned} users")

            lr_rows = await database.fetch_all(
                select(
                    login_records.c.judge_id,
                    login_records.c.full_name,
                    login_records.c.province,
                    login_records.c.photo_url,  # ✅ NOWE
                )
            )

            to_upsert = []
            now2 = datetime.now(timezone.utc)

            for r in lr_rows:
                jid = (r["judge_id"] or "").strip()
                if not jid:
                    continue

                prov = (r["province"] or "").strip().upper()
                if not prov:
                    continue

                full_name = (r["full_name"] or "").strip()
                if not full_name:
                    continue

                photo_url = (r["photo_url"] or "").strip()

                to_upsert.append({
                    "judge_id": jid,
                    "full_name": full_name,
                    "province": prov,
                    "photo_url": photo_url,
                    "badges": {},  # tylko przy insert
                    "updated_at": now2,
                })

            upserted = 0
            if to_upsert:
                stmt_up = (
                    pg_insert(province_judges)
                    .values(to_upsert)
                    .on_conflict_do_update(
                        index_elements=[province_judges.c.judge_id],
                        set_={
                            "full_name": pg_insert(province_judges).excluded.full_name,
                            "province": pg_insert(province_judges).excluded.province,
                            # Pusty adres w login_records nie kasuje dobrego zdjęcia.
                            "photo_url": func.coalesce(
                                func.nullif(pg_insert(province_judges).excluded.photo_url, ""),
                                province_judges.c.photo_url,
                            ),
                            "updated_at": now2,
                            # badges zostają jak były (nie nadpisujemy ich z cleanup)
                            "badges": province_judges.c.badges,
                        },
                    )
                )
                await database.execute(stmt_up)
                upserted = len(to_upsert)

            logger.info(f"👥 ProvinceJudges sync: upserted {upserted} records from login_records")

            # Zdjęcie przy kilku sędziach naraz jest cudze - patrz app.judge_photos.
            await repair_shared_photos()

            #  Raz na dobę: scal duplikaty klubów w 'kontakty' (sędziów nie ruszamy)
            await refactor_club_contacts_once_per_utc_day()

            # 🗄️ External backup: raz na dobę UTC, tylko jeśli S3 skonfigurowany
            global _last_backup_utc_day
            _today_backup = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            if _last_backup_utc_day != _today_backup and os.getenv("BACKUP_S3_BUCKET"):
                _last_backup_utc_day = _today_backup
                try:
                    logger.info("🗄️ External backup: starting...")
                    await asyncio.get_running_loop().run_in_executor(None, _run_backup_sync)
                    logger.info("🗄️ External backup: completed")
                except Exception as _backup_exc:
                    logger.error("🗄️ External backup FAILED: %s", _backup_exc)

            # Beach account report: once per UTC day to Discord/Slack webhook.
            # Uses BACKUP_NOTIFY_WEBHOOK_URL by default; can be overridden with
            # BEACH_DAILY_ACCOUNT_REPORT_WEBHOOK_URL.
            global _last_beach_account_report_utc_day
            _today_account_report = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            if (
                _last_beach_account_report_utc_day != _today_account_report
                and (
                    os.getenv("BEACH_DAILY_ACCOUNT_REPORT_WEBHOOK_URL")
                    or os.getenv("BACKUP_NOTIFY_WEBHOOK_URL")
                )
            ):
                _last_beach_account_report_utc_day = _today_account_report
                try:
                    from app.beach.daily_account_report import send_daily_beach_account_report

                    logger.info("Beach account daily report: sending...")
                    sent = await send_daily_beach_account_report()
                    if sent:
                        logger.info("Beach account daily report: sent")
                    else:
                        logger.info("Beach account daily report: skipped (no webhook)")
                except Exception as _report_exc:
                    logger.error("Beach account daily report FAILED: %s", _report_exc)

        except Exception:
            logger.exception("Cleanup loop error")
        await asyncio.sleep(interval_sec)

@app.on_event("startup")
async def startup():
    await database.connect()
    _loop_lag.start()  # monitor opóźnienia pętli (GET /admin/loop-lag)
    _ops_metrics.start()  # zrzut metryk ruchu co minutę (GET /admin/ops/metrics)
    # Wątki z parsowaniem (bs4, JSON) dzielą GIL z pętlą: krótszy kwant (1 ms zamiast 5 ms)
    # i ograniczona pula, żeby pętla szybko wracała do głosu mimo kilku parserów naraz.
    import sys as _sys
    from concurrent.futures import ThreadPoolExecutor as _TPE

    _sys.setswitchinterval(0.001)
    asyncio.get_running_loop().set_default_executor(_TPE(max_workers=8, thread_name_prefix="cpu"))
    # Schemat OpenAPI liczy się kilka sekund czystego CPU - w wątku, żeby pierwsze
    # wejście na /openapi.json nie zatrzymało pętli (potem leci z pamięci).
    asyncio.ensure_future(asyncio.to_thread(app.openapi))
    # Wyszukiwarka publiczna: indeks sędziów i mapa miast budują się w tle.
    try:
        from app.zprp_public.portal import warm_search

        asyncio.ensure_future(warm_search())
    except Exception:
        logger.exception("Rozgrzewka wyszukiwarki nie wystartowała")

    try:
        from app.province_judge_status import ensure_seed as _judge_status_seed

        await _judge_status_seed()
    except Exception:
        logger.exception("Stan początkowy nieaktywnych sędziów nie przeszedł")

    try:
        # Badge „Kurs🎓” -> etap na liście Młodych (29.12.2026); powtarzalne.
        from app.young_stage import convert_badges as _convert_course_badge

        await _convert_course_badge()
    except Exception:
        logger.exception("Zamiana badge'a Kurs na etap nie przeszła")

    try:
        from app.district_forms_service import seed_all_linked_forms as _seed_form_rsvps

        moved = await _seed_form_rsvps()
        if moved:
            logger.info("Formularze: przeniesiono %s RSVP wydarzeń do spiętych list", moved)
    except Exception:
        logger.exception("Przeniesienie RSVP wydarzeń do list nie przeszło")

    try:
        if await ensure_pod_reka_defaults():
            logger.info("Utworzono bazowy szablon zgłoszeń BAZA pod RĘKĄ")
    except Exception:
        logger.exception("Nie udało się przygotować bazowego szablonu BAZA pod RĘKĄ")

    # Oficjalna śląska tabela odległości obowiązuje od 01.09.2026. Publikacja
    # przy starcie daje obu aplikacjom jedno źródło prawdy od razu po deployu.
    # Seed jest monotoniczny: nie cofnie wersji nowszej niż ta z repozytorium.
    distance_table_promoted = False
    try:
        distance_table_promoted = await promote_official_distance_tables()
        if distance_table_promoted:
            logger.info("Opublikowano śląską tabelę odległości obowiązującą od 01.09.2026")
    except Exception:
        logger.exception("Nie udało się opublikować oficjalnej śląskiej tabeli odległości")
    # Wspólne budżety klubów z decyzji użytkownika (23.09.2026) - raz na okręg,
    # ślad w app_migrations; rozłączony w panelu budżet nie wraca po restarcie.
    try:
        _budgets = await seed_default_budgets()
        if _budgets:
            logger.info("Założono %s wspólnych budżetów klubów", _budgets)
    except Exception:
        logger.exception("Nie udało się założyć domyślnych wspólnych budżetów klubów")
    # Jednorazowy wsad adresów okręgów (Niedyspo DW + Dodatkowy raport, 22.10.2026).
    # Ślad w app_migrations dopiero po sukcesie; edycje admina już nie wracają.
    try:
        from app.seed_province_emails import run_seed as _seed_province_emails

        if await _seed_province_emails():
            logger.info("Wykonano jednorazowy wsad adresów okręgów")
    except Exception:
        logger.exception("Nie udało się wykonać wsadu adresów okręgów")
    # Deklaracje „4. sędziego" bywały zapisane pod „ŚLĄSKIE" i „SLASKIE" - stary
    # wiersz przesłaniał nowy zapis (23.09.2026). Porządek przy każdym starcie.
    try:
        from app.province_assignment_auto import normalize_club_rule_spellings

        _rules_fixed = await normalize_club_rule_spellings()
        if _rules_fixed:
            logger.info("Uporządkowano deklaracje stolikowe %s klubów (pisownia okręgu)", _rules_fixed)
    except Exception:
        logger.exception("Nie udało się uporządkować deklaracji stolikowych klubów")
    # create_all nie zmienia już istniejącej tabeli push_tokens. Te migracje
    # uzupełniają kolumny wymagane przez monitor i są idempotentne na Railway.
    _province_match_migrations = [
        "ALTER TABLE push_tokens ADD COLUMN IF NOT EXISTS judge_id VARCHAR",
        "ALTER TABLE push_tokens ADD COLUMN IF NOT EXISTS province VARCHAR",
        "ALTER TABLE push_tokens ADD COLUMN IF NOT EXISTS notification_prefs JSONB NOT NULL DEFAULT '{}'::jsonb",
        "CREATE INDEX IF NOT EXISTS ix_push_tokens_judge_id ON push_tokens (judge_id)",
        "CREATE INDEX IF NOT EXISTS ix_push_tokens_province ON push_tokens (province)",
        "ALTER TABLE province_match_notifications ADD COLUMN IF NOT EXISTS send_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()",
        "CREATE INDEX IF NOT EXISTS ix_province_match_notifications_send_at_utc ON province_match_notifications (send_at_utc)",
        # `create_all` nie dokłada kolumn do tabeli, która już istnieje.
        "ALTER TABLE province_manual_matches ADD COLUMN IF NOT EXISTS kind VARCHAR NOT NULL DEFAULT 'match'",
        # Wzorzec sprawdzianu SPK/1 istnieje na produkcji od pierwszego importu,
        # więc kolumny z dokumentem meczu nie założy `create_all`. Bez niej
        # ćwiczenie od drugiej połowy nie ma skąd wziąć stanu na przerwie.
        "ALTER TABLE spk_reference ADD COLUMN IF NOT EXISTS blob JSONB NOT NULL DEFAULT '{}'::jsonb",
        # Ocena AI podejścia - tabela podejść istnieje na produkcji, więc
        # kolumny nie dołoży `create_all`.
        "ALTER TABLE spk_run ADD COLUMN IF NOT EXISTS ai_json JSONB",
        # Kilka zdjęć w jednej wiadomości zgłoszenia - tabela wiadomości istnieje
        # na produkcji, więc kolumny nie dołoży `create_all`.
        "ALTER TABLE user_report_messages ADD COLUMN IF NOT EXISTS attachment_urls JSONB",
        # Niedyspo ZPRP: Discord został dołożony po pierwszej wersji kolejki.
        # Osobne znaczniki kanałów zapobiegają powtórnemu mailowi, gdy tylko
        # Discord wymaga ponowienia (i odwrotnie).
        "ALTER TABLE zprp_unavailability_settings ADD COLUMN IF NOT EXISTS discord_webhook_url TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE zprp_unavailability_settings ADD COLUMN IF NOT EXISTS recipient_emails JSONB NOT NULL DEFAULT '[]'::jsonb",
        "ALTER TABLE zprp_unavailability_settings ADD COLUMN IF NOT EXISTS delegate_recipient_email VARCHAR NOT NULL DEFAULT 'mystkowski@zprp.org.pl'",
        "UPDATE zprp_unavailability_settings SET recipient_emails = jsonb_build_array(recipient_email) WHERE recipient_emails = '[]'::jsonb AND COALESCE(recipient_email, '') <> ''",
        "ALTER TABLE zprp_unavailability_settings ADD COLUMN IF NOT EXISTS province_cc JSONB NOT NULL DEFAULT '{}'::jsonb",
        "ALTER TABLE zprp_unavailability_mail_outbox ADD COLUMN IF NOT EXISTS province VARCHAR",
        "ALTER TABLE zprp_unavailability_mail_outbox ADD COLUMN IF NOT EXISTS subject_name VARCHAR",
        "ALTER TABLE zprp_unavailability_mail_outbox ADD COLUMN IF NOT EXISTS email_sent_at TIMESTAMPTZ",
        "ALTER TABLE zprp_unavailability_mail_outbox ADD COLUMN IF NOT EXISTS discord_sent_at TIMESTAMPTZ",
        "ALTER TABLE zprp_unavailability_mail_outbox ADD COLUMN IF NOT EXISTS discord_message_id VARCHAR",
    ]
    for stmt in _province_match_migrations:
        try:
            await database.execute(stmt)
        except Exception:
            pass
    logger.info("✅ Connected to the database")

    # Mecze dopisane ręcznie (międzypaństwowe EHF) - jednorazowy zaczyn
    # z pliku w repozytorium. Idempotentny: drugie i każde kolejne
    # uruchomienie nie wstawia już nic, bo rozstrzyga o tym `source_key`.
    try:
        _seeded = seed_manual_matches()
        if _seeded:
            logger.info("✅ Dopisano ręcznie %s meczów międzypaństwowych", _seeded)
    except Exception as exc:  # zaczyn nie może zatrzymać startu backendu
        logger.warning("Zaczyn ręcznych meczów pominięty: %s", exc)

    # Dziennik protokołów: `metadata.create_all` zakłada tylko BRAKUJĄCE tabele,
    # kolumn do istniejącej nie dokłada. Bez tego wdrożenie na bazę, która ma już
    # `protocol_audit`, wywracałoby każdy zapis wpisu na nieznanej kolumnie.
    _protocol_audit_migrations = [
        "ALTER TABLE protocol_audit ADD COLUMN IF NOT EXISTS pdf_text_gzip BYTEA",
        "ALTER TABLE protocol_audit ADD COLUMN IF NOT EXISTS training BOOLEAN NOT NULL DEFAULT FALSE",
    ]
    for stmt in _protocol_audit_migrations:
        try:
            await database.execute(stmt)
        except Exception:
            pass

    # Konta ProEl: partial unique na e-mailu — zwykły UNIQUE odrzucałby drugie
    # konto bez adresu (NULL ≠ NULL tylko w teorii, praktyka driverów bywa
    # różna), a unikalność ma obowiązywać wyłącznie tam, gdzie adres JEST.
    _proel_users_migrations = [
        "CREATE UNIQUE INDEX IF NOT EXISTS ux_proel_users_email_norm "
        "ON proel_users (email_normalized) WHERE email_normalized IS NOT NULL",
        # Znacznik „numer sędziego DOWIEDZIONY logowaniem do baza.zprp.pl".
        # Bez niego `judge_id` przy koncie ProEl jest tylko deklaracją.
        "ALTER TABLE proel_users ADD COLUMN IF NOT EXISTS "
        "judge_id_verified_at TIMESTAMPTZ",
    ]
    for stmt in _proel_users_migrations:
        try:
            await database.execute(stmt)
        except Exception:
            pass

    # Board migrations: add columns that may be missing on existing installations
    _board_migrations = [
        "ALTER TABLE board_posts ADD COLUMN IF NOT EXISTS order_index INTEGER DEFAULT 0",
        "ALTER TABLE board_tasks ADD COLUMN IF NOT EXISTS checklist JSONB DEFAULT '[]'",
    ]
    for stmt in _board_migrations:
        try:
            await database.execute(stmt)
        except Exception:
            pass  # sqlite or column already exists

    # ProEl migrations: kolumna status ("in_progress"|"finished"|"approved").
    # Backfill: dotychczasowe zakończone mecze (is_finished=true) → 'finished'.
    # Idempotentne; nie nadpisuje istniejących wartości status.
    _proel_migrations = [
        "ALTER TABLE proel_matches ADD COLUMN IF NOT EXISTS status VARCHAR NOT NULL DEFAULT 'in_progress'",
        "UPDATE proel_matches SET status = 'finished' WHERE is_finished = true AND status = 'in_progress'",
        # Guard przed nadpisaniem meczu o tym samym numerze z innego sezonu.
        "ALTER TABLE proel_matches ADD COLUMN IF NOT EXISTS zprp_match_id VARCHAR",
        "CREATE INDEX IF NOT EXISTS ix_proel_matches_zprp_id ON proel_matches (zprp_match_id)",
        # Wypełnienie wstecz z bloba: bez tego guard zacząłby działać dopiero
        # od pierwszego zapisu każdego meczu, czyli dla starych meczów nigdy.
        "UPDATE proel_matches SET zprp_match_id = data_json->'matchConfig'->>'matchId' "
        "WHERE zprp_match_id IS NULL "
        "AND data_json->'matchConfig'->>'matchId' ~ '^[0-9]+$'",
    ]
    for stmt in _proel_migrations:
        try:
            await database.execute(stmt)
        except Exception:
            pass  # sqlite or column already exists

    # Beach ProEl: kolumny wiążące mecz z konkretnym meczem turnieju.
    # match_number bywa współdzielony między turniejami (niestabilny ordinal),
    # więc dopasowanie po samym numerze pokazywało wyniki obcych meczów.
    # tournament_id / schedule_match_id pochodzą z data_json.matchConfig.extras.
    # Backfill jest jednorazowy (tylko wiersze, które jeszcze nie mają wartości).
    _beach_proel_link_migrations = [
        "ALTER TABLE beach_proel_matches ADD COLUMN IF NOT EXISTS tournament_id INTEGER",
        "ALTER TABLE beach_proel_matches ADD COLUMN IF NOT EXISTS schedule_match_id VARCHAR",
        "CREATE INDEX IF NOT EXISTS ix_beach_proel_matches_tournament_id ON beach_proel_matches (tournament_id)",
        "CREATE INDEX IF NOT EXISTS ix_beach_proel_matches_schedule_match_id ON beach_proel_matches (schedule_match_id)",
        # Backfill tournament_id (matchConfig.extras → extras → top-level).
        # Regex-guard przy rzutowaniu: pojedynczy nietypowy wiersz nie może
        # wywrócić całego UPDATE (inaczej backfill nie wykonałby się wcale).
        r"""
        UPDATE beach_proel_matches SET tournament_id = COALESCE(
            CASE WHEN data_json->'matchConfig'->'extras'->>'tournamentId' ~ '^[0-9]+$'
                 THEN (data_json->'matchConfig'->'extras'->>'tournamentId')::int END,
            CASE WHEN data_json->'extras'->>'tournamentId' ~ '^[0-9]+$'
                 THEN (data_json->'extras'->>'tournamentId')::int END,
            CASE WHEN data_json->>'tournamentId' ~ '^[0-9]+$'
                 THEN (data_json->>'tournamentId')::int END
        )
        WHERE tournament_id IS NULL
        """,
        # Backfill schedule_match_id (matchConfig.extras → extras → top-level)
        """
        UPDATE beach_proel_matches SET schedule_match_id = COALESCE(
            NULLIF(data_json->'matchConfig'->'extras'->>'scheduleMatchId', ''),
            NULLIF(data_json->'extras'->>'scheduleMatchId', ''),
            NULLIF(data_json->>'scheduleMatchId', '')
        )
        WHERE schedule_match_id IS NULL
        """,
    ]
    for stmt in _beach_proel_link_migrations:
        try:
            await database.execute(stmt)
        except Exception:
            pass  # sqlite / kolumna już istnieje / data_json bez extras

    # Beach tournament migrations (tylko kolumny dodawane do istniejących tabel,
    # bo nowe tabele tworzy metadata.create_all w db.py)
    _beach_tournament_migrations = [
        "ALTER TABLE beach_tournaments ADD COLUMN IF NOT EXISTS match_prefix VARCHAR UNIQUE",
        "ALTER TABLE beach_tournaments ADD COLUMN IF NOT EXISTS competition_type VARCHAR",
        "ALTER TABLE beach_tournaments ADD COLUMN IF NOT EXISTS category VARCHAR",
        "ALTER TABLE beach_tournaments ADD COLUMN IF NOT EXISTS season_id VARCHAR",
        "ALTER TABLE beach_tournaments ADD COLUMN IF NOT EXISTS mp_phase VARCHAR",
        "CREATE INDEX IF NOT EXISTS ix_beach_tournaments_season_id ON beach_tournaments (season_id)",
        "CREATE INDEX IF NOT EXISTS ix_beach_tournaments_mp_phase ON beach_tournaments (mp_phase)",
        """UPDATE beach_tournaments
           SET season_id = COALESCE(
               NULLIF(data_json->>'season_id', ''),
               CASE WHEN EXTRACT(YEAR FROM event_date) = 2026 THEN '8' END
           )
           WHERE season_id IS NULL""",
        """UPDATE beach_tournaments
           SET mp_phase = CASE
               WHEN UPPER(COALESCE(competition_type, '')) <> 'MP' THEN NULL
               WHEN LOWER(COALESCE(name, '')) LIKE '%finał%'
                 OR LOWER(COALESCE(name, '')) LIKE '%final%' THEN 'final'
               ELSE 'elimination'
           END
           WHERE mp_phase IS NULL""",
        """CREATE TABLE IF NOT EXISTS beach_mp_eligibility_settings (
               season_id VARCHAR PRIMARY KEY,
               enabled_categories JSONB NOT NULL DEFAULT '["Senior"]'::jsonb,
               updated_by_id INTEGER,
               updated_by_name VARCHAR,
               updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
           )""",
        """CREATE TABLE IF NOT EXISTS beach_tournament_protocol_snapshots (
               id SERIAL PRIMARY KEY,
               tournament_id INTEGER NOT NULL,
               team_id INTEGER NOT NULL,
               season_id VARCHAR NOT NULL,
               category VARCHAR,
               gender VARCHAR,
               team_name VARCHAR,
               revision INTEGER NOT NULL,
               first_match_at TIMESTAMPTZ NOT NULL,
               frozen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
               protocol_player_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
               protocol_extra_players JSONB NOT NULL DEFAULT '[]'::jsonb,
               source VARCHAR NOT NULL DEFAULT 'auto',
               reason TEXT,
               frozen_by_id INTEGER,
               frozen_by_name VARCHAR,
               supersedes_snapshot_id INTEGER,
               is_active BOOLEAN NOT NULL DEFAULT TRUE,
               created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
               CONSTRAINT uq_beach_protocol_snapshot_revision
                   UNIQUE (tournament_id, team_id, revision)
           )""",
        """ALTER TABLE beach_tournament_protocol_snapshots
           ADD COLUMN IF NOT EXISTS protocol_extra_players JSONB
           NOT NULL DEFAULT '[]'::jsonb""",
        """CREATE INDEX IF NOT EXISTS ix_beach_protocol_snapshot_active_team
           ON beach_tournament_protocol_snapshots (tournament_id, team_id, is_active)""",
        """CREATE INDEX IF NOT EXISTS ix_beach_protocol_snapshot_season
           ON beach_tournament_protocol_snapshots (season_id)""",
        "ALTER TABLE beach_tutorials ADD COLUMN IF NOT EXISTS category VARCHAR NOT NULL DEFAULT 'general'",
    ]
    for stmt in _beach_tournament_migrations:
        try:
            await database.execute(stmt)
        except Exception:
            pass

    # Beach users: notification_prefs column
    _beach_user_migrations = [
        """ALTER TABLE beach_users ADD COLUMN IF NOT EXISTS notification_prefs JSONB
           DEFAULT '{"tournament_reminder_24h":true,"tournament_reminder_5h":true,"match_reminder_30min":true,"new_guideline":true,"new_announcement":true,"new_match_my_team":true,"new_match_as_judge":true,"points_awarded":true,"tournament_assigned":true,"new_tournament_calendar":true,"report_reply":true}'::jsonb NOT NULL""",
        """ALTER TABLE beach_users ADD COLUMN IF NOT EXISTS device_infos JSONB
           DEFAULT '{}'::jsonb NOT NULL""",
        # ── Weryfikacja e-mail (Brevo) ──
        "ALTER TABLE beach_users ADD COLUMN IF NOT EXISTS email_normalized VARCHAR",
        "ALTER TABLE beach_users ADD COLUMN IF NOT EXISTS email_verified BOOLEAN NOT NULL DEFAULT false",
        "ALTER TABLE beach_users ADD COLUMN IF NOT EXISTS email_verified_at TIMESTAMPTZ",
        "ALTER TABLE beach_users ADD COLUMN IF NOT EXISTS email_delivery_blocked BOOLEAN NOT NULL DEFAULT false",
        "ALTER TABLE beach_users ADD COLUMN IF NOT EXISTS email_verification_deadline TIMESTAMPTZ",
        "ALTER TABLE beach_users ADD COLUMN IF NOT EXISTS email_public BOOLEAN NOT NULL DEFAULT true",
        "CREATE INDEX IF NOT EXISTS ix_beach_users_email_normalized ON beach_users (email_normalized)",
        # ── Reset haseł: wymuszenie zmiany hasła tymczasowego ──
        "ALTER TABLE beach_users ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT false",
        # ── Reset haseł: magic-login z powiadomienia push (jednorazowy token) ──
        "ALTER TABLE beach_password_reset_requests ADD COLUMN IF NOT EXISTS claim_token_hash VARCHAR",
        "ALTER TABLE beach_password_reset_requests ADD COLUMN IF NOT EXISTS claim_expires_at TIMESTAMPTZ",
        "ALTER TABLE beach_password_reset_requests ADD COLUMN IF NOT EXISTS claim_used_at TIMESTAMPTZ",
        "CREATE INDEX IF NOT EXISTS ix_beach_pwd_reset_claim_hash ON beach_password_reset_requests (claim_token_hash)",
    ]
    for stmt in _beach_user_migrations:
        try:
            await database.execute(stmt)
        except Exception:
            pass

    # ── Weryfikacja e-mail: backfill email_normalized + partial unique index ──
    # (idempotentne; tworzy unikalny indeks tylko gdy brak konfliktów po lower/trim)
    try:
        from app.beach.email_verification import run_email_normalize_backfill
        await run_email_normalize_backfill()
    except Exception:
        logger.exception("❌ Email normalize backfill failed — kontynuuję bez niej")

    # Fail-fast walidacja konfiguracji e-mail (w produkcji rzuca wyjątek)
    try:
        from app.beach.email_config import validate_email_config
        validate_email_config()
    except Exception:
        logger.exception("❌ Walidacja konfiguracji e-mail nie powiodła się")
        raise

    global _cleanup_task, _push_task, _notif_generator_task, _beach_sync_task, _beach_medical_task, _standings_sync_task, _email_grace_task, _mp_snapshot_task, _province_match_monitor_task, _province_offtime_sync_task, _zprp_unavailability_mail_task, _deploy_push_test_task, _exam_promotion_task, _zprp_public_sync_task, _zprp_history_task

    # ── Jednorazowe migracje ról (multi-team) ──────────────────────────────
    try:
        await database.execute("""
            CREATE TABLE IF NOT EXISTS beach_migrations (
                name VARCHAR PRIMARY KEY,
                ran_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        """)
        migration_done = await database.fetch_one(
            "SELECT name FROM beach_migrations WHERE name = 'roles_multiTeam_v1'"
        )
        if not migration_done:
            from app.beach.verification import run_roles_multiTeam_migration
            count = await run_roles_multiTeam_migration()
            await database.execute(
                "INSERT INTO beach_migrations (name) VALUES ('roles_multiTeam_v1')"
            )
            logger.info("✅ Migration roles_multiTeam_v1 done — zaktualizowano %d użytkowników", count)
        else:
            logger.info("ℹ️ Migration roles_multiTeam_v1 already ran, skipping")
    except Exception:
        logger.exception("❌ Migration roles_multiTeam_v1 failed — kontynuuję bez niej")
    # ──────────────────────────────────────────────────────────────────────

    # Jednorazowo porządkuje dane sprzed wdrożenia snapshotów MP:
    # uzupełnia sezon/fazę, wiąże stare mecze ProEl i rekonstruuje zachowane listy.
    # Marker w beach_migrations sprawia, że kolejne restarty tylko pominą ten krok.
    try:
        backfill_result = await run_mp_historical_backfill()
        if backfill_result.get("skipped"):
            logger.info("MP historical backfill already ran, skipping")
        else:
            logger.info("MP historical backfill completed: %s", backfill_result)
    except Exception:
        logger.exception(
            "MP historical backfill failed — continuing without historical reconstruction"
        )

    _cleanup_task = asyncio.create_task(_cleanup_loop())

    # NEW: background scheduler for push queue
    _push_task = asyncio.create_task(run_push_scheduler())
    _deploy_push_test_task = asyncio.create_task(_run_deploy_push_test_safely())
    _province_match_monitor_task = asyncio.create_task(run_province_match_monitor())
    _province_offtime_sync_task = asyncio.create_task(run_province_offtime_sync())
    # Zapisane stany zakładek Raportów ZPRP - nocny przebieg dla okręgów z kontem sync (10.11.2026).
    global _report_snapshot_task
    from app.zprp_report_snapshots import run_report_snapshot_scheduler
    _report_snapshot_task = asyncio.create_task(run_report_snapshot_scheduler())
    _zprp_unavailability_mail_task = asyncio.create_task(run_overlap_mail_scheduler())
    # Czuwanie nad meczami bez terminu (niedyspozycja bez maila od razu), 02.12.2026.
    global _zprp_unavailability_watch_task
    from app.zprp_unavailability_watch import run_watch_scheduler
    _zprp_unavailability_watch_task = asyncio.create_task(run_watch_scheduler())
    _calendar_feed_task = asyncio.create_task(run_calendar_feed_sync())
    # Kalendarz Google w tle: nowe, zmienione i odwołane mecze bez otwierania aplikacji (2.1.8).
    _calendar_auto_sync_task = asyncio.create_task(run_calendar_auto_sync())
    # Sprzątanie migawek meczu - PARTIAMI, żeby pierwsze uruchomienie po
    # dłuższej przerwie nie zablokowało zapisów (`app/proel_snapshots.py`).
    _snapshot_cleanup_task = asyncio.create_task(run_snapshot_cleanup())
    logger.info("Province match monitor started (15 min light / 4 h full)")
    logger.info("Central offtime sync started (2 h)")
    logger.info("Niedyspo ZPRP mail outbox started")
    logger.info("Kalendarze sędziów (iCal) start (co 6 h)")
    logger.info("Sprzątanie migawek meczu start (co 1 h)")
    logger.info("✅ Push scheduler started")

    # NEW: background notification generator (tournament reminders etc.)
    _notif_generator_task = asyncio.create_task(run_notification_generator())
    logger.info("✅ Notification generator started")

    # Beach teams: auto-sync co godzinę
    _beach_sync_task = asyncio.create_task(run_beach_teams_sync_scheduler())
    logger.info("✅ Beach teams auto-sync scheduler started")

    # Beach medical: sprawdzanie badań lekarskich raz na dobę UTC
    _beach_medical_task = asyncio.create_task(run_beach_medical_check_scheduler())
    logger.info("✅ Beach medical check scheduler started")

    # Standings: synchronizacja nazw drużyn raz na dobę
    _standings_sync_task = asyncio.create_task(run_standings_sync_team_names_scheduler())
    logger.info("✅ Standings team-names sync scheduler started")

    # Email verification: dobowe usuwanie niezweryfikowanych kont po terminie (90 dni)
    _email_grace_task = asyncio.create_task(_email_grace_cleanup_loop())
    logger.info("✅ Email grace cleanup scheduler started")

    try:
        await freeze_due_protocol_snapshots()
    except Exception:
        logger.exception("Initial MP protocol snapshot pass failed")
    _mp_snapshot_task = asyncio.create_task(run_mp_snapshot_scheduler())

    # Zgłoszona nieobecność dociera do zgłoszonego dopiero po dobie - tyle trwa
    # okno na cofnięcie pomyłki. Przejście musi być w tle, bo powiadomienie
    # odroczone w pamięci procesu zjadłby pierwszy restart Railway.
    from app.match_bombs import run_bomb_notice_sweep
    _bomb_notice_task = asyncio.create_task(run_bomb_notice_sweep())

    # Wydarzenia okręgowe: przypomnienia dobę i godzinę przed oraz ponaglenie
    # o brak odpowiedzi. Przejście w tle z dziennikiem wysyłek, bo zadanie
    # odroczone w pamięci procesu zjadłby restart Railway.
    # Jednorazowe uzupełnienie pustych uwag w portalu publicznym (po poprawce
    # dopisku ProEl). Znacznik i kursor w beach_app_settings, lock w Postgresie.
    from app.zprp_comment_resync import run_comment_resync_once
    _comment_resync_task = asyncio.create_task(run_comment_resync_once())

    from app.province_events import run_event_reminder_sweep
    _province_event_task = asyncio.create_task(run_event_reminder_sweep())

    # Ręczne potwierdzenia badań, które związek ma już jako „OK", awansują
    # także w meczach, przy których nikt nie zapisuje już bloba (po ostatnim
    # gwizdku, przed zatwierdzeniem) - patrz `app/proel_exams.py`.
    from app.proel_exams import run_exam_promotion_sweep
    _exam_promotion_task = asyncio.create_task(run_exam_promotion_sweep())
    logger.info("✅ ProEl exam promotion sweep started")

    # Alarmy meczu: usunięte/przeniesione kary, push do adminów przy podejrzanych
    # (`app/proel_alarm_scan.py`).
    from app.proel_alarm_scan import run_alarm_scan

    global _alarm_scan_task  # noqa: PLW0603
    _alarm_scan_task = asyncio.create_task(run_alarm_scan())
    logger.info("✅ ProEl alarm scan started")

    # Automat tabletów: wersja wymagana na obu platformach obejmuje tablety w poniedziałek
    # 12:00 po tygodniu (`app/release_tablets.py`); pętla utrwala i ogłasza adminom.
    from app.release_stories import run_tablet_schedule_sweep
    asyncio.create_task(run_tablet_schedule_sweep())

    # Tabela Ryczaltow Sedziowskich: wersje startowe wchodza tylko do PUSTEJ
    # tabeli, wiec restart nigdy nie cofnie kwoty poprawionej przez czlowieka.
    try:
        await seed_central_rates()
        await ensure_intl_categories()
    except Exception:
        logger.exception("Central rates seed failed")

    # Dobowe odswiezanie danych do statystyk i rozliczen okregowych. Chodzi
    # tylko po wojewodztwach z WLACZONYM modulem i skonfigurowanym kontem sync.
    # Atlas tras: jednorazowe przejecie dotychczasowych pomiarow (city_distances,
    # ksztalty tras, porazki) - w tle, przed pierwszymi odswiezeniami rozliczen.
    from app.route_atlas import run_migration_safely as _atlas_migration

    asyncio.create_task(_atlas_migration())
    _settlement_sync_task = asyncio.create_task(run_settlement_sync_scheduler())
    # Alerty mailowe o saldzie klubów (Rozliczenia BAZA_web) - obrót co 15 minut.
    start_alert_scheduler()
    # Powiadomienia okręgu z Obsady (brak obsady, kolizje) - obrót co 15 minut.
    start_district_alert_scheduler()
    logger.info("✅ Province settlement sync started (24 h)")
    if distance_table_promoted:
        # Zapisane podsumowania i rozliczenia zawierają kilometry, dlatego po
        # promocji tabeli bieżący sezon przeliczamy od razu, bez czekania na
        # następny dobowy przebieg. Scheduler rozpozna aktywny run i go nie
        # zdubluje.
        async def refresh_silesia_after_distance_change() -> None:
            try:
                await refresh_province("ŚLĄSKIE", kind="distance-table")
            except Exception:
                logger.exception("Przeliczenie Śląska po zmianie tabeli nie powiodło się")

        asyncio.create_task(refresh_silesia_after_distance_change())
        logger.info("Zaplanowano natychmiastowe przeliczenie Śląska po zmianie tabeli")
    # Kluby i druzyny sezonu do Panelu klubow - osobna petla, zeby dluga lista
    # klubow nie opoznila pobrania meczow.
    _clubs_sync_task = asyncio.create_task(run_clubs_sync_scheduler())
    logger.info("✅ Province clubs sync started (24 h)")
    # Archiwum meczow okregu: wspolne zrodlo sezonow dla Statystyk i analizy
    # obsad. Zamkniete sezony raz, biezacy co ~20 h (patrz app/zprp_archive.py).
    asyncio.create_task(run_archive_scheduler())
    logger.info("✅ Province match archive scheduler started")
    # Analiza obsad: fakty o meczach po kazdej budowie archiwum i raz na dobe.
    asyncio.create_task(run_insights_scheduler())
    logger.info("✅ Assignment insights scheduler started")
    asyncio.create_task(run_joomla_tables_scheduler())
    logger.info("✅ Śląskie league tables Joomla publisher started (24 h)")
    _zprp_public_sync_task = asyncio.create_task(run_zprp_public_scheduler())
    _zprp_history_task = asyncio.create_task(run_history_scheduler())
    # Ekran „Statystyki": migawka sezonu i streszczenia ProEl co 15 min (`docs/stats.md`).
    asyncio.create_task(run_stats_scheduler())
    # Wydarzenia portalu (EHF EURO 2026 i kolejne): synchronizacja co 2 min przy meczach, inaczej co 20 min.
    asyncio.create_task(run_events_scheduler())
    # Geokoder miast portalu (Nominatim, 1 zapytanie/s, wyłącznik GEOCODE_DISABLED=1).
    from app.zprp_public.geocode import run_geocode_scheduler
    asyncio.create_task(run_geocode_scheduler())
    # Transmisje meczow portalu (RSS/YouTube API, strony klubow) - `docs/streams.md`.
    asyncio.create_task(run_streams_scheduler())
    # Panel „Mentor": kolejka ffmpeg (1 naraz), retencja nagrań raz na dobę
    # i zbiorczy e-mail o nowych wątkach (najwyżej co 30 min na osobę).
    from app.mentor_panel_media import run_media_worker, run_retention
    from app.mentor_panel_notify import run_email_digest
    asyncio.create_task(run_media_worker())
    # Kopie filmów YouTube (1 naraz, osobno od ffmpeg klipów); wyłącznik MENTOR_YT_COPY=0.
    from app.mentor_youtube_copy import run_copy_worker
    asyncio.create_task(run_copy_worker())
    # Automatyczna kopia transmisji YouTube po jej końcu (07.11.2026); wyłącznik MENTOR_LIVE_COPY=0.
    from app.mentor_live_copy import run_live_copy_loop
    asyncio.create_task(run_live_copy_loop())
    # Montaż zestawień w jeden film (12.11.2026): przygotowanie i render (1 naraz, osobno od ffmpeg klipów).
    from app.mentor_montage import run_montage_worker
    asyncio.create_task(run_montage_worker())
    # Połówki meczów z kanałów YouTube pary: pobranie na serwer i sklejenie (`app/mentor_channels.py`).
    from app.mentor_channels import run_channel_worker
    asyncio.create_task(run_channel_worker())
    asyncio.create_task(run_retention())
    asyncio.create_task(run_email_digest())
    # Handball Bastion: trwały worker klipów MP4 (stan i dzierżawa w bazie, restart go wznawia). Tylko za BASTION_ENABLED.
    from app.mentor_bastion_rules import enabled as _bastion_enabled
    if _bastion_enabled():
        from app.mentor_bastion_jobs import repair_legacy_links, run_bastion_worker
        asyncio.create_task(repair_legacy_links())
        for _n in (1, 2):
            asyncio.create_task(run_bastion_worker(_n))
        logger.info("✅ Mentor Bastion: worker klipów MP4 wystartował (2 pętle)")
        # Trybuna: dzienny cichy push o nowych nagraniach obserwowanych sędziów (ślad w mentor_trybuna_notified).
        from app.mentor_trybuna_feed import run_trybuna_feed_refresher, run_trybuna_morning, run_trybuna_notifier
        from app.mentor_trybuna_thumbs import run_thumb_worker
        asyncio.create_task(run_trybuna_notifier())
        asyncio.create_task(run_trybuna_feed_refresher())  # kanał obserwowanych liczony w tle co 30 min
        asyncio.create_task(run_trybuna_morning())  # "Dziś sędziuje" 8:00
        asyncio.create_task(run_thumb_worker())  # miniatury kaset (klatka przez connector, trzymana w magazynie BAZY)
        from app.mentor_vl import run_vl_cache_worker
        asyncio.create_task(run_vl_cache_worker())  # Wideoteka: pytania i miniatury klipow (pamiec podreczna, jeden naraz)
        # Wideoteka: liczby każdego połączonego konta (przed apką / w apce) co 10 min, do 12 osób, świeże 6 h;
        # advisory lock = jeden przebieg na wszystkich instancjach; BASTION_VL_COLLECT_SECONDS=0 wyłącza (26.12.2026).
        from app.mentor_vl_collect import run_vl_collector
        asyncio.create_task(run_vl_collector())
        # Podtrzymanie sesji Bastionu co 3 h + cicha odnowa w connectorze + push o rozłączeniu (05.11.2026).
        from app.mentor_bastion_watch import run_bastion_keepalive
        asyncio.create_task(run_bastion_keepalive())
        # Klipoteka: push o nowym klipie w mojej kolejce (co 30 min, 09.12.2026).
        from app.mentor_klip_watch import run_klip_watch
        asyncio.create_task(run_klip_watch())
        # Wyścig po wiedzę: przypomnienia dla uczestników z włączoną zgodą (co 20 min, okno 16-20, 10.12.2026).
        from app.mentor_race_watch import run_race_reminders
        asyncio.create_task(run_race_reminders())
    # Automat nagrań w dniu meczu (Bastion + YouTube; bez Bastionu szuka samego YouTube) - wyłącznik MENTOR_AUTO_FOUND=0.
    from app.mentor_auto_found import run_auto_found
    asyncio.create_task(run_auto_found())
    # Teczka pary: kolejka wysyłki klipów na Dysk Google (bez MENTOR_DRIVE_ENABLED kończy się od razu).
    from app.mentor_drive import run_drive_verifier, run_drive_worker
    for _n in (1, 2):
        asyncio.create_task(run_drive_worker(_n))
    asyncio.create_task(run_drive_verifier())  # raz na dobę prostuje księgę z Dyskiem (MENTOR_DRIVE_VERIFY=0 wyłącza)
    logger.info("✅ Mentor panel: media worker, retencja i e-maile wystartowały")
    logger.info("✅ Publiczna hurtownia ZPRP wystartowała (lekki cykl 2/15 min + katalog 24 h)")
    logger.info("✅ MP protocol snapshot scheduler started")

@app.on_event("shutdown")
async def shutdown():
    global _cleanup_task, _push_task, _notif_generator_task, _beach_sync_task, _beach_medical_task, _standings_sync_task, _mp_snapshot_task, _province_match_monitor_task, _province_offtime_sync_task, _zprp_unavailability_mail_task, _deploy_push_test_task, _exam_promotion_task, _zprp_public_sync_task, _zprp_history_task

    # Praca po odpowiedzi Wideoteki/Klipoteki (app/bastion_speed.py): dokończ, co się da, zanim proces zniknie.
    try:
        from app import bastion_speed as _bastion_speed

        await _bastion_speed.DEFER.drain(timeout=5.0)
    except Exception:  # noqa: BLE001
        logger.warning("bastion: dokonczenie pracy po odpowiedzi przy zamknieciu nieudane", exc_info=True)

    await stop_alert_scheduler()
    await stop_district_alert_scheduler()

    if _zprp_public_sync_task:
        _zprp_public_sync_task.cancel()
        try:
            await _zprp_public_sync_task
        except asyncio.CancelledError:
            pass

    if _zprp_history_task:
        _zprp_history_task.cancel()
        try:
            await _zprp_history_task
        except asyncio.CancelledError:
            pass

    if _cleanup_task:
        _cleanup_task.cancel()
        try:
            await _cleanup_task
        except asyncio.CancelledError:
            pass

    if _push_task:
        _push_task.cancel()
        try:
            await _push_task
        except asyncio.CancelledError:
            pass

    if _province_match_monitor_task:
        _province_match_monitor_task.cancel()
        try:
            await _province_match_monitor_task
        except asyncio.CancelledError:
            pass

    if _report_snapshot_task:
        _report_snapshot_task.cancel()
    if _province_offtime_sync_task:
        _province_offtime_sync_task.cancel()
        try:
            await _province_offtime_sync_task
        except asyncio.CancelledError:
            pass
    if _zprp_unavailability_mail_task:
        _zprp_unavailability_mail_task.cancel()
        try:
            await _zprp_unavailability_mail_task
        except asyncio.CancelledError:
            pass
    if _zprp_unavailability_watch_task:
        _zprp_unavailability_watch_task.cancel()
        try:
            await _zprp_unavailability_watch_task
        except asyncio.CancelledError:
            pass

    if _exam_promotion_task:
        _exam_promotion_task.cancel()
        try:
            await _exam_promotion_task
        except asyncio.CancelledError:
            pass

    if _alarm_scan_task:
        _alarm_scan_task.cancel()
        try:
            await _alarm_scan_task
        except asyncio.CancelledError:
            pass

    if _deploy_push_test_task:
        _deploy_push_test_task.cancel()
        try:
            await _deploy_push_test_task
        except asyncio.CancelledError:
            pass

    if _notif_generator_task:
        _notif_generator_task.cancel()
        try:
            await _notif_generator_task
        except asyncio.CancelledError:
            pass

    if _beach_sync_task:
        _beach_sync_task.cancel()
        try:
            await _beach_sync_task
        except asyncio.CancelledError:
            pass

    if _beach_medical_task:
        _beach_medical_task.cancel()
        try:
            await _beach_medical_task
        except asyncio.CancelledError:
            pass

    if _standings_sync_task:
        _standings_sync_task.cancel()
        try:
            await _standings_sync_task
        except asyncio.CancelledError:
            pass

    if _mp_snapshot_task:
        _mp_snapshot_task.cancel()
        try:
            await _mp_snapshot_task
        except asyncio.CancelledError:
            pass

    # Wspólne połączenie z baza.zprp.pl (keep-alive) - patrz app/proel_zprp.py.
    try:
        await close_proel_zprp_client()
    except Exception:
        logger.debug("ProEl ZPRP: zamknięcie klienta nieudane", exc_info=True)

    await _ops_metrics.stop()  # ostatni zrzut liczników przed odłączeniem bazy
    await database.disconnect()
    logger.info("✅ Disconnected from the database")

@app.get("/health")
async def health():
    return {"status": "ok"}

@app.get(
    "/public_key",
    response_class=PlainTextResponse,
    summary="Pobierz publiczny klucz RSA używany do szyfrowania",
)
async def public_key_endpoint(
    keys=Depends(get_rsa_keys),
):
    _, public_key = keys
    pem_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pem_bytes.decode("utf-8")

security = HTTPBearer()

class SpeechToTextRequest(BaseModel):
    audio_base64: str
    filename: str | None = None
    language: str | None = None

@app.get(
    "/groq_key",
    summary="Pobierz GROQ_API_KEY z Railway variables (Tylko dozwolonym użytkownikom!)",
)
async def groq_key_endpoint(
    credentials: HTTPAuthorizationCredentials = Security(security)
):
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Brak autoryzacji")
    # Dawniej wystarczał DOWOLNY napis po „Bearer” (05.11.2026). Teraz token
    # musi być podpisany przez ten serwer - aplikacja woła to tuż po logowaniu
    # świeżym tokenem, więc nic się dla niej nie zmienia.
    _settings = get_settings()
    try:
        _payload = jwt.decode(credentials.credentials, _settings.SECRET_KEY, algorithms=[_settings.ALGORITHM])
    except JWTError:
        raise HTTPException(status_code=401, detail="Brak autoryzacji")
    if not _payload.get("sub"):
        raise HTTPException(status_code=401, detail="Brak autoryzacji")

    groq_key = os.getenv("GROQ_API_KEY")
    if not groq_key:
        raise HTTPException(status_code=404, detail="Brak GROQ_API_KEY w środowisku")

    return {"GROQ_API_KEY": groq_key}

@app.post(
    "/speech_to_text",
    summary="Transkrypcja nagrania audio na tekst (Whisper przez Groq)",
)
async def speech_to_text_endpoint(payload: SpeechToTextRequest):
    groq_key = os.getenv("GROQ_API_KEY")
    if not groq_key:
        raise HTTPException(status_code=500, detail="Brak GROQ_API_KEY w środowisku")

    try:
        audio_bytes = base64.b64decode(payload.audio_base64)
    except Exception:
        raise HTTPException(status_code=400, detail="Nieprawidłowe pole audio_base64 (błąd dekodowania base64)")

    url = "https://api.groq.com/openai/v1/audio/transcriptions"
    filename = payload.filename or "audio.m4a"

    headers = {"Authorization": f"Bearer {groq_key}"}
    data = {"model": "whisper-large-v3-turbo", "response_format": "json"}
    if payload.language:
        data["language"] = payload.language

    try:
        async with httpx.AsyncClient(timeout=60.0) as client:
            resp = await client.post(
                url,
                headers=headers,
                data=data,
                files={"file": (filename, audio_bytes, "audio/m4a")},
            )

        if resp.status_code >= 400:
            logger.error("Groq STT error %s: %s", resp.status_code, resp.text[:500])
            raise HTTPException(status_code=502, detail="Błąd podczas przetwarzania mowy (Groq STT)")

        result = resp.json()
    except HTTPException:
        raise
    except Exception:
        logger.exception("Groq STT request failed")
        raise HTTPException(status_code=502, detail="Nie udało się połączyć z usługą STT")

    text = (result.get("text") or "").strip()
    return {"text": text}

def custom_openapi():
    if app.openapi_schema:
        return app.openapi_schema
    schema = get_openapi(
        title=app.title,
        version="1.0.0",
        routes=app.routes,
    )
    schema["components"]["securitySchemes"] = {
        "bearerAuth": {
            "type": "http",
            "scheme": "bearer",
            "bearerFormat": "JWT",
        }
    }
    for path in schema["paths"].values():
        for op in path.values():
            op.setdefault("security", []).append({"bearerAuth": []})
    app.openapi_schema = schema
    return app.openapi_schema

app.openapi = custom_openapi
