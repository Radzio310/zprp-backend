from datetime import date, datetime
from typing import Any, Dict, Optional, Literal, List
from pydantic import BaseModel, Field, HttpUrl, validator

class EditJudgeRequest(BaseModel):
    username: str
    password: str
    judge_id: str
    Imie: Optional[str] = None
    Nazwisko: Optional[str] = None
    Miasto: Optional[str] = None
    KodPocztowy: Optional[str] = None
    Telefon: Optional[str] = None
    Email: Optional[str] = None
    #: Numer rachunku - SAME CYFRY, bez spacji. Grupowanie po cztery jest
    #: wyłącznie sposobem wyświetlania w aplikacji; ZPRP przyjmuje ciąg.
    Konto: Optional[str] = None

class BatchOffTimeRequest(BaseModel):
    username: str     # Base64‑RSA
    password: str
    judge_id: str
    actions: str      # Base64‑RSA całego JSON array

# — wspólny bazowy model uwierzytelniający (wszystko zaszyfrowane Base64-RSA) —
class AuthPayload(BaseModel):
    username: str   # Base64-RSA
    password: str   # Base64-RSA
    judge_id: str   # Base64-RSA

# 1) Żądanie utworzenia ogłoszenia
class CreateAnnouncementRequest(AuthPayload):
    title: str
    content: str
    image_url: Optional[str] = None
    priority: int
    link: Optional[str] = None
    full_name: str
    province: str                     # ⬅⬅⬅ NOWE

class UpdateAnnouncementRequest(AuthPayload):
    id: int
    title: Optional[str] = None
    content: Optional[str] = None
    image_url: Optional[str] = None
    priority: Optional[int] = None
    link: Optional[str] = None
    full_name: Optional[str] = None
    province: Optional[str] = None    # ⬅⬅⬅ NOWE


# 3) Żądanie usunięcia ogłoszenia
class DeleteAnnouncementRequest(AuthPayload):
    id: int

# ------------------- REAKCJE I KOMENTARZE (OGŁOSZENIA) -------------------

ReactionType = Literal["like", "love", "haha", "wow", "sad", "angry"]


class ReactionEntry(BaseModel):
    judge_id: str
    full_name: Optional[str] = None
    reaction: ReactionType | str
    created_at: datetime


class CommentEntry(BaseModel):
    id: str
    judge_id: str
    full_name: Optional[str] = None
    text: str
    created_at: datetime
    is_pinned: bool = False

class DeleteCommentRequest(BaseModel):
    judge_id: str
    full_name: Optional[str] = None
    comment_id: str


class ToggleReactionRequest(BaseModel):
    judge_id: str
    full_name: Optional[str] = None
    reaction: ReactionType


class AddCommentRequest(BaseModel):
    judge_id: str
    full_name: Optional[str] = None
    text: str

class PinCommentRequest(BaseModel):
    judge_id: str
    full_name: str
    comment_id: str
    pin: bool

# 4) Odpowiedź pojedynczego ogłoszenia
class AnnouncementResponse(BaseModel):
    id: int
    title: str
    content: str
    link: Optional[str] = None
    image_url: Optional[str] = None
    thumb_url: Optional[str] = None
    priority: int
    updated_at: datetime
    judge_name: Optional[str] = None
    province: str
    likes: List[ReactionEntry] = []
    comments: List[CommentEntry] = []


# 5) Odpowiedź listy ogłoszeń
class ListAnnouncementsResponse(BaseModel):
    announcements: List[AnnouncementResponse]

# 6) Odpowiedź z datą ostatniej aktualizacji
class LastUpdateResponse(BaseModel):
    last_update: Optional[datetime] # type: ignore
    

# 7) Żądanie ustawienia / nadpisania niedyspozycji sędziego
class SetOfftimesRequest(BaseModel):
  judge_id: str
  full_name: str
  city: Optional[str]
  data_json: Any
  province: str                  # ⬅⬅⬅ NOWE

class OfftimeRecord(BaseModel):
  judge_id: str
  province: str                  # ⬅⬅⬅ NOWE
  full_name: str
  city: Optional[str]
  data_json: Any
  updated_at: datetime
  central_synced_at: Optional[datetime] = None
  central_source: Optional[str] = None


class ListOfftimesResponse(BaseModel):
  record: OfftimeRecord

class ListAllOfftimesResponse(BaseModel):
  records: List[OfftimeRecord]


class MatchOfferRequest(AuthPayload):
    full_name: str       # Base64-RSA
    match_data: str      # Base64-RSA JSON

class MatchAssignmentRequest(AuthPayload):
    full_name: str       # Base64-RSA

class ApprovalActionRequest(AuthPayload):
    # ewentualne pola na decyzję (np. komentarz)
    pass

class OfferItem(BaseModel):
    id: int
    judge_id: str
    judge_name: str
    match_data: dict

class ListOffersResponse(BaseModel):
    offers: List[OfferItem]

class ApprovalItem(BaseModel):
    id: int
    original_offer_id: int
    judge_id: str
    judge_name: str
    match_data: dict
    assign_judges: List[str]
    assign_names: List[str]
    requested_at: datetime

class ListApprovalsResponse(BaseModel):
    approvals: List[ApprovalItem]

# PANEL ADMINA
## PIN‑y adminów
class ValidatePinRequest(BaseModel):
    judge_id: str      # plaintext ID sędziego
    pin: str           # plaintext PIN

class ValidatePinResponse(BaseModel):
    valid: bool

class UpdatePinRequest(BaseModel):
    judge_id: str      # plaintext ID sędziego
    new_pin: str       # plaintext nowego PIN-u

## LISTA ADMINÓW

class UpdateAdminsRequest(BaseModel):
    allowed_admins: List[str]

class ListAdminsResponse(BaseModel):
    allowed_admins: List[str]

class NotificationDeliverySettings(BaseModel):
    allow_dev_pushes: bool = False

class GenerateHashRequest(BaseModel):
    pin: str = Field(..., min_length=1, max_length=32, description="Dowolny PIN do zhashowania")

class GenerateHashResponse(BaseModel):
    hash: str = Field(..., description="bcrypt‑owy hash wejściowego PINu")

## BUDUJMY RAZEM BAZĘ
class CreateUserReportRequest(BaseModel):
    judge_id: str
    full_name: str
    phone: str
    email: Optional[str]
    type: Literal["pomysl","awaria","pytanie"]
    content: str

class UserReportItem(BaseModel):
    id: int
    judge_id: str
    full_name: str
    phone: str
    email: Optional[str]
    type: str
    content: str
    created_at: datetime
    is_read: bool
    # ── Pola komunikatora. Wszystkie mają wartości domyślne, więc odpowiedź
    # nadal pasuje do modeli w starych wersjach aplikacji.
    status: str = "open"
    title: Optional[str] = None
    unread_by_admin: bool = True
    unread_by_user: bool = False
    updated_at: Optional[datetime] = None
    message_count: int = 0
    last_message: Optional[str] = None
    last_message_at: Optional[datetime] = None

class ListUserReportsResponse(BaseModel):
    reports: List[UserReportItem]


# ---------------------------- Komunikator zgłoszeń ----------------------------

class ReportMessageItem(BaseModel):
    id: int
    report_id: int
    sender_type: str          # "user" | "admin"
    sender_id: str
    sender_name: Optional[str] = None
    content: str
    attachment_url: Optional[str] = None
    # Wszystkie zdjęcia wiadomości, w kolejności wysłania. Starsze wiadomości
    # dostają tu jednoelementową listę z `attachment_url`.
    attachment_urls: List[str] = []
    created_at: datetime


class ReportDetailResponse(BaseModel):
    report: UserReportItem
    messages: List[ReportMessageItem]


class ReportReplyRequest(BaseModel):
    judge_id: str
    full_name: Optional[str] = None
    content: str
    attachment_url: Optional[str] = None
    # Nowe wersje aplikacji wysyłają tu wszystkie zdjęcia, a w `attachment_url`
    # pierwsze z nich - starszy backend zapisze wtedy przynajmniej jedno.
    attachment_urls: Optional[List[str]] = None
    force_user: bool = False


class ReportStatusRequest(BaseModel):
    status: Literal["open", "in_progress", "closed"]


class ReportUnreadCountResponse(BaseModel):
    unread_count: int


class ReportAdminStats(BaseModel):
    total: int
    unread: int
    open: int
    in_progress: int
    closed: int
    by_type: dict

class TargetFilters(BaseModel):
    judge_ids: Optional[List[str]] = None
    provinces: Optional[List[str]] = None
    versions: Optional[List[str]] = None

class CreateAdminPostRequest(BaseModel):
    title: str
    content: str
    link: Optional[str]
    # ⬇⬇⬇ NOWE ⬇⬇⬇
    button_text: Optional[str] = None
    target_filters: Optional[TargetFilters] = None

class AdminPostItem(BaseModel):
    id: int
    title: str
    content: str
    link: Optional[str]
    # ⬇⬇⬇ NOWE ⬇⬇⬇
    button_text: Optional[str] = None
    target_filters: Optional[TargetFilters] = None
    created_at: datetime

class ListAdminPostsResponse(BaseModel):
    posts: List[AdminPostItem]

# UŻYTKOWNICY
# 1) Żądanie (upsert) rekordu logowania
class CreateLoginRecordRequest(BaseModel):
    judge_id: str
    full_name: str
    app_version: Optional[str] = None
    app_opens: Optional[int] = None
    last_open_at: Optional[datetime] = None
    province: Optional[str] = None
    photo_url: Optional[str] = None  # ✅ NOWE
    config_json: Optional[Any] = None

class LoginRecordItem(BaseModel):
    judge_id: str
    full_name: str
    last_login_at: datetime
    app_version: Optional[str] = None
    app_opens: Optional[int] = None
    last_open_at: Optional[datetime] = None
    province: Optional[str] = None
    photo_url: str = ""  # ✅ NOWE (spójne z DB default "")
    config_json: Any = Field(default_factory=dict)

class ListLoginRecordsResponse(BaseModel):
    records: list[LoginRecordItem]

class UpdateLoginRecordRequest(BaseModel):
    full_name: Optional[str] = None
    app_version: Optional[str] = None
    app_opens: Optional[int] = None
    last_open_at: Optional[datetime] = None
    last_login_at: Optional[datetime] = None
    province: Optional[str] = None
    photo_url: Optional[str] = None  # ✅ NOWE
    config_json: Optional[Any] = None

# ------------------------- BAZA VIPs -------------------------

class BazaVipUpsertRequest(BaseModel):
    """
    Wywoływane po udanym logowaniu do baza.zprp.pl, gdy:
    - mamy pewność, że login działa
    - ale nie mamy judge_id (lub mamy i chcemy go zlinkować)
    """
    username: str
    judge_id: Optional[str] = None

    # jeśli już znasz z profilu – wyślij; jeśli nie – zostaw None
    province: Optional[str] = None

    # dowolne dane diagnostyczne: platforma, app_version, itp.
    login_info_json: Optional[Any] = None


class BazaVipItem(BaseModel):
    id: int
    username: str
    judge_id: Optional[str] = None
    province: Optional[str] = None
    permissions_json: Any = Field(default_factory=dict)
    login_info_json: Any = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime
    last_login_at: datetime

    # Wyliczane (nie ma tego w tabeli): co konto ZPRP realnie jest w stanie
    # zasilic. Panel admina rysuje z tego ostrzezenia przy nadawaniu uprawnien.
    tab_access: Optional[Any] = None


class BazaVipUpsertResponse(BaseModel):
    success: bool
    created: bool
    record: Optional[BazaVipItem] = None


class BazaVipCreateRequest(BaseModel):
    """Jawne utworzenie konta VIP z panelu administratora."""
    username: str
    judge_id: Optional[str] = None
    province: Optional[str] = None
    permissions_json: Any = Field(default_factory=dict)


class BazaVipUpdateRequest(BaseModel):
    """
    Do panelu/admina (lub Twojego narzędzia serwisowego):
    ustawienie województwa i/lub uprawnień.
    """
    judge_id: Optional[str] = None
    province: Optional[str] = None
    permissions_json: Optional[Any] = None
    login_info_json: Optional[Any] = None


class ListBazaVipsResponse(BaseModel):
    records: List[BazaVipItem]

class ZprpScheduleScrapeRequest(BaseModel):
    username: str
    password: str
    judge_id: Optional[str] = None
    # sezon
    season_id: Optional[str] = None
    # NOWE: ograniczenia pobierania
    filtr_kategoria: Optional[str] = None   # np. "1|M" (w URL: 1%7CM)
    id_rozgr: Optional[str] = None          # np. "11625"


class ZprpStatsScrapeRequest(BaseModel):
    username: str
    password: str
    season_id: Optional[str] = None    # Filtr_sezon
    id_rozgr: Optional[str] = None     # IdRozgr — konkretne rozgrywki
    id_team: Optional[str] = None      # ID_zespoly — filtr drużyny dla strzelców
    zawodnik_id: Optional[str] = None  # NrZawodnika — ID zawodnika, mecze zawodnika
    search_query: Optional[str] = None # szukaj po nazwisku/imieniu (wyszukiwarka zawodników)



# ------------------------- SĘDZIOWIE PER WOJEWÓDZTWO (BADGES) -------------------------

class CreateProvinceJudgeRequest(BaseModel):
    judge_id: str
    full_name: str
    province: str
    photo_url: Optional[str] = None  # ✅ NOWE: domyślnie backend ustawi ""
    badges: Optional[Any] = None     # domyślnie backend ustawi {}


class UpdateProvinceJudgeRequest(BaseModel):
    full_name: Optional[str] = None
    province: Optional[str] = None
    photo_url: Optional[str] = None  # ✅ NOWE
    badges: Optional[Any] = None


class ProvinceJudgeItem(BaseModel):
    judge_id: str
    full_name: str
    province: str
    photo_url: str  # ✅ NOWE
    badges: Any
    updated_at: datetime
    inactive: bool = False  # status "nieaktywny w okręgu" (province_judge_inactive)


class ListProvinceJudgesResponse(BaseModel):
    records: list[ProvinceJudgeItem]

# ---------------------------- BADGES (definicje) ----------------------------

class CreateBadgeRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    meta_json: Any = Field(default_factory=dict, description="Charakterystyka badge'a jako JSON")

class UpdateBadgeRequest(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=120)
    meta_json: Optional[Any] = None

class BadgeItem(BaseModel):
    id: int
    name: str
    meta_json: Any
    updated_at: datetime

class ListBadgesResponse(BaseModel):
    badges: List[BadgeItem]

# ---------------------------- WYDARZENIA OKRĘGOWE ----------------------------

class ProvinceEventTarget(BaseModel):
    """
    Targetowanie zaproszeń:
    - include_badges: zaproś tylko tych, którzy mają przynajmniej jeden z badge’y
    - exclude_badges: wyklucz tych, którzy mają którykolwiek z badge’y
    - include_all: jeśli True, ignoruje include_badges (ale nadal respektuje exclude_badges)
    """
    include_badges: List[str] = Field(default_factory=list)
    exclude_badges: List[str] = Field(default_factory=list)
    include_all: bool = False


class ProvinceEventData(BaseModel):
    """
    Dowolny JSON. Trzymamy ustandaryzowane klucze,
    ale backend nie ogranicza dodatkowych pól.
    """
    target: ProvinceEventTarget = Field(default_factory=ProvinceEventTarget)

    # zapisujemy listę zaproszonych (wyliczoną lub ręcznie nadpisaną)
    invited_ids: List[str] = Field(default_factory=list)

    # obecność
    present_ids: List[str] = Field(default_factory=list)

    # opcjonalnie cache nazw/mini-profili (app może to uzupełniać)
    invited_cache: Optional[Any] = None


class CreateProvinceEventRequest(BaseModel):
    province: str
    event_date: datetime
    name: str = Field(..., min_length=1, max_length=200)
    description: Optional[str] = None
    data_json: Optional[Any] = None   # przyjmujemy dowolne, backend znormalizuje do ProvinceEventData


class UpdateProvinceEventRequest(BaseModel):
    province: Optional[str] = None
    event_date: Optional[datetime] = None
    name: Optional[str] = Field(None, min_length=1, max_length=200)
    description: Optional[Optional[str]] = None
    data_json: Optional[Any] = None


class UpdateProvinceEventAttendanceRequest(BaseModel):
    """
    Aktualizacja obecności: wysyłasz pełną listę present_ids (prościej i stabilniej).
    """
    present_ids: List[str] = Field(default_factory=list)


class ProvinceEventItem(BaseModel):
    id: int
    province: str
    event_date: datetime
    name: str
    description: Optional[str] = None
    data_json: Any = Field(default_factory=dict)
    updated_at: datetime

    # computed (backend dopina dla wygody UI)
    invited_total: int = 0
    present_total: int = 0
    user_invited: bool = False
    user_present: bool = False


class ListProvinceEventsResponse(BaseModel):
    events: List[ProvinceEventItem]


# ---------------------------- PROVINCE TRAVEL (przejazdy) ----------------------------

class ProvinceTravelUpsertAllRequest(BaseModel):
    judge_id: str
    full_name: str
    province: str
    data_json: Any  # pełny JSON z przejazdami (np. {"seasons": {...}})

class ProvinceTravelUpsertSeasonRequest(BaseModel):
    judge_id: str
    full_name: str
    province: str
    season_key: str            # np. "2024/2025"
    season_json: Any           # JSON tylko dla danego sezonu (dowolna struktura)
    season_updated_at: Optional[datetime] = None  # opcjonalnie z klienta

class ProvinceTravelItem(BaseModel):
    judge_id: str
    full_name: str
    province: str
    data_json: Any
    updated_at: datetime

class GetProvinceTravelResponse(BaseModel):
    record: Optional[ProvinceTravelItem] = None

class ListProvinceTravelResponse(BaseModel):
    records: List[ProvinceTravelItem]

# ---------------------------- MENTOR GRADES (rated/pending counters) ----------------------------

class MentorGradesPayload(BaseModel):
    rated: int = 0
    pending: int = 0
    total: Optional[int] = None
    season: Optional[str] = None  # opcjonalnie, jeśli chcesz dopinać po stronie appki


class MentorGradesUpsertRequest(BaseModel):
    judge_id: str
    full_name: str
    province: str
    grades_json: Any  # np. {"rated": 10, "pending": 3, "total": 13, "season": "2025/2026"}


class MentorGradesPatchRequest(BaseModel):
    full_name: Optional[str] = None
    province: Optional[str] = None
    grades_json: Optional[Any] = None


class MentorGradesItem(BaseModel):
    judge_id: str
    full_name: str
    province: str
    grades_json: Any
    updated_at: datetime


class GetMentorGradesResponse(BaseModel):
    record: Optional[MentorGradesItem] = None


class ListMentorGradesResponse(BaseModel):
    records: List[MentorGradesItem]

# ---------------------------- FORCED LOGOUT (wymuszone wylogowanie) ----------------------------

class SetForcedLogoutRequest(BaseModel):
    logout_at: datetime  # ISO‑8601

class ForcedLogoutResponse(BaseModel):
    logout_at: Optional[datetime]  # może być None, jeśli jeszcze nie ustawiono

class ForcedLogoutRuleItem(BaseModel):
    id: int
    logout_at: datetime
    filters: Optional[TargetFilters] = None
    created_at: datetime

class CreateForcedLogoutRuleRequest(BaseModel):
    logout_at: datetime
    filters: Optional[TargetFilters] = None

class ListForcedLogoutRulesResponse(BaseModel):
    rules: List[ForcedLogoutRuleItem]


# MODUŁ OKRĘOWY - MASTERS
# Klucz = PROVINCE (np. "ŚLĄSKIE"), wartość = lista ID sędziów
MastersMap = Dict[str, List[str]]

class ListMastersResponse(BaseModel):
    news: MastersMap
    calendar: MastersMap
    match: MastersMap
    teach: MastersMap   # ⬅⬅⬅ NOWE – Teach Masters w tym samym formacie

class UpdateMastersRequest(BaseModel):
    news: MastersMap
    calendar: MastersMap
    match: MastersMap
    teach: MastersMap   # ⬅⬅⬅ NOWE – Teach Masters w tym samym formacie

# ---------------- ZPRP MASTERS ----------------
class ListZprpMastersResponse(BaseModel):
    masters: List[str]

class UpdateZprpMastersRequest(BaseModel):
    masters: List[str]

# ---------------- Aktywne okręgi ----------------
class ActiveProvinceItem(BaseModel):
    province: str
    enabled: bool
    updated_at: datetime

class GetActiveProvinceResponse(BaseModel):
    file: ActiveProvinceItem

class ListActiveProvincesResponse(BaseModel):
    files: List[ActiveProvinceItem]

class UpsertActiveProvinceRequest(BaseModel):
    province: str
    enabled: bool = True


# ---------------- Kluby rozliczane ----------------
class SettlementClubsItem(BaseModel):
    province: str
    clubs: Any                                # np. lista słowników lub mapa {club_id: {...}}
    updated_at: Optional[datetime] = None

class GetSettlementClubsResponse(BaseModel):
    file: SettlementClubsItem

class ListSettlementClubsResponse(BaseModel):
    files: List[SettlementClubsItem]

class UpsertSettlementClubsRequest(BaseModel):
    province: str
    clubs: Any                                # pełny JSON, który chcesz przechowywać


# Pliki źródłowe
class JsonFileItem(BaseModel):
    key: str
    content: Any
    enabled: bool
    updated_at: datetime

class GetJsonFileResponse(BaseModel):
    file: JsonFileItem

class ListJsonFilesResponse(BaseModel):
    files: List[JsonFileItem]

class UpsertJsonFileRequest(BaseModel):
    key: str
    content: Any
    enabled: bool

# ---------------- Stawki okręgowe (per-województwo) - WERSJONOWANE ----------------

class OkregRateItem(BaseModel):
    # NOWE (ale opcjonalne => zgodność wsteczna)
    id: Optional[int] = None
    valid_from: Optional[date] = None
    valid_to: Optional[date] = None

    province: str
    content: Any
    enabled: bool
    updated_at: datetime


class GetOkregRateResponse(BaseModel):
    file: OkregRateItem


class ListOkregRatesResponse(BaseModel):
    files: List[OkregRateItem]


class UpsertOkregRateRequest(BaseModel):
    """
    Backward compatible:
    - stare klienty wysyłają: province, content, enabled
    - nowe mogą dodać: id, valid_from, valid_to
    """
    province: str
    content: Any
    enabled: bool = True

    # NOWE (opcjonalne)
    id: Optional[int] = None
    valid_from: Optional[date] = None
    valid_to: Optional[date] = None


# --- Nowe modele do zarządzania wieloma wersjami (CRUD) ---

class ListOkregRateVersionsResponse(BaseModel):
    files: List[OkregRateItem]


class CreateOkregRateVersionRequest(BaseModel):
    province: str
    content: Any
    enabled: bool = True
    valid_from: Optional[date] = None
    valid_to: Optional[date] = None


class UpdateOkregRateVersionRequest(BaseModel):
    # province trzymamy w path; tu same pola modyfikowalne
    content: Optional[Any] = None
    enabled: Optional[bool] = None
    valid_from: Optional[date] = None
    valid_to: Optional[date] = None

# ====== STAWKI CENTRALNE (krajowe, wersjonowane) ======

class CentralRateItem(BaseModel):
    id: int
    content: Any
    label: Optional[str] = None
    enabled: bool
    valid_from: Optional[date] = None
    valid_to: Optional[date] = None
    updated_at: Optional[datetime] = None


class ListCentralRateVersionsResponse(BaseModel):
    files: List[CentralRateItem]


class GetCentralRateResponse(BaseModel):
    file: Optional[CentralRateItem] = None


class CreateCentralRateVersionRequest(BaseModel):
    content: Any
    label: Optional[str] = None
    enabled: bool = True
    valid_from: Optional[date] = None
    valid_to: Optional[date] = None


class UpdateCentralRateVersionRequest(BaseModel):
    content: Optional[Any] = None
    label: Optional[str] = None
    enabled: Optional[bool] = None
    valid_from: Optional[date] = None
    valid_to: Optional[date] = None


# ====== DISTANCES (okręgowe) ======

class OkregDistanceItem(BaseModel):
    province: str                      # np. "ŚLĄSKIE"
    content: Any                       # dowolny JSON (np. {cities:[], edges:[]})
    enabled: bool
    updated_at: Optional[datetime] = None

class ListOkregDistancesResponse(BaseModel):
    files: List[OkregDistanceItem]

class GetOkregDistanceResponse(BaseModel):
    file: OkregDistanceItem

class UpsertOkregDistanceRequest(BaseModel):
    province: str
    content: Any                       # Twój JSON tabeli odległości
    enabled: bool = True

# ---------------------------- HALE ----------------------------
class CreateHallReportRequest(BaseModel):
    Hala_nazwa: str
    Hala_miasto: str
    Hala_ulica: str
    Hala_numer: str
    Druzyny: List[str]

class AcceptHallReportItem(BaseModel):
    id: int
    hall: Optional[CreateHallReportRequest] = None

class AcceptHallReportsRequest(BaseModel):
    items: List[AcceptHallReportItem]

class RejectHallReportsRequest(BaseModel):
    # Limit i czyszczenie pilnuje `hall_reports.clean_report_ids`.
    ids: List[int] = []

class HallReportItem(BaseModel):
    id: int
    Hala_nazwa: str
    Hala_miasto: str
    Hala_ulica: str
    Hala_numer: str
    Druzyny: List[str]
    created_at: datetime
    is_processed: bool = False

class ListHallReportsResponse(BaseModel):
    reports: List[HallReportItem]

# ---------------- NIEDYSPOZYCYJNOŚĆ ŚLĄSKA ----------------
# 20) Dodatkowe modele dla rozszerzonego modułu niedyspozycji

class GoogleEvent(BaseModel):
    event_id: str
    summary: str
    start: datetime
    end: datetime

class GoogleSyncRequest(BaseModel):
    username: str
    password: str
    judge_id: str
    # nie szyfrujemy listy, bo zapytanie robimy po zalogowaniu

class OffTimeAction(BaseModel):
    type: Literal["create", "update", "delete"]
    IdOffT: Optional[int]    # id rekordu w silesia_offtimes, do update/delete
    DataOd: date
    DataDo: date
    Info: str


# ---------------------------------
# MŁODZI SĘDZIOWIE – SCHEMAS
# ---------------------------------

class CreateYoungRefereeRequest(BaseModel):
    full_name: str
    base_judge_id: Optional[str] = None
    province: str                        # np. "ŚLĄSKIE"
    is_active: bool = True
    #: Etap: "course" (kurs sędziowski) albo "young".
    stage: Optional[str] = None


class UpdateYoungRefereeRequest(BaseModel):
    full_name: Optional[str] = None
    base_judge_id: Optional[str] = None
    province: Optional[str] = None
    is_active: Optional[bool] = None
    stage: Optional[str] = None


class YoungRefereeItem(BaseModel):
    id: int
    full_name: str
    base_judge_id: Optional[str] = None
    province: str
    is_active: bool
    stage: str = "young"


class ListYoungRefereesResponse(BaseModel):
    records: List[YoungRefereeItem]


class CreateYoungRefereeRatingRequest(BaseModel):
    rating_date: Optional[datetime] = None  # jeśli None – backend może ustawić "teraz"
    province: str
    mentor_name: str
    young_referee_name: str
    young_referee_id: int
    young_referee2_name: Optional[str] = None
    young_referee2_id: Optional[int] = None
    rating: Any                              # JSON z oceną


class UpdateYoungRefereeRatingRequest(BaseModel):
    rating_date: Optional[datetime] = None
    province: Optional[str] = None
    mentor_name: Optional[str] = None
    young_referee_name: Optional[str] = None
    young_referee_id: Optional[int] = None
    young_referee2_name: Optional[Optional[str]] = None
    young_referee2_id: Optional[Optional[int]] = None
    rating: Optional[Any] = None


class YoungRefereeRatingItem(BaseModel):
    id: int
    rating_date: datetime
    province: str
    mentor_name: str
    young_referee_name: str
    young_referee_id: int
    young_referee2_name: Optional[str] = None
    young_referee2_id: Optional[int] = None
    rating: Any


class ListYoungRefereeRatingsResponse(BaseModel):
    records: List[YoungRefereeRatingItem]

class YoungRefereeRatingTemplateOut(BaseModel):
    id: int
    province: str
    template: Any = Field(..., description="JSON szablonu oceny")
    updated_at: datetime

class YoungRefereeRatingTemplateUpsert(BaseModel):
    province: str
    template: Any = Field(..., description="JSON szablonu oceny")

# ---------------------------------
# MŁODZI SĘDZIOWIE – WIDOCZNOŚĆ OCEN (per województwo)
# ---------------------------------

class YoungRefereeRatingsVisibilityItem(BaseModel):
    province: str
    enabled: bool
    updated_at: datetime

class UpsertYoungRefereeRatingsVisibilityRequest(BaseModel):
    province: str
    enabled: bool = True


# ------------------------- PROEL SAVED MATCHES -------------------------
# status: "in_progress" | "finished" | "approved".
# is_finished zachowane dla zgodności wstecznej (pochodna statusu).
class CreateSavedMatchRequest(BaseModel):
    match_number: str
    data_json: Any
    is_finished: Optional[bool] = False
    status: Optional[str] = None

class UpdateSavedMatchRequest(BaseModel):
    data_json: Any
    is_finished: Optional[bool] = None
    status: Optional[str] = None

class MatchItem(BaseModel):
    match_number: str
    updated_at: datetime
    data_json: Any
    is_finished: bool
    status: str
    # Wersja treści (`app/proel_doc_version.py`). Wszystkie opcjonalne:
    # starsza aplikacja ich nie czyta, a lista niesie z nich tylko
    # `promoted_to` - reszta przychodzi przy pobraniu jednego meczu.
    doc_rev: Optional[int] = None
    doc_written_at: Optional[datetime] = None
    doc_writer_name: Optional[str] = None
    #: Czy ostatnią wersję treści zapisało TO urządzenie (`X-Installation-Id`).
    doc_writer_is_you: Optional[bool] = None
    #: Czy tę wersję położyło przywrócenie przez administratora.
    doc_restored: Optional[bool] = None
    #: Klucz oficjalnego meczu, do którego przeniesiono ten zapis szkoleniowy.
    promoted_to: Optional[str] = None

class ListSavedMatchesResponse(BaseModel):
    matches: List[MatchItem]


class ProElHistoryRequest(BaseModel):
    """Wersja z telefonu, która przegrała w arkuszu konfliktu.

    Sędzia wybrał wersję z serwera, więc jego lokalna treść znika z telefonu.
    Zanim zniknie, telefon odkłada ją tutaj - na rok, do wglądu administratora.
    """
    key: str
    data_json: Any = None
    status: Optional[str] = None
    #: Wersja serwera, na której telefon budował przegraną treść.
    base_rev: Optional[int] = None
    reason: str = "rejected_local"


# ------------------------- PROEL: STAN WSPÓŁPRACY -------------------------
# Overlay pól + faza + leasing prowadzenia. Osobno od `proel_matches`, bo lista
# „Wczytaj z serwera" pokazuje każdy wiersz `proel_matches` jako mecz do
# wznowienia — wiersz założony przez sędziego przed meczem byłby tam widmem.


class ProElActorInfo(BaseModel):
    judge_id: Optional[str] = None
    name: Optional[str] = None
    install: Optional[str] = None
    verified: Optional[bool] = None


class ProElOp(BaseModel):
    #: Identyfikator operacji — pozwala bezpiecznie ponawiać z outboxa.
    op_id: str
    #: Ścieżka z zamkniętego rejestru, np. "exam.host.#7".
    path: str
    value: Any = None
    #: sha1 wartości bazowej — tylko dla pól z twardym wykrywaniem konfliktu.
    if_base: Optional[str] = None
    #: Świadome wymuszenie (cofnięcie potwierdzenia, podmiana podpisu).
    force: Optional[bool] = False
    #: Chwila wpisania wartości wg zegara urządzenia (ms od epoki). Starszy
    #: zapis tego samego urządzenia nie nadpisuje nowszego (`is_stale_own_write`).
    client_ts: Optional[int] = None
    #: Okoliczności czynności - WYŁĄCZNIE do dziennika meczu, nigdy do overlaya.
    #
    # Znacznik wysyłki („pełne dane poszły do ZPRP") jest jedynym polem, którego
    # zmiana jest sama w sobie zdarzeniem, a nie poprawką w rubryce. Dziennik ma
    # o nim powiedzieć nie tylko KTO i KIEDY, ale też CZYM: oficjalnym API czy
    # formularzem drogi awaryjnej, i którym kontem, bo przy podniesionych
    # uprawnieniach to nie musi być konto właściciela telefonu.
    meta: Optional[Dict[str, Any]] = None


class ProElPatchRequest(BaseModel):
    match_number: str
    #: Rewizja, którą klient widział. DORADCZA — zapis i tak jest stosowany,
    #: a klient dostaje `stale_base: true`, żeby mógł delikatnie odświeżyć UI.
    base_rev: Optional[int] = None
    ops: List[ProElOp]


class ProElRejectedOp(BaseModel):
    op_id: str
    path: str
    code: str
    message: str
    current: Any = None


class ProElPatchResponse(BaseModel):
    ok: bool
    rev: int
    phase: str
    server_now: datetime
    stale_base: bool = False
    applied: List[str] = []
    rejected: List[ProElRejectedOp] = []
    fields: Dict[str, Any] = {}


class ProElEnsureRequest(BaseModel):
    match_number: str
    #: ZPRP `match.Id` — guard przed kolizją RozgrywkiCode między sezonami.
    zprp_match_id: Optional[str] = None
    #: {hostTeamName, guestTeamName, matchDate, officials:{rola:{name,judgeId}}}
    guard: Optional[Dict[str, Any]] = None
    #: Minimalna konfiguracja meczu, gdyby wiersz trzeba było dopiero założyć.
    seed: Optional[Dict[str, Any]] = None


class ProElLeaseRequest(BaseModel):
    match_number: str
    #: "acquire" — obejmij prowadzenie; "heartbeat" — przedłuż swoje;
    #: "reclaim" — odzyskaj prowadzenie, które ktoś zabrał urządzeniu będącemu
    #: autorem wersji leżącej na serwerze (patrz `may_reclaim_lead`).
    action: Literal["acquire", "heartbeat", "reclaim"] = "acquire"
    #: "live" oznacza dodatkowo przejście meczu w fazę LIVE.
    intent: Literal["live", "edit"] = "live"
    #: Przejęcie meczu prowadzonego przez kogoś innego. Tylko delegat i admin.
    force: Optional[bool] = False
    #: Wymagane przy heartbeat — dowód, że przedłużamy WŁASNY leasing.
    epoch: Optional[int] = None
    #: Czym ten mecz się przedstawia. Bez tego `/lease` obejmował prowadzenie
    #: na wierszu DOWOLNEGO meczu o tym numerze - mecz zakładany ręcznie
    #: odbierał w ten sposób prowadzenie meczowi z rozgrywek. Oba pola są
    #: opcjonalne, bo starsza aplikacja ich nie wysyła i ma dalej działać.
    zprp_match_id: Optional[str] = None
    #: Ten sam kształt co w `/ensure` - serwer bierze z niego nazwy drużyn.
    guard: Optional[Dict[str, Any]] = None


class ProElLeaseInfo(BaseModel):
    held: bool = False
    expired: Optional[bool] = None
    kind: Optional[str] = None
    name: Optional[str] = None
    judge_id: Optional[str] = None
    epoch: Optional[int] = None
    until: Optional[str] = None
    #: Leasing trzyma TO urządzenie.
    is_you: Optional[bool] = None
    #: Leasing trzyma ten sam sędzia — to samo albo inne jego urządzenie.
    #: Przejęcie przejdzie wtedy bez `force` i bez czekania na wygaśnięcie.
    same_judge: Optional[bool] = None


class ProElDocWriter(BaseModel):
    """Autor ostatniej wersji treści - BEZ cudzego identyfikatora instalacji.

    Telefon pyta tylko "czy to ja", więc tylko na to dostaje odpowiedź.
    """
    install_is_you: bool = False
    #: Wersję położyło PRZYWRÓCENIE przez administratora, a nie zapis
    #: z urządzenia. Telefon pyta o to osobno, bo przywrócona wersja bywa
    #: starsza niż jego własna i różnić się może samym czasem meczu.
    is_restore: bool = False
    judge_id: Optional[str] = None
    name: Optional[str] = None


class ProElStateResponse(BaseModel):
    match_number: str
    rev: int
    phase: str
    status: Optional[str] = None
    #: Czy istnieje wiersz stanu współpracy.
    exists: bool
    #: Czy istnieje wiersz `proel_matches` (czyli czy mecz był realnie zapisany).
    doc_exists: bool
    #: `IdZawody` meczu, do którego należy ten wiersz stanu.
    #:
    #: Klucz główny to NUMER meczu, a ten sam RozgrywkiCode w innym sezonie to
    #: inny mecz. Zapis broni się przed tym sam (409 `MATCH_ID_MISMATCH`),
    #: odczyt nie miał czym - i overlay cudzego meczu (razem z podpisami)
    #: wjeżdżał do protokołu jako „cudza zmiana". `None` = wiersz bez
    #: identyfikatora, czyli mecz zakładany ręcznie.
    zprp_match_id: Optional[str] = None
    #: Odcisk meczu bez identyfikatora ZPRP (numer + drużyny). Dzięki niemu
    #: aplikacja rozpozna „ten wiersz należy do innego meczu" także tam, gdzie
    #: żadnego `match.Id` nie ma.
    local_key: Optional[str] = None
    #: Ostatni pełny autosave `data_json`. Oddzielny od `updated_at` stanu,
    #: który zmienia się również przy heartbeatcie, patchu i zwolnieniu lease.
    doc_updated_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    server_now: datetime
    lease: ProElLeaseInfo = ProElLeaseInfo()
    fields: Dict[str, Any] = {}
    your_roles: List[str] = []
    #: Czy TA osoba może zatwierdzić mecz i cofnąć zatwierdzenie.
    #:
    #: Regułę („delegat, a gdy go nie ma - sędziowie prowadzący; admin zawsze")
    #: egzekwuje serwer przy zapisie, więc to on musi też odpowiadać na pytanie
    #: „czy zapalić przycisk". Aplikacja liczyła to u siebie, z nazwiska w
    #: ustawieniach i z obsady po lokalnym czyszczeniu - i potrafiła zapalić
    #: przycisk, który po dotknięciu odmawiał.
    can_approve: bool = True
    #: Sugerowana kadencja odpytywania — zdalny hamulec bez aktualizacji aplikacji.
    retry_after_ms: int = 4000
    #: Wersja TREŚCI meczu. `rev` wyżej rośnie przy każdym biciu serca i
    #: patchu, więc nie mówi nic o tym, czy ktoś zmienił protokół; ta rośnie
    #: wyłącznie przy przyjętym pełnym zapisie (`app/proel_doc_version.py`).
    #: 0 = wiersz nigdy niewersjonowany albo brak wiersza meczu.
    doc_rev: int = 0
    doc_written_at: Optional[datetime] = None
    doc_writer: Optional[ProElDocWriter] = None
    #: Zapis szkoleniowy przeniesiony do oficjalnego - klucz oficjalnego meczu.
    promoted_to: Optional[str] = None
    promoted_from_rev: Optional[int] = None
    #: Odpowiedź `/head` - wyłącznie przy `/state?with_head=1`, inaczej `None`.
    head: Optional[Dict[str, Any]] = None


# ------------------------- BEACH PROEL SAVED MATCHES -------------------------

class BeachProElCreateMatchRequest(BaseModel):
    match_number: str
    data_json: Any
    status: Optional[str] = "in_progress"

class BeachProElUpdateMatchRequest(BaseModel):
    data_json: Any
    status: Optional[str] = None

class BeachProElMatchItem(BaseModel):
    match_number: str
    updated_at: datetime
    data_json: Any
    status: str
    # Powiązanie z meczem turnieju (z data_json.matchConfig.extras).
    # Pozwala dopasować mecz ProEl po ID, a nie po współdzielonym match_number.
    tournament_id: Optional[int] = None
    schedule_match_id: Optional[str] = None

class BeachProElListMatchesResponse(BaseModel):
    matches: List[BeachProElMatchItem]

# ------------------------- Najbliższe mecze z rozgrywki.zprp.pl -------------------------

class UpcomingMatchItem(BaseModel):
    Id: int = Field(..., description="ID meczu z query param Mecz")
    Id_rozgrywki: int | None = Field(None, description="ID rozgrywek z query param Rozgrywki")
    data_fakt: datetime | None = Field(None, description="Data i (opcjonalnie) czas meczu w strefie Europe/Warsaw")
    ID_zespoly_gosp_ZespolNazwa: str | None = None
    ID_zespoly_gosc_ZespolNazwa: str | None = None
    RozgrywkiCode: str | None = None
    code: str | None = None
    league: str | None = Field(None, description="Nazwa rozgrywek z atrybutu title wiersza")
    href: str | None = Field(None, description="Pełny URL do meczu na rozgrywki.zprp.pl")
    wynik: str | None = Field(None, description="np. '39 : 24' jeśli jest już wynik")

class UpcomingMatchesResponse(BaseModel):
    data: list[UpcomingMatchItem]

PlayersSide = Literal["home", "away", "both"]

class PlayerInfo(BaseModel):
    number: int
    full_name: str
    photo_url: Optional[HttpUrl] = None

class PlayersResponse(BaseModel):
    match_number: str
    home: Optional[List[PlayerInfo]] = None
    away: Optional[List[PlayerInfo]] = None

# --- Contacts (judges) upsert ---
class UpsertContactJudgeRequest(BaseModel):
    name: str = Field(..., description="Imię (pole 'name')")
    surname: str = Field(..., description="Nazwisko (pole 'surname')")
    city: Optional[str] = Field(None, description="Miasto")
    phone: Optional[str] = Field(None, description="Telefon")
    email: Optional[str] = Field(None, description="Email")
    # jeśli kiedyś chcesz wymusić nadpisanie nawet pustą wartością:
    overwrite: bool = Field(False, description="Jeśli True: nadpisuje istniejące pola podanymi wartościami (także pustymi)")

class UpsertContactJudgeResponse(BaseModel):
    success: bool
    action: Literal["created", "updated"]
    matched_index: Optional[int] = None
    matched_by: Optional[str] = None  # "name", "name+city", "none"

  # ---------------------------- APP VERSIONS ----------------------------
class VersionItem(BaseModel):
    id: int
    version: str
    name: str
    description: Optional[str] = None
    to_show: bool = False
    # Dostępność w sklepach — starsze aplikacje po prostu ignorują te pola.
    available_ios: bool = False
    available_android: bool = False
    required: bool = False
    required_tablets: bool = False
    required_tablets_auto: bool = True
    required_tablets_source: Optional[str] = None
    required_since: Optional[str] = None
    tablets_due_at: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class ListVersionsResponse(BaseModel):
    versions: List[VersionItem]


class CreateVersionRequest(BaseModel):
    version: str  # "X.Y.Z"
    name: str
    description: Optional[str] = None
    to_show: Optional[bool] = False
    available_ios: Optional[bool] = False
    available_android: Optional[bool] = False


class UpdateVersionRequest(BaseModel):
    version: Optional[str] = None
    name: Optional[str] = None
    description: Optional[str] = None
    to_show: Optional[bool] = None
    available_ios: Optional[bool] = None
    available_android: Optional[bool] = None


# ---------------------------- Niedyspozcyje partnera ----------------------------
class PartnerOfftimeBase(BaseModel):
    judge_id: str
    full_name: str
    partner_id: Optional[str] = None
    data_json: Any


class CreatePartnerOfftimeRequest(PartnerOfftimeBase):
    pass


class UpdatePartnerOfftimeRequest(BaseModel):
    full_name: Optional[str] = None
    partner_id: Optional[str] = None
    data_json: Optional[Any] = None


class PartnerOfftimeItem(PartnerOfftimeBase):
    updated_at: datetime

    class Config:
        orm_mode = True


class ListPartnerOfftimesResponse(BaseModel):
    records: List[PartnerOfftimeItem]


class GetPartnerOfftimeResponse(BaseModel):
    record: PartnerOfftimeItem

# ------------------------- Rejestr "wyniku skróconego" -------------------------

class CreateShortResultRecordRequest(BaseModel):
    match_number: str
    author_id: str
    author_name: Optional[str] = None
    payload: Any

class ShortResultRecordItem(BaseModel):
    id: int
    created_at: datetime
    match_number: str
    author_id: str
    author_name: Optional[str] = None
    payload: Any

class ListShortResultRecordsResponse(BaseModel):
    records: List[ShortResultRecordItem]


# =====================================================================
# BEACH (nowa aplikacja) — SCHEMAS
# =====================================================================

from typing import Any, Optional, List, Dict, Literal
from datetime import datetime

from pydantic import BaseModel, Field


# ---------------------------- BADGES (BEACH) ----------------------------

class BeachBadgeCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    config_json: Any = Field(default_factory=dict)

class BeachBadgeUpdateRequest(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=120)
    config_json: Optional[Any] = None

class BeachBadgeItem(BaseModel):
    id: int
    name: str
    config_json: Any = Field(default_factory=dict)
    updated_at: datetime

class BeachBadgesListResponse(BaseModel):
    badges: List[BeachBadgeItem]


# ---------------------------- USERS (BEACH) ----------------------------

class BeachUserCreateRequest(BaseModel):
    judge_id: Optional[str] = None
    person_id: Optional[int] = None
    player_id: Optional[int] = None

    full_name: str = Field(..., min_length=1, max_length=220)   # "NAZWISKO Imię"
    province: Optional[str] = None
    city: Optional[str] = None

    phone: Optional[str] = None
    email: Optional[str] = None

    login: str = Field(..., min_length=1, max_length=120)

    # analogicznie jak w appce: jedno z poniższych
    password: Optional[str] = None
    password_encrypted: Optional[str] = None

    # np. ["judge", "player"] albo [{type:"companion", role:"TRENER"}]
    roles: Optional[Any] = None

    badges: Optional[Any] = None
    app_version: Optional[str] = None
    device_ids: Optional[List[str]] = None


class BeachUserUpdateRequest(BaseModel):
    judge_id: Optional[str] = None
    person_id: Optional[int] = None
    player_id: Optional[int] = None

    full_name: Optional[str] = Field(None, min_length=1, max_length=220)
    province: Optional[str] = None
    city: Optional[str] = None

    phone: Optional[str] = None
    email: Optional[str] = None
    # Widoczność e-maila dla innych użytkowników ("Nie chcę podawać" = false).
    email_public: Optional[bool] = None

    login: Optional[str] = Field(None, min_length=1, max_length=120)

    password: Optional[str] = None
    password_encrypted: Optional[str] = None

    roles: Optional[Any] = None

    badges: Optional[Any] = None
    app_version: Optional[str] = None
    device_ids: Optional[List[str]] = None
    notification_prefs: Optional[Dict[str, bool]] = None
    # is_active celowo poza BeachUserUpdateRequest —
    # status aktywności zmienia wyłącznie endpoint /me/deactivate


class BeachPasswordResetRequest(BaseModel):
    password: Optional[str] = None
    password_encrypted: Optional[str] = None


class BeachPasswordResetContactOption(BaseModel):
    method: Literal["phone", "email"]
    label: str
    masked: str


class BeachPasswordResetChallengeRequest(BaseModel):
    login: str = Field(..., min_length=1, max_length=120)


class BeachPasswordResetChallengeResponse(BaseModel):
    ok: bool
    user_found: bool
    login: str
    contact_options: List[BeachPasswordResetContactOption] = Field(default_factory=list)
    requires_city: bool = True
    requires_province: bool = True
    remaining_attempts: int
    locked: bool = False
    message: Optional[str] = None


class BeachPasswordResetSubmitRequest(BaseModel):
    login: str = Field(..., min_length=1, max_length=120)
    contact_method: Optional[Literal["phone", "email"]] = None
    contact_value: Optional[str] = Field(None, max_length=220)
    city: Optional[str] = Field(None, max_length=120)
    province: Optional[str] = Field(None, max_length=80)


class BeachPasswordResetSubmitResponse(BaseModel):
    success: bool
    remaining_attempts: int
    request_id: Optional[int] = None
    message: str


class BeachPasswordResetAdminStats(BaseModel):
    pending: int
    resolved: int
    rejected: int
    failed: int


class BeachPasswordResetDeviceInfo(BaseModel):
    """Urządzenie wnioskodawcy — do panelu admina (z flagą możliwości pusha)."""
    installation_id: str
    platform: Optional[str] = None
    app_version: Optional[str] = None
    last_seen_at: Optional[datetime] = None
    push_available: bool = False


class BeachPasswordResetAdminItem(BaseModel):
    id: int
    user_id: Optional[int] = None
    login: str
    user_name: Optional[str] = None
    user_phone: Optional[str] = None
    user_email: Optional[str] = None
    city: Optional[str] = None
    province: Optional[str] = None
    contact_method: Optional[str] = None
    provided_contact: Optional[str] = None
    provided_city: Optional[str] = None
    provided_province: Optional[str] = None
    status: str
    attempt_no: int
    admin_note: Optional[str] = None
    created_at: datetime
    updated_at: datetime
    # ── Kontekst konta (do weryfikacji tożsamości + kanał push) ──
    judge_id: Optional[str] = None
    devices: List[BeachPasswordResetDeviceInfo] = Field(default_factory=list)
    push_available: bool = False


class BeachPasswordResetAdminListResponse(BaseModel):
    requests: List[BeachPasswordResetAdminItem]
    total: int
    stats: BeachPasswordResetAdminStats


class BeachPasswordResetStatusRequest(BaseModel):
    status: Literal["pending", "resolved", "rejected"]
    admin_note: Optional[str] = Field(None, max_length=1000)


class BeachPasswordResetResolveRequest(BaseModel):
    password: Optional[str] = None
    password_encrypted: Optional[str] = None
    send_email: bool = False
    # Push „magic-login": powiadomienie na zarejestrowane urządzenia użytkownika
    # z jednorazowym tokenem — dotknięcie loguje i wymusza zmianę hasła.
    send_push: bool = False


class BeachPasswordResetResolveResponse(BaseModel):
    request: BeachPasswordResetAdminItem
    email_sent: bool = False
    email_error: Optional[str] = None
    push_sent: bool = False
    push_error: Optional[str] = None


class BeachPasswordResetClaimRequest(BaseModel):
    """Magic-login z powiadomienia push po resecie hasła."""
    claim_token: str
    installation_id: Optional[str] = None
    device_platform: Optional[str] = None
    app_version: Optional[str] = None


class BeachDeviceInfo(BaseModel):
    installation_id: str
    platform: Optional[str] = None
    app_version: Optional[str] = None
    last_seen_at: Optional[datetime] = None


class BeachUserItem(BaseModel):
    id: int

    judge_id: Optional[str] = None
    person_id: Optional[int] = None
    player_id: Optional[int] = None

    full_name: str
    province: Optional[str] = None
    city: Optional[str] = None

    phone: Optional[str] = None
    email: Optional[str] = None

    # ── Weryfikacja e-mail (Brevo) ──
    email_verified: bool = False
    email_verified_at: Optional[datetime] = None
    # Czy e-mail jest widoczny dla innych użytkowników (właściciel widzi zawsze).
    email_public: bool = True
    # True gdy konto musi potwierdzić e-mail przed korzystaniem z aplikacji
    # (brak zatwierdzonej roli i niezweryfikowany e-mail).
    requires_email_verification: bool = False

    login: str

    roles: Any = Field(default_factory=list)
    badges: Any = Field(default_factory=dict)

    last_login_at: Optional[datetime] = None
    app_opens: int = 0
    app_version: Optional[str] = None

    device_ids: List[str] = Field(default_factory=list)
    device_infos: List[BeachDeviceInfo] = Field(default_factory=list)
    notification_prefs: Dict[str, bool] = Field(default_factory=dict)

    created_at: datetime
    updated_at: datetime

    is_admin: bool = False
    is_active: bool = True          # ← NOWE

    # Hasło tymczasowe (po resecie admina) — apka wymusza ustawienie własnego.
    # Serwer pamięta flagę, więc działa też po aktualizacji ze starej wersji.
    must_change_password: bool = False

    # Efektywne uprawnienia (suma capabilities ze wszystkich badge'y).
    # Wypełniane dla /me i logowania; admin ma wszystkie (flaga is_admin).
    effective_capabilities: List[str] = Field(default_factory=list)


class BeachUsersListResponse(BaseModel):
    users: List[BeachUserItem]


class BeachClaimedIdentitiesRequest(BaseModel):
    person_ids: List[int] = Field(default_factory=list)
    player_ids: List[int] = Field(default_factory=list)
    exclude_user_id: Optional[int] = None


class BeachClaimedIdentitiesResponse(BaseModel):
    persons: Dict[int, int] = Field(default_factory=dict)  # person_id -> user_id
    players: Dict[int, int] = Field(default_factory=dict)  # player_id -> user_id


class BeachLoginRequest(BaseModel):
    login: str
    password: Optional[str] = None
    password_encrypted: Optional[str] = None

    # opcjonalnie dopinamy urządzenie / wersję przy logowaniu
    device_id: Optional[str] = None
    device_platform: Optional[str] = None
    app_version: Optional[str] = None


class BeachLoginResponse(BaseModel):
    user: BeachUserItem
    token: str


# ---------------------------- Verification (BEACH) ----------------------------

class BeachVerificationCreateRequest(BaseModel):
    role: str  # "judge" | "coach" | "player"
    meta: Optional[Any] = None  # np. {team_id, person_id, license_number}

class BeachVerificationItem(BaseModel):
    id: int
    user_id: int
    role: str
    status: str
    meta: Any = Field(default_factory=dict)
    admin_note: Optional[str] = None
    reviewed_by_user_id: Optional[int] = None
    created_at: datetime
    updated_at: datetime

class BeachVerificationPatchRequest(BaseModel):
    status: str                     # "approved" | "rejected"
    admin_note: Optional[str] = None
    judge_id: Optional[str] = None  # wypełnia admin przy approve sędziego
    person_id: Optional[int] = None # wypełnia admin przy approve trenera
    player_id: Optional[int] = None # wypełnia admin przy approve zawodnika

class BeachVerificationsListResponse(BaseModel):
    requests: List[BeachVerificationItem]
    total: int
    pending_count: int


# ---------------------------- ADMINS (BEACH) ----------------------------

class BeachAdminUpsertRequest(BaseModel):
    user_id: int

class BeachAdminItem(BaseModel):
    user_id: int
    judge_id: Optional[str] = None
    full_name: str
    province: Optional[str] = None
    created_at: datetime

class BeachAdminsListResponse(BaseModel):
    admins: List[BeachAdminItem]

# ---------------------------- AVAILABILITY (BEACH) ----------------------------
import re as _re

_DATE_RE = _re.compile(r"^\\d{4}-\\d{2}-\\d{2}$")
_VALID_AVAIL = {"available", "unavailable"}


class BeachJudgeAvailabilityUpsertRequest(BaseModel):
    """
    availability_json: maps "YYYY-MM-DD" → "available" | "unavailable".
    Dates absent from the dict mean the judge has not set their status for that day.
    """
    availability_json: Dict[str, Any] = Field(default_factory=dict)

class BeachJudgeAvailabilityItem(BaseModel):
    user_id: int
    full_name: str
    judge_id: Optional[str] = None
    availability_json: Dict[str, str] = Field(default_factory=dict)
    updated_at: datetime


class BeachJudgeAvailabilityListResponse(BaseModel):
    items: List[BeachJudgeAvailabilityItem]


# ---------------------------- TOURNAMENTS (BEACH) ----------------------------

VALID_CATEGORIES = {
    "Senior", "Junior", "Junior mł.", "Młodzik", "Dzieci"
}


class BeachTournamentTarget(BaseModel):
    badge: Optional[str] = None
    include_all: bool = False


class BeachTournamentData(BaseModel):
    target: BeachTournamentTarget = Field(default_factory=BeachTournamentTarget)
    invited_ids: List[str] = Field(default_factory=list)
    present_ids: List[str] = Field(default_factory=list)
    invited_cache: Optional[Any] = None


class CreateBeachTournamentRequest(BaseModel):
    badge: Optional[str] = None
    event_date: datetime
    end_date: Optional[datetime] = None          # NEW — last day of multi-day event
    name: str = Field(..., min_length=1, max_length=220)
    description: Optional[str] = None
    location: Optional[str] = None               # NEW — city / venue
    category: Optional[str] = None               # NEW — Senior | Junior | ...
    competition_type: Optional[str] = None       # NEW — Woj / MP / INNE:custom
    season_id: Optional[str] = None
    mp_phase: Optional[Literal["elimination", "final"]] = None
    data_json: Optional[Any] = None

    @validator("end_date")
    def end_date_not_before_start(
        cls, v: Optional[datetime], values: dict
    ) -> Optional[datetime]:
        if v is not None and "event_date" in values and values["event_date"] is not None:
            if v.date() < values["event_date"].date():
                raise ValueError("end_date cannot be before event_date")
        return v

    @validator("category")
    def validate_category(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and v not in VALID_CATEGORIES:
            raise ValueError(
                f"Invalid category {v!r}. Must be one of: {VALID_CATEGORIES}"
            )
        return v


class UpdateBeachTournamentRequest(BaseModel):
    badge: Optional[Optional[str]] = None
    event_date: Optional[datetime] = None
    end_date: Optional[Optional[datetime]] = None   # NEW
    name: Optional[str] = Field(None, min_length=1, max_length=220)
    description: Optional[Optional[str]] = None
    location: Optional[Optional[str]] = None        # NEW
    category: Optional[Optional[str]] = None        # NEW
    competition_type: Optional[Optional[str]] = None  # NEW
    season_id: Optional[Optional[str]] = None
    mp_phase: Optional[Optional[Literal["elimination", "final"]]] = None
    data_json: Optional[Any] = None

    @validator("category")
    def validate_category(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and v not in VALID_CATEGORIES:
            raise ValueError(
                f"Invalid category {v!r}. Must be one of: {VALID_CATEGORIES}"
            )
        return v


class UpdateBeachTournamentAttendanceRequest(BaseModel):
    present_ids: List[str] = Field(default_factory=list)


class BeachTournamentItem(BaseModel):
    id: int
    badge: Optional[str] = None
    event_date: datetime
    end_date: Optional[datetime] = None             # NEW
    name: str
    description: Optional[str] = None
    location: Optional[str] = None                  # NEW
    category: Optional[str] = None                  # NEW
    competition_type: Optional[str] = None           # NEW
    season_id: Optional[str] = None
    mp_phase: Optional[Literal["elimination", "final"]] = None
    data_json: Any = Field(default_factory=dict)
    updated_at: datetime

    invited_total: int = 0
    present_total: int = 0
    user_invited: bool = False
    user_present: bool = False


class BeachTournamentsListResponse(BaseModel):
    tournaments: List[BeachTournamentItem]

# ---------------------------- APP VERSIONS (BEACH) ----------------------------

class BeachVersionItem(BaseModel):
    id: int
    version: str
    name: str
    description: Optional[str] = None
    to_show: bool = False
    available_ios: bool = False
    available_android: bool = False
    created_at: datetime
    updated_at: datetime


class BeachListVersionsResponse(BaseModel):
    versions: List[BeachVersionItem]


class BeachCreateVersionRequest(BaseModel):
    version: str  # "X.Y.Z"
    name: str
    description: Optional[str] = None
    to_show: Optional[bool] = False
    available_ios: Optional[bool] = False
    available_android: Optional[bool] = False


class BeachUpdateVersionRequest(BaseModel):
    version: Optional[str] = None
    name: Optional[str] = None
    description: Optional[str] = None
    to_show: Optional[bool] = None
    available_ios: Optional[bool] = None
    available_android: Optional[bool] = None

# ---------------------------- TEAMS (BEACH) ----------------------------

class BeachTeamContact(BaseModel):
    address: Optional[str] = None
    postal_code: Optional[str] = None
    city: Optional[str] = None
    phone: Optional[str] = None
    phone2: Optional[str] = None
    email: Optional[str] = None
    notes: Optional[str] = None
    website: Optional[str] = None
    raw_lines: List[str] = Field(default_factory=list)


class BeachFilterOption(BaseModel):
    id: str
    label: str
    selected: bool = False


class BeachFilterGroup(BaseModel):
    selected_id: Optional[str] = None
    selected_label: Optional[str] = None
    options: List[BeachFilterOption] = Field(default_factory=list)


class BeachTeamsFiltersResponse(BaseModel):
    seasons: BeachFilterGroup = Field(default_factory=BeachFilterGroup)
    provinces: BeachFilterGroup = Field(default_factory=BeachFilterGroup)
    categories: BeachFilterGroup = Field(default_factory=BeachFilterGroup)
    clubs: BeachFilterGroup = Field(default_factory=BeachFilterGroup)
    genders: BeachFilterGroup = Field(default_factory=BeachFilterGroup)


class BeachTeamItem(BaseModel):
    id: int
    team_name: str

    gender: Optional[str] = None
    gender_label: Optional[str] = None

    category_id: Optional[str] = None
    category: Optional[str] = None

    club_id: Optional[str] = None
    club: Optional[str] = None

    province_id: Optional[str] = None
    province: Optional[str] = None

    season_id: Optional[str] = None
    season: Optional[str] = None

    contact: BeachTeamContact = Field(default_factory=BeachTeamContact)
    squad_url: Optional[str] = None

    source: str = "zprp"
    last_synced_at: Optional[datetime] = None

    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class BeachTeamsListResponse(BaseModel):
    teams: List[BeachTeamItem]


class BeachTeamCreateRequest(BaseModel):
    id: int
    team_name: str = Field(..., min_length=1, max_length=255)

    gender: Optional[str] = Field(None, max_length=10)
    gender_label: Optional[str] = Field(None, max_length=100)

    category_id: Optional[str] = Field(None, max_length=50)
    category: Optional[str] = Field(None, max_length=120)

    club_id: Optional[str] = Field(None, max_length=50)
    club: Optional[str] = Field(None, max_length=255)

    province_id: Optional[str] = Field(None, max_length=50)
    province: Optional[str] = Field(None, max_length=50)

    season_id: Optional[str] = Field(None, max_length=50)
    season: Optional[str] = Field(None, max_length=50)

    contact: Optional[BeachTeamContact] = None
    squad_url: Optional[str] = None

    source: Optional[str] = "manual"


class BeachTeamUpdateRequest(BaseModel):
    team_name: Optional[str] = Field(None, min_length=1, max_length=255)

    gender: Optional[str] = Field(None, max_length=10)
    gender_label: Optional[str] = Field(None, max_length=100)

    category_id: Optional[str] = Field(None, max_length=50)
    category: Optional[str] = Field(None, max_length=120)

    club_id: Optional[str] = Field(None, max_length=50)
    club: Optional[str] = Field(None, max_length=255)

    province_id: Optional[str] = Field(None, max_length=50)
    province: Optional[str] = Field(None, max_length=50)

    season_id: Optional[str] = Field(None, max_length=50)
    season: Optional[str] = Field(None, max_length=50)

    contact: Optional[BeachTeamContact] = None
    squad_url: Optional[str] = None

    source: Optional[str] = None


class BeachTeamPutRequest(BaseModel):
    team_name: str = Field(..., min_length=1, max_length=255)

    gender: Optional[str] = Field(None, max_length=10)
    gender_label: Optional[str] = Field(None, max_length=100)

    category_id: Optional[str] = Field(None, max_length=50)
    category: Optional[str] = Field(None, max_length=120)

    club_id: Optional[str] = Field(None, max_length=50)
    club: Optional[str] = Field(None, max_length=255)

    province_id: Optional[str] = Field(None, max_length=50)
    province: Optional[str] = Field(None, max_length=50)

    season_id: Optional[str] = Field(None, max_length=50)
    season: Optional[str] = Field(None, max_length=50)

    contact: BeachTeamContact = Field(default_factory=BeachTeamContact)
    squad_url: Optional[str] = None

    source: Optional[str] = "manual"


class BeachTeamsSyncRequest(BaseModel):
    season_id: Optional[str] = None
    province_id: Optional[str] = None
    gender: Optional[str] = None
    category_id: Optional[str] = None
    club_id: Optional[str] = None
    name: Optional[str] = None
    sort: Optional[str] = None


class BeachTeamsSyncFilters(BaseModel):
    season_id: Optional[str] = None
    province_id: Optional[str] = None
    gender: Optional[str] = None
    category_id: Optional[str] = None
    club_id: Optional[str] = None
    name: Optional[str] = None
    sort: Optional[str] = None
    include_squads: bool = False
    db_squad_columns: Dict[str, bool] = Field(default_factory=dict)


class BeachTeamsSyncResponse(BaseModel):
    success: bool = True
    fetched: int = 0
    upserted: int = 0
    filters: BeachTeamsSyncFilters = Field(default_factory=BeachTeamsSyncFilters) # akceptuje boola


# ---------------------------- GUIDELINES / INTERPRETATIONS (BEACH) ----------------------------

class BeachGuidelineCreateRequest(BaseModel):
    title: str
    content: str
    chapter_id: Optional[str] = None
    tournament_id: Optional[int] = None


class BeachGuidelineUpdateRequest(BaseModel):
    title: Optional[str] = None
    content: Optional[str] = None
    chapter_id: Optional[str] = None


class BeachGuidelineReviewRequest(BaseModel):
    status: str  # "verified" | "rejected"
    rejection_comment: Optional[str] = None


class BeachGuidelineItem(BaseModel):
    id: int
    title: str
    content: str
    chapter_id: Optional[str] = None
    status: str  # verified | pending | rejected
    author_id: int
    author_name: str
    tournament_id: Optional[int] = None
    tournament_name: Optional[str] = None
    rejection_comment: Optional[str] = None
    reviewed_by_id: Optional[int] = None
    reviewed_by_name: Optional[str] = None
    reviewed_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime


class BeachGuidelinesListResponse(BaseModel):
    guidelines: List[BeachGuidelineItem]


# ---------------------------- STANDINGS (BEACH) ----------------------------

class BeachStandingTournamentEntry(BaseModel):
    """Wpis za udział w konkretnym turnieju."""
    type: Literal["tournament"] = "tournament"
    tournament_id: int
    tournament_name: str
    date: str                  # "YYYY-MM-DD"
    position: int              # 1 = pierwsze miejsce
    teams_count: int
    points: int
    revoked: bool = False


class BeachStandingManualEntry(BaseModel):
    """Ręczna korekta punktów przez admina/Komisję."""
    type: Literal["manual"] = "manual"
    points: int                # może być ujemny
    comment: str
    created_by_id: int
    created_by_name: str
    created_at: str            # ISO datetime string


class BeachStandingRow(BaseModel):
    """Wiersz w tabeli standings (zwracany przez API)."""
    id: int
    team_id: int
    team_name: str
    gender: str
    competition_type: str
    category: str
    season_id: str
    tournaments_json: List[Any] = Field(default_factory=list)
    updated_at: datetime
    # computed po stronie API
    total_points: int = 0
    overall_matches: int = 0
    overall_wins: int = 0
    overall_sets_won: int = 0
    overall_sets_lost: int = 0
    overall_brk_for: int = 0
    overall_brk_against: int = 0


class BeachStandingsListResponse(BaseModel):
    rows: List[BeachStandingRow]


class GrantTournamentRequest(BaseModel):
    """Przyznanie punktów za turniej (wymaga admin lub badge Komisja)."""
    tournament_id: int
    competition_type: str
    category: str
    season_id: str
    excluded_team_ids: List[int] = Field(default_factory=list)


class RevokeTournamentRequest(BaseModel):
    """Cofnięcie punktów za turniej (ustawia revoked=True na wpisie)."""
    tournament_id: int
    competition_type: str
    category: str
    season_id: str


class AdjustStandingRequest(BaseModel):
    """Manualna korekta punktów dla drużyny."""
    team_id: int
    team_name: str
    gender: str
    competition_type: str
    category: str
    season_id: str
    points: int       # może być ujemny
    comment: str = Field(..., min_length=1, max_length=500)


class BeachStandingPreviewEntry(BaseModel):
    """Podgląd punktów przed zatwierdzeniem."""
    team_id: int
    team_name: str
    position: int
    teams_count: int
    points: int
    already_granted: bool = False   # True gdy turniej był już rozliczony


class BeachStandingPreviewResponse(BaseModel):
    tournament_id: int
    tournament_name: str
    date: str
    men: List[BeachStandingPreviewEntry] = Field(default_factory=list)
    women: List[BeachStandingPreviewEntry] = Field(default_factory=list)
    all_finished: bool
    men_count: int = 0
    women_count: int = 0


# ---------------------------- STAGE GRANTS (BEACH) ----------------------------
# Turnieje etapowe: bez punktów, tylko etap + ile drużyn awansuje.

BeachStageKind = Literal["quarterfinal", "semifinal", "final"]


class GrantStageRequest(BaseModel):
    """Oznaczenie turnieju jako etapowy (bez punktów)."""
    tournament_id: int
    competition_type: str
    category: str
    season_id: str
    stage: BeachStageKind
    advancing_men: int = Field(0, ge=0)
    advancing_women: int = Field(0, ge=0)


class RevokeStageRequest(BaseModel):
    """Usunięcie oznaczenia etapowego."""
    tournament_id: int
    competition_type: str
    category: str
    season_id: str


class BeachStageGrantInfo(BaseModel):
    """Stan oznaczenia etapowego turnieju (lub null)."""
    tournament_id: int
    competition_type: str
    category: str
    season_id: str
    stage: BeachStageKind
    advancing_men: int = 0
    advancing_women: int = 0


class BeachStageTableRow(BaseModel):
    """Minimalny wiersz tabeli etapu: miejsce + drużyna + znacznik awansu."""
    pos: int
    team_id: int
    team_name: str
    advancing: bool = False


class BeachStageTournament(BaseModel):
    """Pojedynczy turniej w obrębie etapu (z tabelą liczoną na żywo)."""
    tournament_id: int
    tournament_name: str
    date: str
    advancing_count: int = 0
    rows: List[BeachStageTableRow] = Field(default_factory=list)


class BeachStageGroup(BaseModel):
    """Grupa turniejów jednego etapu dla jednej płci."""
    stage: BeachStageKind
    tournaments: List[BeachStageTournament] = Field(default_factory=list)


class BeachStageStandingsResponse(BaseModel):
    """Etapy dla kategorii: per płeć -> lista grup etapów."""
    men: List[BeachStageGroup] = Field(default_factory=list)
    women: List[BeachStageGroup] = Field(default_factory=list)


# =====================================================================
# BEACH: Reports (system zgłoszeń user ↔ admin)
# =====================================================================

class BeachReportCreateRequest(BaseModel):
    type: Literal["awaria", "pytanie", "pomysl", "info"]
    content: str = Field(..., min_length=1, max_length=4000)


class BeachReportMessageItem(BaseModel):
    id: int
    report_id: int
    sender_type: Literal["user", "admin"]
    sender_user_id: int
    sender_name: Optional[str] = None
    content: str
    attachment_url: Optional[str] = None
    created_at: datetime


class BeachReportItem(BaseModel):
    id: int
    user_id: int
    user_name: str
    user_phone: Optional[str] = None
    user_email: Optional[str] = None
    type: str
    status: str
    unread_by_admin: bool
    unread_by_user: bool
    title: Optional[str] = None
    created_at: datetime
    updated_at: datetime
    last_message: Optional[str] = None
    message_count: int = 0


class BeachReportDetailResponse(BaseModel):
    report: BeachReportItem
    messages: List[BeachReportMessageItem]


class BeachReportsListResponse(BaseModel):
    reports: List[BeachReportItem]
    total: int
    unread_count: int


class BeachReportReplyRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=4000)
    attachment_url: Optional[str] = None
    force_user: bool = False


class BeachReportStatusRequest(BaseModel):
    status: Literal["open", "in_progress", "closed"]


class BeachReportUnreadCountResponse(BaseModel):
    unread_count: int


class BeachReportAdminStats(BaseModel):
    open: int
    in_progress: int
    closed: int
    unread_admin: int


class BeachReportAdminListResponse(BaseModel):
    reports: List[BeachReportItem]
    total: int
    stats: BeachReportAdminStats


# ─────────────────── Beach: Tutorials ────────────────────────────────────────

class BeachTutorialItem(BaseModel):
    id: int
    name: str
    description: Optional[str]
    youtube_id: str
    color: str
    category: str
    order_index: int
    view_count: int
    my_watched: bool
    created_at: datetime


class BeachTutorialsListResponse(BaseModel):
    tutorials: List[BeachTutorialItem]


class CreateBeachTutorialRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    description: Optional[str] = Field(None, max_length=1000)
    youtube_id: str = Field(..., min_length=1, max_length=20)
    color: str = Field(default="#A78BFA", max_length=20)
    category: str = Field(default="general", max_length=20)


class UpdateBeachTutorialRequest(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=200)
    description: Optional[str] = Field(None, max_length=1000)
    youtube_id: Optional[str] = Field(None, min_length=1, max_length=20)
    color: Optional[str] = Field(None, max_length=20)
    category: Optional[str] = Field(None, max_length=20)


class ReorderBeachTutorialsRequest(BaseModel):
    ids: List[int]


class BeachTutorialStatItem(BaseModel):
    tutorial_id: int
    user_id: int
    user_login: str
    user_full_name: Optional[str]
    viewed_at: datetime


class BeachTutorialStatsResponse(BaseModel):
    stats: List[BeachTutorialStatItem]
    unique_viewers: int
