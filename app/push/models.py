from pydantic import BaseModel, Field
from typing import Any, Dict, List, Optional

class PushRegisterRequest(BaseModel):
    installation_id: str
    token_type: str
    token: str
    platform: Optional[str] = None
    app_variant: Optional[str] = None
    app_id: Optional[str] = None
    # Wersja aplikacji; starsze APK nie wysyłają, wtedy zostaje None (= stara).
    app_version: Optional[str] = None
    # Kto jest zalogowany na tym urządzeniu. Starsze wersje aplikacji tego nie
    # wysyłają — wtedy zostaje None i push kierowany po judge_id ich pominie.
    judge_id: Optional[str] = None
    # True = klient świadomie przesłał bieżącą tożsamość; po wylogowaniu można
    # wtedy wyczyścić stare judge_id. Starsze APK zachowują dotychczasowe dane.
    identity_known: bool = False
    province: Optional[str] = None
    notification_prefs: Dict[str, Any] = Field(default_factory=dict)
    # Wyłącznik powiadomień w paczce podglądu „BAZA OTA” (30.12.2026): serwer czyści token tej instalacji (i każdy
    # wiersz z tym samym tokenem), więc żadna wysyłka tu nie trafi. `token` może wtedy być pusty.
    paused: bool = False

class PushIdentityRequest(BaseModel):
    installation_id: str
    app_version: Optional[str] = None
    judge_id: Optional[str] = None
    province: Optional[str] = None
    notification_prefs: Dict[str, Any] = Field(default_factory=dict)

class PushScheduleItem(BaseModel):
    send_at_utc: str  # ISO UTC
    title: str
    body: str
    data: Dict[str, Any] = Field(default_factory=dict)

class PushScheduleBulkRequest(BaseModel):
    installation_id: str
    items: List[PushScheduleItem] = Field(default_factory=list)

class PushClearRequest(BaseModel):
    installation_id: str
