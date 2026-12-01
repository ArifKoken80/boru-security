"""User-interface translations for BÖRÜ Insight (Turkish default, English available).

Only the interface is translated. Content produced by the analysis engine (rule names,
alert reasons, event descriptions) stays in English, matching MITRE ATT&CK terminology
and keeping stored records and reports consistent regardless of the viewer's language.

Usage: ``t("overview.title")`` or ``t("events.matching", n=41)``.
"""

from __future__ import annotations

from typing import Literal

Lang = Literal["tr", "en"]
LANGUAGES: dict[str, str] = {"tr": "Türkçe", "en": "English"}

STRINGS: dict[str, dict[str, str]] = {
    # ---- shell ------------------------------------------------------------------------
    "app.language": {"tr": "Dil", "en": "Language"},
    "app.refresh": {"tr": "Verileri yenile", "en": "Refresh data"},
    "app.footer": {
        "tr": "BÖRÜ v{version} · sentetik ya da yetkili loglar üzerinde eğitim amaçlı, savunma "
        "odaklı analiz. Üretim SIEM'i değildir.",
        "en": "BÖRÜ v{version} · educational, defensive analytics on synthetic or authorized "
        "logs. Not a production SIEM.",
    },
    "nav.overview": {"tr": "Genel Bakış", "en": "Overview"},
    "nav.events": {"tr": "Olaylar", "en": "Events"},
    "nav.detections": {"tr": "Tespitler", "en": "Detections"},
    "nav.investigations": {"tr": "İncelemeler", "en": "Investigations"},
    "nav.analytics": {"tr": "Analitik", "en": "Analytics"},
    "nav.reports": {"tr": "Raporlar", "en": "Reports"},
    # ---- authentication -------------------------------------------------------------
    "auth.title": {"tr": "Giriş yap", "en": "Sign in"},
    "auth.username": {"tr": "Kullanıcı adı", "en": "Username"},
    "auth.password": {"tr": "Parola", "en": "Password"},
    "auth.login": {"tr": "Giriş", "en": "Sign in"},
    "auth.failed": {
        "tr": "Kullanıcı adı veya parola hatalı.",
        "en": "Invalid username or password.",
    },
    "auth.signed_in_as": {
        "tr": "Oturum: **{user}** ({role})",
        "en": "Signed in as **{user}** ({role})",
    },
    "auth.logout": {"tr": "Çıkış yap", "en": "Sign out"},
    "auth.local_mode": {
        "tr": "Yerel mod: hesap tanımlı değil, giriş istenmiyor. Hesap açmak için "
        "`uv run boru user add <ad>`.",
        "en": "Local mode: no accounts exist, so no sign-in is required. Create one with "
        "`uv run boru user add <name>`.",
    },
    "auth.no_accounts": {
        "tr": "Giriş zorunlu ama hiç hesap yok. `uv run boru user add <ad>` ile bir hesap açın.",
        "en": "Sign-in is required but no accounts exist. Create one with "
        "`uv run boru user add <name>`.",
    },
    "auth.viewer_readonly": {
        "tr": "Görüntüleyici rolündesiniz: inceleme durumunu değiştiremez, not ekleyemez, "
        "rapor oluşturamazsınız.",
        "en": "You have the viewer role: you can't change investigations, add notes or create "
        "reports.",
    },
    "role.viewer": {"tr": "görüntüleyici", "en": "viewer"},
    "role.analyst": {"tr": "analist", "en": "analyst"},
    # ---- common -----------------------------------------------------------------------
    "common.no_data": {
        "tr": "Henüz veri yüklenmedi. Sentetik örnek haftayı yüklemek için `uv run boru demo`, "
        "kendi (yetkili) loglarınız için `uv run boru load PATH:SOURCE` çalıştırın.",
        "en": "No data loaded yet. Run `uv run boru demo` to load the synthetic sample week, "
        "or `uv run boru load PATH:SOURCE` for your own (authorized) logs.",
    },
    "common.db_error": {
        "tr": "Veritabanı açılamadı: {error}",
        "en": "Cannot open the database: {error}",
    },
    "common.indicator_note": {
        "tr": "Alarmlar ve olay kayıtları inceleme için risk göstergeleridir, doğrulanmış "
        "saldırı değildir. Risk puanı sezgisel bir önceliklendirmedir, olasılık değildir.",
        "en": "Alerts and incidents are risk indicators for investigation, not confirmed "
        "compromises. Risk score is a heuristic triage priority, not a probability.",
    },
    "common.engine_language": {
        "tr": "Kural adları ve alarm gerekçeleri, uluslararası terminolojiyle (MITRE ATT&CK) "
        "uyumlu olması için İngilizce tutulur.",
        "en": "Rule names and alert reasons are kept in English to match international "
        "terminology (MITRE ATT&CK).",
    },
    "common.date_range": {"tr": "Tarih aralığı (UTC)", "en": "Date range (UTC)"},
    "common.table_view": {"tr": "Tablo görünümü", "en": "Table view"},
    "common.nothing": {"tr": "Gösterilecek veri yok", "en": "Nothing to show"},
    "col.time": {"tr": "Zaman (UTC)", "en": "Time (UTC)"},
    "col.detected": {"tr": "Tespit (UTC)", "en": "Detected (UTC)"},
    "col.first_seen": {"tr": "İlk görülme (UTC)", "en": "First seen (UTC)"},
    "col.source": {"tr": "Kaynak", "en": "Source"},
    "col.type": {"tr": "Tür", "en": "Type"},
    "col.severity": {"tr": "Önem", "en": "Severity"},
    "col.priority": {"tr": "Öncelik", "en": "Priority"},
    "col.status": {"tr": "Durum", "en": "Status"},
    "col.risk": {"tr": "Risk", "en": "Risk"},
    "col.alerts": {"tr": "Alarm", "en": "Alerts"},
    "col.incident": {"tr": "Olay kaydı", "en": "Incident"},
    "col.rule": {"tr": "Kural", "en": "Rule"},
    "col.rule_id": {"tr": "Kural kimliği", "en": "Rule ID"},
    "col.entity": {"tr": "Varlık", "en": "Entity"},
    "col.entity_type": {"tr": "Varlık türü", "en": "Entity type"},
    "col.source_ip": {"tr": "Kaynak IP", "en": "Source IP"},
    "col.username": {"tr": "Kullanıcı", "en": "Username"},
    "col.description": {"tr": "Açıklama", "en": "Description"},
    "col.reason": {"tr": "Neden tetiklendi", "en": "Why it fired"},
    "col.kind": {"tr": "Çeşit", "en": "Kind"},
    "col.name": {"tr": "Ad", "en": "Name"},
    "col.default_severity": {"tr": "Varsayılan önem", "en": "Default severity"},
    "col.when": {"tr": "Ne zaman (UTC)", "en": "When (UTC)"},
    # ---- severity / priority / status ---------------------------------------------------
    "sev.info": {"tr": "bilgi", "en": "info"},
    "sev.low": {"tr": "düşük", "en": "low"},
    "sev.medium": {"tr": "orta", "en": "medium"},
    "sev.high": {"tr": "yüksek", "en": "high"},
    "sev.critical": {"tr": "kritik", "en": "critical"},
    "status.all": {"tr": "Tümü", "en": "All"},
    "status.new": {"tr": "Yeni", "en": "New"},
    "status.investigating": {"tr": "İnceleniyor", "en": "Investigating"},
    "status.resolved": {"tr": "Çözüldü", "en": "Resolved"},
    "status.false_positive": {"tr": "Yanlış pozitif", "en": "False positive"},
    # ---- overview -----------------------------------------------------------------------
    "overview.title": {"tr": "Genel Bakış", "en": "Overview"},
    "overview.subtitle": {
        "tr": "Yüklenen veri setinin güvenlik durumu; en yüksek risk önce.",
        "en": "Security posture for the loaded dataset, highest risk first.",
    },
    "kpi.events": {"tr": "Olaylar", "en": "Events"},
    "kpi.events_hint": {"tr": "normalize edilmiş, tüm kaynaklar", "en": "normalized, all sources"},
    "kpi.alerts": {"tr": "Alarmlar", "en": "Alerts"},
    "kpi.alerts_hint": {"tr": "{n} yüksek ya da kritik", "en": "{n} high or critical"},
    "kpi.open": {"tr": "Açık olay kayıtları", "en": "Open incidents"},
    "kpi.open_hint": {"tr": "toplam {n} kayıttan", "en": "of {n} total"},
    "kpi.high_open": {"tr": "Yüksek öncelikli açık", "en": "High-priority open"},
    "kpi.high_open_hint": {
        "tr": "risk önceliği yüksek ya da kritik",
        "en": "risk priority high or critical",
    },
    "kpi.sources": {"tr": "Yüksek riskli kaynaklar", "en": "High-risk sources"},
    "kpi.sources_hint": {
        "tr": "yüksek öncelikli açık kayıtlardaki IP'ler",
        "en": "IPs in high-priority open incidents",
    },
    "overview.volume": {"tr": "Kaynağa göre olay hacmi", "en": "Event volume by source"},
    "overview.by_priority": {"tr": "Önceliğe göre kayıtlar", "en": "Incidents by priority"},
    "overview.queue": {"tr": "İş kuyruğu", "en": "Work queue"},
    "overview.queue_hint": {
        "tr": "Olay kayıtları risk puanına göre sıralıdır. Üzerinde çalışmak için "
        "**İncelemeler** sayfasından açın.",
        "en": "Incidents ordered by risk score. Open one in **Investigations** to work on it.",
    },
    "overview.sources": {"tr": "Yüksek riskli kaynaklar", "en": "High-risk sources"},
    "overview.recent": {"tr": "Son alarmlar", "en": "Recent alerts"},
    # ---- events -------------------------------------------------------------------------
    "events.title": {"tr": "Olaylar", "en": "Events"},
    "events.subtitle": {
        "tr": "Normalize edilmiş olayları arayın ve filtreleyin. Tüm saatler UTC'dir.",
        "en": "Search and filter normalized events. All times are UTC.",
    },
    "events.source": {"tr": "Kaynak", "en": "Source"},
    "events.type": {"tr": "Olay türü", "en": "Event type"},
    "events.ip": {"tr": "Kaynak IP", "en": "Source IP"},
    "events.user": {"tr": "Kullanıcı adı", "en": "Username"},
    "events.search": {"tr": "Açıklamada ara", "en": "Search description"},
    "events.matching": {
        "tr": "**{n}** eşleşen olay · en yeni önce",
        "en": "**{n}** matching events · newest first",
    },
    "events.page": {"tr": "Sayfa", "en": "Page"},
    "events.page_hint": {
        "tr": "Sayfa {page} / {pages}. Ham olayı ve kaynağını görmek için bir satır seçin.",
        "en": "Page {page} of {pages}. Select a row to see the raw event and its provenance.",
    },
    "events.none": {"tr": "Bu filtrelere uyan olay yok.", "en": "No events match these filters."},
    "events.details": {"tr": "Olay ayrıntıları", "en": "Event details"},
    "events.provenance": {"tr": "Köken (dosya ve satır)", "en": "Provenance"},
    "events.metadata": {"tr": "Ek veriler", "en": "Metadata"},
    "events.raw": {"tr": "Ham olay (alındığı gibi)", "en": "Raw event (as ingested)"},
    # ---- detections ---------------------------------------------------------------------
    "detections.title": {"tr": "Tespitler", "en": "Detections"},
    "detections.subtitle": {
        "tr": "Her alarm neden tetiklendiğini açıklar ve kanıtlarına bağlanır.",
        "en": "Every alert explains why it fired and links to its evidence.",
    },
    "detections.count": {
        "tr": "{n} alarm. Kanıtlarını görmek için birini seçin.",
        "en": "{n} alert(s). Select one to see its evidence.",
    },
    "detections.why": {"tr": "Neden tetiklendi", "en": "Why it fired"},
    "detections.evidence": {"tr": "Kanıt", "en": "Evidence"},
    "detections.steps": {
        "tr": "Önerilen inceleme adımları",
        "en": "Recommended investigation steps",
    },
    "detections.part_of": {
        "tr": "`{id}` olay kaydının parçası. Üzerinde çalışmak için **İncelemeler**'i açın.",
        "en": "Part of incident `{id}`. Open **Investigations** to work on it.",
    },
    "detections.evidence_events": {"tr": "Kanıt olaylar ({n})", "en": "Evidence events ({n})"},
    "detections.catalogue": {"tr": "Kural kataloğu", "en": "Rule catalogue"},
    # ---- investigations -----------------------------------------------------------------
    "inv.title": {"tr": "İncelemeler", "en": "Investigations"},
    "inv.subtitle": {
        "tr": "Bir olay kaydının kanıtlarını inceleyin ve bulgularınızı kaydedin.",
        "en": "Review an incident's evidence and record what you find.",
    },
    "inv.status_filter": {"tr": "Durum", "en": "Status"},
    "inv.none": {"tr": "Bu durumda olay kaydı yok.", "en": "No incidents with this status."},
    "inv.select": {"tr": "Olay kaydı (en yüksek risk önce)", "en": "Incident (highest risk first)"},
    "inv.assignee": {"tr": "sorumlu", "en": "assignee"},
    "inv.tab_summary": {"tr": "Özet", "en": "Summary"},
    "inv.tab_timeline": {"tr": "Zaman çizelgesi", "en": "Timeline"},
    "inv.tab_alerts": {"tr": "Alarmlar ({n})", "en": "Alerts ({n})"},
    "inv.tab_work": {"tr": "Notlar ve durum", "en": "Notes & status"},
    "inv.tab_history": {"tr": "Geçmiş", "en": "History"},
    "inv.why_grouped": {"tr": "Bu alarmlar neden birlikte", "en": "Why these alerts are grouped"},
    "inv.entities": {"tr": "Varlıklar", "en": "Entities"},
    "inv.ips": {"tr": "IP'ler", "en": "IPs"},
    "inv.accounts": {"tr": "Hesaplar", "en": "Accounts"},
    "inv.risk_breakdown": {"tr": "Risk puanı dökümü", "en": "Risk score breakdown"},
    "inv.factor_table": {"tr": "Her faktör nasıl puanlandı", "en": "How each factor was scored"},
    "inv.your_name": {"tr": "Adınız", "en": "Your name"},
    "inv.change_status": {
        "tr": "**Durumu değiştir** (şu an: *{status}*)",
        "en": "**Change status** (currently *{status}*)",
    },
    "inv.new_status": {"tr": "Yeni durum", "en": "New status"},
    "inv.comment": {"tr": "Açıklama", "en": "Comment"},
    "inv.comment_hint": {
        "tr": "Kapatırken zorunlu: neyi doğruladınız?",
        "en": "Required when closing: what did you verify?",
    },
    "inv.update_status": {"tr": "Durumu güncelle", "en": "Update status"},
    "inv.add_note": {"tr": "**Not ekle**", "en": "**Add a note**"},
    "inv.note": {"tr": "Not", "en": "Note"},
    "inv.note_hint": {
        "tr": "Bulgular, görüşülen kişiler, sonraki adımlar…",
        "en": "Findings, contacts, next steps…",
    },
    "inv.add_note_button": {"tr": "Notu ekle", "en": "Add note"},
    "inv.assign": {"tr": "**Atama**", "en": "**Assign**"},
    "inv.assignee_label": {"tr": "Sorumlu kişi", "en": "Assignee"},
    "inv.save_assignment": {"tr": "Atamayı kaydet", "en": "Save assignment"},
    "inv.resolution": {"tr": "**Kapanış gerekçesi:**", "en": "**Resolution:**"},
    "inv.notes": {"tr": "**Notlar ({n})**", "en": "**Notes ({n})**"},
    "inv.history_hint": {
        "tr": "Yalnızca eklenebilen denetim kaydı. Kayıtlar asla düzenlenmez.",
        "en": "Append-only audit trail. Entries are never edited.",
    },
    "inv.steps": {"tr": "**Önerilen adımlar**", "en": "**Recommended steps**"},
    # ---- analytics ----------------------------------------------------------------------
    "analytics.title": {"tr": "Analitik", "en": "Analytics"},
    "analytics.subtitle": {
        "tr": "Yüklenen dönem boyunca eğilimler. Tüm saatler UTC'dir.",
        "en": "Trends across the loaded period. All times are UTC.",
    },
    "analytics.daily": {"tr": "Kaynağa göre günlük olaylar", "en": "Events per day by source"},
    "analytics.heatmap": {
        "tr": "Saate göre başarısız girişler",
        "en": "Authentication failures by hour",
    },
    "analytics.heatmap_hint": {
        "tr": "Koyu = az. Mesai dışındaki parlak hücreler incelenmeye değer.",
        "en": "Darker = fewer. Bright cells outside office hours deserve a look.",
    },
    "analytics.top_ips": {
        "tr": "Hataya göre en çok görülen IP'ler",
        "en": "Top source IPs by failures",
    },
    "analytics.no_ips": {"tr": "Bu aralıkta kaynak IP yok.", "en": "No source IPs in range."},
    "analytics.severity": {"tr": "Olay önem dağılımı", "en": "Event severity distribution"},
    "analytics.severity_hint": {
        "tr": "Olay önemi tek tek olayları tanımlar; alarm önemi ayrıdır.",
        "en": "Event-level severity describes single events; alert severity is separate.",
    },
    "analytics.rules": {"tr": "Kurala göre tespit sıklığı", "en": "Detection frequency by rule"},
    # ---- reports ------------------------------------------------------------------------
    "reports.title": {"tr": "Raporlar", "en": "Reports"},
    "reports.subtitle": {
        "tr": "Olay bulgularını ve tespit istatistiklerini dışa aktarın.",
        "en": "Export incident findings and detection statistics.",
    },
    "reports.type": {"tr": "Rapor türü", "en": "Report type"},
    "reports.kind.incident": {"tr": "Olay kaydı", "en": "Incident"},
    "reports.kind.summary": {"tr": "Tespit özeti", "en": "Detection summary"},
    "reports.summary_hint": {
        "tr": "Kayıtlı tüm olayları, alarmları ve olay kayıtlarını kapsar: önem, öncelik ve "
        "duruma göre sayılar, riske göre kayıtlar, kural sıklığı ve en çok görülen kaynaklar.",
        "en": "Covers every stored event, alert and incident: counts by severity, priority and "
        "status, incidents by risk, rule frequency and top sources.",
    },
    "reports.format": {"tr": "Biçim", "en": "Format"},
    "reports.author": {"tr": "Hazırlayan", "en": "Author"},
    "reports.generate": {"tr": "Rapor oluştur", "en": "Generate report"},
    "reports.generated": {
        "tr": "#{id} numaralı rapor oluşturuldu: {title}",
        "en": "Report #{id} generated: {title}",
    },
    "reports.download": {"tr": "İndir: {name}", "en": "Download {name}"},
    "reports.preview": {"tr": "Önizleme", "en": "Preview"},
    "reports.html_hint": {
        "tr": "Kaynak önizlemesi. İşlenmiş raporu görmek için dosyayı indirip tarayıcıda açın "
        "(tek başına çalışır, ağ isteği yapmaz).",
        "en": "Source preview. Download and open the file in a browser to see the rendered "
        "report (it is self-contained and makes no network requests).",
    },
    "reports.previous": {"tr": "Önceki raporlar", "en": "Previously generated"},
    "reports.none": {"tr": "Henüz rapor yok.", "en": "No reports yet."},
    "reports.download_short": {"tr": "İndir", "en": "Download"},
    "reports.language_note": {
        "tr": "Raporlar, paylaşılabilmeleri için İngilizce üretilir.",
        "en": "Reports are generated in English so they can be shared.",
    },
    # ---- risk factors -------------------------------------------------------------------
    "factor.severity": {"tr": "önem", "en": "severity"},
    "factor.independent_signals": {"tr": "bağımsız sinyaller", "en": "independent signals"},
    "factor.affected_accounts": {"tr": "etkilenen hesaplar", "en": "affected accounts"},
    "factor.sequence_evidence": {"tr": "çok aşamalı dizi", "en": "sequence evidence"},
    "factor.privileged_activity": {"tr": "yetkili işlem", "en": "privileged activity"},
    "factor.activity_volume": {"tr": "etkinlik hacmi", "en": "activity volume"},
    "factor.off_hours": {"tr": "mesai dışı", "en": "off hours"},
    "factor.external_source": {"tr": "dış kaynak", "en": "external source"},
    # ---- charts -------------------------------------------------------------------------
    "chart.events": {"tr": "olay", "en": "events"},
    "chart.events_per_day": {"tr": "günlük olay", "en": "events per day"},
    "chart.incidents": {"tr": "olay kaydı", "en": "incidents"},
    "chart.no_events": {"tr": "Bu aralıkta olay yok", "en": "No events in range"},
    "chart.no_failures": {
        "tr": "Bu aralıkta başarısız giriş yok",
        "en": "No authentication failures in range",
    },
    "chart.no_related": {"tr": "İlgili olay yok", "en": "No related events"},
    "chart.failures": {"tr": "başarısız", "en": "failures"},
    "chart.hour": {"tr": "günün saati (UTC)", "en": "hour of day (UTC)"},
    "chart.points": {"tr": "puan", "en": "points"},
    "chart.max_weight": {"tr": "azami ağırlık", "en": "max weight"},
    "chart.failed_events": {"tr": "başarısız olay", "en": "failed events"},
    "chart.alerts": {"tr": "alarm", "en": "alerts"},
}

_REQUIRED = set(LANGUAGES)
_missing = [k for k, v in STRINGS.items() if set(v) != _REQUIRED]
assert not _missing, f"translations missing for: {_missing}"


def current_language() -> Lang:
    """The viewer's language: their sidebar choice, else the configured default."""
    try:
        from streamlit import runtime, session_state

        if runtime.exists():
            chosen = session_state.get("lang")
            if chosen in LANGUAGES:
                return chosen  # type: ignore[return-value]
    except ImportError:  # dashboard extras not installed
        pass
    from boru.core.config import get_settings

    return get_settings().ui_language


def fmt_int(value: int, lang: Lang | None = None) -> str:
    """Thousands separator per language: 2.258 in Turkish, 2,258 in English."""
    text = f"{value:,}"
    return text.replace(",", ".") if (lang or current_language()) == "tr" else text


def t(key: str, lang: Lang | None = None, **values: object) -> str:
    """Translate ``key``. Unknown keys return the key itself so a gap is visible, not fatal."""
    entry = STRINGS.get(key)
    if entry is None:
        return key
    text = entry[lang or current_language()]
    return text.format(**values) if values else text
