"""Interface texts in English, Turkish, German and Russian."""
from __future__ import annotations

LANGUAGES = {"en": "English", "tr": "Türkçe", "de": "Deutsch", "ru": "Русский"}

#   key:        (English, Turkish, German, Russian)
TEXTS = {
    "wait": ("loading…", "alınıyor…", "lädt…", "загрузка…"),
    "offline": ("offline", "çevrimdışı", "offline", "нет сети"),
    "noloc": ("no location", "konum yok", "kein Standort", "место неизвестно"),
    "copied": ("copied", "kopyalandı", "kopiert", "скопировано"),
    # row names, kept short
    "os": ("OS", "OS", "OS", "ОС"),
    "test": ("Test", "Test", "Test", "Тест"),
    "speed": ("Speed", "Hız", "Tempo", "Скор."),
    "app": ("App", "App", "App", "Прил."),
    "data": ("Data", "Veri", "Daten", "Данные"),
    "lan": ("LAN", "LAN", "LAN", "LAN"),
    # menu
    "copy": ("Copy IP", "IP'yi kopyala", "IP kopieren", "Копировать IP"),
    "copyall": ("Copy all details", "Tüm bilgileri kopyala", "Alle Angaben kopieren", "Копировать всё"),
    "refresh": ("Refresh now", "Şimdi yenile", "Jetzt aktualisieren", "Обновить сейчас"),
    "speedtest": ("Run speed test", "Hız testi yap", "Speedtest starten", "Проверить скорость"),
    "speedstop": ("Stop speed test", "Hız testini durdur", "Speedtest abbrechen", "Остановить проверку"),
    "leaktest": ("Run DNS test", "DNS testini çalıştır", "DNS-Test starten", "Проверить DNS"),
    "history": ("History…", "Geçmiş…", "Verlauf…", "История…"),
    "more": ("Show details", "Ayrıntıları göster", "Details anzeigen", "Показывать подробности"),
    "hide": ("Hide IP", "IP'yi gizle", "IP verbergen", "Скрыть IP"),
    "top": ("Always on top", "Her zaman üstte", "Immer im Vordergrund", "Поверх всех окон"),
    "notify": ("Notify when VPN drops", "VPN düşünce bildir", "Bei VPN-Ausfall melden",
               "Сообщать об обрыве VPN"),
    "keep": ("Keep history", "Geçmişi kaydet", "Verlauf speichern", "Сохранять историю"),
    "auto": ("Start at login", "Açılışta başlat", "Bei Anmeldung starten", "Запускать при входе"),
    "language": ("Language", "Dil", "Sprache", "Язык"),
    "help": ("Help", "Yardım", "Hilfe", "Справка"),
    "quit": ("Quit", "Çıkış", "Beenden", "Выход"),
    # states
    "vpn_down": ("VPN connection dropped", "VPN bağlantısı düştü", "VPN-Verbindung getrennt",
                 "VPN-соединение разорвано"),
    "vpn_down_text": ("Your traffic is no longer going through the VPN.",
                      "Trafiğin artık VPN dışından gidiyor.",
                      "Dein Datenverkehr läuft nicht mehr über das VPN.",
                      "Трафик больше не идёт через VPN."),
    "noping": ("no ping", "ping yok", "kein Ping", "нет пинга"),
    "testing": ("testing…", "deneniyor…", "wird geprüft…", "проверка…"),
    "ok": ("no leak", "sızıntı yok", "kein Leck", "утечки нет"),
    "leak": ("LEAK", "SIZINTI", "LECK", "УТЕЧКА"),
    "check": ("check", "kontrol et", "prüfen", "проверьте"),
    "conns": ("connections", "bağlantı", "Verbindungen", "соед."),
    "udp": ("UDP/QUIC or other", "UDP/QUIC veya başka", "UDP/QUIC oder anderes", "UDP/QUIC или другое"),
    "today": ("today", "bugün", "heute", "сегодня"),
    "month": ("month", "bu ay", "Monat", "месяц"),
    "start": ("click to test", "test için tıkla", "zum Testen klicken", "нажмите для проверки"),
    "failed": ("test failed", "test başarısız", "Test fehlgeschlagen", "ошибка проверки"),
    "limited": ("server busy, try later", "sunucu meşgul, sonra dene", "Server belegt, später erneut",
                "сервер занят, позже"),
    "mbps": ("Mbps", "Mbps", "Mbit/s", "Мбит/с"),
    # history window
    "tab_speed": ("Speed tests", "Hız testleri", "Speedtests", "Скорость"),
    "tab_ip": ("IP addresses", "IP adresleri", "IP-Adressen", "IP-адреса"),
    "clear": ("Clear this list", "Bu listeyi sil", "Liste löschen", "Очистить список"),
    "close": ("Close", "Kapat", "Schließen", "Закрыть"),
    "average": ("Average of the last {n}", "Son {n} testin ortalaması", "Durchschnitt der letzten {n}",
                "Среднее за последние {n}"),
    "empty": ("No speed tests yet.", "Henüz hız testi yok.", "Noch keine Speedtests.",
              "Проверок скорости ещё нет."),
    "ip_cols": ("Time|IP|Location|ISP|VPN", "Zaman|IP|Konum|ISP|VPN",
                "Zeit|IP|Standort|Anbieter|VPN", "Время|IP|Место|Провайдер|VPN"),
    "speed_cols": ("Time|Download|Upload|Ping|Under load|ISP|VPN",
                   "Zaman|İndirme|Yükleme|Ping|Yük altında|ISP|VPN",
                   "Zeit|Download|Upload|Ping|Unter Last|Anbieter|VPN",
                   "Время|Загрузка|Отдача|Пинг|Под нагрузкой|Провайдер|VPN"),
}


class Texts:
    def __init__(self, lang: str = "en"):
        self.set(lang)

    def set(self, lang: str):
        self.lang = lang if lang in LANGUAGES else "en"
        self._i = list(LANGUAGES).index(self.lang)

    def __getitem__(self, key: str) -> str:
        return TEXTS[key][self._i]

    def percent(self, n: int) -> str:
        return {"tr": f"%{n}", "en": f"{n}%"}.get(self.lang, f"{n} %")


T = Texts()
