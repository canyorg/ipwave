# IPWave

[English](README.md) · [Türkçe](README.tr.md) · **Deutsch** · [Русский](README.ru.md)

Ein kleines Fenster auf dem Desktop, das auf einen Blick zeigt: **Wie bin ich gerade verbunden, und ist das sicher und schnell?** Für Linux und Windows.

![Geschlossenes Fenster, geöffnetes Fenster und Menü](assets/screenshot.de.png)

## Wofür es gut ist

- **Sehen, ob das VPN wirklich an ist.** Der Punkt ist grün, wenn dein Datenverkehr durch ein VPN läuft, sonst rot. Bricht das VPN länger als 8 Sekunden ab, bekommst du eine Meldung und eine weitere, wenn es zurück ist.
- **DNS-Lecks finden.** Auch bei aktivem VPN kann dein Internetanbieter noch sehen, welche Seiten du aufrufst.
- **Das Internet messen.** Download, Upload und Ping mit Verlauf. So kannst du deinem Anbieter zeigen, wie schnell der Anschluss wirklich ist.
- **Herausfinden, was langsam ist.** Ping, Paketverlust und die aktivste App zeigen, ob es am Anschluss, an einem Download oder nur an einer Website liegt.
- **Wissen, wo du zu sein scheinst.** IP, Land, Stadt und Anbieter, so wie Websites sie sehen.

## Installation

**Fedora, Ubuntu, Debian**

```bash
git clone https://github.com/canyorg/ipwave.git
cd ipwave
bash install.sh
```

Aktualisieren: `git pull && bash install.sh`. Entfernen: `bash install.sh --uninstall`.

**Windows**: `IPWave.exe` unter [Releases](https://github.com/canyorg/ipwave/releases) herunterladen. Die Datei ist nicht signiert, deshalb kann SmartScreen warnen.

## So benutzt du es

1. **Verschieben**: Fenster an die gewünschte Stelle ziehen. Es merkt sich den Platz.
2. **Details öffnen**: auf den kleinen Pfeil klicken.
3. **IP kopieren**: auf die IP klicken.
4. **Geschwindigkeit messen**: auf die Zeile **Tempo** (▶) klicken. Ein weiterer Klick bricht ab. Der Test dauert etwa 17 Sekunden.
5. **Verlauf ansehen**: Rechtsklick → **Verlauf**. Ein Tab für Speedtests, einer für IP-Adressen.
6. **Alles andere**: Rechtsklick. Verbirg die IP, bevor du den Bildschirm teilst, schalte den täglichen Test oder den Start bei der Anmeldung ein und aus oder wechsle die Sprache.

**Erster Start:** Öffne IPWave einmal mit **ausgeschaltetem** VPN. So lernt es deinen eigenen Anbieter kennen und kann ein Leck später erkennen.

### Was die Zeilen bedeuten

| Zeile | Bedeutung |
|---|---|
| ISP | Der Anbieter, den Websites sehen. Mit VPN ist es das Netz des VPN. |
| DNS | Der im System eingestellte DNS-Server |
| OS | Betriebssystem und Version |
| Test | Wer deine DNS-Anfragen wirklich beantwortet |
| Tempo | Der letzte oder gerade laufende Speedtest |
| App | Die App mit dem meisten Datenverkehr (Windows: mit den meisten Verbindungen) |
| Daten | Verbrauch heute und in diesem Monat |
| LAN | Deine Adresse im Heimnetz und der WLAN-Name |
| ↓ ms ↑ | Aktueller Datenverkehr, in der Mitte Ping und Paketverlust |

Blaue Wellen sind eingehender, orange Wellen ausgehender Datenverkehr der letzten 30 Sekunden.

### Ergebnisse des DNS-Tests

| Ergebnis | Bedeutung |
|---|---|
| Nur ein Name | Kein VPN. Diese Firma beantwortet deine Anfragen. |
| Kein Leck | Dein VPN beantwortet sie. |
| Prüfen | Jemand anderes antwortet, zum Beispiel Google oder Cloudflare. In Ordnung, wenn du das so gewählt hast. |
| **LECK** | Dein eigener Internetanbieter antwortet, obwohl das VPN an ist. |

### Verlauf der Speedtests

![Verlaufsfenster](assets/history.de.png)

**Unter Last** ist der Ping bei ausgelasteter Leitung. Liegt er deutlich über dem normalen Ping, ruckeln Anrufe und Spiele, sobald jemand etwas herunterlädt. Das nennt man Bufferbloat.

## Tägliche Prüfung und Bericht

IPWave misst dein Tempo **einmal am Tag von selbst**. Es wartet, bis du fünf Minuten im selben Netz bist und niemand die Leitung nutzt, und überspringt getaktete Verbindungen. Gute Ergebnisse landen still im Verlauf.

Ist ein Ergebnis niedrig, misst IPWave nach drei Minuten noch einmal. Erst wenn es niedrig bleibt, bekommst du eine Meldung. **Vorschläge zeigen** öffnet den Bericht, den du auch per Rechtsklick → **Verbindungsbericht** findest.

![Verbindungsbericht](assets/report.de.png)

Die Vorschläge passen zu deiner Lage: WLAN-Band und Signal, Energiesparen unter Linux, Kabeltempo, VPN und Ping unter Last.

**Wann gilt etwas als „niedrig“?** Unter der Hälfte deines üblichen Tempos, verglichen nur mit Tests unter gleichen Bedingungen (VPN an oder aus). Dafür sind drei frühere Tests nötig; bis dahin werden nur sehr langsame Leitungen gemeldet (unter 5 Mbit/s Download oder 1 Mbit/s Upload). Besser: Trag per Rechtsklick → **Tempo laut Vertrag** deine Vertragsleistung ein. Hoher Ping, Paketverlust und Bufferbloat werden auch gemeldet.

IPWave **startet standardmäßig bei der Anmeldung**. Das und den „Täglichen Speedtest“ kannst du im Menü ausschalten.

## So sieht ein gutes System aus

Das sind Faustregeln, keine Normen.

| | Gut | In Ordnung | Nachsehen |
|---|---|---|---|
| Ping | unter 30 ms | 30–80 ms | über 100 ms |
| Paketverlust | 0 % | unter 1 %, nur kurz | dauerhaft 1 % oder mehr |
| Zusätzlicher Ping unter Last | unter 30 ms | 30–100 ms | über 100 ms |
| Download per Kabel | ab 90 % der Vertragsleistung | 70–90 % | unter 50 % |
| Tempo mit VPN | ab 80 % des Tempos ohne VPN | 50–80 % | unter 50 % |

**Das ideale System**

- **VPN an, Punkt grün, DNS-Test „kein Leck“.** Schalte in der VPN-App den Kill-Switch ein. IPWave meldet einen Abbruch, kann den Datenverkehr aber nicht sperren.
- **Das VPN startet bei der Anmeldung**, IPWave ebenfalls.
- **Nutze mit VPN dessen eigenen DNS-Server.** Ohne VPN wähle einen DNS-Anbieter, dem du vertraust.
- **Schließe wichtige Rechner per Kabel an** oder nutze WLAN mit 5 GHz / 6 GHz nahe am Router.
- **Halte den Router aktuell**, mit WPA3 oder WPA2 und eigenem Admin-Passwort. Steigt der Ping unter Last stark, schalte im Router SQM oder QoS ein.

**Worauf du achten solltest**

- **„Sicheres DNS“ im Browser.** Es kann den DNS-Server des Systems umgehen. IPWave sieht das nicht; prüfe es in den Browser-Einstellungen.
- **Öffentliches WLAN.** Schalte zuerst das VPN ein. Ein unerwartetes Land oder ein fremder Anbieter ist ein Grund, aufzuhören.
- **Ein fairer Speedtest.** Downloads anhalten, Kabel benutzen, zu verschiedenen Tageszeiten messen und mit und ohne VPN vergleichen. Ein einzelnes Ergebnis sagt wenig.
- **Datenvolumen.** Bei 100 Mbit/s lädt ein Test etwa 100 MB herunter, dazu kommt der Upload. Viel mehr als 750 MB braucht ein Test nie. Im Mobilfunknetz besser lassen.
- **Screenshots.** Nutze „IP verbergen“. Standort, Anbieter und WLAN-Name bleiben sichtbar.

## Wie oft aktualisiert wird

Datenverkehr alle 0,5 s · Ping alle 2 s · Netz- und VPN-Wechsel alle 1,5 s · aktivste App alle 4 s bei geöffneten Details · DNS alle 15 s · öffentliche IP alle 60 s · DNS-Test nach einem IP-Wechsel und alle 10 Minuten · Standort nur bei neuer Adresse · Speedtest einmal am Tag und wenn du ihn startest.

## Datenschutz

Kein Konto, keine Telemetrie. Verlauf und Summen bleiben auf deinem Rechner in `~/.local/share/ipwave-data` (Windows: `%LOCALAPPDATA%\ipwave-data`). Du kannst sie im Verlaufsfenster löschen oder „Verlauf speichern“ ausschalten.

Diese Dienste sehen deine IP, wie jede Website:

| Dienst | Zweck |
|---|---|
| `api.ipify.org` (Ersatz `checkip.amazonaws.com`, `icanhazip.com`) | deine öffentliche Adresse |
| `ipwho.is` (Ersatz `ipinfo.io`) | Standort und Anbieter dieser Adresse und deines DNS-Resolvers |
| `whoami.ds.akahelp.net` | DNS-Anfrage, die die Adresse deines Resolvers zurückgibt |
| `1.1.1.1` | Ping |
| `speed.cloudflare.com` | Speedtest, einmal am Tag (abschaltbar) und wenn du ihn startest |

## Grenzen

- Der Standort ist geschätzt, die Stadt kann falsch sein.
- Ein VPN wird an seinem Netzwerkadapter erkannt. Ein VPN im Router oder IPsec ohne eigenen Adapter sieht IPWave nicht.
- Ohne Root lässt sich QUIC und anderer UDP-Verkehr keiner App zuordnen. Macht er den größten Teil aus, steht das im Fenster.
- Der Verbrauch wird nur gezählt, solange IPWave läuft.
- Windows 11 kann den WLAN-Namen verbergen, wenn der Standortzugriff aus ist.
- Der Speedtest misst den Weg zum nächsten Cloudflare-Server. Andere Tests nutzen andere Server und liefern andere Werte. IPWave gehört nicht zu Cloudflare.
- IPv6 wird nur angezeigt, wenn es keine öffentliche IPv4 gibt.

## Für Entwickler

`pip install . pytest && pytest` · `ipwave --speed-test` testet im Terminal · die Texte stehen in `ipwave/i18n.py` · `assets/screenshot.py` zeichnet die Bilder neu. Alle Bilder zeigen Beispieldaten.

Per Vibe-Coding mit Claude entstanden. Flaggen: [flag-icons](https://github.com/lipis/flag-icons) (MIT). IPWave steht unter der MIT-Lizenz.
