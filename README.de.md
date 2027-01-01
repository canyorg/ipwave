<img src="assets/icon.svg" alt="SysNet Monitoring logo" width="96">

# SysNet Monitoring

[English](README.md) · [Türkçe](README.tr.md) · **Deutsch** · [Русский](README.ru.md)

SysNet Monitoring überwacht Netzwerk, Sicherheit und System eines Rechners. Ein kleines Fenster auf dem Desktop zeigt auf einen Blick, wie du online bist, und ein Klick verrät, **welches Programm mit wem spricht, ob das gefährlich ist und wie du es stoppst**. Für Linux und Windows.

Bis Version 2.3 hieß es IPWave.

![Geschlossenes Fenster, geöffnetes Fenster und Menü](assets/screenshot.de.png)

**Inhalt**

- [Wofür es gut ist](#wofür-es-gut-ist)
- [Installation](#installation)
- [So benutzt du es](#so-benutzt-du-es)
  - [Was finde ich wo?](#was-finde-ich-wo)
  - [Was die Zeilen bedeuten](#was-die-zeilen-bedeuten)
  - [Mit wem dein Computer spricht](#mit-wem-dein-computer-spricht)
  - [Verlauf, häufigste Websites und Beaconing](#verlauf-häufigste-websites-und-beaconing)
  - [Vollständige Ansicht (Root-Rechte)](#vollständige-ansicht-root-rechte)
  - [Risikonote](#risikonote)
  - [Eine Adresse oder Website blockieren](#eine-adresse-oder-website-blockieren)
  - [Ergebnisse des DNS-Tests](#ergebnisse-des-dns-tests)
  - [Tempobericht und Verlauf](#tempobericht-und-verlauf)
- [System und Prozesse](#system-und-prozesse)
- [Sicherheitsüberwachung: Autostarts, Kamera, USB, Anmeldungen](#sicherheitsüberwachung-autostarts-kamera-usb-anmeldungen)
- [Wochenübersicht](#wochenübersicht)
- [Sicherheit: Bewertung, Kill-Switch, neue Programme, Heimnetz](#sicherheit-bewertung-kill-switch-neue-programme-heimnetz)
- [Verkehrsbericht: Wer hat wie viel bekommen](#verkehrsbericht-wer-hat-wie-viel-bekommen)
- [Browser-Protokoll: die genaue Website hinter jeder Adresse](#browser-protokoll-die-genaue-website-hinter-jeder-adresse)
- [Automatische Prüfung und Bericht](#automatische-prüfung-und-bericht)
- [Eine KI als Sicherheitsanalyst verbinden](#eine-ki-als-sicherheitsanalyst-verbinden)
- [Begriffe erklärt](#begriffe-erklärt)
- [So sieht ein gutes System aus](#so-sieht-ein-gutes-system-aus)
- [Wie oft aktualisiert wird](#wie-oft-aktualisiert-wird)
- [Datenschutz](#datenschutz)
- [Grenzen](#grenzen)
- [Wie SysNet sich selbst schützt](#wie-sysnet-sich-selbst-schützt)
- [Für Entwickler](#für-entwickler)

## Wofür es gut ist

- **Sehen, ob das VPN wirklich an ist.** Der Punkt ist grün, wenn dein Datenverkehr durch ein VPN läuft, sonst rot. Bricht das VPN länger als 8 Sekunden ab, bekommst du eine Meldung und eine weitere, wenn es zurück ist.
- **DNS-Lecks finden.** Auch bei aktivem VPN kann dein Internetanbieter noch sehen, welche Seiten du aufrufst.
- **Das Internet messen.** Download, Upload und Ping mit Verlauf. So kannst du deinem Anbieter zeigen, wie schnell der Anschluss wirklich ist.
- **Herausfinden, was langsam ist.** Ping, Paketverlust und die aktivste App zeigen, ob es am Anschluss, an einem Download oder nur an einer Website liegt.
- **Blockieren, was du nicht willst.** Eine IP-Adresse oder Website für 15 Minuten, eine Woche oder bis du es aufhebst (Linux).
- **Sehen, wohin deine Daten gehen.** Download und Upload je Website, IP-Adresse, App und Land, für heute, die Woche oder den Monat (Linux).
- **Gefährliche Adressen erkennen.** Jede Verbindung bekommt eine Risikonote von 1 (grün) bis 10 (rot), bei einer gefährlichen kommt eine Meldung.
- **Den Rechner selbst im Blick behalten.** Prozessor, Kerne, Temperatur, Speicher, Laufwerk, Akku und dessen Zustand sowie alle Prozesse, mit Alarm bei Hitze.
- **Deinen Schutz bewerten.** Punkte von 100, was fehlt und wie du es behebst.
- **Das Internet sperren, wenn das VPN ausfällt** (Kill-Switch), wenn du willst (Linux).
- **Jedes Programm beim Namen nennen**, melden, wenn eines zum ersten Mal online geht, und ganze Programme sperren (Linux).
- **Eine KI als Sicherheitsanalyst verbinden**, wenn du willst: Claude oder ChatGPT untersucht jede Verbindung mit deinem eigenen API-Schlüssel. Standardmäßig aus.
- **Wissen, wo du zu sein scheinst.** IP, Land, Stadt und Anbieter, so wie Websites sie sehen.

## Installation

**Fedora, Ubuntu, Debian**

```bash
git clone https://github.com/canyorg/sysnet-monitoring.git
cd sysnet-monitoring
bash install.sh
```

Aktualisieren: `git pull && bash install.sh`. Kommst du von IPWave, ziehen Einstellungen, Verlauf und Sperren von selbst um. Entfernen: `bash install.sh --uninstall`.

**Windows**: `SysNetMonitoring.exe` unter [Releases](https://github.com/canyorg/sysnet-monitoring/releases) herunterladen. Die Datei ist nicht signiert, deshalb kann SmartScreen warnen.

## So benutzt du es

![Geöffnetes Fenster mit Nummern](assets/panel.de.png)

| Nr. | Was du siehst | Was ein Klick macht |
|---|---|---|
| 1 | Deine öffentliche IP-Adresse, wie Websites sie sehen | Kopiert sie |
| 2 | ↻ Neue IP | Startet den Alias `newip` aus deiner Shell, sonst `nordvpn connect` oder den Befehl von Mullvad. Anderer Befehl: Rechtsklick → **Einstellungen** → **Befehl für neue IP**. Er läuft im Hintergrund und kann daher kein Passwort abfragen. |
| 3 | Roboter: die KI | Öffnet das KI-Fenster |
| 4 | **Menü** | Öffnet alle Funktionen. Ein Rechtsklick irgendwo auf das Fenster macht dasselbe. |
| 5 | VPN-Licht: grün an, rot aus, mit Ring bei eingeschaltetem Kill-Switch | |
| 6 | Kleiner Pfeil | Zeigt oder verbirgt die Details |
| 7 | Letzter Speedtest | Startet einen Test (etwa 17 Sekunden), ein zweiter Klick bricht ab |
| 8 | Programm mit dem meisten Verkehr | Zeigt es im Systemfenster |
| 9 | Server, von dem du am meisten lädst (↓) und an den du am meisten sendest (↑) | Öffnet die Verbindungen mit Verlauf und Beaconing |
| 10 | Deine lokale IP und das WLAN | Zeigt die Geräte in deinem Heimnetz |
| 11 | Prozessor, Temperatur, Speicher, Akku | Öffnet das Systemfenster |
| 12 | Verkehr der letzten 30 Sekunden: Blau kommt an, Orange geht raus | |

**Gut zu wissen**

- **Verschieben**: Zieh das Fenster an eine andere Stelle. Es merkt sich den Platz.
- **Bildschirm teilen?** Vorher Menü → **IP verbergen**.
- **Einstellungen** im Menü: Häufigkeit des Speedtests, Temperaturalarm, Warnungen, Start bei der Anmeldung. Auch die Sprache steht im Menü.

**Erster Start:** Öffne SysNet einmal mit **ausgeschaltetem** VPN. So lernt es deinen eigenen Anbieter kennen und kann ein Leck später erkennen.

### Was finde ich wo?

| Du willst wissen … | Öffne |
|---|---|
| Ist mein VPN an, gibt es ein DNS-Leck? | Das Fenster: VPN-Licht und Zeile **Test** |
| Welches Programm spricht gerade mit wem? | Menü → **Verbindungen** → **Jetzt** |
| Was war gestern Nacht um 3 Uhr los? | **Verbindungen** → **Verlauf** |
| Welche Websites und IP-Adressen kontaktiere ich am meisten? | **Verbindungen** → **Am häufigsten** |
| Meldet sich Schadsoftware regelmäßig nach Hause? | **Verbindungen** → **Regelmäßig (Beaconing)** |
| Wer ist in meinem Heimnetz, und mit welchem System? | Die Zeile **LAN** oder Menü → **Geräte in meinem Netz** |
| Was hat mein Datenvolumen verbraucht? | Menü → **Verkehrsbericht** |
| Warum ist das Internet langsam? | Menü → **Verbindungsbericht** und **Tempobericht** |
| Warum ist der Computer heiß oder langsam? | Menü → **System und Prozesse** |
| Wie wird er kühler und leiser? | **System und Prozesse** → **Energie** |
| Was hat ihn gestern um 15 Uhr erhitzt? | **System und Prozesse** → **Temperatur**, dann auf den Punkt im Diagramm klicken |
| Hat sich etwas Neues in den Autostart gesetzt? | Menü → **Sicherheitsüberwachung** |
| Wer hat Kamera oder Mikrofon benutzt? | **Sicherheitsüberwachung** → **Kamera und Mikrofon** |
| Fällt mein Laufwerk aus oder wird es voll? | **System und Prozesse** → **Laufwerke** |
| Warum startet der Computer so langsam? | **System und Prozesse** → **Start** |
| Was war diese Woche los? | Menü → **Wochenübersicht** |
| Wie gut bin ich geschützt? | Menü → **Sicherheit** |
| Wie stoppe ich eine Adresse, eine Website oder ein Programm? | Rechtsklick in der Verbindungsliste oder Menü → **Blockieren** |
| Was bedeutet das alles für mich? | Das Robotersymbol: **Mit KI verbinden** |

**Beispiel: Der Computer verhält sich seltsam, was tun?**

1. Öffne **Sicherheit** und behebe, was rot ist.
2. Öffne **Verbindungen** → **Jetzt**. Rote Zeilen stehen oben. Doppelklick auf ein Programm, das du nicht kennst.
3. Öffne **Regelmäßig (Beaconing)**. „Verdächtig“ zusammen mit „gehört zu keinem installierten Paket“ ist das stärkste Zeichen.
4. Rechtsklick → **Programm sperren**. Das stoppt es sofort, ohne etwas zu löschen.
5. Unsicher? Lass die KI nachsehen oder speichere den Verlauf als JSON und zeig ihn jemandem, der sich auskennt.

### Was die Zeilen bedeuten

| Zeile | Bedeutung |
|---|---|
| Ort | Land und Stadt deiner IP-Adresse |
| ISP | Der Anbieter, den Websites sehen. Mit VPN ist es das Netz des VPN. |
| DNS | Der im System eingestellte DNS-Server |
| OS | Betriebssystem und Version |
| Test | Wer deine DNS-Anfragen wirklich beantwortet |
| Tempo | Der letzte oder gerade laufende Speedtest |
| App | Die App mit dem meisten Datenverkehr (Windows: mit den meisten Verbindungen). Ein Klick zeigt ihre Prozesse. |
| ↓ und ↑ | Der Server, von dem du am meisten lädst, und der, zu dem du am meisten sendest: Website, IP-Adresse und Port |
| Daten | Verbrauch heute und in diesem Monat |
| LAN | Deine Adresse im Heimnetz und der WLAN-Name. Ein Klick zeigt die Geräte in deinem Netz. |
| Sys | Prozessor, Temperatur, Speicher und Akku. Ein Klick öffnet das Systemfenster. `+` heißt lädt, `=` am Netz. |
| ↓ ms ↑ | Aktueller Datenverkehr, in der Mitte Ping und Paketverlust |

Blaue Wellen sind eingehender, orange Wellen ausgehender Datenverkehr der letzten 30 Sekunden.

### Mit wem dein Computer spricht

![Verbindungsfenster](assets/connections.de.png)

**Was ist das?** Eine Live-Liste aller Verbindungen, die dein Computer gerade offen hat.

**Wofür ist das gut?** Um zu sehen, wer deine Daten bekommt, ein unbekanntes Programm zu finden oder zu prüfen, ob wirklich alles durch das VPN läuft.

**So benutzt du es.** Klick auf die Zeile ↓ oder ↑ oder Rechtsklick → **Verbindungen**. Die Liste ist live und zeigt für jede Verbindung App, Website, IP, Port und das Tempo in beide Richtungen. Mit VPN zeigt sie die Verbindungen **im** Tunnel und nennt den VPN-Server extra.

- **Websites werden an ihrer Adresse erkannt.** Viele liegen hinter Cloudflare, Fastly oder Amazon. SysNet schlägt eine feste Liste von fast 400 bekannten Adressen im DNS nach und vergleicht sie, so siehst du `chatgpt.com (Cloudflare)`. Eine Website, die nicht auf der Liste steht, erscheint als „unbekannte Website (Cloudflare)“, und eine andere kann dieselbe Adresse nutzen.
- **Land und Flagge** zeigen, wo die Adresse registriert ist. Die Tabelle steckt in der App, online wird nichts abgefragt. Cloudflare, Google und andere nutzen eine Adresse weltweit, der antwortende Server kann also viel näher sein.
- **„VPN/proxy“** (198.18.x.x) ist eine virtuelle Adresse in deinem Computer, meist von einem VPN oder Proxy.
- **Port 443** ist normaler verschlüsselter Webverkehr, 22 ist SSH, 53 ist DNS. Eine unbekannte App oder viel Upload zu einer fremden Adresse solltest du dir genauer ansehen.
- **Doppelklick auf eine Zeile: „Was ist das?“** zeigt die Datei des Programms, das Paket, den Dienst, wer es ausführt, und den Befehl zum Selbstprüfen. Sieh hier zuerst nach, wenn dir ein Name nichts sagt.
- **„(System)“** steht für einen Systemdienst; `nordvpnd (System)` ist zum Beispiel NordVPN selbst. **„Kernel oder gerade beendet“** heißt, dass es das Programm hinter der Zeile nicht mehr gibt.
- **Die blassen Zeilen unten** laufen nicht durch das VPN: der Tunnel selbst und dein Heimnetz. Ein gelbes **„NICHT über das VPN“** heißt, dass diese Verbindung am VPN vorbeigeht; sieh sie dir an.
- **„IP verbergen“** verbirgt auch die Zeilen ↓ und ↑, denn sie zeigen, welche Websites du nutzt.

### Verlauf, häufigste Websites und Beaconing

![Verlauf der Verbindungen](assets/past.de.png)

**Was ist das?** Ein Tagebuch aller Verbindungen der letzten 90 Tage, mit Ranglisten und einer Suche nach Beaconing. So heißt es, wenn sich ein Programm immer wieder im selben Abstand bei derselben Adresse meldet.

**Wofür ist das gut?** Um zu beantworten, was dein Computer letzte Nacht gemacht hat, welche Websites du am häufigsten kontaktierst, und um versteckte Schadsoftware zu finden, die sich oft durch ihren festen Takt verrät.

**So benutzt du es.** Das Verbindungsfenster hat vier Reiter. **Jetzt** ist die aktuelle Liste. Die anderen blicken eine Stunde, 24 Stunden, 7 Tage, 30 Tage oder ganz zurück, und du kannst nach Website, IP, App oder Port suchen.

- **Verlauf** zeigt jede Verbindung: Datum und Uhrzeit, Dauer, Programm, Ziel und Datenmenge. Doppelklick zeigt das Programm, Rechtsklick blockiert es.
- **Am häufigsten** zählt die Verbindungen je Website und je IP-Adresse. Doppelklick auf eine Zeile zeigt sie im Verlauf.
- **Regelmäßig (Beaconing)** findet Programme, die sich in festen Abständen bei einer Adresse melden, so wie Schadsoftware ihren Server nach Befehlen fragt. Du siehst Abstand, Gleichmaß, ein Bild der letzten 60 Kontakte und was dafür oder dagegen spricht: Sperrlisten, kein Paket, unbekannte Website, ungewöhnlicher Port.
- **Als JSON speichern** sichert den gewählten Zeitraum mit Verbindungen, Ranglisten und regelmäßigen Kontakten, etwa für ein SIEM oder ein eigenes Skript.

![Am häufigsten kontaktierte Websites und Adressen](assets/top.de.png)

![Regelmäßige Kontakte](assets/beacons.de.png)

**Wie verlässlich ist das?** Mail, Chat, Push und Updates sind auch regelmäßig, ein Rhythmus allein beweist also nichts, und „wohl normal“ ist keine Garantie. Es braucht mindestens 11 Kontakte, und Abstände unter 25 Sekunden sind nicht von Dauerverkehr zu unterscheiden. In Simulationen wurden Abstände, die um bis zu 20 % schwanken, fast immer gefunden, und zufälliger Verkehr galt höchstens in 2 von 100 Fällen als Rhythmus. Schwankt der Abstand um die Hälfte, braucht es 30 oder mehr Kontakte. Verbindungen, die kürzer sind als die 10 Sekunden zwischen zwei Blicken, stehen ohne Dauer da; die **vollständige Ansicht** zählt auch die, die sonst niemand sieht, kennt aber nicht immer das Programm.

### Vollständige Ansicht (Root-Rechte)

![Fenster „Was ist das?“](assets/details.de.png)

**Was ist das?** Die Erlaubnis für SysNet, das zu sehen, was unter Linux nur der Administrator (Root) sehen darf.

**Wofür ist das gut?** Damit jede Zeile einen Namen hat. Ohne sie bleiben manche Systemdienste unklar, und das beunruhigt ohne Grund.

**So benutzt du es.** Linux zeigt fremde Programme nur Root vollständig. SysNet fragt beim ersten Start; gibst du dein Passwort **einmal** ein, siehst du Programm, Datei und Benutzer hinter jeder Verbindung, und QUIC-Websites wie YouTube werden je Adresse gezählt. Später ändern: Rechtsklick → **Vollständige Ansicht**.

Das SysNet-Fenster selbst läuft **nicht** als Root, denn ein einziger Fehler in einem so großen Programm würde sonst den ganzen Rechner preisgeben. Stattdessen läuft ein kleiner Dienst (`sysnet-view`) als Root und startet mit dem Rechner. Er antwortet nur deinem Benutzer, nimmt keine Befehle an und verrät keine Programmparameter. Änderungen brauchen immer dein Passwort. Lehnst du ab, nennt SysNet die Systemdienste trotzdem beim Namen.

### Risikonote

**Was ist das?** Eine Zahl von 1 bis 10 für jede Adresse, von Grün bis Rot.

**Wofür ist das gut?** Um auf einen Blick zu sehen, welche Verbindung Aufmerksamkeit verdient, auch ohne Wissen über IP-Adressen.

| Note | Bedeutung |
|---|---|
| 1–3, grün | Nichts Nachteiliges bekannt. Ein unbekannter Betreiber, ein unverschlüsselter und ein ungewöhnlicher Port geben je einen Punkt. |
| 4–6, gelb | Auf einer oder zwei Sperrlisten. Oft falscher Alarm. |
| 7–10, rot | Auf drei oder mehr Sperrlisten oder in einem Netz von Kriminellen (Spamhaus DROP). Die Zeile wird rot und rückt nach oben. |

**So benutzt du es.** Zeig mit der Maus auf die Note, um den Grund zu sehen. SysNet lädt die Listen [IPsum](https://github.com/stamparm/ipsum) und [Spamhaus DROP](https://www.spamhaus.org/drop/) einmal am Tag und vergleicht sie **auf deinem Computer**, niemand erfährt also, welche Adressen du nutzt. Auch ohne offenes Fenster prüft es alle 10 Sekunden und meldet jede rote Adresse höchstens einmal am Tag. Sehr kurze Verbindungen dazwischen können fehlen. Eine 1 beweist nicht, dass eine Adresse sicher ist, und Rot beweist keinen Virus: Sieh dir zuerst die App an. Ausschalten: Rechtsklick → **Einstellungen** → **Vor riskanten Adressen warnen**.

### Eine Adresse oder Website blockieren

![Fenster zum Blockieren](assets/block.de.png)

**Was ist das?** Ein Schalter, der eine Adresse oder Website vorübergehend oder dauerhaft von deinem Computer trennt.

**Wofür ist das gut?** Um eine verdächtige Verbindung sofort zu stoppen oder ablenkende Websites beim Lernen fernzuhalten.

**So benutzt du es.** Nur unter Linux. Rechtsklick auf eine Zeile der Verbindungsliste blockiert deren IP. Oder Rechtsklick auf das Fenster → **Blockieren** und eine IP-Adresse, einen Bereich (`203.0.113.0/24`) oder eine Website eingeben. Zur Wahl stehen 15 Minuten, 1, 3 oder 8 Stunden, 1 oder 7 Tage oder ohne Ende. Um die Dauer später zu ändern, zum Beispiel auf ohne Ende, wähl die Zeile und die neue Dauer und klick auf **Dauer ändern**, oder nutze den Rechtsklick auf die Zeile. Linux fragt bei jeder Änderung nach deinem Passwort.

- **IP-Adressen** sperrt die Firewall in beide Richtungen, auch durch ein VPN. Offene Verbindungen brechen sofort ab. Hinter einer Adresse können viele Websites liegen; SysNet warnt dich, wenn sie Cloudflare, Google oder ähnlichen gehört oder dein DNS- oder VPN-Server ist.
- **Websites** werden mit ihrem Namen in `/etc/hosts` gesperrt, zusammen mit `www.` und `m.`. Andere Subdomains und die Server, von denen eine Seite Videos lädt, heißen anders. Nimm für eine Website den Namen, nicht ihre IP.
- **Das Ende kommt pünktlich** (auf eine Minute genau), auch wenn SysNet geschlossen ist, und die Sperre übersteht einen Neustart. Darum kümmert sich ein kleiner systemd-Timer. Endet die letzte Sperre, entfernt SysNet seine Firewall-Tabelle, seine Zeilen in `/etc/hosts` und den Timer.
- **Es ist eine Hilfe, kein Schloss.** Wer das Admin-Passwort kennt, kann es aufheben, und ein Browser mit eigenem Proxy oder VPN-Add-on kann eine Namenssperre umgehen.

### Ergebnisse des DNS-Tests

**Was ist das?** DNS übersetzt Namen wie `example.com` in IP-Adressen. Der Test findet heraus, wer das für dich erledigt.

**Wofür ist das gut?** Wer antwortet, sieht jede Website, die du aufrufst. Antwortet trotz VPN dein eigener Anbieter, ist das ein DNS-Leck.

**So benutzt du es.** Er läuft nach jeder Änderung der Adresse von selbst. Rechtsklick → **DNS-Test starten** startet ihn sofort; das Ergebnis steht in der Zeile **Test**.

| Ergebnis | Bedeutung |
|---|---|
| Nur ein Name | Kein VPN. Diese Firma beantwortet deine Anfragen. |
| Kein Leck | Dein VPN beantwortet sie. |
| Prüfen | Jemand anderes antwortet, zum Beispiel Google oder Cloudflare. In Ordnung, wenn du das so gewählt hast. |
| **LECK** | Dein eigener Internetanbieter antwortet, obwohl das VPN an ist. |

### Tempobericht und Verlauf

![Tempobericht](assets/speeds.de.png)

**Was ist das?** Die Aufzeichnung deiner Speedtests als Diagramm und Durchschnitte.

**Wofür ist das gut?** Um deinem Anbieter zu beweisen, dass die Leitung zu langsam ist, und um zu sehen, ob das VPN oder der Abendverkehr schuld ist.

**So benutzt du es.** Der Bericht zeigt dein bisheriges Tempo für den letzten Tag, die Woche, den Monat oder die ganze Zeit: ein Diagramm, Durchschnitte mit und ohne VPN und nach Tageszeit sowie die Zahl der langsamen Tests. Zeig mit der Maus auf das Diagramm, um einen einzelnen Test zu sehen. Du kannst den Bericht kopieren oder als CSV speichern, zum Beispiel für deinen Anbieter.

![Verlaufsfenster](assets/history.de.png)

**Unter Last** ist der Ping bei ausgelasteter Leitung. Liegt er deutlich über dem normalen Ping, ruckeln Anrufe und Spiele, sobald jemand etwas herunterlädt. Das nennt man Bufferbloat.

## System und Prozesse

![Systemfenster](assets/system.de.png)

**Was ist das?** Ein Task-Manager im Stil von btop: Prozessor, Speicher, Festplatte, Akku und alle laufenden Programme.

**Wofür ist das gut?** Um herauszufinden, warum der Lüfter laut und der Computer langsam ist und wie gesund der Akku ist, und um ein hängendes Programm zu beenden.

**So benutzt du es.** Klick im Fenster auf den **App**-Knopf oder die Zeile **Sys** oder Rechtsklick → **System und Prozesse**.

- **Prozessor**: Gesamtlast, Last und Temperatur jedes Kerns, Takt und Lastdurchschnitt. Zwei Threads teilen sich einen Kern, deshalb ist ihre Temperatur gleich. Der Lastdurchschnitt sagt, wie viele Aufgaben in den letzten 1, 5 und 15 Minuten gleichzeitig laufen wollten; unter der Zahl der Kerne ist alles gut.
- **Speicher und Laufwerk**: wie voll und wie viel frei ist. „Frei“ ist beim Speicher, was Programme sofort bekommen können.
- **Akku**: Restzeit beim jetzigen Verbrauch, Leistung, Zyklen und **Zustand**, also wie viel Prozent der ursprünglichen Ladung er noch fasst. Ab 80 % gut, unter 60 % verschlissen. Windows liefert nur Prozent und Restzeit. Meldet ein Akku nach vielen Zyklen noch Neuzustand, glaubt SysNet das nicht und schreibt **Zustand unklar**. Nutze ihn einmal von voll bis unter 20 % (mit laufendem SysNet, mindestens 50 Punkte): Es misst die gelieferte Energie und zeigt den echten Zustand.
- **Prozesse**: suchen, per Spaltenklick sortieren, nach Programm gruppieren. Ein Doppelklick zeigt, was es ist, per Rechtsklick lässt sich das Programm fürs Internet sperren. **Prozess beenden** fragt höflich, **Sofort beenden** wartet nicht. Für Prozesse des Systems ist dein Passwort nötig; was der Rechner zum Laufen braucht, beendet SysNet nicht.
- **Temperaturalarm**: Bleibt der Prozessor 15 Sekunden lang bei 90 °C oder mehr, nennt eine Meldung das Programm mit der meisten Last. Grenze ändern oder ausschalten: Rechtsklick → **Einstellungen** → **Temperaturalarm**. Es warnt auch, wenn der Prozessor diese Grenze nie erreicht, aber 10 Minuten lang im Schnitt bei 80 °C (10 unter der Grenze) oder mehr bleibt. Windows verrät die Temperatur nicht.
- Reiter **Temperatur**: durchschnittliche, höchste und niedrigste Temperatur für 24 Stunden, Woche, Monat und Jahr, die Zeit bei 80 °C oder mehr, ein Diagramm und wie lange der Rechner bei welcher Temperatur lief. Gemessen wird nur, solange SysNet läuft; Standby und ausgeschaltete Zeit zählen nicht. Bis 80 °C ist für Laptop-Prozessoren unbedenklich.

![Temperaturbericht](assets/heat.de.png)

### CPU-Auslastung

![CPU-Auslastung](assets/cpu.de.png)

**Was ist das?** Die Aufzeichnung, wie beschäftigt der Prozessor war, alle Kerne zusammen.

**Wofür ist das gut?** Du siehst, ob der Rechner wirklich zu tun hatte, als er heiß war. Heiß im Leerlauf spricht für Staub oder einen verdeckten Lüfter, heiß unter Last für ein Programm.

**So benutzt du es.** Öffne den Reiter **CPU** und wähle 24 Stunden, Woche, Monat oder Jahr. Das Diagramm zeigt Durchschnitt, niedrigsten und höchsten Wert, die Balken darunter, wie lange er bei welcher Auslastung lief. **Bericht kopieren** liefert einen Text, **Bericht speichern…** eine CSV- oder JSON-Datei; beide enthalten Auslastung und Temperatur der gewählten Zeit. Gemessen wird nur, solange SysNet läuft, und erst ab Version 3.3.

### Prozessorgrenze

![Prozessorgrenze](assets/limit.de.png)

**Was ist das?** Das höchste Tempo, das der Prozessor nutzen darf, in Prozent seiner vollen Geschwindigkeit.

**Wofür ist das gut?** Weniger Hitze, ein leiserer Lüfter und mehr Akkulaufzeit, denn die höchsten Geschwindigkeiten kosten am meisten Strom. Surfen, Videos und Schreiben fühlen sich fast gleich an; Spiele, Videoexport und große Berechnungen dauern länger.

**So benutzt du es.** Öffne den Reiter **Energie**, senke oder erhöhe den Wert mit **−**, **+**, dem Schieber oder einem der vier Knöpfe und klick auf **Anwenden**. Für einen zu heißen Laptop sind 70 % ein guter Anfang. **Grenze aufheben** führt zurück zu 100 %.

- **Sie bleibt.** SysNet setzt sie nach jedem Start neu, auch bei geschlossenem Panel, und sieht einmal pro Minute nach, weil Energiedienste sie ändern können. Solange eine Grenze an ist, wird deshalb auch ein von Hand im Terminal gesetzter Wert zurückgestellt.
- Unter Linux mit Intel-Prozessor tut sie dasselbe wie `echo 70 | sudo tee /sys/devices/system/cpu/intel_pstate/max_perf_pct`; der Befehl allein ist nach einem Neustart weg. Andere Prozessoren werden über `scaling_max_freq` begrenzt. Linux fragt nach deinem Passwort.
- Unter Windows ändert sie den „Maximalen Leistungszustand des Prozessors“ im aktiven Energiesparplan.
- Virtuelle Maschinen lassen es meist nicht zu; die Seite sagt das dann.
- Unter Linux verschwindet die Grenze beim Deinstallieren. Unter Windows klick vorher auf **Grenze aufheben**.

**Automatisch.** Mit dem Haken bei **Automatisch** gilt im Akkubetrieb eine andere Grenze als am Netz. Unter Linux kommt eine dritte dazu, sobald der Prozessor 90 °C erreicht, und endet, wenn er auf 75 °C abgekühlt ist. Ein kleiner Dienst von SysNet sieht alle 3 Sekunden nach; er hat keinen Netzzugang.

### Akkuschutz

**Was ist das?** Das Laden endet bei 60, 70, 80 oder 90 %.

**Wofür ist das gut?** Ein Lithiumakku altert am schnellsten, wenn er ständig voll und warm ist. Für einen Laptop, der meist am Netz hängt, sind 80 % ein guter Wert. Wähl vor einer langen Reise **Voll laden**.

**So benutzt du es.** Auf dem Reiter **Energie** unter der Prozessorgrenze. Es bleibt nach einem Neustart. Der Laptop muss es unterstützen (viele ThinkPads, ASUS und andere tun das); sonst sagt es die Seite. Unter Windows kann das nur das Programm des Herstellers.

### Welches Programm war es?

Alle 30 Sekunden notiert SysNet, wie viel jedes Programm zu tun hat. Klick auf einen Punkt im Diagramm von Temperatur, CPU, RAM oder Lüfter: Rechts stehen die Programme dieses Moments. Ohne Klick siehst du die der ganzen Zeit. Die Aufzeichnung reicht 90 Tage zurück und enthält nur Programmnamen.

### Arbeitsspeicher und Lüfter

![Arbeitsspeicher](assets/memory.de.png)
![Lüfter](assets/fan.de.png)

- **RAM** zeigt, wie voll der Speicher war und welche Programme am meisten davon hielten. Oft über 90 % heißt, dass der Rechner auslagern muss und langsam wird.
- **Lüfter** zeigt die Drehzahl. SysNet sieht nur zu und steuert den Lüfter nie. Ist der Prozessor heiß und der Lüfter steht, sagt es das. Manche Laptops und Windows verraten die Drehzahl nicht.

### Laufwerke

![Laufwerke](assets/disks.de.png)

**Was ist das?** Was die Laufwerke über ihren eigenen Zustand sagen (SMART) und wie schnell sie voll werden.

**Wofür ist das gut?** Um ein Backup zu machen, bevor ein Laufwerk ausfällt. Meldet eines seinen Ausfall, kommt eine Benachrichtigung.

**So benutzt du es.** Öffne den Reiter **Laufwerke**. „Verbrauchte Lebensdauer“ ist bei SSDs die Schätzung des Herstellers. Nach 5 Tagen Aufzeichnung schätzt SysNet, wann das Laufwerk voll ist. Ein Laufwerk kann auch ohne Warnung ausfallen, ein Backup lohnt sich also immer.

### Start des Computers

![Start des Computers](assets/start.de.png)

**Was ist das?** Wie lange der letzte Start dauerte, welcher Dienst wie lange brauchte und welche Programme mit der Anmeldung starten.

**So benutzt du es.** Öffne den Reiter **Start**. Wähl einen Dienst und klick auf **Nicht mehr starten**. SysNet bietet das nur für eine feste Liste von Diensten an, die niemand zum Arbeiten, Anmelden oder Surfen braucht, etwa `NetworkManager-wait-online`, und erklärt jeden. Programme bei der Anmeldung schaltest du in der unteren Tabelle ab. Beides lässt sich dort wieder einschalten. Windows zeigt die Startdauer nur Administratoren.

## Sicherheitsüberwachung: Autostarts, Kamera, USB, Anmeldungen

![Sicherheitsüberwachung](assets/autostarts.de.png)

**Was ist das?** Vier Listen, die festhalten, was Angreifer hinterlassen. Der erste Blick lernt nur; danach meldet SysNet Neues. Jede Art lässt sich einzeln abschalten.

**Wofür ist das gut?** Um zu bemerken, was ein Virenscanner nicht sagt: ein neuer Cronjob, eine fremde Tastatur, ein Programm am Mikrofon.

**So benutzt du es.** Rechtsklick → **Sicherheitsüberwachung**.

- **Startet von selbst** (Persistenz): Autostart-Dateien, systemd-Dienste und -Timer, Cron, Shell-Dateien wie `.bashrc`, SSH-Schlüssel, `ld.so.preload`, Kernelmodule, udev, PAM und einmal am Tag SUID-Programme. Unter Windows: Run-Schlüssel, Autostart-Ordner, Dienste, geplante Aufgaben und Winlogon. Jede Zeile trägt ihre Nummer aus [MITRE ATT&CK](https://attack.mitre.org/). **Auffällig** markiert Befehle wie `curl … | sh` oder Dateien in `/tmp`; das ist ein Hinweis, kein Beweis. Was zu einem installierten Paket gehört, löst keine Meldung aus. Klick auf **Kenne ich**, wenn ein Eintrag von dir ist.
- **Kamera und Mikrofon**: welches Programm sie wann und wie lange benutzt hat. SysNet sieht und hört nie, was aufgenommen wird.
- **USB**: welches Gerät wann angesteckt wurde. Bei einem neuen Gerät, das sich wie eine Tastatur verhält, warnt es, denn ein Stick kann sich als eine ausgeben und Befehle tippen (BadUSB).
- **Anmeldungen**: falsche Passwörter (Anmeldebildschirm, `sudo`, SSH) und Anmeldungen über SSH. Eine Meldung kommt nach 5 falschen Passwörtern in 10 Minuten oder einer SSH-Anmeldung von einer neuen Adresse. Nur unter Linux.

![Kamera und Mikrofon](assets/camera.de.png)
![USB](assets/usb.de.png)
![Anmeldungen](assets/logins.de.png)

Nach USB und Kamera sieht es alle 5 Sekunden, nach Autostarts und Anmeldungen alle 5 Minuten (Windows: 15). Was dazwischen kommt und geht, kann ihm entgehen.

## Wochenübersicht

![Wochenübersicht](assets/week.de.png)

Temperatur, Auslastung, Daten, neue Programme, Ereignisse und Sicherheitspunkte der letzten 7 Tage auf einer Seite, oben das, was einen Blick wert ist. Rechtsklick → **Wochenübersicht**. Einmal pro Woche meldet SysNet, dass sie fertig ist. Du kannst sie kopieren oder als Webseite speichern, die nichts aus dem Internet lädt.

## Sicherheit: Bewertung, Kill-Switch, neue Programme, Heimnetz

![Sicherheitsfenster](assets/security.de.png)

**Was ist das?** Ein Check-up deines Schutzes, eine Liste aller Programme, die online waren, und eine Liste der Geräte in deinem Heimnetz.

**Wofür ist das gut?** Um zu sehen, was fehlt, und es zu beheben, ein neues Programm oder fremdes Gerät zu bemerken und auch bei VPN-Ausfall geschützt zu bleiben.

**So benutzt du es.** Rechtsklick → **Sicherheit**.

- **Bewertung.** Updates, Festplattenverschlüsselung, Firewall, fürs Netz offene Dienste, SELinux/AppArmor, Bildschirmsperre, WLAN-Verschlüsselung, DNS-Leck, Kill-Switch und mehr. Wähle eine Zeile, um zu lesen, warum sie wichtig ist und was zu tun ist; manches erledigt SysNet mit **Jetzt beheben** selbst. Es zählt nur, was es lesen kann, und eine hohe Zahl ist keine Garantie. Unter Windows prüft es weniger.
- **Kill-Switch** (Linux). Schalte ihn im Menü ein, während das VPN verbunden ist. Fällt es aus, haben Programme kein Internet, bis es zurück ist. Das gilt auch nach einem Neustart. Ein Ring um den VPN-Punkt zeigt, dass er an ist. Das Heimnetz funktioniert weiter, und Systemdienste dürfen hinaus, damit sich das VPN neu verbinden kann. Virtuelle Maschinen und Container sind nicht erfasst. **Schalte ihn aus, bevor du dich in einem Hotel- oder Café-WLAN anmeldest.**
- **Neue Programme.** SysNet lernt einen Tag lang deine Programme kennen und meldet dann jedes, das zum ersten Mal online geht. Unter **Programme** stehen alle mit Paket und Datenmenge. „Kein Paket“ kann etwas selbst Heruntergeladenes sein; kennst du es nicht, sieh genauer hin.

  ![Programme, die online waren](assets/programs.de.png)

- **Ein Programm sperren** (Linux). Rechtsklick auf das Programm oder seine Verbindung → **Programm sperren**. Es kommt über keine Adresse mehr ins Netz, offene Verbindungen werden sofort getrennt, und von ihm gestartete Programme sind mit gesperrt. Ein Programm, das seine Datei kopiert und unter anderem Namen startet, kann das umgehen.
- **Heimnetz.** **Geräte suchen** zeigt die Geräte in deinem Netz mit lokaler IP, Betriebssystem, Hersteller und Name; ein Klick auf die Zeile **LAN** tut dasselbe. SysNet sucht alle 15 Minuten und meldet neue. Das ist von Anfang an ein, aber in einem neuen Netz fragt SysNet erst einmal, ob es deins ist, und durchsucht keins, bei dem du nein gesagt hast. **Nutze das nur im eigenen Netz**, nicht im Wohnheim oder bei der Arbeit. Sperrt NordVPN das Heimnetz: `nordvpn set lan-discovery on`.

  Das Betriebssystem ist eine vorsichtige Schätzung: SysNet pingt das Gerät an und fragt nach Windows-Namen (NetBIOS), Bonjour und UPnP. Es scannt keine Ports und meldet sich nirgends an. Zeig auf das System, um zu sehen, woran es erkannt wurde. Handys verbergen oft alles, deshalb steht bei Schätzungen „vermutlich“.

  ![Geräte im Heimnetz](assets/network.de.png)

## Verkehrsbericht: Wer hat wie viel bekommen

![Verkehrsbericht](assets/traffic.de.png)

**Was ist das?** Eine Abrechnung deiner Daten: Wer hat dir wie viel geschickt, und wer hat wie viel von dir bekommen?

**Wofür ist das gut?** Um herauszufinden, was dein Datenvolumen verbraucht hat und ob ein Programm mehr hochlädt, als es sollte.

**So benutzt du es.** Nur unter Linux. Rechtsklick → **Verkehrsbericht** zeigt, wie viel du von jeder Website geladen und dorthin gesendet hast. Wähl heute, 7 Tage, 30 Tage oder alles und gruppiere nach Website, IP-Adresse, App oder Land. Ein Klick auf eine Spalte sortiert: **↑ Upload** zeigt, wer die meisten deiner Daten bekommen hat. Du kannst suchen, auf eine Zelle mit „+2“ zeigen, um alle zu sehen, eine Zeile per Rechtsklick blockieren oder den Bericht als CSV speichern.

- **TCP-Verbindungen zählt der Kernel**, die Mengen sind also fast genau. Es fehlen Paketköpfe und Verbindungen, die in den 10 Sekunden zwischen zwei Blicken auf- und wieder zugehen.
- **UDP/QUIC.** YouTube, Google und viele Cloudflare-Websites nutzen es im Browser. Mit der **vollständigen Ansicht** wird es je Adresse gezählt; ohne sie ist nicht zu sehen, welche Website es war, deshalb steht es in einer eigenen Zeile. Die genauen Namen zeigt das Browser-Protokoll.
- SysNet zählt nur, solange es läuft. Tage, die älter als 90 Tage sind, werden gelöscht. **Liste löschen** entfernt alles, und ist „Verlauf speichern“ aus, wird nichts aufgezeichnet.

## Browser-Protokoll: die genaue Website hinter jeder Adresse

![Browser-Protokoll](assets/browser.de.png)

**Was ist das?** Eine Aufzeichnung, die der Browser selbst einige Minuten lang von seinen Verbindungen macht.

**Wofür ist das gut?** Um die genaue Website zu kennen statt zu raten und Browser-Erweiterungen zu ertappen, die deine Daten irgendwohin schicken.

**So benutzt du es.** Von außen kann SysNet die Website nur aus der Adresse erraten. Der Browser weiß sie genau, auch bei QUIC. Rechtsklick → **Browser-Protokoll** liest das Netzwerkprotokoll, das Brave, Chrome, Chromium, Edge und Vivaldi schreiben können.

- **Mit Aufzeichnung starten** (Linux): Browser und 1 bis 15 Minuten wählen. Ist er offen, fragt SysNet zuerst, schließt ihn ordentlich und öffnet ihn mit deinen Tabs neu. Das Protokoll endet von selbst und wird nach dem Lesen gelöscht. Private Fenster und nicht gesendete Texte gehen beim Neustart verloren. Bei älteren Browsern (vor Version 137) beendest du die Aufzeichnung, indem du den Browser schließt.
- **Von Hand**: `brave://net-export` (`chrome://net-export`) öffnen, „Strip private information“ lassen, Protokoll starten und stoppen. Bei offenem Fenster findet SysNet die Datei in den Downloads. Darin stehen deine besuchten Seiten, lösch sie danach.

Du siehst jeden Host mit Anfragen, Mengen, Adresse, Land, Risiko und **welche Seite ihn geladen hat**. Oben steht das Wichtige: riskante Adressen, Zertifikatsfehler, unverschlüsselte Anfragen, **welche Erweiterung wen kontaktiert** und ob der Browser das DNS deines VPN umgeht. SysNet behält nur Hostnamen und Mengen, keine Seitenadressen. Eine Woche lang nutzt es diese Namen auch in der Verbindungsliste und im Verkehrsbericht.

## Automatische Prüfung und Bericht

**Was ist das?** Ein Speedtest, der von selbst läuft und sich nur meldet, wenn etwas nicht stimmt.

**Wofür ist das gut?** Damit du eine schlechte Leitung ohne eigenes Messen bemerkst und Vorschläge bekommst, was zu tun ist.

**So benutzt du es.** SysNet misst dein Tempo **alle drei Stunden von selbst**, solange es läuft. Unter Rechtsklick → **Einstellungen** → **Automatischer Speedtest** wählst du 1, 6, 12 oder 24 Stunden oder schaltest ihn aus. Es wartet, bis du fünf Minuten im selben Netz bist und niemand die Leitung nutzt, und überspringt getaktete Verbindungen. Gute Ergebnisse landen still im Verlauf.

Ist ein Ergebnis niedrig, misst SysNet nach drei Minuten noch einmal. Erst wenn es niedrig bleibt, bekommst du eine Meldung, beim selben Problem höchstens alle 12 Stunden. **Vorschläge zeigen** öffnet den Bericht, den du auch per Rechtsklick → **Verbindungsbericht** findest.

![Verbindungsbericht](assets/report.de.png)

Die Vorschläge passen zu deiner Lage: WLAN-Band und Signal, Energiesparen unter Linux, Kabeltempo, VPN und Ping unter Last.

**Wann gilt etwas als „niedrig“?** Unter der Hälfte deines üblichen Tempos, verglichen nur mit Tests unter gleichen Bedingungen (VPN an oder aus). Dafür sind drei frühere Tests nötig; bis dahin werden nur sehr langsame Leitungen gemeldet (unter 5 Mbit/s Download oder 1 Mbit/s Upload). Besser: Trag per Rechtsklick → **Einstellungen** → **Tempo laut Vertrag** deine Vertragsleistung ein. Hoher Ping, Paketverlust und Bufferbloat werden auch gemeldet.

SysNet **startet standardmäßig bei der Anmeldung**. Das kannst du im Menü ausschalten.

## Eine KI als Sicherheitsanalyst verbinden

![KI-Sicherheitsanalyst](assets/ai.de.png)

**Was ist das?** Eine Verbindung zu Claude oder ChatGPT mit deinem eigenen API-Schlüssel.

**Wofür ist das gut?** Damit dir jemand verständlich erklärt, was warum verdächtig ist und was zu tun ist, und es nach deiner Zustimmung behebt.

**So benutzt du es.** Claude oder ChatGPT untersucht deinen Computer so, wie es ein Level-3-Sicherheitsanalyst tun würde. **Standardmäßig aus.** Klick auf das Robotersymbol rechts neben der Adresse oder Rechtsklick → **Mit KI verbinden**. Als Symbol geht auch ein eigenes Bild: Rechtsklick → **Einstellungen** → **KI-Symbol**.

1. Claude oder ChatGPT wählen und auf **Schlüssel holen** klicken. Die API wird getrennt von einem Claude- oder ChatGPT-Abo abgerechnet.
2. Schlüssel einfügen und **Verbinden**. Er landet im Schlüsselbund des Desktops, falls vorhanden (`secret-tool`), sonst in einer Datei, die nur du lesen kannst.
3. Mit **Zeigen, was gesendet wird** erst die genauen Daten lesen, dann **Jetzt alles untersuchen**.
4. Mit **Automatisch untersuchen und mich warnen** läuft die Untersuchung alle 6 Stunden (1 bis 24 wählbar) und wenn eine rote Adresse auftaucht.

**Was geprüft wird**

- **Alle Verbindungen**, die SysNet am letzten Tag gesehen hat: Programm, Website, Betreiber, Land, Port, Risiko, wie oft und wie viel. Bis zu 200 auf einmal, riskante zuerst.
- **Die Programme dahinter**: wo die Datei liegt, aus welchem Paket sie stammt, wer sie gestartet hat.
- **Was von selbst startet**, offene Ports, die hosts-Datei, `ld.so.preload`, die Zahl der SSH-Schlüssel, Firewall, SELinux und fehlgeschlagene Dienste.
- **Die Berichte der letzten Woche**: wer wie viele Daten bekommen hat, Tempo nach Tageszeit, Wechsel von Netz und VPN und was frühere Untersuchungen ergaben.
- **Das Browser-Protokoll** des letzten Tages, falls du eins aufgezeichnet hast. Wirkt eine Browser-Verbindung verdächtig, kann die KI dich darum bitten.
- VPN, DNS, Leitungsqualität, Auslastung, Speicher und Festplatte.

**Was du bekommst**: zu jedem Problem den Schweregrad, wie sicher sich die KI ist, die Ursache im Detail, den Beleg, die MITRE-ATT&CK-Technik, wie du es nachprüfst und was zu tun ist. Dazu kommen eine Zusammenfassung der Aufzeichnungen und ein Urteil zu allen Verbindungen. Neben dem Symbol steht das letzte Ergebnis: `✓` oder zum Beispiel `8/10`. Ab Schweregrad 5 kommt eine Meldung, beim selben Problem höchstens einmal am Tag.

**Probleme beheben lassen.** Unter dem Bericht kann die KI Änderungen vorschlagen, jede mit Begründung: eine Adresse blockieren oder freigeben, die Firewall einschalten, das WLAN-Energiesparen ausschalten, die Warnungen von SysNet einschalten, das Browser-Protokoll aufzeichnen, ein Programm sperren oder den Kill-Switch einschalten. **Nichts geschieht, bis du eine Änderung ankreuzt und auf „Ausgewählte anwenden“ klickst.** Linux fragt danach einmal nach deinem Passwort. Der Grund jeder Sperre bleibt im Fenster „Blockieren“ sichtbar, dort kannst du sie ändern oder aufheben. SysNet nimmt nur diese Arten von Änderungen an, nur für Adressen, die wirklich in deinen Daten vorkommen, und nie für den genutzten VPN- oder DNS-Server. Bist du nicht da, sagt dir die Meldung, dass Vorschläge warten.

Rückgängig machen: Sperren im Fenster „Blockieren“ aufheben, `/etc/NetworkManager/conf.d/wifi-powersave-off.conf` löschen oder die Firewall mit `sudo systemctl disable --now firewalld` ausschalten (Ubuntu: `sudo ufw disable`). Eine Firewall kann Programme behindern, mit denen sich andere Geräte verbinden.

- **Was deinen Computer verlässt**: genau diese Daten, also auch, welche Websites und Apps du in der letzten Woche genutzt hast. Nicht deine eigene IP, der WLAN-Name, der Benutzername, Dateien, Seiteninhalte oder Programmparameter.
- **Was es kostet**: mit den voreingestellten kleinen Modellen meist etwa einen Cent oder weniger. Größere Modelle sind gründlicher und kosten deutlich mehr. Die verbrauchten Token stehen unter jedem Bericht.
- **Was sie nicht kann**: Sie sieht keine Paketinhalte und kann sich in beide Richtungen irren. SysNet führt nie Befehle aus, die sie schreibt. Prüfe einen Befehl, bevor du ihn benutzt.

## Begriffe erklärt

| Begriff | Kurz gesagt |
|---|---|
| IP-Adresse | Die Nummer, die einen Computer im Netz kennzeichnet. Die **öffentliche** sehen Websites, die **lokale** nur dein Heimnetz. |
| VPN | Ein verschlüsselter Tunnel zu einem anderen Computer. Websites sehen dessen Adresse statt deiner. |
| DNS | Das Telefonbuch des Internets: Es findet zu einem Namen die IP-Adresse. |
| Ping | Wie lange ein kleines Paket zu einem Server und zurück braucht. Niedrig ist gut für Anrufe und Spiele. |
| Paketverlust | Der Anteil der Pakete, die nie ankommen. |
| Port | Eine nummerierte Tür am Computer. 443 ist verschlüsselter Webverkehr, 22 ist SSH. |
| TCP, UDP, QUIC | Wege, Daten zu senden. QUIC ist das schnelle Webprotokoll über UDP, das zum Beispiel YouTube nutzt. |
| Firewall | Entscheidet, welche Verbindungen hinein- oder hinausdürfen. |
| Kill-Switch | Trennt deine Programme vom Internet, wenn das VPN ausfällt, damit sie deine echte Adresse nicht verraten. |
| Beaconing | Ein Programm meldet sich in festen Abständen bei einem Server. Typisch für Schadsoftware, aber auch für Mail und Chat. |
| Sperrliste | Eine öffentliche Liste von Adressen, die andere angegriffen haben. |
| Prozess | Ein laufendes Programm. Ein Programm kann viele haben. |
| Root | Das Administratorkonto von Linux. |
| MAC-Adresse | Die feste Nummer einer Netzwerkkarte. Ihr Anfang verrät den Hersteller. |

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

- **VPN an, Punkt grün, DNS-Test „kein Leck“, Kill-Switch an.** Der Kill-Switch deiner VPN-App geht auch, ebenso beide zusammen.
- **Das VPN startet bei der Anmeldung**, SysNet ebenfalls.
- **Nutze mit VPN dessen eigenen DNS-Server.** Ohne VPN wähle einen DNS-Anbieter, dem du vertraust.
- **Schließe wichtige Rechner per Kabel an** oder nutze WLAN mit 5 GHz / 6 GHz nahe am Router.
- **Halte den Router aktuell**, mit WPA3 oder WPA2 und eigenem Admin-Passwort. Steigt der Ping unter Last stark, schalte im Router SQM oder QoS ein.

**Worauf du achten solltest**

- **„Sicheres DNS“ im Browser.** Es kann den DNS-Server des Systems umgehen. Der DNS-Test sieht das nicht, das Browser-Protokoll zeigt es.
- **Öffentliches WLAN.** Schalte zuerst das VPN ein. Ein unerwartetes Land oder ein fremder Anbieter ist ein Grund, aufzuhören.
- **Ein fairer Speedtest.** Downloads anhalten, Kabel benutzen, zu verschiedenen Tageszeiten messen und mit und ohne VPN vergleichen. Ein einzelnes Ergebnis sagt wenig.
- **Datenvolumen.** Bei 100 Mbit/s lädt ein Test etwa 100 MB herunter, dazu kommt der Upload. Viel mehr als 750 MB braucht ein Test nie. Bei 100 Mbit/s kann der automatische Test alle drei Stunden etwa 1 GB am Tag brauchen; wähle bei begrenztem Volumen einen längeren Abstand.
- **Screenshots.** Nutze „IP verbergen“. Standort, Anbieter und WLAN-Name bleiben sichtbar.

## Wie oft aktualisiert wird

Datenverkehr alle 0,5 s · Ping alle 2 s · Netz- und VPN-Wechsel alle 1,5 s · Apps und Verbindungen alle 3 s, solange sie sichtbar sind, sonst alle 10 s für die Risikoprüfung und den Verkehrsbericht · Sperrlisten einmal am Tag · DNS alle 15 s · öffentliche IP alle 60 s · DNS-Test nach einem IP-Wechsel und alle 10 Minuten · Standort nur bei neuer Adresse · Speedtest alle 3 Stunden und wenn du ihn startest.

## Datenschutz

Kein Konto, keine Telemetrie. Gespeichert werden der Verbindungsverlauf mit Zeit, Programm, Adresse und Menge (90 Tage, nur für dich lesbar), die Mengen je Tag, App und Adresse für den Verkehrsbericht (90 Tage, nur für dich lesbar), die am letzten Tag gemeldeten Adressen und die KI-Berichte, falls du sie nutzt. Verlauf, Summen und Temperaturen (13 Monate) bleiben auf deinem Rechner in `~/.local/share/sysnet-data` (Windows: `%LOCALAPPDATA%\sysnet-data`). Du kannst sie im Verlaufs- und im Verkehrsfenster löschen oder „Verlauf speichern“ ausschalten. Die Liste der Sperren liegt in `/var/lib/sysnet` und ist für alle Benutzer des Rechners lesbar. Auch die Listen der Programme, die online waren, und der Geräte im Heimnetz bleiben bei dir. Die KI erfährt nichts über Geräte im Heimnetz. Auch die Aufzeichnungen über Auslastung und Programme, Autostarts, USB-Geräte, Kamera, Mikrofon und Anmeldungen bleiben auf diesem Rechner (Ereignisse bis zu 400 Tage). Welche USB-Geräte, Kameras, Mikrofone oder Anmeldungen es gab, erfährt die KI nicht.

Diese Dienste sehen deine IP, wie jede Website:

| Dienst | Zweck |
|---|---|
| `api.ipify.org` (Ersatz `checkip.amazonaws.com`, `icanhazip.com`) | deine öffentliche Adresse |
| `ipwho.is` (Ersatz `ipinfo.io`) | Standort und Anbieter dieser Adresse und deines DNS-Resolvers |
| `whoami.ds.akahelp.net` | DNS-Anfrage, die die Adresse deines Resolvers zurückgibt |
| `1.1.1.1` | Ping |
| dein eigener DNS-Server | Namen der Adressen in der Verbindungsliste und im Verkehrsbericht |
| dein eigener DNS-Server | außerdem: eine feste, für alle gleiche Liste bekannter Websites, alle 3 Stunden, und der Netzbetreiber von Adressen ohne Namen (`asn.cymru.com`) |
| `raw.githubusercontent.com`, `www.spamhaus.org` | die Sperrlisten, einmal am Tag (abschaltbar) |
| `api.anthropic.com` oder `api.openai.com` | die KI-Untersuchung, nur wenn du sie verbindest |
| `speed.cloudflare.com` | Speedtest, alle drei Stunden (änderbar oder abschaltbar) und wenn du ihn startest |

## Grenzen

- Der Standort ist geschätzt, die Stadt kann falsch sein.
- Ein VPN wird an seinem Netzwerkadapter erkannt. Ein VPN im Router oder IPsec ohne eigenen Adapter sieht SysNet nicht.
- Ohne die vollständige Ansicht lässt sich QUIC und anderer UDP-Verkehr keiner App zuordnen. Macht er den größten Teil aus, steht das im Fenster.
- Vollständige Ansicht, Kill-Switch und Programmsperren brauchen nftables und systemd, Programmsperren außerdem cgroup v2 (Fedora, Ubuntu 22.04+, Debian 11+).
- Windows zeigt das Tempo je Verbindung nur Administratoren, deshalb fehlen dort das Tempo in der Liste und die Datenmengen im Verlauf.
- Das Blockieren geht unter Linux mit nftables und systemd (Fedora, Ubuntu, Debian), nicht unter Windows.
- Der Verbrauch wird nur gezählt, solange SysNet läuft.
- Windows 11 kann den WLAN-Namen verbergen, wenn der Standortzugriff aus ist.
- Der Speedtest misst den Weg zum nächsten Cloudflare-Server. Andere Tests nutzen andere Server und liefern andere Werte. SysNet gehört nicht zu Cloudflare.
- IPv6 wird nur angezeigt, wenn es keine öffentliche IPv4 gibt.
- Die Sicherheitsüberwachung sieht keine Programme anderer Benutzer an der Kamera, und Schadsoftware mit Root-Rechten kann sich vor ihr verstecken.

## Wie SysNet sich selbst schützt

Ein Werkzeug, das deine Sicherheit überwacht, darf selbst keine Schwachstelle sein. Jede Änderung wird auf GitHub von automatischen Tests angegriffen.

- **Wenig Macht.** Das Fenster läuft unter deinem Benutzer. Nur zwei kleine Teile laufen nach deinem Passwort als Root; nichts wartet im Netz auf Verbindungen.
- **Misstrauisch.** Ein Programm kann sich nicht hinter einem gefälschten Namen oder dem Pfad einer anderen Datei verstecken („other file“), und ein Server kann sich nicht Google nennen, wenn der Name nicht wirklich zu ihm führt.
- **Nur bekannte Dateien.** `install.sh` vergleicht jede Bibliothek mit einer bekannten Prüfsumme und behält die alte Version, wenn ein Update scheitert.
- **Fehler** stehen in `errors.log` im Datenordner. Sieh hinein, bevor du die Datei verschickst: Sie kann Namen von Programmen und Ordnern enthalten.

SysNet ist kein Virenscanner, und ein bereits übernommener Computer kann es belügen. Einzelheiten und wie du ein Problem meldest: [SECURITY.md](SECURITY.md).

## Für Entwickler

`pip install . pytest && pytest` · `sysnet --speed-test` testet im Terminal · die Texte stehen in `sysnet/i18n.py` · `assets/screenshot.py` zeichnet die Bilder neu · `assets/update_geo.py` erneuert die Ländertabelle. Alle Bilder zeigen Beispieldaten.

Per Vibe-Coding mit Claude entstanden. Flaggen: [flag-icons](https://github.com/lipis/flag-icons) (MIT). Länder: [ip-location-db](https://github.com/sapics/ip-location-db) (CC0), Stand Juni 2026. SysNet steht unter der MIT-Lizenz.
