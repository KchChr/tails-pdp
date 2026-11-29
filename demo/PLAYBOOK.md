# Live-Demo – Kapitelnotizen

## 1 · Runtime und Ausgangslage

- Runtime startet ohne aktive Policies. `cat` liest die Beispieldatei.
- UID, Gerät und Inode identifizieren Benutzer und Datei.

## 2 · Statische Policy

- Deny gilt für die Kombination aus Worker-UID, `cat` und geschützter Datei.
- Andere UID, `head` oder Kontrolldatei bleiben erlaubt.
- Der Hardlink hat dieselbe Geräte- und Inode-Identität und fällt ebenfalls unter Deny. Nach Entfernen der Policy ist der Zugriff wieder erlaubt.

## 3 · Deny-Vorrang

- Erst Permit, dann zusätzlich eine passende Deny-Policy. Deny hat Vorrang.
- Entfernen der Deny-Policy erlaubt den Zugriff wieder. Ablauf: lesbar → verweigert → lesbar.

## 4 · Dynamisches Systemattribut

- Eine feste Deny-Policy prüft `system.defcon <= 2`.
- DEFCON 5 → 2 → 5 ergibt lesbar → verweigert → lesbar. Nur die Attributgeneration ändert sich.

## 5 · System-, Subject- und Resource-Attribute

- Deny bei allen drei Bedingungen zugleich: `system.defcon <= 2`, `subject.position == "engineer"` und `resource.classification == "internal"`.
- `"intern"`, `"public"`, eine fehlende Position oder der Zahlenwert `1` lassen jeweils eine Bedingung scheitern. Mit den ursprünglichen Werten greift Deny wieder.

## 6 · Ungültige Updates

- Policy mit fehlendem Semikolon und der ungültige Wert DEFCON 9 werden verworfen. Aktive Werte und Generationen bleiben jeweils erhalten.
- Die gültige Policy `corrected` und später DEFCON 5 werden aktiviert. Das Admin-Tool zeigt die jeweiligen Änderungen.

## 7 · FD-Entzug durch eine neue Policy

- Ein Bash-Prozess hält fünf FDs offen. 10–12 gehören zur geschützten Datei, 13–14 zur Kontrolldatei.
- Nach der Deny-Policy schließt der Userspace-PEP 10–12. Dieselbe PID läuft weiter, 13–14 bleiben offen. Belege stehen im PEP-Log und in `/proc/<PID>/fd`.

## 8 · FD-Entzug durch ein Attribut

- Bei DEFCON 5 hält Bash alle fünf FDs offen. DEFCON 2 macht die bereits aktive Deny-Policy wirksam.
- Geschützte FDs werden entzogen, Kontroll-FDs bleiben offen. Nur die Attributgeneration steigt.

## 9 · Wiederkehrendes Zeitfenster

- `environment.time % 20 >= 10` erzeugt zehn Sekunden Permit und zehn Sekunden Deny.
- Bash versucht bei geschlossenem FD jede Sekunde zu öffnen. An der Deny-Grenze entzieht der Userspace-PEP den offenen FD 10. An der nächsten Permit-Grenze gelingt das Öffnen wieder.
- Zwei bestätigte Entzüge bei derselben PID und unveränderten Konfigurationsgenerationen.

## 10 · UTC-Felder in Policies

- Permit mit `environment.utc.minute >= 0`, danach zusätzlich Deny mit `environment.utc.hour >= 0`.
- Beide Bedingungen gelten den ganzen Tag. Der Zugriff wechselt mit der Veröffentlichung der zweiten Policy von lesbar zu verweigert. Am Ende zeigt das Admin-Tool beide aktiven Regeln.
