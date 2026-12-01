# ČEZ Distribuce PND - HACS Home Assistant Integrace

[![HACS Custom](https://img.shields.io/badge/HACS-Custom-orange.svg)](https://github.com/hacs/default)
[![Home Assistant](https://img.shields.io/badge/Home%20Assistant-2026.10.4%2B-blue.svg)](https://home-assistant.io)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Nativní HACS integrace pro Home Assistant (vyvinuto pro **Home Assistant 2026.10.4 a novější**) pro automatické stahování 15minutových a denních naměřených dat z **Portálu Naměřených Dat ČEZ Distribuce (PND)** a jejich přímou integraci do **Home Assistant Energy Dashboardu** formou externích dlouhodobých statistik.

![Logo integrace](custom_components/cez_pnd/brand/logo.png)

## Novinky ve verzi 1.1.11 (kandidát k vydání)

- [Oprava #9](https://github.com/igracek/HACS_CEZD_PND/issues/9): opakovaný import staršího okna zahrne poslední UTC hodinu i v dotazu na Recorder. Následující součty se posunou jen o skutečnou změnu energie/nákladů, nikoli o poslední hodinu navíc. Již poškozené součty samotná aktualizace neopraví; po kontrole historie je nutné nativně znovu stáhnout rozsah od posledního správného dne až po poslední uložený den.
- [Funkce #10](https://github.com/igracek/HACS_CEZD_PND/issues/10): v možnostech výpočtu nákladů je volitelná „Cena za dodávku do sítě“ (`price_production`, CZK/kWh při měně HA CZK), se stejnou platností cen jako VT/NT. Prázdné pole zachová dosavadní statistiky, výslovná nula vytváří nulovou kompenzaci. Platí dosavadní cenová politika 0–10000, pouze konečná čísla.
- Nová externí statistika `cez_pnd:<ean>_production_cost` („ČEZ PND Kompenzace za dodávku“) obsahuje kladný příjem: platná dodávka kWh × cena, hodinový `state` a kumulativní `sum` v měně HA. V nastavení Energie u dodávky `cez_pnd:<ean>_production` vyberte tuto statistiku jako kompenzaci (`stat_compensation`); přiřazení není automatické. Denní/měsíční částky počítá HA ze změn součtu, bez pomocných entit. Historii nové statistiky doplní běžné `cez_pnd.fetch_data` pro požadované období; změna ceny sama historii nepřepočítá. Období bez ceny kompenzace se neodhadují, dříve uložená historie se vypnutím nemaže.
- Kandidát je ověřen zdrojovými testy; aktivace v HA, živá kontrola Recorderu a online bezpečnostní brána před zveřejněním zůstávají samostatné kroky.

## Novinky ve verzi 1.1.10

- Podpora odběrných míst bez výroby/dodávky (-A): chybějící nebo prázdná volitelná sestava výroby už neblokuje dokončení odběrného místa.
- Oprava validace počtu intervalů u vícedenních exportů přes přechod standardního a letního času (použití skutečného počtu čtvrthodin pro jednotlivé dny místo pevného násobku 96).
- Automatické omezené opakování (max. 2 pokusy) při dočasném timeoutu relace (`ERR_TIMEOUT`) během stahování dat.

## Novinky ve verzi 1.1.9

- Oprava časové identity intervalů při změně letního a zimního času: koncové značky se rozlišují před deduplikací a hodinové statistiky zachovávají UTC identitu.
- Neúplné nebo neuspořádané podzimní profily s nejednoznačným časem se bezpečně odmítnou; ceny používají české kalendářní datum.

## Novinky ve verzi 1.1.8

- Nová statistika celkových nákladů a správcovská akce pro bezpečné doplnění její historie z nákladů VT a NT.
- Ceny se v nastavení zobrazují podle zapnutí výpočtu a entity HDO: jedna cena bez HDO, dvě ceny s HDO. Při ručním odebrání HDO se nabídne dosavadní cena VT.
- Staré ceny bez HDO se automaticky sjednotí jen tehdy, když je to jednoznačné; při rozdílných cenách integrace upozorní uživatele a pozastaví nové nákladové zápisy.
- Nákladové statistiky používají měnu Home Assistantu; ruční stažení dat z PND nabízí výběr dat v kalendáři. Integrace má vlastní logo.

---

## ⚡ Hlavní funkce

- **Dva provozní režimy stahování dat:**
  - **Režim přímého HTTP (Doporučeno / Browserless):** Čisté, rychlé a lehké stahování dat přímo přes HTTP dotazy a ČEZ SSO bez nutnosti instalovat Chromium nebo Selenium webdriver. Nulové nároky na RAM.
  - **Režim prohlížeče (Headless Browser):** Automatizace přes headless Chromium nebo Firefox s ochranou paměti (limit V8 heap 256 MB, seccomp sandbox) a procesním semaforem.
- **Plná podpora Home Assistant Energy Dashboardu (HA 2026.10.4+):** 15minutové historické profily spotřeby (+A) a dodávky/výroby (-A) jsou importovány přes moderní API `async_add_external_statistics` do externích dlouhodobých statistik (`cez_pnd:<ean>_*`) s hodinovou UTC agregací a monotónně rostoucími kumulativními součty (`sum`).
- **Podpora sestav 01 (+A), 02 (-A), 08 (-A) a 17 (+E, -E):** Automatické stahování a parsování 15minutových profilů `01 Profil spotřeby (+A)` a `02 Profil výroby (-A)` (s fallbackem na `07` a `08`), denních souhrnů a podpora sestavy `17 Registry za den (+E, -E)` pro kontrolu a kalibraci tarifních registrů VT/NT.
- **Robustní podpora pro čistě odběrná místa i FVE:** Plná tolerance pro odběrná místa bez fotovoltaiky (výroba se automaticky nastaví na 0.0 kWh bez chybových stavů synchronizace).
- **Přepočet výkonu na energii a filtrace budoucích dat:** Automatická detekce a přepočet středního výkonu v `[kW]` na energii v `kWh` (faktor $0.25\,\text{h}$ pro 15min intervaly), validace profilů (+A vs -A) a filtrace nenaměřených budoucích dnů (`"neznámá hodnota"`).
- **Automatické rozlišení VT a NT (Vysoký / Nízký tarif):** Možnost napojení na libovolnou boolean entitu v HA (např. spínání HDO) – integrace zpětně rozdělí spotřebu podle stavu entity v daných intervalech (s bezpečným fallbackem na VT).
- **Spotřeba od posledního odečtu:** Volitelné datum posledního ročního nebo fakturačního odečtu vytvoří průběžný senzor spotřeby od tohoto dne, včetně samostatných atributů VT a NT.
- **Náklady podle tarifu:** Volitelný cenový kalendář počítá statistiky nákladů VT, NT i jejich součtu v měně nastavené v Home Assistantu a podporuje bezpečné zpětné doplnění.
- **Konfigurace přes UI (Config Flow, Options Flow & Reauth):** Žádné ruční úpravy YAML souborů. Možnost volby provozního režimu (HTTP / Prohlížeč), správy více odběrných míst (EAN/ELM), bezpečné rotace hesel bez prefillu a ochrana neměnnosti EAN.
- **Plná podpora ČEZ Single Sign-On:** Podpora SSO domén ČEZ (`pnd.cezdistribuce.cz`, `mepas.cez.cz`, `dip.cezdistribuce.cz`) s přísnou kontrolou originu.
- **Robustní diagnostický a debugovací subsystém:** Integrovaná nativní platforma diagnostiky Home Assistantu (`diagnostics.py`), opt-in ukládání sanitizovaných DOM HTML dumpů při chybách se striktní anonymizací (redaction) citlivých údajů a auto-pruningem.
- **Bezpečnostní architektura a správa procesů:** Izolace běhu pod procesním semaforem, garance uvolnění zdrojů, okamžitá validace TLS originu na všech citlivých hranicích a explicitní rollback platforem při selhání setupu.
- **Striktní integrita a validace dat:** Diskrétní stavové senzory nemají `state_class: total` (zamezení zdvojení statistik v Recorderu), striktní odmítání neplatných hodnot a deterministický výpočet baseline sumy.

---

## 📦 Instalace a nastavení

### 1. Požadavky na systém a závislosti

> [!TIP]
> **Doporučený režim: Přímé HTTP (Browserless)**  
> Pokud používáte výchozí režim HTTP klienta, **není potřeba instalovat žádný webový prohlížeč ani webdriver**. Integrace funguje přímo out-of-the-box s minimální spotřebou systémových prostředků.
> 
> Pokud si zvolíte režim prohlížeče (Browser mode), je nutné mít v prostředí Home Assistantu nainstalované Chromium nebo Firefox.

Pro spolehlivý běh integrace jsou vyžadovány:

- **Home Assistant Core:** `2026.10.4+` (konzervativní otestované minimum; starší verze nejsou bezpečnostně kvalifikovány).
- **Python:** `3.14.2+` (podle HA Core 2026.10.4)
- **Python knihovny vlastněné integrací (spravováno v manifest.json):**
  - `beautifulsoup4==4.15.0`
  - `selenium==4.49.0` (pouze pro režim prohlížeče)
- **Knihovna poskytovaná HA Core 2026.10.4:** `requests==2.34.2` (integrace ji podle pravidel HA znovu nedeklaruje).
- **Volitelně pro režim prohlížeče (Chromium / Firefox):**
  - **Chromium / Google Chrome** a odpovídající **ChromeDriver** *(doporučeno)*
  - **Mozilla Firefox** a **Geckodriver**
- **Home Assistant OS / Supervised / Container (Alpine Linux):**
  - V prostředí kontejneru Home Assistantu nainstalujte balíčky Chromium:
    ```bash
    apk add --no-cache chromium chromium-chromedriver su-exec
    ```
- **Home Assistant Core / Vlastní Linux (Debian, Ubuntu apod.):**
  - Na hostitelském systému nainstalujte balíčky Chromium nebo Firefox:
    ```bash
    sudo apt update && sudo apt install -y chromium-browser chromium-chromedriver
    # nebo pro Firefox:
    # sudo apt install -y firefox-esr geckodriver
    ```

### 2. Instalace přes HACS (Vlastní repozitář na GitHubu)

Integraci lze přidat do HACS jako vlastní repozitář:

1. V Home Assistantu přejděte do **HACS** -> v pravém horním rohu klikněte na **tři tečky (⋮)** -> zvolte **Uživatelské repozitáře** (*Custom repositories*).
2. Do pole **Repozitář** (*Repository*) vložte URL adresu repozitáře na GitHubu:
   ```text
   https://github.com/igracek/HACS_CEZD_PND
   ```
3. V poli **Kategorie** (*Category*) vyberte **Integrace** (*Integration*).
4. Klikněte na **Přidat** (*Add*).
5. V HACS vyhledejte **ČEZ Distribuce PND** a klikněte na **Stáhnout** (*Download*).
6. Restartujte Home Assistant.

### 3. Manuální instalace (stažením z GitHubu / ZIP archivu)

1. Stáhněte nejnovější vydání (Release) nebo naklonujte repozitář z GitHubu:
   ```bash
   git clone https://github.com/igracek/HACS_CEZD_PND.git
   ```
2. Zkopírujte složku `custom_components/cez_pnd` do konfiguračního adresáře Home Assistantu:
   ```text
   /config/custom_components/cez_pnd/
   ```
   *(Pokud složka `custom_components` ve vašem `/config/` neexistuje, vytvořte ji).*
3. Restartujte Home Assistant.

### 4. Konfigurace integrace
1. Přejděte do **Nastavení** -> **Zařízení a služby** -> **Přidat integraci**.
2. Vyhledejte **ČEZ Distribuce PND**.
3. Vyplňte formulář:
   - **Uživatelské jméno / e-mail:** Přihlašovací e-mail k portálu ČEZ PND / SSO.
   - **Heslo:** Heslo k portálu ČEZ.
   - **EAN:** 18místný číselný kód odběrného místa (např. `859182400123456789`).
   - **Číslo elektroměru (ELM):** Číslo zobrazené v portálu ČEZ PND (výběr ze seznamu nebo zadání).
   - **Volitelná VT/NT entita:** Např. `binary_sensor.hdo_tarif` (ON = VT, OFF = NT). Pokud není zadána, vše se počítá jako VT.
   - **Počáteční datum odečtu:** Volitelné datum posledního ročního nebo fakturačního odečtu. Lze je později změnit v možnostech integrace.
   - **Čas denního stahování:** Výchozí `06:00`.
   - **Diagnostika prvního připojení:** Volitelné bezpečné záznamy v HA logu (ve výchozím stavu vypnuto). Ladicí složka se nastavuje až v možnostech integrace; při přímém HTTP připojení se nevytváří.

### 5. 🚀 Prvotní načtení historických dat (Backfilling)
Při prvotní instalaci integrace automaticky stáhne naměřená data za předchozí den (Den-1). Pokud si přejete do Home Assistant Energy Dashboardu načíst delší historii (např. 1 až 2 měsíce zpětně):
1. Přejděte do **Vývojářské nástroje** -> záložka **Akce / Služby** (Services).
2. Zvolte službu `cez_pnd.fetch_data` (**Stáhnout data z PND**).
3. Vyplňte pole **Období** (`date_range`) ve formátu `DD.MM.YYYY - DD.MM.YYYY` (např. `01.07.2026 - 31.08.2026`, bezpečnostní limit je max. 60 dní na jedno volání).
4. Pokud máte nakonfigurováno více odběrných míst, zadejte i cílový **EAN kód**.
5. Klikněte na **Provést akci**. Integrace z portálu ČEZ PND stáhne 15minutové profily spotřeby (+A) i výroby (-A), provede rozdělení VT/NT a automaticky naplní dlouhodobé statistiky v Energy Dashboardu se správným přepočtem kumulativních sum.

---

## 🧾 Spotřeba od posledního odečtu

V možnostech integrace nastavte **Počáteční datum odečtu** na den posledního
ročního nebo fakturačního odečtu. Integrace poté vytvoří senzor **Spotřeba od
odečtu**, který průběžně sčítá spotřebu od zvoleného data do posledních dat
dostupných v dlouhodobých statistikách Home Assistantu.

Senzor se aktualizuje po spuštění integrace a po každém úspěšném importu dat.
Jeho atributy obsahují počáteční datum, počet uplynulých dní a samostatné
součty VT a NT. Pokud počáteční datum není nastaveno nebo pro zvolené období
nejsou k dispozici statistiky, senzor nemá vypočtenou hodnotu, případně
zobrazuje pouze dostupnou část období. Nejde o stav fyzického elektroměru ani
o fakturační údaj dodavatele; hodnota je odvozena z dat již importovaných do
Home Assistantu.

---

## 📊 Energy Dashboard konfigurace

> [!IMPORTANT]
> Do konfigurace panelu Energie **nikdy nepřidávejte diskrétní stavové senzory** `sensor.cez_elektromer_..._vcerejsi_spotreba` ani `..._intervalova_spotreba`. Tyto senzory slouží pouze pro okamžité zobrazení stavu a nemají `state_class: total`. V Energy Dashboardu vždy vyberte **externí dlouhodobé statistiky**:

1. **Spotřeba ze sítě (Odběr):**
   - Vysoký tarif (VT): `cez_pnd:<ean>_consumption_vt` (nebo celková spotřeba `cez_pnd:<ean>_consumption`)
   - Nízký tarif (NT): `cez_pnd:<ean>_consumption_nt`
2. **Dodávka do sítě (FVE přebytky / Výroba):**
   - Výroba / Dodávka: `cez_pnd:<ean>_production`

*Poznámka:* Data se v Energy Dashboardu zobrazují zpětně v přesných hodinových UTC intervalech odpovídajících reálnému času spotřeby/dodávky za předchozí dny, aniž by docházelo ke zkreslení aktuálního dne či kolizím s lokálními podružnými měřidly.

### Náklady na elektřinu

V možnostech integrace zapněte **Počítat náklady na elektřinu**. Bez entity HDO
zadáte jednu cenu; s entitou HDO zvlášť cenu VT a NT. Nastavte datum, od kterého
cena platí. Zadávejte variabilní cenu za kWh,
ideálně včetně DPH a všech poplatků závislých na spotřebě; stálé měsíční
platby se nezapočítávají. Měnu integrace automaticky převezme z obecného
nastavení Home Assistantu.

Integrace vytvoří externí statistiky `cez_pnd:<ean>_cost_vt`,
`cez_pnd:<ean>_cost_nt` a `cez_pnd:<ean>_cost_total`. V panelu Energie přiřaďte
nákladové statistiky k odpovídající spotřebě.

Pro zpětný výpočet spusťte akci `cez_pnd.recalculate_costs` nejprve s volbou
**Pouze náhled**. Po kontrole počtu hodin ji spusťte znovu s vypnutým náhledem.
Akce používá již uložené statistiky a nepřihlašuje se znovu na PND. Období,
které není plně pokryté cenovým kalendářem, se nezapíše.

Pro bezpečné doplnění historické statistiky celkových nákladů z již uložených
nákladů VT a NT použijte správcovskou akci `cez_pnd.rebuild_total_costs`.
Nejprve ponechte zapnutý náhled (`dry_run`), zkontrolujte výsledek a teprve
potom spusťte zápis.

Senzor **Intervalová spotřeba** nezobrazuje poslední samostatný 15minutový
interval. Jde o diskrétní součet všech 15minutových záznamů načtených
při poslední synchronizaci. Při běžném denním načtení proto zpravidla odpovídá
hodnotě senzoru **Včerejší spotřeba**. Časový průběh jednotlivých intervalů je
uložen v externích dlouhodobých statistikách uvedených výše.

---

## 🏷️ Přehled poskytovaných entit

Všechny vytvořené entity jsou registrovány pod zařízením **ČEZ Elektroměr (maskovaný EAN)** v HA Device Registry:

| Entita | Typ | Popis |
| :--- | :--- | :--- |
| `sensor.cez_pnd_<ean>_yesterday_consumption` | Senzor | Celková včerejší spotřeba (kWh, diskrétní stav) |
| `sensor.cez_pnd_<ean>_yesterday_production` | Senzor | Celková včerejší výroba / dodávka do sítě (kWh, diskrétní stav) |
| `sensor.cez_pnd_<ean>_interval_consumption` | Senzor | Součet 15minutových záznamů spotřeby z posledního načteného období (kWh, diskrétní stav) |
| `sensor.cez_pnd_<ean>_interval_production` | Senzor | Součet 15minutových záznamů výroby z posledního načteného období (kWh, diskrétní stav) |
| `sensor.cez_pnd_<ean>_production_ratio` | Senzor | Poměr pokrytí spotřeby výrobou (%) |
| `sensor.cez_elektromer_<ean>_spotreba_od_odectu` | Senzor | Spotřeba od nastaveného data odečtu; atributy obsahují VT, NT a počet dní |
| `sensor.cez_pnd_<ean>_app_version` | Senzor | Verze integrace a portálu PND |
| `sensor.cez_pnd_<ean>_sync_duration` | Senzor | Doba trvání poslední synchronizace (s) |
| `binary_sensor.cez_pnd_<ean>_running` | Binární senzor | Indikuje právě probíhající stahování dat |
| `binary_sensor.cez_pnd_<ean>_status` | Binární senzor | Stav integrace (OK / Chyba spojení či přihlášení) |

---

## 🔍 Diagnostika, ladění a řešení problémů

Integrace obsahuje ucelený systém pro odhalování a analýzu chyb:

### 1. Nativní Home Assistant Diagnostics
V **Nastavení -> Zařízení a služby -> ČEZ Distribuce PND** klikněte na tři tečky a zvolte **Stáhnout diagnostiku**.
Vygenerovaný JSON soubor obsahuje:
- Stav koordinátoru, čas poslední synchronizace a statistické metriky (sumy, čítače duplicit).
- Diagnostiku tarifu (počet načtených stavů z HA Recorderu, rozpad VT/NT v kWh a podíl VT v %).
- Informace o prostředí scraperu a reprodukovatelnou diagnostickou atestaci verzí (`selenium_version`, `beautifulsoup4_version`, `python_version`, přítomnost ovladačů).
- **Všechny citlivé údaje (hesla, tokeny, celé EAN a systémové či binární cesty) jsou striktně anonymizovány (redacted) bez úniku souborových cest.**

### 2. Opt-in záchyty chyb portálu PND (Error Dumps)
Souborové záchyty jsou dostupné jen v režimu prohlížeče a pouze v bezpečné předpřihlašovací fázi. Přímý HTTP režim z bezpečnostních důvodů zapisuje diagnostické fáze a technické údaje pouze do HA logu; samotné zapnutí `debug_mode` v tomto režimu složku `/config/cez_pnd_debug/` nevytvoří. Pokud prohlížeč v povolené fázi záchyt vytvoří, může obsahovat:
- `<timestamp>_error.png` – snímek obrazovky v okamžiku chyby (striktně zakázán po zadání přihlašovacích údajů).
- `<timestamp>_dom.html` – kompletní DOM strom stránky se sanitizovanými hesly, tokeny a skripty.
- `<timestamp>_meta.json` – metadata chyby (sanitizované chybové kódy `ERR_*`, maskovaný identifikátor ELM/EAN).

*Ladicí soubory mají bezpečnostní práva `0600` a staré snímky jsou automaticky promazávány (udržuje se max. 5 nejnovějších sad po dobu 7 dní).*

### 3. Povolení debug logování
Pokud selže přidání integrace v režimu přímého HTTP, zapněte v úvodním formuláři volbu **Zapsat bezpečnou diagnostiku při prvním připojení**, pokus zopakujte a v **Nastavení → Systém → Protokoly** vyhledejte řádky ze stejného času. Zkopírujte zejména `HTTP debug stage=initial_verification_failure`, dále související `operation_phase`, `response`, `read`, `dashboard_parse`, `dashboard_contract`, `dashboard_unusable` a `meters_parse` a případný řádek `Unexpected error during login verification`. Spolu s časem pokusu, verzí HA a režimem připojení je přiložte k [issue #2](https://github.com/igracek/HACS_CEZD_PND/issues/2). Před zveřejněním zkontrolujte a odstraňte hesla, cookies, tokeny a úplné EAN/ELM. V tomto režimu se složka `/config/cez_pnd_debug/` nevytváří.

Pro podrobnější ladění již přidané integrace lze v `configuration.yaml` navíc nastavit:
```yaml
logger:
  default: info
  logs:
    custom_components.cez_pnd: debug
```

---

## 🛠️ Poskytované služby (Services)

- `cez_pnd.fetch_data`: Spustí okamžité stažení dat. Volitelná kalendářová pole `start_date` a `end_date` umožňují zpětné dočtení historie (max. 60 dní). Starší textový parametr `date_range` zůstává pro existující automatizace, ale nelze jej kombinovat s novými poli.
- `cez_pnd.test_export_scenarios`: Bez zápisu do statistik otestuje dostupné varianty exportu (`idDeviceSet + ELM`, jednoznačný `idDeviceSet`, ověřené ELM). Vrací pouze bezpečné stavové kódy. Pokud je nakonfigurováno více odběrných míst, přijímá parametr `ean`.
- `cez_pnd.recalculate_costs`: Z uložených statistik VT/NT dopočítá náklady podle cenového kalendáře. Vyžaduje `start_date` a `end_date`; výchozí `dry_run: true` nic nezapisuje. Pouze pro správce.
- `cez_pnd.rebuild_total_costs`: Doplní historický součet nákladových statistik VT a NT. Vyžaduje `start_date` a `end_date`; výchozí `dry_run: true` nic nezapisuje. Pouze pro správce.

HTTP export nejprve používá dosavadní kombinaci ověřeného `idDeviceSet + ELM`. Při technickém selhání postupně zkusí pouze varianty, jejichž identitu předem ověřil dashboard/meters kontrakt. Pokud PND ELM neposkytuje, je `idDeviceSet` použit jen tehdy, když je v autentizovaném účtu jednoznačný. Neshoda ELM/EAN nebo víceznačný výběr export zastaví, zapíše bezpečný důvod do logu a zobrazí trvalé oznámení v Home Assistantu.

---

## 🔒 Bezpečnost a ochrana soukromí

Integrace klade maximální důraz na bezpečnost a integritu dat:
- **Žádné ukládání hesel v prostém textu do logů:** Veškeré přihlašovací údaje, tokeny a citlivé hodnoty jsou striktně sanitizovány (maskovány) před jakýmkoliv zápisem do systémových záznamů či diagnostických exportů.
- **Validace původu (Origin & Host validation):** Při komunikaci s portálem ČEZ PND a SSO (Single Sign-On) je striktně kontrolována legitimita domény a cesta před předáním autentizačních údajů.
- **Bezpečný běh prohlížeče:** Webový scraper běží v izolovaném kontextu pod dohledem procesního semaforu s garantovaným uvolněním prostředků a zamezením zombie procesů.
- **Integrita a validace stažených sestav:** Stažené CSV reporty procházejí strukturální a profilovou validací (+A spotřeba vs. -A výroba) pro zajištění správného naplnění dlouhodobých statistik.

---

## 📄 Licence

Tento projekt je licencován pod licencí MIT - viz soubor [LICENSE](LICENSE) pro podrobnosti.
