# osint-aggregator

Збирає відкриту (OSINT) інформацію про домен із кількох джерел і генерує
зручний HTML-документ або структурований звіт у JSON/Markdown:

- **AlienVault OTX Passive DNS** — історичні DNS-спостереження; потрібен безкоштовний ключ `OTX_API_KEY`
- **HackerTarget HostSearch** — безключові зв'язки hostname → IP; це не історична pDNS-база, безкоштовна квота обмежена
- **VirusTotal** — репутація домену, категорії, останні DNS-записи (потрібен API-ключ)
- **crt.sh** — Certificate Transparency логи -> очищений список імен із сертифікатів; при збоях є повтори та резервний безключовий Cert Spotter
- **DNS SRV** — пошук типових корпоративних сервісів у DNS через системний резолвер (без API-ключа)
- **WHOIS/RDAP** — дата реєстрації, реєстратор, name servers (ключ не потрібен, через RDAP)

Призначення: легітимна розвідка по власних активах, pentest recon у межах
дозволеного скоупу, підготовка звіту для клієнта. Інструмент працює **тільки**
з публічними API та не виконує сканування/атак — всі дані беруться з
сервісів, які самі агрегують публічну інформацію.

## Встановлення 

```bash
npm install
npm run build
```

## Використання

```bash
# повний звіт 
node dist/index.js example.com

# усі формати: HTML, JSON та Markdown
node dist/index.js example.com --format all

# тільки Markdown
node dist/index.js example.com --format markdown

# кастомна папка, пропустити Passive DNS
node dist/index.js example.com --out ./out --no-passive-dns

# безкоштовні джерела без VirusTotal
node dist/index.js example.com --no-virustotal

# dev-режим без збірки
npm run dev -- example.com
```

## Опції

| Прапорець | Опис |
|---|---|
| `-f, --format <type>` | `html` \| `json` \| `markdown` \| `both` (JSON+Markdown) \| `all` (усі три); за замовчуванням `html` |
| `-o, --out <dir>` | Папка для звітів (за замовчуванням `./reports`) |
| `--timeout <ms>` | Таймаут на кожен HTTP-запит (за замовчуванням 15000) |
| `--no-passive-dns` | Пропустити OTX і HackerTarget |
| `--no-virustotal` | Пропустити VirusTotal |
| `--no-crtsh` | Пропустити crt.sh |
| `--no-srv` | Пропустити DNS SRV lookup |
| `--no-whois` | Пропустити WHOIS/RDAP |

### Історичний Passive DNS

Для історичних спостережень AlienVault OTX потрібен безкоштовний ключ із
[облікового запису OTX](https://otx.alienvault.com/). Додайте його в `.env`:

```env
OTX_API_KEY=your_free_otx_api_key
```

Без ключа звіт усе одно запитує HackerTarget HostSearch, але позначає його
результати як hostname/IP-асоціації без історичних дат. Безкоштовний API має
квоту, тому повторні запуски враховують денний ліміт провайдера.

Passive DNS очищується перед потраплянням у звіт: залишаються лише коректні
hostname у межах цільового домену; некоректні значення та приватні/зарезервовані
IP-адреси відкидаються. Однакові hostname/type/value з різних джерел об'єднуються,
а джерела та доступні часові межі зберігаються. Історичні записи не видаляються
лише через вік, оскільки вони можуть бути корисними для аналізу.

## Структура проєкту

```
src/
  types.ts              — спільні типи даних
  providers/
    passiveDns.ts        — OTX historical pDNS і HackerTarget HostSearch
    virustotal.ts        — VirusTotal v3 Domain API
    crtsh.ts              — crt.sh Certificate Transparency
    srv.ts                — типові DNS SRV-записи через системний резолвер
    whois.ts              — RDAP (сучасний WHOIS-протокол)
  report.ts               — рендер у JSON / Markdown
  htmlReport.ts           — самодостатній HTML-документ зі стилями для екрана і друку
  index.ts                 — CLI (commander)
```

## Примітки щодо етики та лімітів API

- Поважайте rate limits кожного сервісу (особливо crt.sh та анонімний
  Cert Spotter; VirusTotal free tier — 4 запити/хв).
- OTX потребує безкоштовного ключа з облікового запису AlienVault OTX
  (`OTX_API_KEY`). Без ключа звіт явно позначить OTX як пропущений.
- HackerTarget HostSearch не потребує ключа, але має ліміт безкоштовного API
  (50 запитів на день) і повертає hostname/IP-асоціації без історичних дат.
- CIRCL Passive DNS не використовується: їхній сервіс доступний довіреним партнерам.
- Інструмент не обходить жодних обмежень доступу — тільки читає те, що
  сервіси публічно віддають через свої офіційні API.
- CT-імена нормалізуються, дедуплікуються та перевіряються на точну межу домену;
  wildcard-записи не показуються як реальні хости. SRV lookup перевіряє
  обмежений список поширених сервісів і використовує системний DNS, без платних API.
- Для запуску лише на безкоштовних джерелах використовуйте
  `--no-virustotal`; HackerTarget не потребує ключа, а OTX має безкоштовний
  ключ. Cert Spotter резервно повертає лише непрострочені сертифікати, тож звіт
  може мати меншу історичну глибину, ніж crt.sh.
