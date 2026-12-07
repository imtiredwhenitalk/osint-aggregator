# osint-aggregator

Збирає відкриту (OSINT) інформацію про домен з чотирьох джерел і генерує
структурований звіт у форматі JSON та/або Markdown:

- **Shodan** — публічно доступні хости/сервіси, прив'язані до домену (потрібен API-ключ)
- **VirusTotal** — репутація домену, категорії, останні DNS-записи (потрібен API-ключ)
- **crt.sh** — Certificate Transparency логи -> список субдоменів (ключ не потрібен)
- **WHOIS/RDAP** — дата реєстрації, реєстратор, name servers (ключ не потрібен, через RDAP)

Призначення: легітимна розвідка по власних активах, pentest recon у межах
дозволеного скоупу, підготовка звіту для клієнта. Інструмент працює **тільки**
з публічними API та не виконує сканування/атак — всі дані беруться з
сервісів, які самі агрегують публічну інформацію.

## Встановлення

```bash
npm install
cp .env.example .env
# впишіть свої ключі в .env
npm run build
```

## Використання

```bash
# повний звіт (JSON + Markdown) у ./reports
node dist/index.js example.com

# тільки Markdown
node dist/index.js example.com --format markdown

# кастомна папка, пропустити Shodan (якщо немає ключа)
node dist/index.js example.com --out ./out --no-shodan

# dev-режим без збірки
npm run dev -- example.com
```

## Опції

| Прапорець | Опис |
|---|---|
| `-f, --format <type>` | `json` \| `markdown` \| `both` (за замовчуванням `both`) |
| `-o, --out <dir>` | Папка для звітів (за замовчуванням `./reports`) |
| `--timeout <ms>` | Таймаут на кожен HTTP-запит (за замовчуванням 15000) |
| `--no-shodan` | Пропустити Shodan |
| `--no-virustotal` | Пропустити VirusTotal |
| `--no-crtsh` | Пропустити crt.sh |
| `--no-whois` | Пропустити WHOIS/RDAP |

## Структура проєкту

```
src/
  types.ts              — спільні типи даних
  providers/
    shodan.ts            — Shodan Host Search API
    virustotal.ts        — VirusTotal v3 Domain API
    crtsh.ts              — crt.sh Certificate Transparency
    whois.ts              — RDAP (сучасний WHOIS-протокол)
  report.ts               — рендер у JSON / Markdown
  index.ts                 — CLI (commander)
```

## Примітки щодо етики та лімітів API

- Поважайте rate limits кожного сервісу (особливо crt.sh — публічний і легко
  перевантажується; VirusTotal free tier — 4 запити/хв).
- Shodan free-акаунт має обмежену кількість запитів на місяць.
- Інструмент не обходить жодних обмежень доступу — тільки читає те, що
  сервіси публічно віддають через свої офіційні API.
