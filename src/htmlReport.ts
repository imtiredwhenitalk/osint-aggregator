import { DomainReport } from "./types";

const MAX_HOSTNAMES = 200;
const MAX_CERTIFICATES = 100;
const MAX_PASSIVE_DNS_RECORDS = 300;

export function toHtml(report: DomainReport): string {
  const domain = escapeHtml(report.domain);
  const generatedAt = escapeHtml(report.generatedAt);
  const certificateCount = report.crtsh.error
    ? "Недоступно"
    : String(report.crtsh.certificates.length);
  const hostnameCount = report.crtsh.error
    ? "Недоступно"
    : String(report.crtsh.subdomains.length);
  const passiveDnsCount = !report.passiveDns.queried
    ? "Пропущено"
    : report.passiveDns.error && report.passiveDns.records.length === 0
      ? "Немає даних"
      : String(report.passiveDns.records.length);
  const srvCount = !report.srv.queried
    ? "Пропущено"
    : report.srv.error && report.srv.records.length === 0
      ? "Помилка"
      : String(report.srv.records.length);

  return `<!doctype html>
<html lang="uk">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light">
  <title>Звіт OSINT — ${domain}</title>
  <style>
    :root {
      color-scheme: light;
      --ink: #172033;
      --muted: #64748b;
      --line: #dce3ed;
      --surface: #ffffff;
      --canvas: #f3f6fb;
      --accent: #2457c5;
      --good: #087443;
      --warn: #9a5b00;
      --bad: #b42318;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--canvas);
      color: var(--ink);
      font: 15px/1.55 "Segoe UI", Arial, sans-serif;
    }
    a { color: var(--accent); }
    .page { width: min(1180px, calc(100% - 32px)); margin: 0 auto; }
    .hero {
      padding: 38px 0 24px;
      border-bottom: 1px solid var(--line);
    }
    .eyebrow {
      color: var(--accent);
      font-size: 12px;
      font-weight: 700;
      letter-spacing: .12em;
      text-transform: uppercase;
    }
    h1 { margin: 8px 0 4px; font-size: clamp(28px, 5vw, 42px); overflow-wrap: anywhere; }
    h2 { margin: 0; font-size: 21px; }
    h3 { margin: 20px 0 10px; font-size: 16px; }
    .subtle, .muted { color: var(--muted); }
    .summary {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
      gap: 12px;
      margin: 22px 0;
    }
    .metric, .panel {
      background: var(--surface);
      border: 1px solid var(--line);
      border-radius: 12px;
      box-shadow: 0 2px 8px #1720330a;
    }
    .metric { padding: 16px; }
    .metric-label { color: var(--muted); font-size: 13px; }
    .metric-value { display: block; margin-top: 5px; font-size: 25px; font-weight: 700; }
    main { display: grid; gap: 16px; padding-bottom: 28px; }
    .panel { padding: 20px; min-width: 0; }
    .section-heading {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      margin-bottom: 14px;
    }
    .badge {
      display: inline-block;
      padding: 3px 9px;
      border-radius: 999px;
      background: #e8edf5;
      color: #475569;
      font-size: 12px;
      font-weight: 700;
    }
    .badge.good { background: #e6f5ed; color: var(--good); }
    .badge.warn { background: #fff3d6; color: var(--warn); }
    .badge.bad { background: #feeceb; color: var(--bad); }
    .notice {
      margin: 10px 0;
      padding: 10px 12px;
      border-left: 3px solid #e5a000;
      border-radius: 4px;
      background: #fff8e8;
      color: #684500;
      overflow-wrap: anywhere;
    }
    .notice.error { border-color: var(--bad); background: #fff1f0; color: #7a271a; }
    .table-wrap { width: 100%; overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td {
      padding: 9px 10px;
      border-bottom: 1px solid var(--line);
      text-align: left;
      vertical-align: top;
      overflow-wrap: anywhere;
    }
    th { background: #f7f9fc; color: #475569; font-size: 12px; }
    tr:last-child td { border-bottom: 0; }
    .key-value td:first-child { width: 210px; color: var(--muted); font-weight: 600; }
    .empty { color: var(--muted); margin: 10px 0 0; }
    details { margin-top: 14px; }
    summary { cursor: pointer; color: var(--accent); font-weight: 650; }
    .provider-list { display: grid; gap: 10px; }
    .provider {
      padding: 12px;
      border: 1px solid var(--line);
      border-radius: 8px;
    }
    .provider-name { font-weight: 700; }
    .provider-note { margin: 4px 0 0; color: var(--muted); font-size: 13px; }
    footer { padding: 16px 0 30px; color: var(--muted); font-size: 13px; }
    @media print {
      body { background: #fff; }
      .page { width: 100%; }
      .metric, .panel { box-shadow: none; break-inside: avoid; }
      details > *:not(summary) { display: block !important; }
      a { color: inherit; text-decoration: none; }
    }
  </style>
</head>
<body>
  <div class="page">
    <header class="hero">
      <div class="eyebrow">Звіт розвідки відкритих джерел</div>
      <h1>${domain}</h1>
      <div class="subtle">Створено: <time datetime="${generatedAt}">${generatedAt}</time></div>
    </header>

    <section class="summary" aria-label="Короткий огляд">
      ${metric("CT-сертифікати", certificateCount)}
      ${metric("Імена з CT", hostnameCount)}
      ${metric("Passive DNS записів", passiveDnsCount)}
      ${metric("SRV-записів", srvCount)}
      ${metric("Реєстратор", report.whois.registrar ?? "Невідомо")}
    </section>

    <main>
      ${renderRegistration(report)}
      ${renderCertificateTransparency(report)}
      ${renderPassiveDns(report)}
      ${renderSrv(report)}
      ${renderVirusTotal(report)}
    </main>

    <footer>
      Дані отримані з публічних джерел на час створення звіту. Історичні DNS- та CT-записи
      самі по собі не підтверджують, що хост зараз активний або належить виключно цій організації.
    </footer>
  </div>
</body>
</html>
`;
}

function renderRegistration(report: DomainReport): string {
  const rows = [
    ["Домен", report.domain],
    ["Реєстратор", report.whois.registrar ?? "Не вказано"],
    ["Створено", report.whois.creationDate ?? "Не вказано"],
    ["Закінчення реєстрації", report.whois.expirationDate ?? "Не вказано"],
    ["Статуси", report.whois.status?.join(", ") || "Не вказано"],
    ["Name servers", report.whois.nameServers?.join(", ") || "Не вказано"],
  ];

  return section(
    "registration",
    "Реєстрація домену",
    report.whois.queried
      ? report.whois.error
        ? badge("Помилка", "bad")
        : badge("Отримано", "good")
      : badge("Пропущено", "warn"),
    report.whois.error
      ? notice(report.whois.error, true)
      : !report.whois.queried
        ? notice(report.whois.error ?? "Джерело не запитувалося.")
        : table(["Параметр", "Значення"], rows, "Реєстраційні дані відсутні.", true)
  );
}

function renderCertificateTransparency(report: DomainReport): string {
  const status = !report.crtsh.queried
    ? badge("Пропущено", "warn")
    : report.crtsh.error
      ? badge("Недоступно", "bad")
      : report.crtsh.warning
        ? badge("Резервне джерело", "warn")
        : badge("Отримано", "good");

  let content = "";
  if (!report.crtsh.queried) {
    content = notice(report.crtsh.error ?? "Джерело не запитувалося.");
  } else if (report.crtsh.error) {
    content = notice(report.crtsh.error, true);
  } else {
    content += `<div class="subtle">Джерело: ${escapeHtml(report.crtsh.source ?? "Не вказано")} · Сертифікатів: ${report.crtsh.certificates.length} · Унікальних імен: ${report.crtsh.subdomains.length}</div>`;
    if (report.crtsh.warning) content += notice(report.crtsh.warning);
    content += table(
      ["Hostname", "Кількість сертифікатів", "Останній випуск"],
      report.crtsh.hostnameDetails
        .slice(0, MAX_HOSTNAMES)
        .map((host) => [
          host.hostname,
          String(host.certificateCount),
          host.latestIssuedAt ?? "Не вказано",
        ]),
      "Імен не знайдено."
    );
    if (report.crtsh.subdomains.length > MAX_HOSTNAMES) {
      content += notice(
        `Показано ${MAX_HOSTNAMES} із ${report.crtsh.subdomains.length} імен. Повний список є у JSON-звіті.`
      );
    }

    if (report.crtsh.certificates.length > 0) {
      content += `<details><summary>Перелік сертифікатів (перші ${Math.min(
        report.crtsh.certificates.length,
        MAX_CERTIFICATES
      )})</summary>`;
      content += table(
        ["ID", "SAN-імена", "Видавець", "Дійсний від", "Дійсний до"],
        report.crtsh.certificates.slice(0, MAX_CERTIFICATES).map((certificate) => [
          String(certificate.id),
          certificate.nameValue.replace(/\n/g, ", "),
          certificate.issuerName || "Не вказано",
          certificate.notBefore || "Не вказано",
          certificate.notAfter || "Не вказано",
        ]),
        "Сертифікатів не знайдено."
      );
      if (report.crtsh.certificates.length > MAX_CERTIFICATES) {
        content += notice(
          `Показано перші ${MAX_CERTIFICATES} сертифікатів; повний набір є у JSON-звіті.`
        );
      }
      content += "</details>";
    }
  }
  content += `<p class="provider-note">Наявність імені в CT-логах не підтверджує, що hostname зараз активний.</p>`;
  return section("certificates", "Certificate Transparency", status, content);
}

function renderPassiveDns(report: DomainReport): string {
  const result = report.passiveDns;
  const status = !result.queried
    ? badge("Пропущено", "warn")
    : result.records.length > 0
      ? badge("Отримано", "good")
      : result.error
        ? badge("Немає даних", "warn")
        : badge("Отримано", "good");

  let content = "";
  if (!result.queried) {
    content = notice(result.error ?? "Джерела не запитувалися.");
  } else {
    if (result.error) content += notice(result.error);
    content += `<div class="provider-list">${result.providers
      .map((provider) => {
        const providerStatus = !provider.queried
          ? badge("Не налаштовано", "warn")
          : provider.error
            ? badge("Помилка", "bad")
            : badge(`${provider.recordCount} записів · відсіяно ${provider.filteredRecordCount}`, "good");
        const providerMessage = provider.error ?? provider.note;
        return `<div class="provider"><div class="section-heading"><span class="provider-name">${escapeHtml(
          provider.name
        )}</span>${providerStatus}</div>${
          providerMessage ? `<p class="provider-note">${escapeHtml(providerMessage)}</p>` : ""
        }</div>`;
      })
      .join("")}</div>`;
    content += `<p class="provider-note">Відфільтровано або об’єднано повторів: ${result.filteredRecordCount}.</p>`;
    content += table(
      [
        "Hostname",
        "Тип",
        "Значення",
        "Вперше",
        "Востаннє / запитано",
        "Кількість",
        "Джерело",
      ],
      result.records
        .slice(0, MAX_PASSIVE_DNS_RECORDS)
        .map((record) => [
          record.hostname,
          record.recordType,
          record.value,
          record.firstSeen ?? "—",
          record.lastSeen ?? record.observedAt ?? "—",
          record.count === undefined ? "—" : String(record.count),
          record.source.join(", "),
        ]),
      "Passive DNS-записів не знайдено."
    );
    if (result.records.length > MAX_PASSIVE_DNS_RECORDS) {
      content += notice(
        `Показано ${MAX_PASSIVE_DNS_RECORDS} із ${result.records.length} записів. Повний список є у JSON-звіті.`
      );
    }
  }
  return section("passive-dns", "Passive DNS", status, content);
}

function renderSrv(report: DomainReport): string {
  const status = !report.srv.queried
    ? badge("Пропущено", "warn")
    : report.srv.error
      ? badge("Часткова помилка", "warn")
      : badge(`${report.srv.records.length} записів`, report.srv.records.length ? "good" : "");

  let content = "";
  if (!report.srv.queried) {
    content = notice(report.srv.error ?? "DNS SRV не запитувався.");
  } else {
    if (report.srv.error) content += notice(report.srv.error, true);
    content += table(
      ["Сервіс", "Ціль", "Порт", "Пріоритет", "Вага"],
      report.srv.records.map((record) => [
        record.service,
        record.target,
        String(record.port),
        String(record.priority),
        String(record.weight),
      ]),
      "Для перевірених поширених сервісів SRV-записів не знайдено."
    );
  }
  return section("srv", "DNS SRV", status, content);
}

function renderVirusTotal(report: DomainReport): string {
  const result = report.virustotal;
  const status = !result.queried
    ? badge("Пропущено", "warn")
    : result.error
      ? badge("Недоступно", "bad")
      : badge("Отримано", "good");
  let content = "";

  if (!result.queried) {
    content = notice(result.error ?? "VirusTotal не запитувався.");
  } else if (result.error) {
    content = notice(result.error, true);
  } else {
    const stats = result.lastAnalysisStats;
    const rows = [
      ["Репутація", String(result.reputation ?? "Не вказано")],
      [
        "Останній аналіз",
        stats
          ? `${stats.malicious} шкідливих · ${stats.suspicious} підозрілих · ${stats.harmless} безпечних · ${stats.undetected} невизначених`
          : "Не вказано",
      ],
      [
        "Категорії",
        result.categories
          ? Object.entries(result.categories)
              .map(([source, category]) => `${source}: ${category}`)
              .join("; ") || "Не вказано"
          : "Не вказано",
      ],
    ];
    content += table(["Параметр", "Значення"], rows, "Дані репутації відсутні.", true);
    if (result.lastDnsRecords && result.lastDnsRecords.length > 0) {
      content += `<h3>DNS-записи VirusTotal</h3>`;
      content += table(
        ["Тип", "Значення"],
        result.lastDnsRecords.map((record) => [record.type, record.value]),
        "DNS-записів немає."
      );
    }
  }
  return section("reputation", "Репутація та DNS (VirusTotal)", status, content);
}

function section(
  id: string,
  title: string,
  status: string,
  content: string
): string {
  return `<section class="panel" id="${escapeHtml(id)}"><div class="section-heading"><h2>${escapeHtml(
    title
  )}</h2>${status}</div>${content}</section>`;
}

function metric(label: string, value: string): string {
  return `<article class="metric"><span class="metric-label">${escapeHtml(
    label
  )}</span><strong class="metric-value">${escapeHtml(value)}</strong></article>`;
}

function badge(label: string, kind: "good" | "warn" | "bad" | ""): string {
  return `<span class="badge${kind ? ` ${kind}` : ""}">${escapeHtml(label)}</span>`;
}

function notice(message: string, isError = false): string {
  return `<p class="notice${isError ? " error" : ""}">${escapeHtml(message)}</p>`;
}

function table(
  headers: string[],
  rows: string[][],
  emptyMessage: string,
  keyValue = false
): string {
  if (rows.length === 0) return `<p class="empty">${escapeHtml(emptyMessage)}</p>`;

  const header = headers.map((cell) => `<th scope="col">${escapeHtml(cell)}</th>`).join("");
  const body = rows
    .map(
      (row) =>
        `<tr>${row.map((cell) => `<td>${escapeHtml(cell)}</td>`).join("")}</tr>`
    )
    .join("");
  return `<div class="table-wrap"><table${keyValue ? ' class="key-value"' : ""}><thead><tr>${header}</tr></thead><tbody>${body}</tbody></table></div>`;
}

function escapeHtml(value: unknown): string {
  return String(value ?? "").replace(/[&<>"']/g, (character) => {
    switch (character) {
      case "&":
        return "&amp;";
      case "<":
        return "&lt;";
      case ">":
        return "&gt;";
      case '"':
        return "&quot;";
      default:
        return "&#39;";
    }
  });
}
