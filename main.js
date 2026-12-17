// Главная часть плагина «Прод» (dev.koda.prod).
// Работает в песочнице QuickJS: без require, Node, fetch, URL, Intl и setInterval.
// Все сетевые вызовы идут через ctx.http.fetch, токен хранится только в ctx.secrets.

const TOKEN_SECRET_KEY = "grafana_service_token";
const DEFAULT_GRAFANA_URL = "http://localhost:3000";
const DEFAULT_METRICS_UID = "prometheus";
const DEFAULT_LOGS_UID = "loki";

const ALERT_CACHE_TTL_MS = 15000;
const TRIAGE_LOOKBACK_MINUTES = 15;
const TRIAGE_MAX_ERRORS = 5;
const MAX_TOOL_CHARS = 12000;
const MAX_MENTION_CHARS = 18000;
const MAX_SERIES_IN_TOOL = 25;
const MAX_RANGE_POINTS = 16;

const SEVERITY_RANK = {
  critical: 4,
  crit: 4,
  fatal: 4,
  emergency: 4,
  p1: 4,
  sev1: 4,
  error: 3,
  high: 3,
  major: 3,
  p2: 3,
  sev2: 3,
  warning: 2,
  warn: 2,
  medium: 2,
  moderate: 2,
  p3: 2,
  sev3: 2,
  info: 1,
  low: 1,
  minor: 1,
  p4: 1,
  sev4: 1,
};

const SERVICE_LABEL_KEYS = [
  "service",
  "service_name",
  "app",
  "application",
  "job",
  "container",
  "pod",
  "namespace",
];

const FALLBACK_LOKI_SELECTORS = [
  '{job=~".+"}',
  '{service_name=~".+"}',
  '{service=~".+"}',
  '{app=~".+"}',
  '{container=~".+"}',
];

const ERROR_LEVEL_LOKI_REGEX = "(?i)(error|err|fatal|crit|critical|panic|emerg|emergency|alert)";
const ERROR_TEXT_LOKI_REGEX =
  "(?i)(error|exception|panic|fatal|crit|critical|traceback|stacktrace|stack_trace|unhandled|econnrefused|timed? ?out)";

const CYRILLIC_TO_LATIN = {
  а: "a",
  б: "b",
  в: "v",
  г: "g",
  д: "d",
  е: "e",
  ё: "yo",
  ж: "zh",
  з: "z",
  и: "i",
  й: "y",
  к: "k",
  л: "l",
  м: "m",
  н: "n",
  о: "o",
  п: "p",
  р: "r",
  с: "s",
  т: "t",
  у: "u",
  ф: "f",
  х: "kh",
  ц: "ts",
  ч: "ch",
  ш: "sh",
  щ: "shch",
  ъ: "",
  ы: "y",
  ь: "",
  э: "e",
  ю: "yu",
  я: "ya",
};

const MAX_RULE_VALUE_QUERIES = 15;

/** @type {{ items: Array<Record<string, any>>, fetchedAt: number, grafanaUrl: string, hasMetricValues: boolean }} */
let alertsCache = {
  items: [],
  fetchedAt: 0,
  grafanaUrl: "",
  hasMetricValues: false,
};

function createProdError(code, message, detail) {
  const err = new Error(message);
  err.code = code;
  if (detail !== undefined) err.detail = detail;
  return err;
}

function serializeError(err, token) {
  const code = err && typeof err.code === "string" ? err.code : "UNKNOWN";
  const rawMessage = err && err.message ? String(err.message) : String(err || "Unknown error");
  const rawDetail = err && err.detail ? String(err.detail) : undefined;
  const result = {
    code,
    message: sanitizeSecrets(rawMessage, token),
  };
  if (rawDetail) {
    result.detail = sanitizeSecrets(rawDetail, token);
  }
  return result;
}

function sanitizeSecrets(text, token) {
  let out = String(text ?? "");
  if (token && token.length >= 4) {
    out = out.split(token).join("[REDACTED]");
  }
  out = out.replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer [REDACTED]");
  out = out.replace(/\bglsa_[A-Za-z0-9_]+\b/g, "[REDACTED]");
  return out;
}

// Чистит от секретов все строки в значении, включая ключи объектов.
// Через неё проходит всё, что уходит агенту: ответы инструментов, упоминания, запрос разбора.
function redactDeep(value, token, depth) {
  const level = depth || 0;
  if (typeof value === "string") return sanitizeSecrets(value, token);
  if (level > 20 || value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map((item) => redactDeep(item, token, level + 1));
  const out = {};
  const keys = Object.keys(value);
  for (let i = 0; i < keys.length; i += 1) {
    out[sanitizeSecrets(keys[i], token)] = redactDeep(value[keys[i]], token, level + 1);
  }
  return out;
}

function normalizeBaseUrl(raw) {
  const trimmed = typeof raw === "string" ? raw.trim() : "";
  const value = trimmed || DEFAULT_GRAFANA_URL;
  return value.replace(/\/+$/, "");
}

function parseHttpOrigin(url) {
  const match = /^https?:\/\/([^/?#]+)/i.exec(url);
  if (!match) return null;
  const host = match[1].trim();
  if (!host || /\s/.test(host)) return null;
  return host;
}

function normalizeSettings(raw) {
  const obj = raw && typeof raw === "object" ? raw : {};
  return {
    grafanaUrl: normalizeBaseUrl(obj.grafanaUrl),
    metricsDatasourceUid:
      typeof obj.metricsDatasourceUid === "string" && obj.metricsDatasourceUid.trim()
        ? obj.metricsDatasourceUid.trim()
        : DEFAULT_METRICS_UID,
    logsDatasourceUid:
      typeof obj.logsDatasourceUid === "string" && obj.logsDatasourceUid.trim()
        ? obj.logsDatasourceUid.trim()
        : DEFAULT_LOGS_UID,
  };
}

async function getSettings(ctx) {
  try {
    const raw = await ctx.settings.get();
    return normalizeSettings(raw);
  } catch (_e) {
    return normalizeSettings(null);
  }
}

// Токен хранится вместе с адресом Grafana, для которого его ввели:
// { "url": "<grafanaUrl>", "token": "<токен>" }. Токен уходит только на этот адрес.
// Старый формат (голая строка без адреса) не используется: такой токен надо ввести заново.
function grafanaUrlKey(url) {
  return normalizeBaseUrl(url).toLowerCase();
}

async function readStoredToken(ctx) {
  let raw = null;
  try {
    raw = await ctx.secrets.get(TOKEN_SECRET_KEY);
  } catch (_e) {
    raw = null;
  }
  if (typeof raw !== "string" || !raw.trim()) return { url: "", token: "" };
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && typeof parsed.token === "string") {
      return {
        url: typeof parsed.url === "string" ? parsed.url : "",
        token: parsed.token.trim(),
      };
    }
  } catch (_e) {
    // старый формат
  }
  return { url: "", token: raw.trim() };
}

async function storeToken(ctx, grafanaUrl, token) {
  await ctx.secrets.set(TOKEN_SECRET_KEY, JSON.stringify({ url: grafanaUrlKey(grafanaUrl), token }));
}

// Токен для запросов: только если он сохранён для текущего адреса Grafana.
async function getToken(ctx, settings) {
  const current = settings || (await getSettings(ctx));
  const stored = await readStoredToken(ctx);
  if (!stored.token || !stored.url) return "";
  return stored.url === grafanaUrlKey(current.grafanaUrl) ? stored.token : "";
}

// Токен для очистки ответов: любой сохранённый, даже от другого адреса.
async function getRedactionToken(ctx) {
  const stored = await readStoredToken(ctx);
  return stored.token;
}

function fnv1aHex(input) {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  const unsigned = hash >>> 0;
  let hex = unsigned.toString(16);
  while (hex.length < 8) hex = "0" + hex;
  return hex;
}

function transliterateCyrillic(input) {
  const str = String(input || "");
  let out = "";
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    const lower = ch.toLowerCase();
    if (Object.prototype.hasOwnProperty.call(CYRILLIC_TO_LATIN, lower)) {
      out += CYRILLIC_TO_LATIN[lower];
    } else {
      out += ch;
    }
  }
  return out;
}

function makeAlertId(name, labels) {
  const ascii = transliterateCyrillic(name || "alert")
    .replace(/[^a-zA-Z0-9._-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^[-.]+|[-.]+$/g, "");
  const slug = (ascii.slice(0, 60).replace(/[-.]+$/, "") || "alert");
  const keys = Object.keys(labels || {}).sort();
  const canonical = keys.map((k) => `${k}=${labels[k]}`).join("|");
  const hash = fnv1aHex(`${name}|${canonical}`);
  return `${slug}-${hash}`;
}

function normalizeSeverity(raw) {
  const value = String(raw || "").trim();
  if (!value) return "warning";
  return value.toLowerCase();
}

function getSeverityRank(severity) {
  const key = normalizeSeverity(severity);
  return Object.prototype.hasOwnProperty.call(SEVERITY_RANK, key) ? SEVERITY_RANK[key] : 2;
}

function clampNumber(value, fallback, min, max) {
  const num = Number(value);
  if (!Number.isFinite(num)) return fallback;
  return Math.min(max, Math.max(min, num));
}

function parseStepToMs(step, defaultMs) {
  if (typeof step === "number" && Number.isFinite(step) && step > 0) {
    return Math.max(1000, Math.round(step * 1000));
  }
  if (typeof step !== "string" || !step.trim()) return defaultMs;
  const match = /^\s*(\d+(?:\.\d+)?)\s*(ms|s|m|h|d)?\s*$/i.exec(step);
  if (!match) return defaultMs;
  const amount = Number(match[1]);
  const unit = (match[2] || "s").toLowerCase();
  const mult =
    unit === "ms"
      ? 1
      : unit === "s"
        ? 1000
        : unit === "m"
          ? 60000
          : unit === "h"
            ? 3600000
            : 86400000;
  return Math.max(1000, Math.round(amount * mult));
}

function chooseStepMs(minutes) {
  const rawMs = Math.round((minutes * 60 * 1000) / 16);
  const presets = [15000, 30000, 60000, 120000, 300000, 600000, 900000, 1800000, 3600000];
  for (let i = 0; i < presets.length; i += 1) {
    if (presets[i] >= rawMs) return presets[i];
  }
  return 3600000;
}

function formatDurationShort(durationSec, lang) {
  if (durationSec === null || durationSec === undefined || !Number.isFinite(durationSec)) {
    return lang === "en" ? "unknown" : "неизвестно";
  }
  const sec = Math.max(0, Math.floor(durationSec));
  if (sec < 60) {
    return lang === "en" ? `${sec}s` : `${sec} с`;
  }
  const mins = Math.floor(sec / 60);
  if (mins < 60) {
    return lang === "en" ? `${mins}m` : `${mins} мин`;
  }
  const hours = Math.floor(mins / 60);
  const remMins = mins % 60;
  if (hours < 24) {
    if (lang === "en") return remMins ? `${hours}h ${remMins}m` : `${hours}h`;
    return remMins ? `${hours} ч ${remMins} мин` : `${hours} ч`;
  }
  const days = Math.floor(hours / 24);
  const remHours = hours % 24;
  if (lang === "en") return remHours ? `${days}d ${remHours}h` : `${days}d`;
  return remHours ? `${days} д ${remHours} ч` : `${days} д`;
}

function pad2(n) {
  return n < 10 ? "0" + n : String(n);
}

function formatTimeHms(tsMs) {
  if (!Number.isFinite(tsMs)) return "--:--:--";
  const d = new Date(tsMs);
  if (Number.isNaN(d.getTime())) return "--:--:--";
  return `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())}Z`;
}

function formatNumberCompact(value) {
  if (value === null || value === undefined || typeof value !== "number" || !Number.isFinite(value)) {
    return String(value);
  }
  const abs = Math.abs(value);
  if (abs === 0) return "0";
  if (Number.isInteger(value) && abs < 1e9) return String(value);
  if (abs >= 1000) return value.toFixed(1).replace(/\.0$/, "");
  if (abs >= 1) return value.toFixed(3).replace(/\.?0+$/, "");
  if (abs >= 0.001) return value.toFixed(4).replace(/\.?0+$/, "");
  return value.toExponential(2);
}

function formatAlertMetricValue(value, lang) {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return null;
  }
  const abs = Math.abs(value);
  let formatted;
  if (abs === 0) {
    formatted = "0";
  } else if (Number.isInteger(value) && abs < 1e9) {
    formatted = String(value);
  } else if (abs >= 100) {
    formatted = value.toFixed(1).replace(/\.0$/, "");
  } else if (abs >= 0.01) {
    formatted = value.toFixed(2).replace(/\.?0+$/, "");
  } else if (abs >= 0.001) {
    formatted = value.toFixed(3).replace(/\.?0+$/, "");
  } else if (abs >= 0.0001) {
    formatted = value.toFixed(4).replace(/\.?0+$/, "");
  } else {
    formatted = value.toExponential(2);
  }
  return lang === "en" ? formatted : formatted.replace(".", ",");
}

function truncateText(text, maxLen) {
  const s = String(text ?? "");
  if (s.length <= maxLen) return s;
  return s.slice(0, Math.max(0, maxLen - 3)) + "...";
}

function escapeLogqlString(value) {
  return String(value ?? "")
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"')
    .replace(/\n/g, "\\n");
}

function extractErrorMessageFromBody(body) {
  if (!body || typeof body !== "string") return "";
  try {
    const parsed = JSON.parse(body);
    if (parsed && typeof parsed === "object") {
      if (typeof parsed.message === "string" && parsed.message.trim()) return parsed.message.trim();
      if (typeof parsed.error === "string" && parsed.error.trim()) return parsed.error.trim();
      if (parsed.results && typeof parsed.results === "object") {
        const keys = Object.keys(parsed.results);
        for (let i = 0; i < keys.length; i += 1) {
          const item = parsed.results[keys[i]];
          if (item && typeof item.error === "string" && item.error.trim()) {
            return item.error.trim();
          }
        }
      }
    }
  } catch (_e) {
    // plain text body
  }
  return truncateText(body.trim(), 240);
}

async function grafanaRequest(ctx, path, options) {
  const opts = options || {};
  const settings = opts.settings || (await getSettings(ctx));
  const token =
    opts.tokenOverride !== undefined ? String(opts.tokenOverride || "").trim() : await getToken(ctx, settings);

  if (!token) {
    throw createProdError(
      "NO_TOKEN",
      "Не задан токен сервисного аккаунта Grafana. Введите токен в панели плагина «Прод»."
    );
  }

  const host = parseHttpOrigin(settings.grafanaUrl);
  if (!host) {
    throw createProdError(
      "INVALID_URL",
      `Некорректный адрес Grafana: ${settings.grafanaUrl}. Укажите URL с http:// или https://.`,
      settings.grafanaUrl
    );
  }

  const url = `${settings.grafanaUrl}${path}`;
  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: "application/json",
  };
  let body;
  if (opts.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = typeof opts.body === "string" ? opts.body : JSON.stringify(opts.body);
  }

  let response;
  try {
    response = await ctx.http.fetch(url, {
      method: opts.method || "GET",
      headers,
      body,
      timeoutMs: opts.timeoutMs || 15000,
    });
  } catch (err) {
    const rawMsg = sanitizeSecrets(err && err.message ? err.message : String(err || ""), token);
    if (/permission|denied|not allowed|forbidden host|disallowed/i.test(rawMsg)) {
      throw createProdError(
        "NETWORK_PERMISSION",
        `Нет сетевого разрешения для ${host}. Добавьте "network:${host}" в permissions файла koda-plugin.json.`,
        host
      );
    }
    throw createProdError(
      "GRAFANA_UNREACHABLE",
      `Grafana недоступна по адресу ${settings.grafanaUrl}. Проверьте, что сервер запущен и адрес в настройках указан верно.`,
      settings.grafanaUrl
    );
  }

  const status = Number(response && response.status);
  const respBody = typeof response.body === "string" ? response.body : "";

  if (status === 401) {
    throw createProdError(
      "INVALID_TOKEN",
      "Токен не подходит (HTTP 401). Проверьте токен сервисного аккаунта Grafana и сохраните его заново."
    );
  }
  if (status === 403) {
    throw createProdError(
      "FORBIDDEN",
      "У токена недостаточно прав (HTTP 403). Нужны права на чтение алертов и источников данных в Grafana."
    );
  }

  if (status >= 400) {
    const serverMsg = sanitizeSecrets(extractErrorMessageFromBody(respBody), token);
    if (status === 404 || /data\s*source.*not\s*found|datasource.*not\s*found/i.test(serverMsg)) {
      if (opts.datasourceUid) {
        throw createProdError(
          "DATASOURCE_NOT_FOUND",
          `Источник данных "${opts.datasourceUid}" не найден в Grafana. Проверьте UID источника в настройках плагина.`,
          opts.datasourceUid
        );
      }
      throw createProdError(
        "HTTP_ERROR",
        `Grafana вернула HTTP 404 для ${path}.${serverMsg ? " " + serverMsg : ""}`,
        serverMsg
      );
    }
    if (status === 400) {
      throw createProdError(
        "QUERY_ERROR",
        serverMsg ? `Ошибка запроса Grafana: ${serverMsg}` : "Grafana отклонила запрос (HTTP 400).",
        serverMsg
      );
    }
    throw createProdError(
      "HTTP_ERROR",
      `Grafana вернула ошибку HTTP ${status}.${serverMsg ? " " + serverMsg : ""}`,
      serverMsg
    );
  }

  try {
    return JSON.parse(respBody || "{}");
  } catch (_e) {
    throw createProdError(
      "INVALID_RESPONSE",
      `Grafana по адресу ${settings.grafanaUrl} вернула некорректный JSON. Проверьте адрес сервера.`,
      settings.grafanaUrl
    );
  }
}

function normalizeAlert(raw) {
  if (!raw || typeof raw !== "object") return null;
  const rawLabels = raw.labels && typeof raw.labels === "object" ? raw.labels : {};
  const rawAnnotations = raw.annotations && typeof raw.annotations === "object" ? raw.annotations : {};

  /** @type {Record<string, string>} */
  const labels = {};
  const labelKeys = Object.keys(rawLabels);
  for (let i = 0; i < labelKeys.length; i += 1) {
    const k = labelKeys[i];
    const v = rawLabels[k];
    if (v !== null && v !== undefined && String(v).trim() !== "") {
      labels[k] = String(v).trim();
    }
  }

  const state = String(raw.state || "firing").trim().toLowerCase();
  if (state === "inactive" || state === "normal" || state === "resolved" || state === "ok") {
    return null;
  }

  const name =
    labels.alertname ||
    (typeof rawAnnotations.summary === "string" && rawAnnotations.summary.trim()) ||
    (typeof raw.name === "string" && raw.name.trim()) ||
    "Alert";

  const summary = typeof rawAnnotations.summary === "string" ? rawAnnotations.summary.trim() : "";
  const descRaw =
    typeof rawAnnotations.description === "string"
      ? rawAnnotations.description.trim()
      : typeof rawAnnotations.message === "string"
        ? rawAnnotations.message.trim()
        : "";
  const description = descRaw || summary;

  const severity = normalizeSeverity(labels.severity || labels.priority || labels.level || "warning");

  let activeAt = null;
  let activeMs = null;
  let durationSec = null;
  if (typeof raw.activeAt === "string" && raw.activeAt.trim()) {
    const parsed = Date.parse(raw.activeAt);
    if (Number.isFinite(parsed)) {
      activeAt = raw.activeAt.trim();
      activeMs = parsed;
      durationSec = Math.max(0, Math.floor((Date.now() - parsed) / 1000));
    }
  }

  return {
    id: makeAlertId(name, labels),
    name,
    summary,
    description,
    severity,
    severityRank: getSeverityRank(severity),
    state,
    activeAt,
    activeMs,
    durationSec,
    metricValue: null,
    labels,
  };
}

function refreshAlertDurations(items) {
  const now = Date.now();
  return items.map((item) => ({
    ...item,
    durationSec: item.activeMs !== null ? Math.max(0, Math.floor((now - item.activeMs) / 1000)) : null,
  }));
}

function alertSignatureWithoutMeta(name, labels) {
  const skip = {
    grafana_folder: true,
    __alert_rule_uid__: true,
    rulename: true,
  };
  const keys = Object.keys(labels || {}).sort();
  const parts = [];
  for (let i = 0; i < keys.length; i += 1) {
    const k = keys[i];
    if (skip[k]) continue;
    const v = labels[k];
    if (v !== null && v !== undefined && String(v).trim() !== "") {
      parts.push(`${k}=${String(v).trim()}`);
    }
  }
  return `${String(name || "")}|${parts.join("|")}`;
}

function pickRuleDatasourceUid(rule, settings) {
  const list = Array.isArray(rule && rule.queriedDatasourceUIDs) ? rule.queriedDatasourceUIDs : [];
  for (let i = 0; i < list.length; i += 1) {
    const uid = typeof list[i] === "string" ? list[i].trim() : "";
    if (uid && uid !== "__expr__") return uid;
  }
  return settings.metricsDatasourceUid;
}

function pickMetricValueForAlert(seriesList, alertLabels) {
  if (!Array.isArray(seriesList) || !seriesList.length) return null;
  const valid = [];
  for (let i = 0; i < seriesList.length; i += 1) {
    if (seriesList[i] && Array.isArray(seriesList[i].points) && seriesList[i].points.length > 0) {
      valid.push(seriesList[i]);
    }
  }
  if (!valid.length) return null;
  if (valid.length === 1) {
    const pts = valid[0].points;
    return pts[pts.length - 1][1];
  }

  const labels = alertLabels && typeof alertLabels === "object" ? alertLabels : {};
  let bestSeries = null;
  let bestConflicts = Infinity;
  let bestMatches = -1;

  for (let i = 0; i < valid.length; i += 1) {
    const s = valid[i];
    const sLabels = s.labels && typeof s.labels === "object" ? s.labels : {};
    const keys = Object.keys(sLabels);
    let matches = 0;
    let conflicts = 0;
    for (let j = 0; j < keys.length; j += 1) {
      const k = keys[j];
      if (k === "__name__") continue;
      if (labels[k] !== undefined) {
        if (String(labels[k]) === String(sLabels[k])) matches += 1;
        else conflicts += 1;
      }
    }
    if (conflicts < bestConflicts || (conflicts === bestConflicts && matches > bestMatches)) {
      bestConflicts = conflicts;
      bestMatches = matches;
      bestSeries = s;
    }
  }

  if (!bestSeries || (bestConflicts > 0 && bestMatches <= 0)) return null;
  const pts = bestSeries.points;
  return pts[pts.length - 1][1];
}

async function evaluateRuleQueryInstant(ctx, datasourceUid, expr, settings, tokenOverride) {
  const toMs = Date.now();
  const fromMs = toMs - 5 * 60 * 1000;
  const isLogsDs = datasourceUid === settings.logsDatasourceUid;
  const queryObj = isLogsDs
    ? {
        refId: "A",
        datasource: { uid: datasourceUid },
        expr,
        queryType: "instant",
      }
    : {
        refId: "A",
        datasource: { uid: datasourceUid },
        expr,
        instant: true,
        range: false,
        format: "time_series",
        intervalMs: 15000,
        maxDataPoints: 1,
      };

  const payload = await grafanaRequest(ctx, "/api/ds/query", {
    method: "POST",
    settings,
    datasourceUid,
    tokenOverride,
    timeoutMs: 6000,
    body: {
      from: String(fromMs),
      to: String(toMs),
      queries: [queryObj],
    },
  });

  const result = payload && payload.results && payload.results.A;
  if (!result || result.error) return [];
  const frames = Array.isArray(result.frames) ? result.frames : [];
  return extractMetricSeriesFromFrames(frames);
}

async function enrichAlertsWithMetricValues(ctx, items, settings, tokenOverride) {
  if (!Array.isArray(items) || !items.length) return;

  let rulesPayload;
  try {
    rulesPayload = await grafanaRequest(ctx, "/api/prometheus/grafana/api/v1/rules", {
      method: "GET",
      settings,
      tokenOverride,
      timeoutMs: 8000,
    });
  } catch (_err) {
    return;
  }

  const groups =
    rulesPayload && rulesPayload.data && Array.isArray(rulesPayload.data.groups)
      ? rulesPayload.data.groups
      : [];
  if (!groups.length) return;

  /** @type {Record<string, { expr: string, datasourceUid: string }>} */
  const byAlertId = {};
  /** @type {Record<string, { expr: string, datasourceUid: string }>} */
  const bySig = {};
  /** @type {Record<string, { expr: string, datasourceUid: string }>} */
  const byRuleName = {};

  for (let g = 0; g < groups.length; g += 1) {
    const group = groups[g];
    const rules = group && Array.isArray(group.rules) ? group.rules : [];
    for (let r = 0; r < rules.length; r += 1) {
      const rule = rules[r];
      if (!rule || typeof rule !== "object") continue;
      const expr = typeof rule.query === "string" ? rule.query.trim() : "";
      if (!expr) continue;

      const info = {
        expr,
        datasourceUid: pickRuleDatasourceUid(rule, settings),
      };

      const ruleName = typeof rule.name === "string" ? rule.name.trim() : "";
      if (ruleName && !byRuleName[ruleName]) {
        byRuleName[ruleName] = info;
      }

      const ruleAlerts = Array.isArray(rule.alerts) ? rule.alerts : [];
      for (let a = 0; a < ruleAlerts.length; a += 1) {
        const ra = ruleAlerts[a];
        if (!ra || typeof ra !== "object") continue;
        const rawLabels = ra.labels && typeof ra.labels === "object" ? ra.labels : {};
        /** @type {Record<string, string>} */
        const cleanLabels = {};
        const lKeys = Object.keys(rawLabels);
        for (let k = 0; k < lKeys.length; k += 1) {
          const key = lKeys[k];
          const val = rawLabels[key];
          if (val !== null && val !== undefined && String(val).trim() !== "") {
            cleanLabels[key] = String(val).trim();
          }
        }
        const raName = cleanLabels.alertname || ruleName || "Alert";
        byAlertId[makeAlertId(raName, cleanLabels)] = info;
        bySig[alertSignatureWithoutMeta(raName, cleanLabels)] = info;
      }
    }
  }

  /** @type {Array<{ alert: Record<string, any>, queryKey: string }>} */
  const matched = [];
  /** @type {Record<string, { datasourceUid: string, expr: string }>} */
  const uniqueQueries = {};
  const queryKeys = [];

  for (let i = 0; i < items.length; i += 1) {
    const alert = items[i];
    const info =
      byAlertId[alert.id] ||
      bySig[alertSignatureWithoutMeta(alert.name, alert.labels)] ||
      byRuleName[alert.name];
    if (!info) continue;

    const queryKey = `${info.datasourceUid}\0${info.expr}`;
    if (!uniqueQueries[queryKey]) {
      if (queryKeys.length >= MAX_RULE_VALUE_QUERIES) continue;
      uniqueQueries[queryKey] = info;
      queryKeys.push(queryKey);
    }
    matched.push({ alert, queryKey });
  }

  if (!queryKeys.length) return;

  /** @type {Record<string, Array<Record<string, any>>>} */
  const seriesByQueryKey = {};
  await Promise.all(
    queryKeys.map(async (queryKey) => {
      const q = uniqueQueries[queryKey];
      try {
        seriesByQueryKey[queryKey] = await evaluateRuleQueryInstant(
          ctx,
          q.datasourceUid,
          q.expr,
          settings,
          tokenOverride
        );
      } catch (_err) {
        seriesByQueryKey[queryKey] = [];
      }
    })
  );

  for (let i = 0; i < matched.length; i += 1) {
    const { alert, queryKey } = matched[i];
    const val = pickMetricValueForAlert(seriesByQueryKey[queryKey], alert.labels);
    if (typeof val === "number" && Number.isFinite(val)) {
      alert.metricValue = val;
    }
  }
}

async function fetchAlerts(ctx, options) {
  const opts = options || {};
  const settings = opts.settings || (await getSettings(ctx));
  const includeMetricValues = opts.includeMetricValues !== false;

  if (
    opts.allowCache &&
    alertsCache.fetchedAt > 0 &&
    alertsCache.grafanaUrl === settings.grafanaUrl &&
    Date.now() - alertsCache.fetchedAt <= ALERT_CACHE_TTL_MS &&
    (!includeMetricValues || alertsCache.hasMetricValues)
  ) {
    return {
      items: refreshAlertDurations(alertsCache.items),
      fetchedAt: alertsCache.fetchedAt,
      settings,
    };
  }

  const payload = await grafanaRequest(ctx, "/api/prometheus/grafana/api/v1/alerts", {
    method: "GET",
    settings,
    tokenOverride: opts.tokenOverride,
    timeoutMs: opts.timeoutMs || 15000,
  });

  const rawList =
    payload && payload.data && Array.isArray(payload.data.alerts)
      ? payload.data.alerts
      : Array.isArray(payload && payload.alerts)
        ? payload.alerts
        : [];

  const items = [];
  for (let i = 0; i < rawList.length; i += 1) {
    const normalized = normalizeAlert(rawList[i]);
    if (normalized) items.push(normalized);
  }

  items.sort((a, b) => {
    const aFiring = a.state === "firing" ? 1 : 0;
    const bFiring = b.state === "firing" ? 1 : 0;
    if (aFiring !== bFiring) return bFiring - aFiring;
    if (a.severityRank !== b.severityRank) return b.severityRank - a.severityRank;
    const aTime = a.activeMs || 0;
    const bTime = b.activeMs || 0;
    if (aTime !== bTime) return bTime - aTime;
    return a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
  });

  if (includeMetricValues && items.length > 0) {
    await enrichAlertsWithMetricValues(ctx, items, settings, opts.tokenOverride);
  }

  const fetchedAt = Date.now();
  if (opts.tokenOverride === undefined) {
    alertsCache = {
      items,
      fetchedAt,
      grafanaUrl: settings.grafanaUrl,
      hasMetricValues: includeMetricValues,
    };
  }

  return { items, fetchedAt, settings };
}

function formatLabelsInline(labels, skipKeys) {
  if (!labels || typeof labels !== "object") return "";
  const skip = skipKeys || {};
  const parts = [];
  const keys = Object.keys(labels).sort();
  for (let i = 0; i < keys.length; i += 1) {
    const k = keys[i];
    if (skip[k]) continue;
    const v = labels[k];
    if (v === null || v === undefined || String(v) === "") continue;
    parts.push(`${k}=${v}`);
  }
  return parts.join(", ");
}

function checkDsResultError(payload, datasourceUid, token) {
  const result = payload && payload.results && payload.results.A;
  if (!result) return null;
  if (result.error) {
    const msg = sanitizeSecrets(String(result.error), token);
    if (/data\s*source.*not\s*found|datasource.*not\s*found/i.test(msg)) {
      throw createProdError(
        "DATASOURCE_NOT_FOUND",
        `Источник данных "${datasourceUid}" не найден в Grafana. Проверьте UID источника в настройках плагина.`,
        datasourceUid
      );
    }
    throw createProdError("QUERY_ERROR", `Ошибка запроса: ${msg}`, msg);
  }
  return result;
}

function extractMetricSeriesFromFrames(frames) {
  const series = [];
  if (!Array.isArray(frames)) return series;

  for (let f = 0; f < frames.length; f += 1) {
    const frame = frames[f];
    const fields = frame && frame.schema && Array.isArray(frame.schema.fields) ? frame.schema.fields : [];
    const values = frame && frame.data && Array.isArray(frame.data.values) ? frame.data.values : [];
    if (!fields.length || !values.length) continue;

    let timeIndex = -1;
    for (let i = 0; i < fields.length; i += 1) {
      if (fields[i] && (fields[i].type === "time" || fields[i].name === "Time" || fields[i].name === "ts")) {
        timeIndex = i;
        break;
      }
    }
    const times = timeIndex >= 0 && Array.isArray(values[timeIndex]) ? values[timeIndex] : [];

    for (let i = 0; i < fields.length; i += 1) {
      if (i === timeIndex) continue;
      const field = fields[i];
      if (!field) continue;
      if (field.type && field.type !== "number") continue;
      const col = Array.isArray(values[i]) ? values[i] : [];
      const points = [];
      for (let row = 0; row < col.length; row += 1) {
        const val = col[row];
        if (typeof val !== "number" || !Number.isFinite(val)) continue;
        const ts = row < times.length ? Number(times[row]) : NaN;
        points.push([Number.isFinite(ts) ? ts : null, val]);
      }

      const labels = field.labels && typeof field.labels === "object" ? field.labels : {};
      const metricName =
        (field.config && field.config.displayNameFromDS) ||
        labels.__name__ ||
        (frame.schema && frame.schema.name) ||
        field.name ||
        "series";

      const extraLabels = formatLabelsInline(labels, { __name__: true });
      const label =
        extraLabels && metricName.indexOf("{") === -1 ? `${metricName}{${extraLabels}}` : metricName;

      series.push({
        label,
        labels,
        points,
      });
    }
  }

  return series;
}

function downsamplePoints(points, maxPoints) {
  if (points.length <= maxPoints) return points;
  const out = [];
  const lastIdx = points.length - 1;
  for (let i = 0; i < maxPoints; i += 1) {
    const idx = Math.round((i * lastIdx) / (maxPoints - 1));
    out.push(points[idx]);
  }
  return out;
}

async function runMetricsQuery(ctx, args) {
  const expr = typeof args.expr === "string" ? args.expr.trim() : "";
  if (!expr) {
    throw createProdError("QUERY_ERROR", "Не указан параметр expr (PromQL-выражение).");
  }
  const settings = await getSettings(ctx);
  const datasourceUid =
    typeof args.datasourceUid === "string" && args.datasourceUid.trim()
      ? args.datasourceUid.trim()
      : settings.metricsDatasourceUid;
  const mode = args.type === "range" ? "range" : "instant";
  const minutes = clampNumber(args.minutes, 15, 1, 1440);
  const toMs = Date.now();
  const fromMs = toMs - Math.round(minutes * 60 * 1000);
  const intervalMs = parseStepToMs(args.step, chooseStepMs(minutes));

  const payload = await grafanaRequest(ctx, "/api/ds/query", {
    method: "POST",
    settings,
    datasourceUid,
    body: {
      from: String(fromMs),
      to: String(toMs),
      queries: [
        {
          refId: "A",
          datasource: { uid: datasourceUid },
          expr,
          instant: mode === "instant",
          range: mode === "range",
          format: "time_series",
          intervalMs,
          maxDataPoints: mode === "instant" ? 1 : 60,
        },
      ],
    },
  });

  const token = await getRedactionToken(ctx);
  const result = checkDsResultError(payload, datasourceUid, token);
  const frames = result && Array.isArray(result.frames) ? result.frames : [];
  const allSeries = extractMetricSeriesFromFrames(frames);

  if (!allSeries.length) {
    return {
      content: `PromQL (${mode}, uid=${datasourceUid}): ${expr}\nРезультат пустой (нет рядов данных).`,
      structured: { mode, datasourceUid, expr, seriesCount: 0, series: [] },
    };
  }

  const shownSeries = allSeries.slice(0, MAX_SERIES_IN_TOOL);
  const lines = [
    `PromQL (${mode}${mode === "range" ? `, last ${minutes}m, step ${Math.round(intervalMs / 1000)}s` : ""}, uid=${datasourceUid}): ${expr}`,
    `Серий: ${allSeries.length}${allSeries.length > shownSeries.length ? ` (показаны первые ${shownSeries.length})` : ""}`,
  ];
  const structuredSeries = [];

  for (let i = 0; i < shownSeries.length; i += 1) {
    const s = shownSeries[i];
    if (!s.points.length) {
      lines.push(`- ${s.label}: no data`);
      structuredSeries.push({ label: s.label, points: 0 });
      continue;
    }

    if (mode === "instant") {
      const last = s.points[s.points.length - 1];
      const tsStr = last[0] !== null ? ` @ ${formatTimeHms(last[0])}` : "";
      lines.push(`- ${s.label} = ${formatNumberCompact(last[1])}${tsStr}`);
      structuredSeries.push({ label: s.label, value: last[1], tsMs: last[0] });
    } else {
      let min = Infinity;
      let max = -Infinity;
      let sum = 0;
      for (let p = 0; p < s.points.length; p += 1) {
        const v = s.points[p][1];
        if (v < min) min = v;
        if (v > max) max = v;
        sum += v;
      }
      const avg = sum / s.points.length;
      const first = s.points[0][1];
      const last = s.points[s.points.length - 1][1];
      const sampled = downsamplePoints(s.points, MAX_RANGE_POINTS);
      const ptsText = sampled
        .map((pt) => `${pt[0] !== null ? formatTimeHms(pt[0]) : "?"}=${formatNumberCompact(pt[1])}`)
        .join(", ");

      lines.push(
        `- ${s.label}: last=${formatNumberCompact(last)}, min=${formatNumberCompact(min)}, max=${formatNumberCompact(max)}, avg=${formatNumberCompact(avg)} (${s.points.length} pts)`
      );
      lines.push(`  [${ptsText}]`);
      structuredSeries.push({
        label: s.label,
        count: s.points.length,
        first,
        last,
        min,
        max,
        avg,
      });
    }
  }

  return {
    content: truncateText(lines.join("\n"), MAX_TOOL_CHARS),
    structured: {
      mode,
      datasourceUid,
      expr,
      seriesCount: allSeries.length,
      series: structuredSeries,
    },
  };
}

function extractLogsFromFrames(frames) {
  const entries = [];
  if (!Array.isArray(frames)) return entries;

  for (let f = 0; f < frames.length; f += 1) {
    const frame = frames[f];
    const fields = frame && frame.schema && Array.isArray(frame.schema.fields) ? frame.schema.fields : [];
    const values = frame && frame.data && Array.isArray(frame.data.values) ? frame.data.values : [];
    if (!fields.length || !values.length) continue;

    let timeIndex = -1;
    let lineIndex = -1;
    let labelsFieldIndex = -1;

    for (let i = 0; i < fields.length; i += 1) {
      const field = fields[i];
      if (!field) continue;
      const fname = String(field.name || "").toLowerCase();
      if (timeIndex < 0 && (field.type === "time" || fname === "time" || fname === "ts" || fname === "timestamp")) {
        timeIndex = i;
      }
      if (fname === "labels" && (field.type === "other" || !field.type)) {
        labelsFieldIndex = i;
      }
      if (fname === "line" || fname === "body" || fname === "message" || fname === "log") {
        lineIndex = i;
      }
    }

    if (lineIndex < 0) {
      for (let i = 0; i < fields.length; i += 1) {
        const field = fields[i];
        if (!field) continue;
        const fname = String(field.name || "").toLowerCase();
        if (field.type === "string" && fname !== "id" && fname !== "tsns" && fname !== "ts") {
          lineIndex = i;
          break;
        }
      }
    }

    if (lineIndex < 0) continue;

    const lineCol = Array.isArray(values[lineIndex]) ? values[lineIndex] : [];
    const timeCol = timeIndex >= 0 && Array.isArray(values[timeIndex]) ? values[timeIndex] : [];
    const labelsCol = labelsFieldIndex >= 0 && Array.isArray(values[labelsFieldIndex]) ? values[labelsFieldIndex] : [];
    const staticLabels =
      fields[lineIndex] && fields[lineIndex].labels && typeof fields[lineIndex].labels === "object"
        ? fields[lineIndex].labels
        : {};

    for (let row = 0; row < lineCol.length; row += 1) {
      const rawLine = lineCol[row];
      if (rawLine === null || rawLine === undefined) continue;
      const line = String(rawLine);
      const tsVal = row < timeCol.length ? Number(timeCol[row]) : NaN;
      const tsMs = Number.isFinite(tsVal) ? tsVal : null;
      const rowLabels =
        row < labelsCol.length && labelsCol[row] && typeof labelsCol[row] === "object"
          ? labelsCol[row]
          : staticLabels;

      entries.push({
        tsMs,
        labels: rowLabels,
        line,
      });
    }
  }

  return entries;
}

function pickCompactLogLabels(labels) {
  if (!labels || typeof labels !== "object") return "";
  const preferred = ["service", "service_name", "app", "job", "level", "severity", "container", "pod", "env"];
  const picked = {};
  let count = 0;
  for (let i = 0; i < preferred.length && count < 4; i += 1) {
    const k = preferred[i];
    if (labels[k] !== undefined && labels[k] !== null && String(labels[k]).trim() !== "") {
      picked[k] = String(labels[k]).trim();
      count += 1;
    }
  }
  if (!count) {
    const keys = Object.keys(labels).sort();
    for (let i = 0; i < keys.length && count < 3; i += 1) {
      const k = keys[i];
      if (k.startsWith("__")) continue;
      picked[k] = String(labels[k]);
      count += 1;
    }
  }
  return formatLabelsInline(picked);
}

async function runLogsQuery(ctx, args, options) {
  const opts = options || {};
  const expr = typeof args.expr === "string" ? args.expr.trim() : "";
  if (!expr) {
    throw createProdError("QUERY_ERROR", "Не указан параметр expr (LogQL-выражение).");
  }
  const settings = opts.settings || (await getSettings(ctx));
  const datasourceUid =
    typeof args.datasourceUid === "string" && args.datasourceUid.trim()
      ? args.datasourceUid.trim()
      : settings.logsDatasourceUid;
  const minutes = clampNumber(args.minutes, 15, 1, 1440);
  const limit = Math.round(clampNumber(args.limit, 30, 1, 100));
  const direction = args.direction === "forward" ? "forward" : "backward";

  const toMs = Date.now();
  const fromMs = toMs - Math.round(minutes * 60 * 1000);

  const payload = await grafanaRequest(ctx, "/api/ds/query", {
    method: "POST",
    settings,
    datasourceUid,
    timeoutMs: opts.timeoutMs || 15000,
    body: {
      from: String(fromMs),
      to: String(toMs),
      queries: [
        {
          refId: "A",
          datasource: { uid: datasourceUid },
          expr,
          queryType: "range",
          maxLines: limit,
          direction,
        },
      ],
    },
  });

  const token = await getRedactionToken(ctx);
  const result = checkDsResultError(payload, datasourceUid, token);
  const frames = result && Array.isArray(result.frames) ? result.frames : [];
  const entries = extractLogsFromFrames(frames);

  if (!entries.length) {
    const metricSeries = extractMetricSeriesFromFrames(frames);
    if (metricSeries.length) {
      const metricLines = [`LogQL metric (last ${minutes}m, uid=${datasourceUid}): ${expr}`];
      for (let i = 0; i < Math.min(metricSeries.length, MAX_SERIES_IN_TOOL); i += 1) {
        const s = metricSeries[i];
        const last = s.points.length ? s.points[s.points.length - 1] : null;
        metricLines.push(`- ${s.label}: ${last ? formatNumberCompact(last[1]) : "no data"}`);
      }
      return {
        entries: [],
        content: truncateText(metricLines.join("\n"), MAX_TOOL_CHARS),
        structured: { datasourceUid, expr, minutes, lineCount: 0, metricSeriesCount: metricSeries.length },
      };
    }

    return {
      entries: [],
      content: `LogQL (last ${minutes}m, limit ${limit}, uid=${datasourceUid}): ${expr}\nСтрок логов не найдено.`,
      structured: { datasourceUid, expr, minutes, lineCount: 0 },
    };
  }

  entries.sort((a, b) => {
    const ta = a.tsMs || 0;
    const tb = b.tsMs || 0;
    return direction === "forward" ? ta - tb : tb - ta;
  });

  const clipped = entries.slice(0, limit);
  const lines = [
    `LogQL (last ${minutes}m, ${direction}, uid=${datasourceUid}): ${expr}`,
    `Строк: ${clipped.length}`,
  ];

  for (let i = 0; i < clipped.length; i += 1) {
    const item = clipped[i];
    const timeStr = item.tsMs !== null ? formatTimeHms(item.tsMs) : "--:--:--";
    const lbl = pickCompactLogLabels(item.labels);
    const cleanLine = sanitizeSecrets(truncateText(item.line.trim(), 900), token);
    lines.push(`[${timeStr}]${lbl ? ` {${lbl}}` : ""} ${cleanLine}`);
  }

  return {
    entries: clipped,
    content: truncateText(lines.join("\n"), MAX_TOOL_CHARS),
    structured: {
      datasourceUid,
      expr,
      minutes,
      direction,
      lineCount: clipped.length,
    },
  };
}

function formatLogEntryForTriage(entry, token) {
  const timeStr = entry.tsMs !== null ? formatTimeHms(entry.tsMs) : "--:--:--";
  const lbl = pickCompactLogLabels(entry.labels);
  const raw = String(entry.line || "").trim();

  // If the log line is structured JSON, surface message + error + stacktrace cleanly.
  if (raw.startsWith("{") && raw.endsWith("}")) {
    try {
      const obj = JSON.parse(raw);
      if (obj && typeof obj === "object" && !Array.isArray(obj)) {
        const msg = obj.message || obj.msg || obj.error || obj.err || "";
        const errText = obj.error && obj.error !== msg ? obj.error : obj.err && obj.err !== msg ? obj.err : "";
        const stack = obj.stack || obj.stacktrace || obj.stack_trace || obj.traceback || "";
        const parts = [];
        if (msg) parts.push(String(msg));
        if (errText) parts.push(`error: ${typeof errText === "string" ? errText : JSON.stringify(errText)}`);
        if (stack) parts.push(String(stack));
        if (parts.length) {
          const text = sanitizeSecrets(truncateText(parts.join("\n"), 1200), token);
          return `[${timeStr}]${lbl ? ` {${lbl}}` : ""}\n${text}`;
        }
      }
    } catch (_e) {
      // keep raw line
    }
  }

  const text = sanitizeSecrets(truncateText(raw, 1200), token);
  return `[${timeStr}]${lbl ? ` {${lbl}}` : ""}\n${text}`;
}

function hasStackTraceSignal(line) {
  return /(\n\s*at\s+|Traceback \(most recent call last\)|\.go:\d+|\.py", line \d+|Caused by:|stacktrace|stack_trace|"stack"\s*:)/i.test(
    String(line || "")
  );
}

const LOG_LEVEL_KEYS = ["level", "severity", "severity_text", "log_level", "lvl", "loglevel"];

function normalizeLogLevel(raw) {
  if (raw === null || raw === undefined) return null;
  if (typeof raw === "number" && Number.isFinite(raw)) {
    // Pino / Bunyan numeric levels: 10=trace, 20=debug, 30=info, 40=warn, 50=error, 60=fatal
    if (raw >= 50 && raw <= 100) return "error";
    if (raw >= 0 && raw < 50) return "low";
    return null;
  }
  const s = String(raw).trim().toLowerCase();
  if (!s) return null;
  if (
    s === "error" ||
    s === "err" ||
    s === "fatal" ||
    s === "crit" ||
    s === "critical" ||
    s === "panic" ||
    s === "dpanic" ||
    s === "emerg" ||
    s === "emergency" ||
    s === "alert" ||
    s === "severe"
  ) {
    return "error";
  }
  if (
    s === "warn" ||
    s === "warning" ||
    s === "info" ||
    s === "information" ||
    s === "notice" ||
    s === "debug" ||
    s === "trace" ||
    s === "verbose" ||
    s === "silly" ||
    s === "fine" ||
    s === "ok"
  ) {
    return "low";
  }
  return null;
}

function detectLogLevel(entry) {
  const labels = entry && entry.labels && typeof entry.labels === "object" ? entry.labels : null;
  if (labels) {
    for (let i = 0; i < LOG_LEVEL_KEYS.length; i += 1) {
      const val = labels[LOG_LEVEL_KEYS[i]];
      const norm = normalizeLogLevel(val);
      if (norm) return norm;
    }
  }

  const raw = String((entry && entry.line) || "").trim();
  if (!raw) return null;

  if (raw.startsWith("{") && raw.endsWith("}")) {
    try {
      const obj = JSON.parse(raw);
      if (obj && typeof obj === "object" && !Array.isArray(obj)) {
        for (let i = 0; i < LOG_LEVEL_KEYS.length; i += 1) {
          const norm = normalizeLogLevel(obj[LOG_LEVEL_KEYS[i]]);
          if (norm) return norm;
        }
        if (obj.log && typeof obj.log === "object") {
          const norm = normalizeLogLevel(obj.log.level);
          if (norm) return norm;
        }
      }
    } catch (_e) {
      // fall through to text parsing
    }
  }

  const kvMatch = /(?:^|[\s,;])(?:level|lvl|severity|log_level)\s*[:=]\s*["']?([a-zA-Z]+)["']?/i.exec(raw);
  if (kvMatch) {
    const norm = normalizeLogLevel(kvMatch[1]);
    if (norm) return norm;
  }

  const bracketMatch =
    /(?:^|[\s|])[\[(](TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|ERR|FATAL|CRIT|CRITICAL|PANIC)[\])](?:[\s:]|$)/i.exec(
      raw
    );
  if (bracketMatch) {
    const norm = normalizeLogLevel(bracketMatch[1]);
    if (norm) return norm;
  }

  const prefixMatch =
    /^(?:\S+\s+){0,2}(TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|ERR|FATAL|CRIT|CRITICAL|PANIC)(?:[\s:|\]-]|$)/.exec(
      raw
    );
  if (prefixMatch) {
    const norm = normalizeLogLevel(prefixMatch[1]);
    if (norm) return norm;
  }

  return null;
}

function hasErrorTextSignal(line) {
  const s = String(line || "");
  if (hasStackTraceSignal(s)) return true;
  if (
    /\b(?:error|exception|panic|fatal|critical|traceback|unhandled|segfault|econnrefused|connection refused|timed?\s*out)\b/i.test(
      s
    )
  ) {
    return true;
  }
  if (/(?:status(?:_code)?|http_status|code)\s*[:=]\s*5\d{2}\b/i.test(s)) return true;
  if (/\bHTTP\/\d(?:\.\d)?["'\s]+5\d{2}\b/.test(s)) return true;
  return false;
}

function isErrorLogEntry(entry) {
  const level = detectLogLevel(entry);
  if (level === "error") return true;
  if (level === "low") return false;
  return hasErrorTextSignal(entry && entry.line);
}

function pickBestTriageErrors(entries, maxCount) {
  const seen = {};
  const withStack = [];
  const plain = [];

  for (let i = 0; i < entries.length; i += 1) {
    const item = entries[i];
    const key = String(item.line || "").trim().slice(0, 180);
    if (!key || seen[key]) continue;
    seen[key] = true;
    if (hasStackTraceSignal(item.line)) {
      withStack.push(item);
    } else {
      plain.push(item);
    }
  }

  return withStack.concat(plain).slice(0, maxCount);
}

async function fetchTriageErrorsForAlert(ctx, alert, settings) {
  const candidateQueries = [];
  const labels = alert.labels || {};
  let serviceMatchCount = 0;

  for (let i = 0; i < SERVICE_LABEL_KEYS.length; i += 1) {
    const key = SERVICE_LABEL_KEYS[i];
    if (labels[key]) {
      const escaped = escapeLogqlString(labels[key]);
      candidateQueries.push(`{${key}="${escaped}", level=~"${ERROR_LEVEL_LOKI_REGEX}"}`);
      candidateQueries.push(`{${key}="${escaped}"} |~ "${ERROR_TEXT_LOKI_REGEX}"`);
      serviceMatchCount += 1;
      if (serviceMatchCount >= 2) break;
    }
  }

  candidateQueries.push(`{level=~"${ERROR_LEVEL_LOKI_REGEX}"}`);
  for (let i = 0; i < FALLBACK_LOKI_SELECTORS.length; i += 1) {
    candidateQueries.push(`${FALLBACK_LOKI_SELECTORS[i]} |~ "${ERROR_TEXT_LOKI_REGEX}"`);
  }

  let lastError = null;
  let usedQuery = candidateQueries[0] || "";

  for (let i = 0; i < candidateQueries.length; i += 1) {
    const expr = candidateQueries[i];
    usedQuery = expr;
    try {
      const res = await runLogsQuery(
        ctx,
        {
          expr,
          minutes: TRIAGE_LOOKBACK_MINUTES,
          limit: 50,
          direction: "backward",
        },
        { settings, timeoutMs: 8000 }
      );
      if (res.entries && res.entries.length > 0) {
        const filtered = [];
        for (let j = 0; j < res.entries.length; j += 1) {
          if (isErrorLogEntry(res.entries[j])) filtered.push(res.entries[j]);
        }
        if (filtered.length > 0) {
          return {
            entries: pickBestTriageErrors(filtered, TRIAGE_MAX_ERRORS),
            usedQuery: expr,
            logsError: null,
          };
        }
      }
    } catch (err) {
      lastError = err;
      if (
        err &&
        (err.code === "NO_TOKEN" ||
          err.code === "INVALID_TOKEN" ||
          err.code === "FORBIDDEN" ||
          err.code === "GRAFANA_UNREACHABLE" ||
          err.code === "NETWORK_PERMISSION" ||
          err.code === "DATASOURCE_NOT_FOUND")
      ) {
        break;
      }
    }
  }

  return {
    entries: [],
    usedQuery,
    logsError: lastError ? lastError.message : null,
  };
}

function buildTriagePrompt(alert, logResult, token, lang) {
  const isEn = lang === "en";
  const duration = formatDurationShort(alert.durationSec, isEn ? "en" : "ru");
  const keyLabels = formatLabelsInline(alert.labels, { alertname: true, severity: true });
  const formattedValue = formatAlertMetricValue(alert.metricValue, isEn ? "en" : "ru");
  const lines = [];

  if (isEn) {
    lines.push(`Investigate production alert: ${alert.name}`);
    lines.push("");
    lines.push(`- Severity: ${alert.severity}`);
    lines.push(`- State: ${alert.state}`);
    lines.push(`- Firing for: ${duration}${alert.activeAt ? ` (since ${alert.activeAt})` : ""}`);
    if (alert.description) lines.push(`- Description: ${alert.description}`);
    if (formattedValue !== null) lines.push(`- Value: ${formattedValue}`);
    if (keyLabels) lines.push(`- Labels: ${keyLabels}`);
    lines.push("");

    if (logResult.entries.length > 0) {
      lines.push(
        `Recent error logs (last ${TRIAGE_LOOKBACK_MINUTES}m, LogQL: \`${logResult.usedQuery}\`):`
      );
      lines.push("```text");
      for (let i = 0; i < logResult.entries.length; i += 1) {
        if (i > 0) lines.push("---");
        lines.push(formatLogEntryForTriage(logResult.entries[i], token));
      }
      lines.push("```");
    } else if (logResult.logsError) {
      lines.push(`Could not load recent error logs from Grafana: ${sanitizeSecrets(logResult.logsError, token)}`);
    } else {
      lines.push(`No matching error logs found in Loki over the last ${TRIAGE_LOOKBACK_MINUTES} minutes.`);
    }

    lines.push("");
    lines.push(
      "Find the root cause in this project codebase (use the Grafana tools if you need extra metrics or logs) and propose a concrete fix."
    );
  } else {
    lines.push(`Разбери алерт из прода: ${alert.name}`);
    lines.push("");
    lines.push(`- Уровень: ${alert.severity}`);
    lines.push(`- Статус: ${alert.state}`);
    lines.push(`- Горит: ${duration}${alert.activeAt ? ` (с ${alert.activeAt})` : ""}`);
    if (alert.description) lines.push(`- Описание: ${alert.description}`);
    if (formattedValue !== null) lines.push(`- Значение: ${formattedValue}`);
    if (keyLabels) lines.push(`- Лейблы: ${keyLabels}`);
    lines.push("");

    if (logResult.entries.length > 0) {
      lines.push(
        `Свежие ошибки из логов за последние ${TRIAGE_LOOKBACK_MINUTES} минут (LogQL: \`${logResult.usedQuery}\`):`
      );
      lines.push("```text");
      for (let i = 0; i < logResult.entries.length; i += 1) {
        if (i > 0) lines.push("---");
        lines.push(formatLogEntryForTriage(logResult.entries[i], token));
      }
      lines.push("```");
    } else if (logResult.logsError) {
      lines.push(
        `Не удалось получить ошибки из логов за последние ${TRIAGE_LOOKBACK_MINUTES} минут: ${sanitizeSecrets(logResult.logsError, token)}`
      );
    } else {
      lines.push(`Ошибок в логах за последние ${TRIAGE_LOOKBACK_MINUTES} минут не найдено.`);
    }

    lines.push("");
    lines.push(
      "Найди причину проблемы в коде этого проекта (при необходимости уточни метрики и логи через инструменты Grafana) и предложи исправление."
    );
  }

  return lines.join("\n");
}

function formatAlertsForTool(alerts, filters) {
  const stateFilter = filters.state && filters.state !== "all" ? String(filters.state).toLowerCase() : "";
  const query = typeof filters.query === "string" ? filters.query.trim().toLowerCase() : "";
  const limit = Math.round(clampNumber(filters.limit, 20, 1, 50));

  const matched = [];
  for (let i = 0; i < alerts.length; i += 1) {
    const a = alerts[i];
    if (stateFilter && a.state !== stateFilter) continue;
    if (query) {
      const hay = `${a.id} ${a.name} ${a.severity} ${a.description} ${formatLabelsInline(a.labels)}`.toLowerCase();
      if (hay.indexOf(query) === -1) continue;
    }
    matched.push(a);
  }

  if (!matched.length) {
    return {
      content:
        stateFilter || query
          ? "Активных алертов по заданному фильтру не найдено."
          : "Активных алертов в Grafana сейчас нет.",
      structured: { total: 0, alerts: [] },
    };
  }

  const shown = matched.slice(0, limit);
  const lines = [
    `Активных алертов: ${matched.length}${matched.length > shown.length ? ` (показаны первые ${shown.length})` : ""}`,
  ];
  const compact = [];

  for (let i = 0; i < shown.length; i += 1) {
    const a = shown[i];
    const dur = formatDurationShort(a.durationSec, "ru");
    const lbl = formatLabelsInline(a.labels, { alertname: true, severity: true });
    const formattedVal = formatAlertMetricValue(a.metricValue, "ru");
    lines.push(`- [${a.severity}/${a.state}] ${a.name} (id: ${a.id}, горит: ${dur})`);
    if (a.description) lines.push(`  ${truncateText(a.description, 240)}`);
    if (lbl) lines.push(`  labels: ${truncateText(lbl, 220)}`);
    if (formattedVal !== null) lines.push(`  value: ${formattedVal}`);
    compact.push({
      id: a.id,
      name: a.name,
      severity: a.severity,
      state: a.state,
      durationSec: a.durationSec,
      activeAt: a.activeAt,
      metricValue: a.metricValue,
      description: truncateText(a.description, 240),
      labels: a.labels,
    });
  }

  return {
    content: truncateText(lines.join("\n"), MAX_TOOL_CHARS),
    structured: { total: matched.length, alerts: compact },
  };
}

function formatAlertForMentionContext(alert) {
  const dur = formatDurationShort(alert.durationSec, "ru");
  const lbl = formatLabelsInline(alert.labels, { alertname: true });
  const formattedVal = formatAlertMetricValue(alert.metricValue, "ru");
  const lines = [
    `Alert @alert:${alert.id}`,
    `Name: ${alert.name}`,
    `Severity: ${alert.severity} | State: ${alert.state} | Firing for: ${dur}${alert.activeAt ? ` (since ${alert.activeAt})` : ""}`,
  ];
  if (alert.description) lines.push(`Description: ${truncateText(alert.description, 600)}`);
  if (formattedVal !== null) lines.push(`Value: ${formattedVal}`);
  if (lbl) lines.push(`Labels: ${truncateText(lbl, 500)}`);
  return lines.join("\n");
}

/** @param {import("@kodadev/desktop-plugin-sdk").PluginContext} ctx */
async function activate(ctx) {
  ctx.log.info("dev.koda.prod activated", ctx.env.version);

  ctx.settings.onChange((raw) => {
    const next = normalizeSettings(raw);
    alertsCache = { items: [], fetchedAt: 0, grafanaUrl: next.grafanaUrl, hasMetricValues: false };
    void ctx.ui.post("settingsChanged", next);
  });

  // --- Инструменты агента (только чтение) ---

  // Каждый ответ инструмента проходит через redactDeep: в описаниях алертов,
  // метках и строках логов может оказаться токен.
  function registerSafeTool(name, handler) {
    ctx.tools.register(name, async (rawArgs, call) => {
      const args = rawArgs && typeof rawArgs === "object" ? rawArgs : {};
      const token = await getRedactionToken(ctx);
      try {
        const result = await handler(args, call);
        return redactDeep(result, token);
      } catch (err) {
        const safe = serializeError(err, token);
        return { content: safe.message, isError: true };
      }
    });
  }

  registerSafeTool("list_alerts", async (args) => {
    const { items } = await fetchAlerts(ctx, { allowCache: false });
    return formatAlertsForTool(items, args);
  });

  registerSafeTool("query_metrics", async (args) => runMetricsQuery(ctx, args));

  registerSafeTool("query_logs", async (args) => {
    const res = await runLogsQuery(ctx, args);
    return { content: res.content, structured: res.structured };
  });

  // --- Упоминания @alert: ---

  const mentionHandlers = {
    async search({ query }) {
      const token = await getToken(ctx);
      if (!token) return [];
      try {
        const { items } = await fetchAlerts(ctx, {
          allowCache: true,
          includeMetricValues: false,
          timeoutMs: 2500,
        });
        const needle = String(query || "").trim().toLowerCase();
        const result = [];
        for (let i = 0; i < items.length && result.length < 20; i += 1) {
          const a = items[i];
          if (needle) {
            const hay = `${a.id} ${a.name} ${a.severity} ${a.description} ${formatLabelsInline(a.labels)}`.toLowerCase();
            if (hay.indexOf(needle) === -1) continue;
          }
          const dur = formatDurationShort(a.durationSec, "ru");
          const detail = a.description ? `: ${truncateText(a.description, 80)}` : "";
          result.push({
            id: a.id,
            name: a.name,
            description: `${a.severity}, ${dur}${detail}`,
          });
        }
        return result;
      } catch (_err) {
        return [];
      }
    },

    async resolve({ ids }) {
      const list = Array.isArray(ids) ? ids : [];
      if (!list.length) return "";

      let items = [];
      try {
        const res = await fetchAlerts(ctx, { allowCache: false, timeoutMs: 6000 });
        items = res.items;
      } catch (err) {
        if (alertsCache.items.length > 0) {
          items = refreshAlertDurations(alertsCache.items);
        } else {
          const safe = serializeError(err, await getRedactionToken(ctx));
          throw new Error(safe.message);
        }
      }

      const byId = {};
      for (let i = 0; i < items.length; i += 1) {
        byId[items[i].id] = items[i];
      }

      const blocks = [];
      for (let i = 0; i < list.length; i += 1) {
        const id = String(list[i]);
        const found = byId[id];
        if (!found) {
          throw new Error(`Алерт "${id}" больше не активен или не найден в Grafana.`);
        }
        blocks.push(formatAlertForMentionContext(found));
      }

      return truncateText(blocks.join("\n\n"), MAX_MENTION_CHARS);
    },
  };

  // Подсказки и контекст упоминаний тоже видит агент, поэтому чистим их от секретов.
  ctx.mentions.register({
    async search(input) {
      const token = await getRedactionToken(ctx);
      return redactDeep(await mentionHandlers.search(input), token);
    },
    async resolve(input) {
      const token = await getRedactionToken(ctx);
      try {
        return sanitizeSecrets(await mentionHandlers.resolve(input), token);
      } catch (err) {
        throw new Error(sanitizeSecrets(err && err.message ? err.message : String(err), token));
      }
    },
  });

  // --- Запросы от панели UI ---

  ctx.ui.handle("getState", async (rawParams) => {
    const params = rawParams && typeof rawParams === "object" ? rawParams : {};
    const settings = await getSettings(ctx);
    const token = await getToken(ctx, settings);

    if (!token) {
      return {
        hasToken: false,
        settings,
        alerts: [],
        fetchedAt: null,
        error: null,
      };
    }

    try {
      const { items, fetchedAt } = await fetchAlerts(ctx, {
        allowCache: Boolean(params.allowCache),
        settings,
      });
      return {
        hasToken: true,
        settings,
        alerts: items,
        fetchedAt,
        error: null,
      };
    } catch (err) {
      return {
        hasToken: true,
        settings,
        alerts: [],
        fetchedAt: null,
        error: serializeError(err, token),
      };
    }
  });

  ctx.ui.handle("saveToken", async (rawParams) => {
    const params = rawParams && typeof rawParams === "object" ? rawParams : {};
    const token = typeof params.token === "string" ? params.token.trim() : "";
    const settings = await getSettings(ctx);

    if (!token) {
      return {
        ok: false,
        hasToken: Boolean(await getToken(ctx, settings)),
        settings,
        alerts: [],
        fetchedAt: null,
        error: {
          code: "NO_TOKEN",
          message: "Введите токен сервисного аккаунта Grafana.",
        },
      };
    }

    try {
      const { items, fetchedAt } = await fetchAlerts(ctx, {
        allowCache: false,
        settings,
        tokenOverride: token,
      });
      await storeToken(ctx, settings.grafanaUrl, token);
      alertsCache = { items, fetchedAt, grafanaUrl: settings.grafanaUrl, hasMetricValues: true };
      return {
        ok: true,
        hasToken: true,
        settings,
        alerts: items,
        fetchedAt,
        error: null,
      };
    } catch (err) {
      const safe = serializeError(err, token);
      // Без проверки сохраняем только если адрес разрешён, но Grafana сейчас не отвечает.
      // При запрещённом или некорректном адресе, неверном токене и прочих ошибках токен не сохраняется.
      if (safe.code !== "GRAFANA_UNREACHABLE") {
        return {
          ok: false,
          hasToken: Boolean(await getToken(ctx, settings)),
          settings,
          alerts: [],
          fetchedAt: null,
          error: safe,
        };
      }
      // Grafana не отвечает: сохраняем токен с привязкой к этому адресу, чтобы можно было запустить её и повторить.
      await storeToken(ctx, settings.grafanaUrl, token);
      alertsCache = { items: [], fetchedAt: 0, grafanaUrl: settings.grafanaUrl, hasMetricValues: false };
      return {
        ok: true,
        hasToken: true,
        settings,
        alerts: [],
        fetchedAt: null,
        error: safe,
      };
    }
  });

  ctx.ui.handle("deleteToken", async () => {
    await ctx.secrets.delete(TOKEN_SECRET_KEY);
    alertsCache = { items: [], fetchedAt: 0, grafanaUrl: "", hasMetricValues: false };
    const settings = await getSettings(ctx);
    return {
      ok: true,
      hasToken: false,
      settings,
      alerts: [],
      fetchedAt: null,
      error: null,
    };
  });

  ctx.ui.handle("triageAlert", async (rawParams) => {
    const params = rawParams && typeof rawParams === "object" ? rawParams : {};
    const alertId = typeof params.alertId === "string" ? params.alertId : "";
    const sessionId = typeof params.sessionId === "string" && params.sessionId ? params.sessionId : undefined;
    const lang = params.language === "en" ? "en" : "ru";
    const token = await getToken(ctx, await getSettings(ctx));

    if (!token) {
      return {
        ok: false,
        error: {
          code: "NO_TOKEN",
          message: "Не задан токен сервисного аккаунта Grafana.",
        },
      };
    }

    try {
      const settings = await getSettings(ctx);
      let alert = alertsCache.hasMetricValues ? alertsCache.items.find((a) => a.id === alertId) : null;
      if (!alert) {
        const res = await fetchAlerts(ctx, { allowCache: false, settings });
        alert = res.items.find((a) => a.id === alertId);
      } else {
        alert = refreshAlertDurations([alert])[0];
      }

      if (!alert) {
        return {
          ok: false,
          error: {
            code: "NOT_FOUND",
            message: "Алерт больше не активен. Обновите список алертов.",
          },
        };
      }

      const logResult = await fetchTriageErrorsForAlert(ctx, alert, settings);
      // Запрос уходит агенту целиком: описание алерта, метки, логи. Чистим его весь.
      const promptText = sanitizeSecrets(buildTriagePrompt(alert, logResult, token, lang), token);
      await ctx.chat.insertIntoComposer(promptText, sessionId);

      return {
        ok: true,
        errorCount: logResult.entries.length,
        logsError: logResult.logsError ? sanitizeSecrets(logResult.logsError, token) : null,
      };
    } catch (err) {
      return {
        ok: false,
        error: serializeError(err, token),
      };
    }
  });
}

module.exports = { activate };
