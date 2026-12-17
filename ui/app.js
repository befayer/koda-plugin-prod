// Панель плагина «Прод» (dev.koda.prod).
// Вся работа с сетью и секретами идёт через main.js по мосту window.kodaPlugin.

const REFRESH_INTERVAL_MS = 30000;
const TOAST_TTL_MS = 5000;

const STRINGS = {
  ru: {
    title: "Прод",
    refreshAria: "Обновить алерты",
    tokenBtn: "Токен",
    tokenTitle: "Подключение к Grafana",
    tokenEditTitle: "Токен Grafana",
    tokenSubtitle:
      "Введите токен сервисного аккаунта Grafana с правами на чтение алертов, метрик и логов.",
    tokenLabel: "Токен сервисного аккаунта",
    tokenHint: "Хранится в системном хранилище ключей и не попадает агенту.",
    tokenEmptyError: "Введите токен сервисного аккаунта Grafana.",
    saveToken: "Сохранить токен",
    savingToken: "Проверяю...",
    cancel: "Отмена",
    deleteToken: "Удалить",
    deleteConfirmText: "Удалить сохранённый токен?",
    autoRefresh: "Автообновление 30 с",
    loadingAlerts: "Загружаю алерты...",
    emptyBadge: "Всё спокойно",
    emptyText: "Активных алертов в Grafana сейчас нет.",
    updatedAt: (t) => `Обновлено в ${t}`,
    notUpdated: "Ещё не обновлялось",
    firingFor: (d) => `Горит ${d}`,
    metricValue: (v) => `Значение: ${v}`,
    triageBtn: "Разобрать с агентом",
    triagingBtn: "Собираю логи...",
    retryBtn: "Повторить",
    changeTokenBtn: "Сменить токен",
    toastInsertedTitle: "Добавлено в поле ввода чата",
    toastInsertedWithLogs: (n) => `Приложено свежих ошибок из логов: ${n}.`,
    toastInsertedNoLogs: "Ошибок в логах за последние 15 минут не найдено.",
    toastInsertedLogsFailed: "Логи не загрузились, добавлены данные алерта.",
    errTitleNoToken: "Нет токена",
    errTitleInvalidToken: "Токен не подходит",
    errTitleForbidden: "Недостаточно прав",
    errTitleUnreachable: "Grafana недоступна",
    errTitlePermission: "Нет сетевого разрешения",
    errTitleInvalidUrl: "Некорректный адрес Grafana",
    errTitleGeneric: "Не удалось загрузить алерты",
    errMsgNoToken: "Введите токен сервисного аккаунта Grafana.",
    errMsgInvalidToken: "Grafana отклонила токен (HTTP 401). Проверьте токен и сохраните его заново.",
    errMsgForbidden: "Токену не хватает прав на чтение алертов или источников данных (HTTP 403).",
    errMsgUnreachable: (url) =>
      `Не удалось подключиться к ${url}. Проверьте, что Grafana запущена и адрес в настройках указан верно.`,
    errMsgPermission: (host) =>
      `Доступ к хосту ${host} не разрешён. Добавьте network:${host} в koda-plugin.json.`,
    errMsgInvalidUrl: (url) => `Проверьте адрес Grafana в настройках плагина: ${url}.`,
  },
  en: {
    title: "Prod",
    refreshAria: "Refresh alerts",
    tokenBtn: "Token",
    tokenTitle: "Connect to Grafana",
    tokenEditTitle: "Grafana token",
    tokenSubtitle:
      "Enter a Grafana service account token with read access to alerts, metrics and logs.",
    tokenLabel: "Service account token",
    tokenHint: "Stored in the OS keychain and never shared with the agent.",
    tokenEmptyError: "Enter a Grafana service account token.",
    saveToken: "Save token",
    savingToken: "Checking...",
    cancel: "Cancel",
    deleteToken: "Delete",
    deleteConfirmText: "Remove the saved token?",
    autoRefresh: "Auto-refresh 30s",
    loadingAlerts: "Loading alerts...",
    emptyBadge: "All clear",
    emptyText: "There are no active alerts in Grafana right now.",
    updatedAt: (t) => `Updated at ${t}`,
    notUpdated: "Not updated yet",
    firingFor: (d) => `Firing ${d}`,
    metricValue: (v) => `Value: ${v}`,
    triageBtn: "Triage with agent",
    triagingBtn: "Loading logs...",
    retryBtn: "Retry",
    changeTokenBtn: "Update token",
    toastInsertedTitle: "Inserted into chat input",
    toastInsertedWithLogs: (n) => `Attached recent error logs: ${n}.`,
    toastInsertedNoLogs: "No error logs found over the last 15 minutes.",
    toastInsertedLogsFailed: "Logs unavailable, inserted alert details.",
    errTitleNoToken: "Token missing",
    errTitleInvalidToken: "Invalid token",
    errTitleForbidden: "Access denied",
    errTitleUnreachable: "Grafana unreachable",
    errTitlePermission: "Network permission required",
    errTitleInvalidUrl: "Invalid Grafana URL",
    errTitleGeneric: "Failed to load alerts",
    errMsgNoToken: "Enter a Grafana service account token.",
    errMsgInvalidToken: "Grafana rejected the token (HTTP 401). Check the token and save it again.",
    errMsgForbidden: "The token lacks permission to read alerts or data sources (HTTP 403).",
    errMsgUnreachable: (url) =>
      `Could not reach ${url}. Make sure Grafana is running and the URL in plugin settings is correct.`,
    errMsgPermission: (host) =>
      `Host ${host} is not allowed. Add network:${host} to koda-plugin.json permissions.`,
    errMsgInvalidUrl: (url) => `Check the Grafana URL in plugin settings: ${url}.`,
  },
};

const $ = (id) => document.getElementById(id);

const state = {
  language: "ru",
  sessionId: null,
  hasToken: false,
  editingToken: false,
  confirmDelete: false,
  savingToken: false,
  loading: false,
  triagingAlertId: null,
  settings: {
    grafanaUrl: "http://localhost:3000",
    metricsDatasourceUid: "prometheus",
    logsDatasourceUid: "loki",
  },
  alerts: [],
  fetchedAt: null,
  error: null,
  tokenError: null,
  toast: null,
};

let refreshTimer = null;
let toastTimer = null;
let bridge = null;

function t() {
  return STRINGS[state.language === "en" ? "en" : "ru"];
}

function formatDuration(durationSec) {
  const isEn = state.language === "en";
  if (durationSec === null || durationSec === undefined || !Number.isFinite(durationSec)) {
    return isEn ? "just now" : "только что";
  }
  const sec = Math.max(0, Math.floor(durationSec));
  if (sec < 60) return isEn ? `${sec}s` : `${sec} с`;
  const mins = Math.floor(sec / 60);
  if (mins < 60) return isEn ? `${mins}m` : `${mins} мин`;
  const hours = Math.floor(mins / 60);
  const remMins = mins % 60;
  if (hours < 24) {
    if (isEn) return remMins ? `${hours}h ${remMins}m` : `${hours}h`;
    return remMins ? `${hours} ч ${remMins} мин` : `${hours} ч`;
  }
  const days = Math.floor(hours / 24);
  const remHours = hours % 24;
  if (isEn) return remHours ? `${days}d ${remHours}h` : `${days}d`;
  return remHours ? `${days} д ${remHours} ч` : `${days} д`;
}

function formatClock(tsMs) {
  if (!tsMs) return "";
  try {
    return new Date(tsMs).toLocaleTimeString(state.language === "en" ? "en-GB" : "ru-RU", {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch (_e) {
    return "";
  }
}

function formatMetricValue(value) {
  if (typeof value !== "number" || !Number.isFinite(value)) return null;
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
  return state.language === "en" ? formatted : formatted.replace(".", ",");
}

function localizeError(err) {
  const s = t();
  if (!err) return { title: s.errTitleGeneric, message: "", isAuth: false };
  const code = err.code || "UNKNOWN";
  const detail = err.detail || state.settings.grafanaUrl || "http://localhost:3000";

  if (code === "NO_TOKEN") {
    return { title: s.errTitleNoToken, message: s.errMsgNoToken, isAuth: true };
  }
  if (code === "INVALID_TOKEN") {
    return { title: s.errTitleInvalidToken, message: s.errMsgInvalidToken, isAuth: true };
  }
  if (code === "FORBIDDEN") {
    return { title: s.errTitleForbidden, message: s.errMsgForbidden, isAuth: true };
  }
  if (code === "GRAFANA_UNREACHABLE") {
    return { title: s.errTitleUnreachable, message: s.errMsgUnreachable(detail), isAuth: false };
  }
  if (code === "NETWORK_PERMISSION") {
    return { title: s.errTitlePermission, message: s.errMsgPermission(detail), isAuth: false };
  }
  if (code === "INVALID_URL") {
    return { title: s.errTitleInvalidUrl, message: s.errMsgInvalidUrl(detail), isAuth: false };
  }
  return {
    title: s.errTitleGeneric,
    message: err.message || "",
    isAuth: false,
  };
}

function severityBadgeClass(severity) {
  const key = String(severity || "").toLowerCase();
  if (["critical", "crit", "fatal", "emergency", "p1", "sev1", "error", "high", "major", "p2", "sev2"].includes(key)) {
    return "k-badge danger";
  }
  if (["warning", "warn", "medium", "moderate", "p3", "sev3"].includes(key)) {
    return "k-badge accent";
  }
  return "k-badge";
}

function pickVisibleLabels(labels) {
  if (!labels || typeof labels !== "object") return [];
  const skip = new Set(["alertname", "severity", "priority", "level", "grafana_folder"]);
  const preferred = ["service", "service_name", "app", "env", "job", "namespace", "instance", "pod"];
  const result = [];
  const used = new Set();

  for (const key of preferred) {
    if (labels[key] && !skip.has(key)) {
      result.push(`${key}=${labels[key]}`);
      used.add(key);
      if (result.length >= 4) return result;
    }
  }

  for (const key of Object.keys(labels).sort()) {
    if (skip.has(key) || used.has(key) || key.startsWith("__")) continue;
    result.push(`${key}=${labels[key]}`);
    if (result.length >= 4) break;
  }

  return result;
}

function scheduleNextRefresh() {
  if (refreshTimer !== null) {
    clearTimeout(refreshTimer);
    refreshTimer = null;
  }
  if (!state.hasToken || state.editingToken) return;
  refreshTimer = setTimeout(() => {
    refreshTimer = null;
    void refreshAlerts({ silent: true });
  }, REFRESH_INTERVAL_MS);
}

function showToast(title, message) {
  if (toastTimer !== null) {
    clearTimeout(toastTimer);
    toastTimer = null;
  }
  state.toast = { title, message };
  renderToast();
  toastTimer = setTimeout(() => {
    toastTimer = null;
    state.toast = null;
    renderToast();
  }, TOAST_TTL_MS);
}

function renderToast() {
  const banner = $("toast-banner");
  if (!state.toast) {
    banner.hidden = true;
    return;
  }
  $("toast-title").textContent = state.toast.title;
  $("toast-message").textContent = state.toast.message;
  banner.hidden = false;
}

function renderAlertsList() {
  const listEl = $("alerts-list");
  listEl.textContent = "";
  const s = t();

  for (const alert of state.alerts) {
    const card = document.createElement("article");
    card.className = "alert-card";
    card.setAttribute("role", "listitem");

    const top = document.createElement("div");
    top.className = "alert-top";

    const badges = document.createElement("div");
    badges.className = "alert-badges";

    const sevBadge = document.createElement("span");
    sevBadge.className = severityBadgeClass(alert.severity);
    const dot = document.createElement("i");
    dot.className = "k-dot";
    dot.setAttribute("aria-hidden", "true");
    sevBadge.appendChild(dot);
    sevBadge.appendChild(document.createTextNode(alert.severity || "warning"));
    badges.appendChild(sevBadge);

    if (alert.state && alert.state !== "firing") {
      const stateBadge = document.createElement("span");
      stateBadge.className = "k-badge";
      stateBadge.textContent = alert.state;
      badges.appendChild(stateBadge);
    }

    const dur = document.createElement("span");
    dur.className = "alert-duration";
    const liveDurationSec =
      alert.activeMs !== null && alert.activeMs !== undefined
        ? Math.max(0, Math.floor((Date.now() - alert.activeMs) / 1000))
        : alert.durationSec;
    dur.textContent = s.firingFor(formatDuration(liveDurationSec));

    top.appendChild(badges);
    top.appendChild(dur);
    card.appendChild(top);

    const title = document.createElement("div");
    title.className = "alert-title";
    title.textContent = alert.name;
    card.appendChild(title);

    if (alert.description && alert.description !== alert.name) {
      const desc = document.createElement("div");
      desc.className = "alert-desc";
      desc.textContent = alert.description;
      card.appendChild(desc);
    }

    const formattedVal = formatMetricValue(alert.metricValue);
    if (formattedVal !== null) {
      const valEl = document.createElement("div");
      valEl.className = "alert-value";
      valEl.textContent = s.metricValue(formattedVal);
      card.appendChild(valEl);
    }

    const tags = pickVisibleLabels(alert.labels);
    if (tags.length > 0) {
      const labelsRow = document.createElement("div");
      labelsRow.className = "alert-labels";
      for (const tagText of tags) {
        const tag = document.createElement("span");
        tag.className = "label-tag";
        tag.textContent = tagText;
        tag.title = tagText;
        labelsRow.appendChild(tag);
      }
      card.appendChild(labelsRow);
    }

    const footer = document.createElement("div");
    footer.className = "alert-footer";

    const mentionHint = document.createElement("span");
    mentionHint.className = "alert-mention-hint";
    mentionHint.textContent = `@alert:${alert.id}`;
    mentionHint.title = `@alert:${alert.id}`;
    footer.appendChild(mentionHint);

    const triageBtn = document.createElement("button");
    triageBtn.type = "button";
    triageBtn.className = "k-btn sm";
    const isBusy = state.triagingAlertId === alert.id;
    triageBtn.disabled = Boolean(state.triagingAlertId);
    triageBtn.textContent = isBusy ? s.triagingBtn : s.triageBtn;
    triageBtn.addEventListener("click", () => {
      void handleTriageAlert(alert.id);
    });
    footer.appendChild(triageBtn);

    card.appendChild(footer);
    listEl.appendChild(card);
  }
}

function render() {
  const s = t();
  document.documentElement.lang = state.language === "en" ? "en" : "ru";
  document.title = s.title;

  $("pane-title").textContent = s.title;
  $("grafana-url").textContent = state.settings.grafanaUrl || "http://localhost:3000";

  const refreshBtn = $("refresh-btn");
  refreshBtn.setAttribute("aria-label", s.refreshAria);
  refreshBtn.title = s.refreshAria;
  refreshBtn.disabled = state.loading;
  const svg = refreshBtn.querySelector("svg");
  if (svg) svg.classList.toggle("spin-icon", state.loading);

  $("edit-token-btn").textContent = s.tokenBtn;
  $("header-actions").hidden = !state.hasToken;

  // Count badge in header
  const countBadge = $("alerts-count-badge");
  if (state.hasToken && !state.editingToken && !state.error) {
    const count = state.alerts.length;
    const hasSevere = state.alerts.some((a) => a.severityRank >= 3);
    countBadge.hidden = false;
    countBadge.className = count === 0 ? "k-badge success" : hasSevere ? "k-badge danger" : "k-badge accent";
    countBadge.textContent = "";
    const dot = document.createElement("i");
    dot.className = "k-dot";
    dot.setAttribute("aria-hidden", "true");
    countBadge.appendChild(dot);
    countBadge.appendChild(document.createTextNode(String(count)));
  } else {
    countBadge.hidden = true;
  }

  const showTokenView = !state.hasToken || state.editingToken;
  $("token-view").hidden = !showTokenView;
  $("alerts-view").hidden = showTokenView;

  if (showTokenView) {
    $("token-title").textContent = state.hasToken ? s.tokenEditTitle : s.tokenTitle;
    $("token-subtitle").textContent = s.tokenSubtitle;
    $("token-label").textContent = s.tokenLabel;
    $("token-hint").textContent = s.tokenHint;

    const tokenInput = $("token-input");
    tokenInput.disabled = state.savingToken;
    tokenInput.setAttribute("aria-invalid", state.tokenError ? "true" : "false");

    const tokenErrorEl = $("token-error");
    if (state.tokenError) {
      tokenErrorEl.textContent = state.tokenError;
      tokenErrorEl.hidden = false;
    } else {
      tokenErrorEl.hidden = true;
    }

    const saveBtn = $("save-token-btn");
    saveBtn.textContent = state.savingToken ? s.savingToken : s.saveToken;
    saveBtn.disabled = state.savingToken;

    const cancelBtn = $("cancel-token-btn");
    cancelBtn.textContent = s.cancel;
    cancelBtn.hidden = !state.hasToken;
    cancelBtn.disabled = state.savingToken;

    const deleteBtn = $("delete-token-btn");
    deleteBtn.textContent = s.deleteToken;
    deleteBtn.hidden = !state.hasToken || state.confirmDelete;
    deleteBtn.disabled = state.savingToken;

    const confirmBox = $("delete-confirm");
    confirmBox.hidden = !state.hasToken || !state.confirmDelete;
    $("delete-confirm-text").textContent = s.deleteConfirmText;
    $("confirm-delete-btn").textContent = s.deleteToken;
    $("cancel-delete-btn").textContent = s.cancel;
    return;
  }

  // Alerts view
  $("auto-refresh-label").textContent = s.autoRefresh;
  $("last-updated").textContent = state.fetchedAt
    ? s.updatedAt(formatClock(state.fetchedAt))
    : s.notUpdated;

  const errorBanner = $("error-banner");
  if (state.error) {
    const loc = localizeError(state.error);
    $("error-title").textContent = loc.title;
    $("error-message").textContent = loc.message;
    const actionBtn = $("error-action-btn");
    actionBtn.textContent = loc.isAuth ? s.changeTokenBtn : s.retryBtn;
    actionBtn.dataset.action = loc.isAuth ? "token" : "retry";
    errorBanner.hidden = false;
  } else {
    errorBanner.hidden = true;
  }

  renderToast();

  const isInitialLoading = state.loading && !state.fetchedAt && !state.error && state.alerts.length === 0;
  $("loading-state").hidden = !isInitialLoading;
  $("loading-text").textContent = s.loadingAlerts;

  const showEmpty = !isInitialLoading && !state.error && state.alerts.length === 0;
  $("empty-state").hidden = !showEmpty;
  if (showEmpty) {
    const emptyBadge = $("empty-badge");
    emptyBadge.textContent = "";
    const dot = document.createElement("i");
    dot.className = "k-dot";
    dot.setAttribute("aria-hidden", "true");
    emptyBadge.appendChild(dot);
    emptyBadge.appendChild(document.createTextNode(s.emptyBadge));
    $("empty-text").textContent = s.emptyText;
  }

  renderAlertsList();
}

async function refreshAlerts(options) {
  const opts = options || {};
  if (state.loading) return;
  state.loading = true;
  if (!opts.silent) render();

  try {
    const res = await bridge.call("getState", { allowCache: false });
    if (res && typeof res === "object") {
      state.hasToken = Boolean(res.hasToken);
      if (res.settings) state.settings = res.settings;
      state.alerts = Array.isArray(res.alerts) ? res.alerts : [];
      state.fetchedAt = res.fetchedAt || state.fetchedAt;
      state.error = res.error || null;
      if (!state.hasToken) {
        state.editingToken = false;
      }
    }
  } catch (err) {
    state.error = {
      code: "UNKNOWN",
      message: err && err.message ? err.message : String(err),
    };
  } finally {
    state.loading = false;
    render();
    scheduleNextRefresh();
  }
}

async function handleSaveToken() {
  if (state.savingToken) return;
  const input = $("token-input");
  const value = String(input.value || "").trim();
  const s = t();

  if (!value) {
    state.tokenError = s.tokenEmptyError;
    render();
    input.focus();
    return;
  }

  state.savingToken = true;
  state.tokenError = null;
  render();

  try {
    const res = await bridge.call("saveToken", { token: value });
    if (res && res.settings) state.settings = res.settings;
    if (res && res.ok) {
      input.value = "";
      state.hasToken = true;
      state.editingToken = false;
      state.confirmDelete = false;
      state.alerts = Array.isArray(res.alerts) ? res.alerts : [];
      state.fetchedAt = res.fetchedAt || null;
      state.error = res.error || null;
      state.tokenError = null;
    } else {
      const loc = localizeError(res && res.error ? res.error : null);
      state.tokenError = loc.message || loc.title;
    }
  } catch (err) {
    state.tokenError = err && err.message ? err.message : String(err);
  } finally {
    state.savingToken = false;
    render();
    scheduleNextRefresh();
  }
}

async function handleDeleteToken() {
  if (state.savingToken) return;
  state.savingToken = true;
  render();
  try {
    const res = await bridge.call("deleteToken");
    if (res && res.settings) state.settings = res.settings;
    state.hasToken = false;
    state.editingToken = false;
    state.confirmDelete = false;
    state.alerts = [];
    state.fetchedAt = null;
    state.error = null;
    state.tokenError = null;
    $("token-input").value = "";
  } finally {
    state.savingToken = false;
    render();
    scheduleNextRefresh();
  }
}

async function handleTriageAlert(alertId) {
  if (state.triagingAlertId) return;
  state.triagingAlertId = alertId;
  render();

  try {
    const res = await bridge.call("triageAlert", {
      alertId,
      sessionId: state.sessionId,
      language: state.language,
    });
    const s = t();
    if (res && res.ok) {
      let detail = s.toastInsertedNoLogs;
      if (res.errorCount > 0) {
        detail = s.toastInsertedWithLogs(res.errorCount);
      } else if (res.logsError) {
        detail = s.toastInsertedLogsFailed;
      }
      showToast(s.toastInsertedTitle, detail);
    } else if (res && res.error) {
      state.error = res.error;
    }
  } catch (err) {
    state.error = {
      code: "UNKNOWN",
      message: err && err.message ? err.message : String(err),
    };
  } finally {
    state.triagingAlertId = null;
    render();
  }
}

function bindEvents() {
  $("refresh-btn").addEventListener("click", () => {
    void refreshAlerts();
  });

  $("edit-token-btn").addEventListener("click", () => {
    state.editingToken = !state.editingToken;
    state.confirmDelete = false;
    state.tokenError = null;
    render();
    if (state.editingToken) {
      $("token-input").focus();
    } else {
      scheduleNextRefresh();
    }
  });

  $("save-token-btn").addEventListener("click", () => {
    void handleSaveToken();
  });

  $("token-input").addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      void handleSaveToken();
    }
  });

  $("cancel-token-btn").addEventListener("click", () => {
    state.editingToken = false;
    state.confirmDelete = false;
    state.tokenError = null;
    $("token-input").value = "";
    render();
    scheduleNextRefresh();
  });

  $("delete-token-btn").addEventListener("click", () => {
    state.confirmDelete = true;
    render();
  });

  $("cancel-delete-btn").addEventListener("click", () => {
    state.confirmDelete = false;
    render();
  });

  $("confirm-delete-btn").addEventListener("click", () => {
    void handleDeleteToken();
  });

  $("error-action-btn").addEventListener("click", () => {
    const action = $("error-action-btn").dataset.action;
    if (action === "token") {
      state.editingToken = true;
      state.confirmDelete = false;
      state.tokenError = null;
      render();
      $("token-input").focus();
    } else {
      void refreshAlerts();
    }
  });
}

async function main() {
  bridge = window.kodaPlugin;
  if (!bridge) return;

  const info = await bridge.info();
  state.language = info.language === "en" ? "en" : "ru";
  state.sessionId = typeof info.sessionId === "string" ? info.sessionId : null;
  document.documentElement.dataset.theme = info.theme === "light" ? "light" : "dark";

  bridge.subscribe((event, data) => {
    if (event === "theme" && (data === "light" || data === "dark")) {
      document.documentElement.dataset.theme = data;
    } else if (event === "language" && (data === "ru" || data === "en")) {
      state.language = data;
      render();
    } else if (event === "session") {
      state.sessionId = typeof data === "string" ? data : null;
    } else if (event === "settingsChanged" && data && typeof data === "object") {
      state.settings = data;
      state.fetchedAt = null;
      render();
      if (state.hasToken && !state.editingToken) {
        void refreshAlerts();
      }
    }
  });

  bindEvents();
  await refreshAlerts();
}

void main();
