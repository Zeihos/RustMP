/* RUSTMP Control — no simulated telemetry; only /api/status and managed process data. */
(function () {
  "use strict";
  const byId = (id) => document.getElementById(id);
  const all = (selector) => Array.from(document.querySelectorAll(selector));
  const panel = document.querySelector(".server-panel");
  let server = null;
  let busy = false;
  let lastLogSignature = "";
  let toastHandle = null;

  function text(id, value) {
    const element = byId(id);
    if (element) element.textContent = value == null ? "—" : String(value);
  }
  function safeStorage(key, value) {
    try {
      if (value === undefined) return localStorage.getItem(key);
      localStorage.setItem(key, value);
    } catch (_) { return null; }
    return value;
  }
  function notification(message) {
    const toast = byId("toast");
    toast.textContent = message;
    toast.classList.add("show");
    if (toastHandle !== null) clearTimeout(toastHandle);
    toastHandle = setTimeout(() => toast.classList.remove("show"), 4200);
  }
  function uptime(seconds) {
    if (seconds == null) return "—";
    const hours = Math.floor(seconds / 3600);
    const minutes = Math.floor((seconds % 3600) / 60);
    const sec = Math.floor(seconds % 60);
    return hours ? hours + "ч " + minutes + "м" : minutes ? minutes + "м " + sec + "с" : sec + "с";
  }
  function renderLogLines(element, lines, placeholder) {
    element.replaceChildren();
    if (!lines.length) {
      const empty = document.createElement("p");
      empty.className = "log-placeholder";
      empty.textContent = placeholder;
      element.appendChild(empty);
      return;
    }
    const fragment = document.createDocumentFragment();
    lines.forEach((line) => {
      const row = document.createElement("div");
      row.className = "log-row";
      row.textContent = line;
      fragment.appendChild(row);
    });
    element.appendChild(fragment);
  }
  function updateLogs() {
    const logs = Array.isArray(server && server.logs) ? server.logs : [];
    const filtered = logs.filter((line) => line.toLocaleLowerCase().includes(
      byId("log-filter").value.trim().toLocaleLowerCase()
    ));
    renderLogLines(byId("recent-logs"), logs.slice(-4),
      "› Здесь появятся реальные сообщения сервера после запуска.");
    const signature = filtered.length + ":" + (filtered[filtered.length - 1] || "");
    if (signature !== lastLogSignature) {
      const consoleElement = byId("console-logs");
      const isNearBottom = consoleElement.scrollTop + consoleElement.clientHeight >= consoleElement.scrollHeight - 85;
      renderLogLines(consoleElement, filtered,
        logs.length ? "По этому запросу ничего не найдено." : "Журнал пуст. Запусти сервер на вкладке «Обзор».");
      if (isNearBottom) consoleElement.scrollTop = consoleElement.scrollHeight;
      lastLogSignature = signature;
    }
  }
  function render() {
    if (!server) return;
    const running = Boolean(server.running);
    const responding = Boolean(server.responding);
    const status = running ? (responding ? "Работает локально" : "Запускается / нет ответа UDP") : "Сервер остановлен";
    text("server-title", status);
    text("server-description", running
      ? (responding ? "Диагностический UDP-сервер отвечает на локальный ping. Игровые клиенты пока не поддерживаются."
        : "Процесс запущен. Проверяем, отвечает ли диагностический UDP-порт.")
      : "Запусти RustMP для диагностики UDP Query и legacy RakNet.");
    text("udp-status", responding ? "UDP отвечает на запрос" : "UDP не отвечает");
    text("server-pid", server.pid);
    text("server-uptime", uptime(server.uptime_seconds));
    text("udp-address", server.udp_host + ":" + server.udp_port);
    text("network-reply", responding ? "Есть ответ" : "Нет ответа");
    text("http-address", window.location.host);
    text("heading-version", "RustMP · " + server.version);
    text("setting-name", server.server_name);
    text("setting-port", server.udp_port);
    text("setting-version", server.version);
    text("top-status", running ? (responding ? "● В сети" : "● Запущен") : "● Не запущен");
    byId("top-status").classList.toggle("live", responding);
    byId("network-dot").classList.toggle("live", responding);
    panel.classList.toggle("running", running);
    byId("start-server").disabled = busy || running;
    byId("stop-server").disabled = busy || !running;
    text("top-start", running ? "Консоль ↗" : "Запустить ↗");
    updateLogs();
  }

  function changeView(name) {
    all(".view").forEach((view) => {
      const active = view.id === "view-" + name;
      view.hidden = !active;
      view.classList.toggle("active", active);
    });
    all(".nav-tab").forEach((button) => {
      const active = button.dataset.go === name;
      button.classList.toggle("active", active);
      if (active) button.setAttribute("aria-current", "page");
      else button.removeAttribute("aria-current");
    });
    window.scrollTo({ top: 0, behavior: document.body.classList.contains("reduce-motion") ? "instant" : "smooth" });
  }
  async function refresh() {
    if (busy) return;
    try {
      const response = await fetch("/api/status", { cache: "no-store" });
      if (!response.ok) throw new Error("HTTP " + response.status);
      server = await response.json();
      render();
    } catch (error) {
      text("top-status", "● Панель недоступна");
      text("server-title", "Нет связи с панелью");
      byId("start-server").disabled = true;
      byId("stop-server").disabled = true;
    }
  }
  async function performAction(action) {
    if (busy) return;
    busy = true;
    byId("start-server").disabled = true;
    byId("stop-server").disabled = true;
    byId("top-start").disabled = true;
    try {
      const response = await fetch("/api/" + action, {
        method: "POST",
        headers: { "X-RustMP-Control": "1" },
        cache: "no-store"
      });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.error || "Ошибка " + response.status);
      if (action === "logs/clear") {
        lastLogSignature = "";
        if (server) server.logs = [];
        updateLogs();
        notification("Журнал очищен.");
      } else {
        server = payload;
        render();
        notification(action === "server/start"
          ? "Команда запуска отправлена. Проверяем UDP…" : "Сервер остановлен.");
      }
    } catch (error) {
      notification(error.message || "Не удалось выполнить действие.");
    } finally {
      busy = false;
      byId("top-start").disabled = false;
      render();
    }
  }

  all("[data-go]").forEach((control) => {
    control.addEventListener("click", (event) => {
      event.preventDefault();
      changeView(control.dataset.go);
    });
  });
  byId("top-start").addEventListener("click", () => {
    if (server && server.running) changeView("console");
    else performAction("server/start");
  });
  byId("start-server").addEventListener("click", () => performAction("server/start"));
  byId("stop-server").addEventListener("click", () => performAction("server/stop"));
  byId("clear-logs").addEventListener("click", () => performAction("logs/clear"));
  byId("log-filter").addEventListener("input", () => {
    lastLogSignature = "";
    updateLogs();
  });

  function setAccent(value) {
    const accent = ["lilac", "blue", "mint"].includes(value) ? value : "lilac";
    document.body.dataset.accent = accent;
    all(".swatch").forEach((swatch) => {
      const selected = swatch.dataset.accent === accent;
      swatch.classList.toggle("selected", selected);
      swatch.setAttribute("aria-pressed", String(selected));
    });
    safeStorage("rustmp-accent", accent);
  }
  all(".swatch").forEach((button) =>
    button.addEventListener("click", () => setAccent(button.dataset.accent))
  );
  setAccent(safeStorage("rustmp-accent") || "lilac");
  const reduceMotion = byId("motion-toggle");
  reduceMotion.checked = safeStorage("rustmp-reduce-motion") === "yes";
  document.body.classList.toggle("reduce-motion", reduceMotion.checked);
  reduceMotion.addEventListener("change", () => {
    document.body.classList.toggle("reduce-motion", reduceMotion.checked);
    safeStorage("rustmp-reduce-motion", reduceMotion.checked ? "yes" : "no");
  });

  refresh();
  setInterval(refresh, 2400);
})();
