// Shared front-end helpers for ThinkBig Lin Cyber pages.
// All user content is inserted with TB.esc() or textContent, never as raw HTML.
window.TB = (() => {
  const LOGO = `<span class="w-8 h-8 rounded-lg bg-gradient-to-br from-sky-400 to-emerald-500 flex items-center justify-center">
      <svg class="w-5 h-5 text-ink" fill="currentColor" viewBox="0 0 24 24"><path d="M12 2 4 5.5v6.1C4 16.7 7.4 21 12 22c4.6-1 8-5.3 8-10.4V5.5L12 2Zm0 4.5a3 3 0 0 1 3 3v1.2h1.8v4.6H7.2v-4.6H9V9.5a3 3 0 0 1 3-3Zm0 1.5a1.5 1.5 0 0 0-1.5 1.5v.9h3v-.9A1.5 1.5 0 0 0 12 8Z"/></svg>
    </span>ThinkBig <span class="text-sky-400">Lin Cyber</span>`;

  // Pages that "next=" may point to after login (prevents open redirects).
  const NEXT_PAGES = new Set(["dashboard", "support", "services", "security", "admin", "admin-security", "courses", "learn", "events"]);

  const esc = (s) =>
    String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

  const pageName = () => location.pathname.replace(/^\//, "").replace(/\.html$/, "") || "index";
  // A course page needs its id, so after login we return to the course list instead.
  const safeNext = (next, fallback = "dashboard") => (next === "course" ? "courses" : NEXT_PAGES.has(next) ? next : fallback);

  async function api(path, { method = "GET", body } = {}) {
    const res = await fetch(path, {
      method,
      cache: "no-store",
      headers: body ? { "Content-Type": "application/json" } : {},
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 && data.error === "mfa_required") {
      location.href = "mfa.html?next=" + encodeURIComponent(safeNext(pageName()));
      throw new Error("Enter your MFA code first.");
    }
    if (!res.ok) {
      const error = new Error(data.error || "Request failed. Please try again.");
      error.status = res.status;
      throw error;
    }
    return data;
  }

  function toast(message, kind = "ok") {
    let box = document.getElementById("toast");
    if (!box) {
      box = document.createElement("div");
      box.id = "toast";
      box.setAttribute("role", "status");
      document.body.appendChild(box);
    }
    const item = document.createElement("div");
    item.className = `toast-item ${kind === "error" ? "toast-error" : "toast-ok"}`;
    item.textContent = message;
    box.appendChild(item);
    setTimeout(() => item.remove(), 5000);
  }

  // Runs an async action from a button: disables it, shows errors as a toast.
  async function busy(button, action, label = "Please wait…") {
    const original = button?.innerHTML;
    if (button) {
      button.disabled = true;
      button.textContent = label;
    }
    try {
      return await action();
    } catch (error) {
      toast(error.message, "error");
      return undefined;
    } finally {
      if (button) {
        button.disabled = false;
        button.innerHTML = original;
      }
    }
  }

  // Reads a chosen file as base64 for upload (server checks the real type again).
  function readFile(input, maxMb = 5) {
    const file = input.files?.[0];
    if (!file) return Promise.resolve(null);
    if (file.size > maxMb * 1048576) return Promise.reject(new Error(`File is too large (max ${maxMb} MB).`));
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve({ name: file.name, type: file.type, data: reader.result });
      reader.onerror = () => reject(new Error("Could not read the file."));
      reader.readAsDataURL(file);
    });
  }

  const fmtDate = (d) =>
    d ? new Date(d).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) : "—";
  const fmtDateTime = (d) =>
    d ? new Date(d).toLocaleString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "—";

  const CHIP = {
    high: "chip-red", medium: "chip-amber", low: "chip-sky",
    open: "chip-sky", assigned: "chip-amber", solved: "chip-green",
    new: "chip-sky", quoted: "chip-amber", in_progress: "chip-amber", done: "chip-green",
    public: "chip-slate", private: "chip-amber",
    beginner: "chip-green", intermediate: "chip-amber", advanced: "chip-red",
    active: "chip-sky", completed: "chip-green",
  };
  const chip = (value, label) =>
    `<span class="chip ${CHIP[value] || "chip-slate"}">${esc(label ?? String(value).replace(/_/g, " "))}</span>`;

  function header(links, active, right) {
    const el = document.getElementById("appHeader");
    if (!el) return;
    el.className = "sticky top-0 z-50 backdrop-blur bg-ink/85 border-b border-line";
    el.innerHTML = `
      <nav class="max-w-7xl mx-auto px-5 h-16 flex items-center justify-between gap-4">
        <a href="index.html" class="flex items-center gap-2 font-extrabold text-lg text-white tracking-tight shrink-0">${LOGO}</a>
        <div class="hidden lg:flex items-center gap-1">${links
          .map(([href, label, key]) => `<a href="${href}" class="nav-link ${key === active ? "active" : ""}">${label}</a>`)
          .join("")}</div>
        <div class="flex items-center gap-2 text-sm">${right}</div>
      </nav>
      <div class="lg:hidden border-t border-line overflow-x-auto">
        <div class="max-w-7xl mx-auto px-3 py-2 flex gap-1 w-max">${links
          .map(([href, label, key]) => `<a href="${href}" class="nav-link ${key === active ? "active" : ""}">${label}</a>`)
          .join("")}</div>
      </div>`;
  }

  async function logout() {
    try {
      await api("/api/logout", { method: "POST", body: {} });
    } catch {}
    location.href = "login.html";
  }

  // Header for member pages; returns the signed-in user (or redirects to login).
  async function memberNav(active) {
    let user;
    try {
      ({ user } = await api("/api/me"));
    } catch (error) {
      if (error.status === 401) location.href = "login.html?next=" + encodeURIComponent(safeNext(pageName()));
      throw error;
    }
    const links = [
      ["dashboard.html", "Dashboard", "dashboard"],
      ["learn.html", "Learn", "learn"],
      ["courses.html", "Courses", "courses"],
      ["events.html", "Events", "events"],
      ["support.html", "Support", "support"],
      ["services.html", "Services", "services"],
      ["security.html", "Security", "security"],
    ];
    if (user.role === "admin") links.push(["admin.html", "Admin", "admin"]);
    header(
      links,
      active,
      `<div class="relative">
         <button id="bellBtn" class="btn btn-ghost btn-sm relative" aria-label="Notifications" aria-expanded="false">
           <svg class="w-4 h-4" fill="currentColor" viewBox="0 0 24 24"><path d="M12 22a2.5 2.5 0 0 0 2.45-2h-4.9A2.5 2.5 0 0 0 12 22Zm7-6V11a7 7 0 0 0-5-6.7V3.5a2 2 0 1 0-4 0v.8A7 7 0 0 0 5 11v5l-2 2v1h18v-1l-2-2Z"/></svg>
           <span id="bellCount" class="hidden absolute -top-1.5 -right-1.5 min-w-[1.1rem] h-[1.1rem] px-1 rounded-full bg-rose-500 text-white text-[10px] font-bold flex items-center justify-center"></span>
         </button>
         <div id="bellPanel" class="hidden absolute right-0 mt-2 w-80 max-w-[90vw] card !p-0 shadow-2xl z-50">
           <div class="flex items-center justify-between px-4 py-3 border-b border-line">
             <span class="font-bold text-white text-sm">Notifications</span>
             <button id="bellReadAll" class="text-xs text-sky-400 hover:underline">Mark all as read</button>
           </div>
           <ul id="bellList" class="max-h-96 overflow-y-auto"></ul>
         </div>
       </div>
       <span class="hidden sm:block text-slate-400 max-w-[10rem] truncate">${esc(user.name)}</span>
       <button id="navLogout" class="btn btn-ghost btn-sm hover:!border-rose-400 hover:!text-rose-300">Log Out</button>`,
    );
    document.getElementById("navLogout").addEventListener("click", logout);
    setupBell();
    footer();
    return user;
  }

  // Header for public pages (learning hub, courses, legal); shows the user if signed in.
  async function publicNav(active) {
    let user = null;
    try {
      ({ user } = await api("/api/me"));
    } catch {}
    const links = [
      ["index.html", "Home", "home"],
      ["learn.html", "Learn", "learn"],
      ["courses.html", "Courses", "courses"],
      ["events.html", "Events", "events"],
      ["support.html", "Support", "support"],
      ["index.html#services", "Services", "services"],
    ];
    header(
      links,
      active,
      user
        ? `<a href="dashboard.html" class="btn btn-primary btn-sm">My Dashboard</a>`
        : `<a href="login.html?next=${encodeURIComponent(safeNext(pageName()))}" class="btn btn-ghost btn-sm">Log In</a>
           <a href="signup.html" class="btn btn-primary btn-sm">Register</a>`,
    );
    footer();
    return user;
  }

  // Notification bell: notifications are created by database triggers.
  async function loadBell() {
    try {
      const { notifications, unread } = await api("/api/notifications");
      const count = document.getElementById("bellCount");
      count.textContent = unread > 9 ? "9+" : String(unread);
      count.classList.toggle("hidden", unread === 0);
      document.getElementById("bellList").innerHTML = notifications.length
        ? notifications.map((n) => `
          <li class="border-b border-line/60 last:border-0">
            <a href="${esc(n.link || "dashboard.html")}" data-note="${esc(n.id)}" class="block px-4 py-3 hover:bg-ink/60 ${n.is_read ? "opacity-60" : ""}">
              <p class="text-sm font-semibold text-white flex items-center gap-2">${n.is_read ? "" : '<span class="w-2 h-2 rounded-full bg-sky-400 shrink-0"></span>'}${esc(n.title)}</p>
              ${n.body ? `<p class="text-xs text-slate-400 mt-0.5">${esc(n.body)}</p>` : ""}
              <p class="text-[11px] text-slate-500 mt-1">${fmtDateTime(n.created_at)}</p>
            </a>
          </li>`).join("")
        : '<li class="empty">No notifications yet.</li>';
    } catch {}
  }

  function setupBell() {
    const btn = document.getElementById("bellBtn");
    const panel = document.getElementById("bellPanel");
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      panel.classList.toggle("hidden");
      btn.setAttribute("aria-expanded", String(!panel.classList.contains("hidden")));
    });
    document.addEventListener("click", (e) => {
      if (!panel.contains(e.target)) panel.classList.add("hidden");
    });
    document.getElementById("bellReadAll").addEventListener("click", async () => {
      await api("/api/notifications/read", { method: "POST", body: {} }).catch(() => {});
      loadBell();
    });
    document.getElementById("bellList").addEventListener("click", (e) => {
      const id = e.target.closest("[data-note]")?.dataset.note;
      if (id) api("/api/notifications/read", { method: "POST", body: { id } }).catch(() => {});
    });
    loadBell();
    setInterval(loadBell, 60000);
  }

  function footer() {
    const el = document.getElementById("appFooter");
    if (!el) return;
    el.className = "border-t border-line mt-12";
    el.innerHTML = `
      <div class="max-w-7xl mx-auto px-5 py-6 flex flex-col sm:flex-row items-center justify-between gap-3 text-xs text-slate-500">
        <p>&copy; ${new Date().getFullYear()} ThinkBig Lin Cyber. All rights reserved.</p>
        <p class="flex flex-wrap gap-5">
          <a href="learn.html" class="hover:text-sky-400">Learn</a>
          <a href="courses.html" class="hover:text-sky-400">Courses</a>
          <a href="events.html" class="hover:text-sky-400">Events</a>
          <a href="legal.html#privacy" class="hover:text-sky-400">Privacy</a>
          <a href="legal.html#terms" class="hover:text-sky-400">Terms</a>
          <a href="legal.html#security" class="hover:text-sky-400">Security</a>
        </p>
      </div>`;
  }

  return { api, esc, toast, busy, readFile, fmtDate, fmtDateTime, chip, memberNav, publicNav, logout, safeNext, pageName };
})();
