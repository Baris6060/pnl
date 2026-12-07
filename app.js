"use strict";
(function () {
    const WORKER_URL = "https://bune.bsorgu.workers.dev";
    let currentUser = null;

    /* ============================================================
       YARDIMCILAR
       ============================================================ */
    function showToast(msg, type) {
        const t = document.getElementById("customToast");
        if (!t) return;
        t.textContent = msg;
        t.className = "";
        t.classList.add("show");
        if (type) t.classList.add(type);
        clearTimeout(showToast._tid);
        showToast._tid = setTimeout(() => {
            t.classList.remove("show");
        }, 3200);
    }
    window.showToast = showToast;

    function el(tag, cls, html) {
        const n = document.createElement(tag);
        if (cls) n.className = cls;
        if (html != null) n.innerHTML = html;
        return n;
    }

    /* ============================================================
       ADMIN PANEL (mevcut yapı korundu)
       ============================================================ */
    window.initAdminPanel = function (user) {
        currentUser = user;
        const adminBtn = document.getElementById("adminLoginBtn");
        if (!adminBtn) return;
        if (user.isKing) {
            adminBtn.innerHTML = '<span class="ico ico-lock"></span> Kral Paneli';
            adminBtn.style.display = "inline-flex";
        } else if (user.isAdmin) {
            adminBtn.innerHTML = '<span class="ico ico-lock"></span> Yetkili Paneli';
            adminBtn.style.display = "inline-flex";
        } else {
            adminBtn.style.display = "none";
        }
    };

    const modal = document.getElementById("adminModal");
    const openBtn = document.getElementById("adminLoginBtn");
    const closeBtn = document.getElementById("adminCloseBtn");
    const logList = document.getElementById("adminLogList");
    const refreshBtn = document.getElementById("adminRefreshBtn");
    const clearBtn = document.getElementById("adminClearBtn");

    if (openBtn) {
        openBtn.addEventListener("click", () => {
            if (!modal) return;
            modal.style.display = "flex";
            const loginBox = document.getElementById("adminLoginBox");
            const panelBox = document.getElementById("adminPanelBox");
            if (loginBox) loginBox.style.display = "none";
            if (panelBox) {
                panelBox.style.display = "block";
                const h = panelBox.querySelector("h2");
                if (h) h.innerHTML = currentUser && currentUser.isKing
                    ? '<span class="ico ico-lock"></span>Kral Yönetim Paneli'
                    : '<span class="ico ico-lock"></span>Yönetici Paneli';
            }
            renderLogs();
        });
    }

    if (closeBtn) closeBtn.addEventListener("click", () => {
        if (modal) modal.style.display = "none";
    });

    async function renderLogs() {
        if (!logList) return;
        logList.innerHTML = '<div class="message info">Yükleniyor...</div>';
        try {
            logList.innerHTML = '<div class="message info">Yetkili paneline hoş geldiniz. Burası tüm logların yönetim merkezidir.</div>';
        } catch (e) {
            logList.innerHTML = '<div class="message error">Loglar alınamadı.</div>';
        }
    }

    if (refreshBtn) refreshBtn.addEventListener("click", renderLogs);

    if (clearBtn) clearBtn.addEventListener("click", async () => {
        if (!confirm("DİKKAT: Sunucudaki TÜM sorgu logları silinecek. Onaylıyor musunuz?")) return;
        try {
            await fetch(WORKER_URL + "/logs", {
                method: "DELETE",
                headers: { "X-Username": currentUser ? currentUser.username : "" }
            });
            showToast("Tüm loglar temizlendi.", "success");
            renderLogs();
        } catch (e) {
            showToast("Hata oluştu.", "error");
        }
    });

    /* ============================================================
       SORGU FORMLARI — asıl önemli kısım
       ============================================================ */
    document.querySelectorAll(".sorgu-form").forEach((form) => {
        form.addEventListener("submit", async (e) => {
            e.preventDefault();

            const tip = form.dataset.tip;
            const fd = new FormData(form);

            // Zorunlu alan: adsoyad için sadece "ad"
            const ad = (fd.get("ad") || "").trim();
            if (tip === "adsoyad" && !ad) {
                showToast("Ad zorunludur.", "error");
                return;
            }

            // Sadece DOLU alanları URL'e ekle → soyad boşsa parametre hiç gitmez
            const params = new URLSearchParams();
            params.set("tip", tip);
            fd.forEach((val, key) => {
                const v = (val || "").trim();
                if (v !== "") params.set(key, v);
            });

            const target = document.querySelector(`[data-result="${tip}"]`);
            if (target) {
                target.innerHTML = '<div class="message info">Sorgulanıyor...</div>';
            }

            const submitBtn = form.querySelector('button[type="submit"]');
            if (submitBtn) submitBtn.disabled = true;

            try {
                const res = await fetch(`${WORKER_URL}/?${params.toString()}`, {
                    method: "GET",
                    headers: { "Accept": "application/json" }
                });

                const text = await res.text();
                let data;
                try {
                    data = JSON.parse(text);
                } catch (_) {
                    data = { ok: false, error: "Sunucudan geçersiz yanıt: " + text.slice(0, 200) };
                }

                if (!res.ok) {
                    throw new Error(data.error || ("HTTP " + res.status));
                }

                renderResult(tip, data);
            } catch (err) {
                if (target) {
                    target.innerHTML =
                        `<div class="message error">Hata: ${err.message}</div>`;
                }
            } finally {
                if (submitBtn) submitBtn.disabled = false;
            }
        });

        // Temizle → sonuç panelini de sıfırla
        form.addEventListener("reset", () => {
            const tip = form.dataset.tip;
            const target = document.querySelector(`[data-result="${tip}"]`);
            if (target) {
                target.innerHTML =
                    '<div class="placeholder"><div class="placeholder-icon">⌕</div><p>Arama yapmak için bilgileri gir.</p></div>';
            }
        });
    });

    /* ============================================================
       SONUÇ RENDER — basit ve güvenli
       ============================================================ */
    function renderResult(tip, data) {
        const target = document.querySelector(`[data-result="${tip}"]`);
        if (!target) return;

        if (!data || data.ok === false) {
            target.innerHTML =
                `<div class="message error">${data && data.error ? data.error : "Sonuç alınamadı."}</div>`;
            return;
        }

        // API yanıtı: { ok:true, data:[{...}, ...] } veya { ok:true, ...alanlar }
        const rows = Array.isArray(data.data)
            ? data.data
            : (Array.isArray(data.results) ? data.results : (data.data ? [data.data] : [data]));

        if (!rows.length) {
            target.innerHTML = '<div class="message info">Sonuç bulunamadı.</div>';
            return;
        }

        const grid = el("div", "results-grid");
        rows.forEach((row, i) => {
            if (!row || typeof row !== "object") return;
            const card = el("div", "result-card");
            card.style.animationDelay = (i * 40) + "ms";

            const head = el("div", "result-card-header");
            head.textContent = "Kayıt #" + (i + 1);
            card.appendChild(head);

            Object.keys(row).forEach((k) => {
                const v = row[k];
                if (v === null || v === undefined || v === "") return;
                const r = el("div", "result-row");
                const lab = el("div", "result-label");
                lab.textContent = k.toUpperCase();
                const val = el("div", "result-value");
                val.textContent = typeof v === "object" ? JSON.stringify(v) : String(v);
                val.title = "Kopyalamak için tıkla";
                val.addEventListener("click", () => {
                    navigator.clipboard.writeText(val.textContent)
                        .then(() => showToast("Kopyalandı.", "success"))
                        .catch(() => showToast("Kopyalanamadı.", "error"));
                });
                r.appendChild(lab);
                r.appendChild(val);
                card.appendChild(r);
            });

            grid.appendChild(card);
        });

        target.innerHTML = "";
        target.appendChild(grid);
    }
})();
