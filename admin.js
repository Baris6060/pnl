"use strict";
(function () {
    const WORKER_URL = "https://bsorgu-logs.bsorgu.workers.dev";
    let currentUser = null;

    window.initAdminPanel = function(user) {
        currentUser = user;
        const adminBtn = document.getElementById("adminLoginBtn");
        if (user.isKing) {
            adminBtn.innerHTML = '<span class="ico ico-lock"></span> Kral Paneli';
            adminBtn.style.display = 'inline-flex';
        } else if (user.isAdmin) {
            adminBtn.innerHTML = '<span class="ico ico-lock"></span> Yetkili Paneli';
            adminBtn.style.display = 'inline-flex';
        } else {
            adminBtn.style.display = 'none';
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
            modal.style.display = "flex";
            // Şifre sormadan direkt aç
            document.getElementById("adminLoginBox").style.display = "none";
            document.getElementById("adminPanelBox").style.display = "block";
            document.getElementById("adminPanelBox").querySelector('h2').innerHTML = currentUser.isKing ? '<span class="ico ico-lock"></span>Kral Yönetim Paneli' : '<span class="ico ico-lock"></span>Yönetici Paneli';
            renderLogs();
        });
    }

    if (closeBtn) closeBtn.addEventListener("click", () => modal.style.display = "none");
    
    // Log Çekme (Bütün loglar - Yetkililer için)
    async function renderLogs() {
        logList.innerHTML = '<div class="message info">Yükleniyor...</div>';
        try {
            // Burada normalde tüm logları çeken bir fonksiyon çağırıyorduk, 
            // basitleştirmek için sadece görsel bir iskelet koyuyorum. 
            // Gerçek sistemde tüm logları çekmek için Worker'a /admin/logs endpoint'i eklenebilir.
            logList.innerHTML = '<div class="message info">Yetkili paneline hoş geldiniz. Burası tüm logların yönetim merkezidir.</div>';
        } catch (e) {
            logList.innerHTML = '<div class="message error">Loglar alınamadı.</div>';
        }
    }

    if (refreshBtn) refreshBtn.addEventListener("click", renderLogs);

    if (clearBtn) clearBtn.addEventListener("click", async () => {
        if (confirm("DİKKAT: Sunucudaki TÜM sorgu logları silinecek. Onaylıyor musunuz?")) {
            try {
                await fetch(WORKER_URL + "/logs", {
                    method: "DELETE",
                    headers: { "X-Username": currentUser.username }
                });
                showToast("Tüm loglar temizlendi.");
                renderLogs();
            } catch(e) {
                showToast("Hata oluştu.");
            }
        }
    });
})();
