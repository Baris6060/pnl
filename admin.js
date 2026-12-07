"use strict";
/* =====================================================
 * BSorgu — admin.js
 * =====================================================
 * DİKKAT: Bu sürüm, HTML'de var olmayan elemanlara
 * (adminLoginBox / adminLogList / adminRefreshBtn /
 * adminClearBtn / adminCloseBtn) erişip TypeError fırlatan
 * eski sürümden arındırılmıştır.
 *
 * Panelin açılışı, log çekme, ban, mesaj, dashboard vb.
 * işlemlerin tamamı index.html içindeki açık scriptteki
 * openAdminPanel() / switchAdminTab() fonksiyonları yapar.
 * Bu dosya yalnızca buton etiketini ve durumunu yönetir.
 * ===================================================== */
(function () {
    const WORKER_URL = "https://bsorgu-logs.bsorgu.workers.dev";
    let currentUser = null;

    /* Yetkili butonunun metnini rolüne göre ayarlar. */
    window.initAdminPanel = function (user) {
        currentUser = user || null;
        const adminBtn = document.getElementById("adminLoginBtn");
        if (!adminBtn) return;
        if (user && user.isKing) {
            adminBtn.innerHTML = '<span class="ico ico-lock"></span><span class="btn-label">Kral Paneli</span>';
            adminBtn.style.display = "inline-flex";
        } else if (user && user.isAdmin) {
            adminBtn.innerHTML = '<span class="ico ico-lock"></span><span class="btn-label">Yetkili Paneli</span>';
            adminBtn.style.display = "inline-flex";
        } else {
            adminBtn.style.display = "none";
        }
    };

    /* Paneli açmak için HTML'deki onclick="openAdminPanel()" kullanılır;
     burada çakışan ikinci bir dinleyici kurulmaz. */
})();
