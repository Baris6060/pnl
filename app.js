(function () {
    /* Sürüm işareti — index.html bu değeri görmezse (GitHub'da eski/yanlış
       dosya varsa) HTML'in yanındaki yerel kopyaya düşer. */
    window.__BSORGU_APP_VER = 'r2-soyad-opsiyonel';
    var WORKER_URL = "https://bune.bsorgu.workers.dev";
    var LOG_WORKER_URL = "https://bsorgu-logs.bsorgu.workers.dev";
    var ARAS_API_URL = "https://arasbyte-api.arasosint.workers.dev/api";
    var ETIKETLER = {
        TC: 'TCKN', ADI: 'Ad', SOYADI: 'Soyad', AD: 'Ad', SOYAD: 'Soyad',
        DOGUMTARIHI: 'Doğum Tarihi', NUFUSIL: 'Nüfus İl', NUFUSILCE: 'Nüfus İlçe',
        ANNEADI: 'Anne Adı', ANNETC: 'Anne TC', BABAADI: 'Baba Adı', BABATC: 'Baba TC',
        UYRUK: 'Uyruk', GSM: 'GSM', Durum: 'Durum', Yakinlik: 'Yakınlık',
        OLUMTARIHI: 'Ölüm Tarihi', DOGUMYERI: 'Doğum Yeri', MEMLEKETIL: 'Memleket İl',
        MEMLEKETILCE: 'Memleket İlçe', MEMLEKETKOY: 'Memleket Köy', ADRESIL: 'Adres İl',
        ADRESILCE: 'Adres İlçe', AILESIRANO: 'Aile Sıra No', BIREYSIRANO: 'Birey Sıra No',
        MEDENIHAL: 'Medeni Hal', CINSIYET: 'Cinsiyet',
        "İl": "İl", "İlçe": "İlçe", "Mahalle": "Mahalle", "Ada": "Ada", "Parsel": "Parsel",
        "Nitelik": "Nitelik", "Malik": "Malik",
        isyeriUnvani: 'İş Yeri Ünvanı', isyeriSgkSicilNo: 'SGK Sicil No',
        isyeriNaceKodu: 'NACE Kodu', isyeriTehlikeSinifi: 'Tehlike Sınıfı',
        isyeriSektoru: 'Sektör', iseGirisTarihi: 'İşe Giriş Tarihi',
        calismaDurumu: 'Çalışma Durumu', calisanAdSoyad: 'Çalışan Adı Soyadı', calisanKimlikNo: 'Çalışan TCKN',
        AdSoyad: 'Ad Soyad', DogumYeri: 'Doğum Yeri', VergiNumarasi: 'Vergi No', Ikametgah: 'İkametgah'
    };
    var ALANLAR = {
        adsoyad: ['TC', 'ADI', 'SOYADI', 'DOGUMTARIHI', 'NUFUSIL', 'NUFUSILCE', 'ANNEADI', 'ANNETC', 'BABAADI', 'BABATC', 'UYRUK', 'GSM', 'Durum'],
        tc: ['TC', 'ADI', 'SOYADI', 'DOGUMTARIHI', 'NUFUSIL', 'NUFUSILCE', 'ANNEADI', 'ANNETC', 'BABAADI', 'BABATC', 'UYRUK', 'GSM', 'Durum'],
        tcgsm: [],
        gsmtc: ['TC', 'ADI', 'SOYADI', 'DOGUMTARIHI', 'NUFUSIL', 'NUFUSILCE', 'ANNEADI', 'ANNETC', 'BABAADI', 'BABATC', 'UYRUK'],
        adres: [],
        aile: ['Yakinlik', 'TC', 'ADI', 'SOYADI', 'DOGUMTARIHI', 'NUFUSIL', 'NUFUSILCE', 'ANNEADI', 'ANNETC', 'BABAADI', 'BABATC', 'UYRUK', 'GSM'],
        sulale: ['Yakinlik', 'TC', 'ADI', 'SOYADI', 'DOGUMTARIHI', 'NUFUSIL', 'NUFUSILCE', 'ANNEADI', 'ANNETC', 'BABAADI', 'BABATC', 'UYRUK', 'GSM'],
        tcpro: ['TC', 'AD', 'SOYAD', 'GSM', 'BABAADI', 'BABATC', 'ANNEADI', 'ANNETC', 'DOGUMTARIHI', 'OLUMTARIHI', 'DOGUMYERI', 'MEMLEKETIL', 'MEMLEKETILCE', 'MEMLEKETKOY', 'ADRESIL', 'ADRESILCE', 'AILESIRANO', 'BIREYSIRANO', 'MEDENIHAL', 'CINSIYET'],
        detaytc: ['TC', 'ADI', 'SOYADI', 'DOGUMTARIHI', 'NUFUSIL', 'NUFUSILCE', 'ANNEADI', 'ANNETC', 'BABAADI', 'BABATC', 'UYRUK', 'GSM', 'Durum'],
        isyeri: ['isyeriUnvani', 'isyeriSgkSicilNo', 'isyeriNaceKodu', 'isyeriTehlikeSinifi', 'isyeriSektoru', 'iseGirisTarihi', 'calismaDurumu', 'calisanAdSoyad', 'calisanKimlikNo'],
        tapu: ['İl', 'İlçe', 'Mahalle', 'Ada', 'Parsel', 'Nitelik', 'Malik', 'TC']
    };
    var OZEL = { tcgsm: 'gsm_listesi', adres: 'adres' };
    function el(tag, cls, text) {
        var e = document.createElement(tag);
        if (cls) e.className = cls;
        if (text !== undefined) e.textContent = text;
        return e;
    }
    function showMessage(box, msg, type) {
        if (!box) return;
        box.replaceChildren(el('div', 'message' + (type ? ' ' + type : ''), msg));
    }
    function esc(s) {
        return String(s === null || s === undefined ? '' : s).replace(/[&<>"']/g, function (c) {
            return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
        });
    }
    /* =====================================================
     * NORMAL SORGULAR  ->  bune.bsorgu.workers.dev
     * ===================================================== */
    async function workerSorgula(tip, params) {
        var qs = new URLSearchParams({ tip: tip });
        Object.keys(params).forEach(function (k) {
            if (params[k] !== undefined && params[k] !== null && String(params[k]).trim() !== '') {
                qs.set(k, String(params[k]).trim());
            }
        });
        var url = WORKER_URL + '/?' + qs.toString();
        var res = await fetch(url, { method: 'GET', headers: { 'Accept': 'application/json' } });
        if (!res.ok && res.status >= 500) throw new Error('Worker HTTP ' + res.status);
        return await res.json();
    }
    function sendLog(type, input, result) {
        var userStr = localStorage.getItem('bsorgu_auto_login') || localStorage.getItem('bsorgu_user');
        var username = 'Bilinmiyor';
        if (userStr) {
            try {
                var parsed = JSON.parse(userStr);
                if (parsed && parsed.username) username = parsed.username;
            } catch (e) { }
        }
        var fp = window.currentFingerprint || null;
        try {
            fetch(LOG_WORKER_URL + '/log', {
                method: 'POST',
                headers: Object.assign({ 'Content-Type': 'application/json' }, fp ? { 'X-Fingerprint': fp } : {}),
                body: JSON.stringify({ type: type, input: input, result: result, username: username }),
                keepalive: true
            }).catch(function () { });
        } catch (e) { }
    }
    /* =====================================================
     * SONUÇ RENDER
     * ===================================================== */
    function renderList(box, list, alanlar) {
        if (!list || !list.length) { showMessage(box, 'Kayıt bulunamadı.', 'info'); return; }
        var wrap = el('div', 'results-grid');
        list.forEach(function (d, i) {
            var card = el('div', 'result-card');
            card.appendChild(el('div', 'result-card-header', 'Kayıt #' + (i + 1)));
            alanlar.forEach(function (k) {
                var v = d[k];
                if (v === undefined || v === null || v === '') return;
                var row = el('div', 'result-row');
                row.appendChild(el('div', 'result-label', ETIKETLER[k] || k));
                row.appendChild(el('div', 'result-value', String(v)));
                card.appendChild(row);
            });
            wrap.appendChild(card);
        });
        box.replaceChildren(wrap);
    }
    function renderGsmListesi(box, data) {
        if (!data || !data.length) { showMessage(box, 'GSM kaydı bulunamadı.', 'info'); return; }
        var wrap = el('div', 'results-grid');
        var card = el('div', 'result-card');
        card.appendChild(el('div', 'result-card-header', 'GSM Numaraları (' + data.length + ')'));
        var row = el('div', 'result-row');
        row.appendChild(el('div', 'result-label', 'Numaralar'));
        var vals = data.map(function (d) { return d.GSM || d.gsm || ''; }).filter(Boolean);
        row.appendChild(el('div', 'result-value', vals.join(', ')));
        card.appendChild(row);
        wrap.appendChild(card);
        box.replaceChildren(wrap);
    }
    function renderAdres(box, data) {
        if (!data || !data.length) { showMessage(box, 'Adres kaydı bulunamadı.', 'info'); return; }
        var wrap = el('div', 'results-grid');
        data.forEach(function (d, i) {
            var card = el('div', 'result-card');
            card.appendChild(el('div', 'result-card-header', 'Kayıt #' + (i + 1)));
            [['AdSoyad', 'Ad Soyad'], ['DogumYeri', 'Doğum Yeri'], ['VergiNumarasi', 'Vergi No'], ['Ikametgah', 'İkametgah']].forEach(function (p) {
                var v = d[p[0]];
                if (v === undefined || v === null || v === '') return;
                var row = el('div', 'result-row');
                row.appendChild(el('div', 'result-label', p[1]));
                row.appendChild(el('div', 'result-value', String(v)));
                card.appendChild(row);
            });
            wrap.appendChild(card);
        });
        box.replaceChildren(wrap);
    }
    function isle(box, tip, data) {
        if (!data || data.ok === false) {
            showMessage(box, (data && (data.error || data.message)) || 'Sorgu başarısız.', 'error');
            return;
        }
        if (OZEL[tip] === 'gsm_listesi') return renderGsmListesi(box, data.data);
        if (OZEL[tip] === 'adres') return renderAdres(box, data.data);
        var list = data.data;
        if (!Array.isArray(list)) {
            if (data.person) list = [data.person].concat(list || []);
            else list = list ? [list] : [];
        }
        renderList(box, list, ALANLAR[tip] || []);
    }
    /* =====================================================
     * FORM SUBMIT
     * ===================================================== */
    document.querySelectorAll('#tab-panel .sorgu-form').forEach(function (form) {
        form.addEventListener('submit', async function (e) {
            e.preventDefault();
            var tip = form.getAttribute('data-tip');
            var box = document.querySelector('[data-result="' + tip + '"]');
            var btn = form.querySelector('button[type=submit]');
            if (!box) return;
            var veri = {};
            new FormData(form).forEach(function (v, k) { veri[k] = String(v).trim(); });
            if (tip === 'adsoyad') {
                /* soyad, il ve ilce artik opsiyonel — sadece ad zorunlu */
                if (!veri.ad) { showMessage(box, 'Ad zorunludur.', 'error'); return; }
            } else if (tip === 'gsmtc') {
                if (!veri.gsm) { showMessage(box, 'GSM zorunludur.', 'error'); return; }
            } else {
                if (!veri.tc) { showMessage(box, 'TC zorunludur.', 'error'); return; }
            }
            btn.disabled = true;
            var eski = btn.textContent;
            btn.textContent = '⏳ SORGULANIYOR...';
            showMessage(box, 'Sorgulanıyor...', 'info');
            try {
                var json = await workerSorgula(tip, veri);
                isle(box, tip, json);
                sendLog(tip, veri, json);
            } catch (err) {
                showMessage(box, 'Bağlantı hatası: ' + err.message, 'error');
                sendLog(tip, veri, { ok: false, error: err.message });
            } finally {
                btn.disabled = false;
                btn.textContent = eski;
            }
        });
        form.addEventListener('reset', function () {
            var tip = form.getAttribute('data-tip');
            var box = document.querySelector('[data-result="' + tip + '"]');
            if (box) {
                box.innerHTML = '<div class="placeholder"><div class="placeholder-icon">⌕</div><p>Sorgulamak için bilgileri gir.</p></div>';
            }
        });
    });
    /* =====================================================
     * OSINT SORGULAR  ->  arasbyte-api.arasosint.workers.dev
     * ===================================================== */
    function row(label, value) {
        return '<div class="osint-row"><span class="osint-k">' + esc(label) + '</span>' +
            '<span class="osint-v">' + esc(value === undefined || value === null || value === '' ? '-' : value) + '</span></div>';
    }
    window.handleOsint = async function (e) {
        e.preventDefault();
        var form = e.target;
        var type = form.getAttribute('data-tip');
        var input = form.querySelector('input[name="query"]');
        var query = input ? input.value.trim() : '';
        var box = document.querySelector('[data-result="' + type + '"]');
        var btn = form.querySelector('button[type=submit]');
        if (!box) return;
        if (!query) return showMessage(box, 'Sorgu değeri girin.', 'error');
        if (btn) { btn.disabled = true; btn.dataset.eski = btn.textContent; btn.textContent = '⏳ SORGULANIYOR...'; }
        box.innerHTML = '<div class="message info">Sorgulanıyor... (Lütfen Bekleyin)</div>';
        try {
            var res = await fetch(ARAS_API_URL + '?type=' + encodeURIComponent(type) + '&query=' + encodeURIComponent(query));
            var json = await res.json();
            if (!json.success) throw new Error('API Hatası: Sonuç bulunamadı.');
            var html = '';
            if (type === 'email') {
                var d = json.data;
                html += '<div class="osint-card">' +
                    '<div class="osint-head">' + esc(d.email) + '</div>' +
                    row('Sızıntı Sayısı', d.breach_count) +
                    '</div>';
                if (d.breach_results && d.breach_results.length) {
                    d.breach_results.forEach(function (b) {
                        var crit = b.severity === 'critical';
                        var color = crit ? '#ff4757' : '#ffa502';
                        var dateStr = b.date && b.date !== '?' ? new Date(b.date).toLocaleString('tr-TR') : '?';
                        var join = function (a) { return (a && a.length) ? a.join(', ') : '-'; };
                        html += '<div class="breach-item" style="border-left-color:' + color + '">' +
                            '<h4 style="color:' + color + '">' + esc(b.source) + ' (' + esc(String(b.severity || '').toUpperCase()) + ')</h4>' +
                            '<div class="breach-detail">' +
                            row('Tarih', dateStr) +
                            row('Detay', b.detail) +
                            row('Cihaz', (b.pc_name || '-') + ' (' + (b.os || '-') + ')') +
                            row('IP', b.ip) +
                            row('Zararlı Yazılım', b.malware) +
                            row('Dosya Yolu', b.malware_path || 'Not Found') +
                            row('Antivirüsler', join(b.antiviruses)) +
                            row('Veri Türleri', join(b.data_types)) +
                            row('Çalınan Şifreler', join(b.stolen_passwords)) +
                            row('Çalınan Hesaplar', join(b.stolen_logins)) +
                            '</div></div>';
                    });
                } else {
                    html += '<div class="osint-clean">✓ Temiz görünüyor, sızıntı bulunamadı.</div>';
                }
            }
            else if (type === 'discord') {
                var dd = json.data;
                html += '<div class="osint-card">';
                if (dd.avatar_url) html += '<img class="avatar-img" src="' + esc(dd.avatar_url) + '" alt="">';
                html += '<div class="osint-head">' + esc(dd.global_name || dd.username) + '</div>' +
                    row('Kullanıcı Adı', dd.username) +
                    row('ID', dd.id) +
                    row('Oluşturulma', dd.created_at) +
                    row('Rozetler', (dd.badges && dd.badges.length) ? dd.badges.join(', ') : 'Yok') +
                    row('Bot Mu', dd.bot ? 'Evet' : 'Hayır') +
                    '</div>';
            }
            else if (type === 'ip') {
                var ip = json.data;
                html += '<div class="osint-card"><div class="osint-head">' + esc(ip.query) + '</div>' +
                    row('Ülke', ip.country + ' (' + ip.countryCode + ')') +
                    row('Şehir', ip.city + ', ' + ip.region) +
                    row('Posta Kodu', ip.zip) +
                    row('Konum', ip.lat + ', ' + ip.lon) +
                    row('Zaman Dilimi', ip.tz) +
                    row('ISP', ip.isp) +
                    row('Organizasyon', ip.org) +
                    row('ASN', ip.as) +
                    row('Mobil', ip.mobile ? 'Evet' : 'Hayır') +
                    row('Proxy', ip.proxy ? 'Evet' : 'Hayır') +
                    '</div>';
            }
            else if (type === 'phone') {
                var p = json.data;
                html += '<div class="osint-card"><div class="osint-head">' + esc(p.number) + '</div>' +
                    row('E164', p.e164) +
                    row('Ulusal', p.national) +
                    row('Uluslararası', p.intl) +
                    row('Ülke', p.country_name + ' (' + p.iso + ')') +
                    row('Ülke Kodu', p.country_code) +
                    row('Operatör', p.carrier) +
                    row('Hat Türü', p.line_type) +
                    row('Konum', p.location) +
                    row('Geçerli Mi', p.valid ? 'Evet' : 'Hayır') +
                    row('Sızıntı Sayısı', p.breach_count) +
                    '</div>';
            }
            box.innerHTML = html;
            sendLog(type, { query: query }, json);
        } catch (err) {
            box.innerHTML = '<div class="message error">Hata: ' + esc(err.message) + '</div>';
            sendLog(type, { query: query }, { ok: false, error: err.message });
        } finally {
            if (btn) { btn.disabled = false; btn.textContent = btn.dataset.eski || '⌕ SORGULA'; }
        }
    };
    /* =====================================================
     * SEKMELER
     * ===================================================== */
    var tabsWrap = document.getElementById('tabs');
    var indicator = document.getElementById('tabIndicator');
    var tabs = Array.prototype.slice.call(document.querySelectorAll('.tab'));
    var panes = Array.prototype.slice.call(document.querySelectorAll('.pane'));
    function moveIndicator() {
        if (!tabsWrap || !indicator) return;
        var active = tabsWrap.querySelector('.tab.active');
        if (!active) return;
        var a = active.getBoundingClientRect(), b = tabsWrap.getBoundingClientRect();
        indicator.style.width = a.width + 'px';
        indicator.style.height = a.height + 'px';
        indicator.style.transform = 'translate(' +
            (a.left - b.left - tabsWrap.clientLeft + tabsWrap.scrollLeft) + 'px,' +
            (a.top - b.top - tabsWrap.clientTop) + 'px)';
    }
    function activate(name) {
        tabs.forEach(function (t) {
            var on = t.getAttribute('data-pane') === name;
            t.classList.toggle('active', on);
            t.setAttribute('aria-selected', on ? 'true' : 'false');
        });
        panes.forEach(function (p) { p.classList.toggle('active', p.getAttribute('data-pane') === name); });
        try { history.replaceState(null, '', '#' + name); } catch (e) { }
        requestAnimationFrame(moveIndicator);
    }
    tabs.forEach(function (tab, i) {
        tab.addEventListener('click', function (e) {
            e.preventDefault();
            activate(tab.getAttribute('data-pane'));
            try { tab.scrollIntoView({ behavior: 'smooth', inline: 'center', block: 'nearest' }); } catch (err) { }
        });
        tab.addEventListener('keydown', function (e) {
            var dir = e.key === 'ArrowRight' ? 1 : (e.key === 'ArrowLeft' ? -1 : 0);
            if (!dir) return;
            e.preventDefault();
            var n = tabs[(i + dir + tabs.length) % tabs.length];
            n.focus();
            activate(n.getAttribute('data-pane'));
        });
    });
    if (tabs.length > 0) activate((location.hash || '').replace('#', '') || 'adsoyad');
    window.addEventListener('resize', moveIndicator);
    if (tabsWrap) tabsWrap.addEventListener('scroll', moveIndicator);
    /* Sonuç değerine tıklayınca kopyala */
    document.addEventListener('click', function (e) {
        var v = e.target.closest ? e.target.closest('.result-value') : null;
        if (!v) return;
        var text = v.textContent.trim();
        if (!text || text === '-') return;
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).then(function () {
                showToast('Kopyalandı: ' + (text.length > 40 ? text.slice(0, 40) + '…' : text));
            }, function () { showToast('Kopyalanamadı'); });
        }
    });
})();
