# Preferensi & Keputusan Skripsi

Catatan preferensi yang dinyatakan Raihan selama brainstorming. Diperbarui setiap kali ada preferensi baru.

| Tanggal | Aspek | Preferensi / Keputusan |
|---|---|---|
| 2026-12-08 | Topik umum | Visualisasi insiden ala SentinelOne/CrowdStrike, versi open source |
| 2026-12-08 | Istilah di judul | **Attack reconstruction** |
| 2026-12-08 | Sebutan untuk visualisasinya | **Attack mapping / attack map** (sebelumnya sempat condong ke "attack investigation"; "attack diagram" tidak dipakai — kecuali untuk menyebut hasil ekspor gambar statis) |
| 2026-12-08 | Judul sementara | **Attack Reconstruction through Endpoint Telemetry Event Correlation for Attack Mapping** |
| 2026-12-10 | Tujuan utama (ditekankan di latar belakang) | **Mempermudah dan mempercepat Security Analyst dalam menganalisis log dengan bantuan tampilan graph multi-log** |
| 2026-12-10 | Latar belakang | Ditulis dalam **bahasa Inggris**. Struktur v3: (1) serangan multi-tahap / LOTL, LOLBAS sebagai seed; (2) **analis merangkai log multi-sumber secara manual → graph multi-log sebagai solusi**; (3) solusi komersial tertutup (CrowdStrike Falcon, SentinelOne); (4) celah open source (termasuk weirflow-engine) & akademik; (5) **Objective**; (6) RQ; (7) ringkasan solusi. Draft: `claude/latar-belakang-draft.md` |
| 2026-12-08 | Cara diskusi | Dibahas pelan-pelan, sedikit demi sedikit; pertanyaan preferensi dalam bentuk opsi |
| 2026-12-10 | File untuk Claude Code | `CLAUDE.md`, `docs/BACKGROUND.md`, `docs/ARCHITECTURE.md` (bahasa Inggris) |
| 2026-12-10 | Letak dokumen | Dokumen **tetap di `Resources/`** (privat, di-gitignore) untuk sementara; `ARCHITECTURE.md` diekstrak dari zip ke `Resources/` |
| 2026-12-10 | Mesin Sigma | **pySigma + pySigma-backend-sqlite** (SigmaHQ): rule dikonversi ke query SQLite dan dijalankan di case store (pendekatan seperti Zircolite). Alasan: pySigma tidak punya matcher in-memory |
| 2026-12-10 | Prior art | Tambahkan **SysmonSearch (JPCERT/CC), Sysmon View (SysmonTools), Elastic visual event analyzer** ke latar belakang §4 dan pertajam celah (multi-sumber, seed + BFS dua arah berlabel keyakinan, pruning, ATT&CK, Wazuh + Zeek) |
| 2026-12-10 | Nama field untuk Sigma | **Tabel/view datar `sigma_events`** berisi nama field asli Sysmon (huruf kapital dipulihkan dari format Wazuh), tanpa pipeline mapping ke ECS — seperti Zircolite |
| 2026-12-10 | Satuan ground truth (RQ2) | Precision/recall di **level node/entitas**; **recall teknik ATT&CK** dilaporkan terpisah; tanpa pelabelan per event |
| 2026-12-10 | Arsip Wazuh & duplikasi | Aktifkan `archives: enabled: true` di filebeat (checklist lab). Event **hanya dari `wazuh-archives-*`**; dari `wazuh-alerts-*` hanya diambil info rule (id, level, deskripsi, `rule.mitre.id`) dan digabung lewat **host + `EventRecordID`** |
| 2026-12-10 | Config Sysmon | sysmon-modular **dikunci ke satu commit**, salinan di `lab/sysmon/`, hash dilaporkan; pentester cek tiap skenario menghasilkan event yang diperlukan; celah ditutup dengan **aturan include kecil terdokumentasi** |
| 2026-12-10 | Nama relasi eksekusi | `file —executed_from→ process` diganti **`process —executed→ file`**; konvensi: semua relasi berarah dari proses pelaku ke objeknya |
| 2026-12-10 | Logon → proses | Tetap **pasti**, dengan kunci **host + LogonId + boot yang sama** (batas boot: Security 4608 / Sysmon 4); LogonId sistem **tidak dijadikan edge**; diatur di `correlation.yaml` |
| 2026-12-10 | Beban kerja Raihan | **Logistik user study → Pentester** (rekrut, consent, menjalankan sesi, skenario A/B setara); **kurasi isi `pruning.yaml` → Security Engineer**. Raihan tetap: logika pruning, desain & analisis evaluasi |
| 2026-12-10 | Deadline | **Demo aplikasi sebelum 2027**; **Bab 1–3 / proposal: 15 Jan 2027**; **sidang: Mei–Juni 2027** |
| 2026-12-10 | Demo Des 2026 | **Vertical slice lewat Wazuh Indexer** (jalur utama); audiens **dosen pembimbing + internal tim** → alur berjalan lebih penting dari poles UI. Milestone lengkap: ARCHITECTURE §13 |
| 2026-12-10 | Sigma di demo | **Ditunda ke Januari**; seed demo = alert Wazuh + pilihan manual (tag ATT&CK dari `rule.mitre.id`) |
| 2026-12-10 | Arah traversal (demo) | **Tanpa arah** (rantai tulis→jalankan butuh arah campuran); node **`ip` dan `domain` tidak dikembangkan** (tetap tampil, tetangganya tersembunyi tapi bisa dibuka). Backward/forward sejati dibahas setelah demo |
| 2026-12-10 | Penyimpanan case (demo) | **File JSON hasil CLI ekspor** (case mandiri & bisa diulang); **SQLite pindah ke Januari** |
| 2026-12-10 | Hasil code review | Urutan perbaikan: yang rusak dengan data asli dulu, lalu pelanggaran aturan (YAML→UI, nama ECS, expand node tersembunyi) |
| 2026-12-10 | Bahasa skripsi | **Inggris** (Bab 1 dikembangkan dari BACKGROUND.md) |
| 2026-12-10 | Desain user study (RQ3) | **Within-subject + counterbalancing**: tiap peserta memakai kedua cara, dua skenario setara A/B, urutan cara & skenario diacak bergantian (4 grup) |

## Outline aplikasi — keputusan per bagian (lengkap, 10 Des 2026)

| Bagian | Keputusan |
|---|---|
| 1. Ruang lingkup & mode kerja | **Offline / forensik** (log diambil per rentang waktu insiden); **Windows saja (Sysmon)**; **satu host wajib, desain siap multi-host** (lateral movement = target tambahan) |
| 2. Sumber data & ingest | Sysmon **inti (ID 1, 3, 11, 13, 22) + 8 & 10**; log tambahan **PowerShell 4104, Security 4624/4625, Zeek**. **Sysmon, PowerShell, Security semua lewat Wazuh agent**; Wazuh **`logall_json` aktif** (semua event diarsip, bukan hanya alert); aplikasi **query Wazuh Indexer** per rentang waktu/host. **Zeek** sebagai sumber jaringan terpisah. **.evtx langsung = jalur cadangan**. Config lab **sysmon-modular (Olaf Hartong)**. Adapter yang perlu dibuat: **Wazuh, Zeek, (.evtx)** |
| 3. Normalisasi data | Skema **subset ECS**; model **event + entitas + relasi** (tiap event dipecah jadi node & edge saat normalisasi); timestamp acuan **waktu kejadian (UTC)**, waktu ingest disimpan sebagai cadangan; **log raw disimpan** bersama event normal |
| 4. Seed | Sumber seed: **hit rule Sigma, alert Wazuh, pilihan manual analis** (tanpa input IOC); Sigma **dievaluasi di dalam aplikasi pada data ECS**; rule **subset terkurasi** (LOLBAS, PowerShell, injeksi, akses kredensial); beberapa seed **digabung otomatis bila masuk graph yang sama** (alarm tambahan, mirip Storyline) |
| 5. Engine korelasi | Telusur **mundur + maju** dari seed; pencocokan **pasti + dugaan dengan label keyakinan** (pasti = garis penuh, dugaan = putus-putus); batas (hop, jendela waktu, maks node) **default, bisa diubah analis**; algoritma **berbasis aturan (graph traversal / BFS)**, tanpa ML |
| 6. Pruning noise | Teknik: **batas proses sistem** (berhenti di explorer/services/winlogon dsb., tampil sebagai node batas), **allowlist statis**, **agregasi event berulang** (tanpa baseline periode bersih); node yang dipangkas **disembunyikan tapi bisa dibuka**; allowlist & daftar batas dikelola lewat **file konfigurasi YAML** |
| 7. Enrichment ATT&CK | Sumber tag: **rule Sigma, alert Wazuh (`rule.mitre.id`), aturan pola relasi buatan sendiri** (mis. Run key → file baru = T1547.001, akses lsass = T1003.001); label **teknik + taktik** (bisa diwarnai/diurutkan per fase kill chain); data **STIX resmi MITRE, versi dikunci**; tampilan **badge di node + panel ringkasan + ekspor layer ATT&CK Navigator** |
| 8. Penyimpanan | **SQLite + graph di memori** (data rentang waktu dimuat ke memori, BFS dijalankan di sana); event rentang waktu insiden **disalin ke penyimpanan aplikasi** (kasus mandiri & bisa diulang, tidak bergantung retensi Wazuh; wajib untuk jalur .evtx); kasus investigasi **disimpan + ekspor/impor JSON** |
| 9. Visualisasi & UI | Tampilan: **attack map (graph) + timeline tersinkron** (klik event ↔ sorot node); layout **hierarkis kiri→kanan per waktu, dengan toggle ke jalur taktik ATT&CK**; interaksi: **panel detail + raw log, expand/collapse (termasuk node yang dipangkas), penandaan + catatan analis (ikut tersimpan di kasus), filter & pencarian**; ekspor **gambar PNG/SVG** (attack diagram statis; tanpa laporan PDF/HTML) |
| 10. Tech stack & arsitektur | **Web app lokal**; backend **Python + FastAPI** (pySigma, python-evtx, NetworkX); frontend **React + Cytoscape.js** (layout dagre/ELK, ekspor PNG); deployment **Docker Compose**; lisensi **MIT** (catatan: pySigma LGPL, rule SigmaHQ pakai Detection Rule License → wajib atribusi di README) |
| 11. Evaluasi & lab | Lab **minimal + Domain Controller (AD)**: Windows korban (Sysmon + Wazuh agent), server Wazuh, sensor Zeek, Kali, DC; skenario **Atomic Red Team + skenario manual oleh pentester** (tanpa Caldera & dataset OTRF); metrik **precision/recall rekonstruksi, reduksi graph + cakupan ATT&CK, user study + SUS, performa**; baseline **investigasi manual di Wazuh Dashboard** (skenario sama untuk kedua cara) |
| 12. Pembagian kerja tim | Tim **3 orang**, dibagi **per peran/modul**. **Security Engineer:** infrastruktur lab, adapter ingest (Wazuh Indexer, Zeek, .evtx), normalisasi ECS, penyimpanan SQLite, kurasi isi `pruning.yaml`. **Pentester:** skenario serangan, ground truth, validasi aturan pola ATT&CK, kurasi Sigma dari sisi serangan, logistik user study. **Raihan (SOC):** engine korelasi, logika pruning, kebutuhan UI analis, desain & analisis evaluasi (metrik, protokol user study, SUS), **frontend (React + Cytoscape.js)** *(diperbarui 10 Des 2026)* |

### Catatan konsep normalisasi
- **Entitas (node):** process, file, ip, domain, registry_key, user, host
- **Relasi (edge):** spawned, wrote, executed, connected_to, resolved, set_value, injected_into, accessed, logged_on
- Contoh: Sysmon ID 1 → `process A —spawned→ process B`; ID 3 → `process —connected_to→ ip:port`; ID 22 → `process —resolved→ domain`

### Catatan konsep korelasi — kunci relasi

| Relasi | Cara menyambung | Keyakinan |
|---|---|---|
| Proses → proses anak (ID 1) | `ProcessGuid` ↔ `ParentProcessGuid` | Pasti |
| Injeksi / akses proses (ID 8, 10) | GUID sumber ↔ GUID target (mis. lsass) | Pasti |
| Proses → koneksi (ID 3) | GUID proses di event yang sama | Pasti |
| Proses → query DNS (ID 22) | GUID proses di event yang sama | Pasti |
| Proses → file ditulis (ID 11) | GUID proses + path file | Pasti |
| File ditulis → file dijalankan | path ID 11 = image ID 1 yang muncul setelahnya | Dugaan kuat |
| Registry persistence (ID 13) | nilai registry menunjuk ke path file | Dugaan kuat |
| Sysmon ID 3 ↔ Zeek conn.log | IP + port asal/tujuan + protokol + jendela waktu | Dugaan kuat |
| Domain → IP → koneksi | jawaban DNS (Zeek dns.log) ↔ IP tujuan | Dugaan |
| PowerShell 4104 → proses | host + PID + waktu → powershell.exe yang aktif | Dugaan |
| Logon 4624 → proses | host + `TargetLogonId` ↔ `LogonId` Sysmon ID 1, **boot yang sama**; LogonId sistem (`0x3E7`, `0x3E5`, `0x3E4`) tidak dijadikan edge | Pasti |
