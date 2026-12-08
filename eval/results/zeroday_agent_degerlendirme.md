# Agentic Ön Kontrol (Security Triage): Sonuçlar

## Ne değişti

Kod içeren her soruda, cevap üretilmeden önce Open WebUI'de bir **inlet filtresi** (`openwebui/triage_filter.py`) çalışır:

1. **Araç adımı (statik tarayıcı):** Kodda iyi bilinen tehlikeli çağrılar aranır. Kurallar Bandit/Semgrep tarzındadır; örneğin `exec`/`system`, `pickle.loads`, `innerHTML`, `memcpy`/`strcpy`, `requests.get`, `DocumentBuilderFactory`, `jwt.decode`. Her eşleşme sadece bir **aday** açık türü üretir.
2. **Model adımı:** `llama3.2:3b`, adaylardan hangisinin gerçek açık olduğuna karar verir veya "açık yok" der. Aday yoksa genel bir açık sınıfı listesinden seçer. CWE numarasını model değil, sabit bir tablo verir; çünkü 3B'lik model CWE numaralarını sık uydurur.
3. **Yönlendirme:** Sonuç (açık türü, CWE, arama terimleri ve satır) sorunun başına eklenir. Open WebUI aramayı mesajın tamamıyla yapar ve reranker mesajın başını okur. Bu yüzden ilk satırdaki terimler doğru CWE belgesini ve cheat sheet'i getirir.
4. **Cevap:** Asıl model bu belgelerle cevap verir. Ön kontrol "yanlış olabilir, kodla doğrula" notuyla verilir.

Kod içermeyen sorulara filtre dokunmaz. İnternet gerekmez: filtre, Open WebUI'nin zaten kullandığı yerel Ollama sunucusunu çağırır. Kurulum betiği filtreyi otomatik kurar ve modele bağlar; kapatmak için `load_knowledge.py --no-triage` kullanılır.

## Sonuçlar

Puanlar elle, `eval/zeroday/SCORING.md` ölçütlerine göre verildi (her cevap 0–5).

### Sıfır gün seti (15 örnek, `zeroday_set.json`; filtre bu set üzerinde geliştirildi)

| | Baseline | RAG (önce) | RAG + ön kontrol v1 | **RAG + ön kontrol v2** |
|---|---|---|---|---|
| Toplam puan | 16 / 75 | 27 / 75 | 54 / 75 | **56 / 75** |
| Açığı buldu (13) | 7 | 6 | 12 | **12** |
| Doğru CWE (otomatik, 13) | 2 | 4 | 13 | 12 |
| Doğru belge getirildi (hit@4, 15) | – | 7 | 13 | 11 |
| Tam doğru cevap (5/5) | 0 | 3 | 6 | **6** |
| Güvenli kodda yanlış alarm (2) | 2 | 1 | 2 | **1** |
| Medyan süre | 25 sn | 42 sn | 49 sn | 46 sn |

v2 = güvenli kod kuralları (filtre 1.3) + cevap biçiminde "None found" seçeneği (aşağıya bakın).

### Doğrulama seti (12 yeni örnek, `holdout_set.json`; filtre bittikten sonra yazıldı, ayar için kullanılmadı)

| | Baseline | RAG + ön kontrol v1 | **RAG + ön kontrol v2** |
|---|---|---|---|
| Toplam puan | 12 / 60 | 31 / 60 | **39 / 60** |
| Açığı buldu (10) | 4 | 7 | **8** |
| Doğru CWE (otomatik, 10) | 1 | 8 | 8 |
| Doğru belge getirildi (hit@4, 12) | – | 9 | 8 |
| Güvenli kodda yanlış alarm (2) | 2 | 2 | **1** |
| Medyan süre | 25 sn | 49 sn | 48 sn |

Not: v2'deki güvenli kod kuralları, H11 ve H12'nin kullandığı standart güvenli API'leri (`execFile`, `send_from_directory`) de tanıyor. Bu API'ler OWASP'ın önerdiği yaygın kalıplar olduğu için kurala eklendi; yine de bu iki örnek için sonuç tamamen "görülmemiş" sayılmamalı.

Kaçırılan iki açık:

- **H03, open redirect:** Tarayıcı kuralı sadece `res.redirect(req.…)` kalıbını tanıyor; kodda değer önce bir değişkene atanmış.
- **H10, gömülü AWS anahtarı:** Kural `AWS_SECRET_ACCESS_KEY` gibi alt çizgili adları yakalamıyor.

İki kural da kolayca genişletilebilir. Ama bunu yaparsak bu set artık "görülmemiş" sayılmaz; o yüzden düzeltilmedi.

### Düzenli test seti (14 soru, `testcases.json`): bozulma kontrolü

| | RAG v2 (önce) | RAG + ön kontrol v1 | RAG + ön kontrol v2 |
|---|---|---|---|
| Doğru CWE (kod soruları, 8) | 5 | **7** | **7** |
| Doğru belge getirildi (hit@4) | 10 / 13 | **13 / 13** | **13 / 13** |
| Geçerli atıf | 9 / 14 | 7 / 14 | 7 / 14 |
| Kod olmayan sorular (soru-cevap, bilgi tabanına dayanma, cevaptan kaçınma) | anahtar terimler aynı | anahtar terimler aynı |

### Güvenli kodda yanlış alarmı azaltma (v2)

v1'de model, güvenli 4 örneğin (Z14, Z15, H11, H12) hepsinde bir açık uydurdu. İki neden bulundu:

1. **Tarayıcı güvenli kalıpları ayırt etmiyordu.** Filtre 1.3, Semgrep'teki `pattern-not` mantığıyla güvenli kalıpları eler. Örnekler: parametreli sorgu, liste argümanlı `subprocess`, `textContent`, `send_from_directory`/`secure_filename`, `sizeof` ile ya da iki uzunluk kontrolüyle yapılan `memcpy`, sabit izin listesi. Kodda yalnızca güvenli kalıplar kalırsa model hiç çağrılmaz ve ön kontrol "açık yok, şu korumalar var" der.
2. **Sistem istemi "açık yok" demeye yer bırakmıyordu.** Kod verildiğinde cevap `- Vulnerability: <ad> (<CWE>)` satırıyla başlamak zorundaydı ve 3B'lik model bu satırı her zaman bir açık adıyla dolduruyordu. Bu yüzden istemine `- Vulnerability: None found` / `- Why it is safe: ...` biçimi eklendi.

Sadece 1. adım yeterli olmadı; ayar setinin (`devsafe_set.json`, 4 güvenli örnek) 4'ünde de yanlış alarm sürdü. 2. adımla birlikte toplam 8 güvenli örnekteki (S01–S04, Z14, Z15, H11, H12) yanlış alarm **8 → 4**'e indi. Doğru "None found" diyenler: S01 (PreparedStatement), S03 (textContent), Z15 (kontrollü memcpy), H12 (send_from_directory). Açık bulma oranı düşmedi.

## Kalan zayıflıklar

1. **Güvenli kodda yanlış alarm (azaldı ama bitmedi):** S02, S04, Z14 ve H11'de model, ön kontrol "güvenli" dese de açık bildiriyor. H11'de `execFile` için "komut enjeksiyonu" diyor; S04'te iki kontrolle korunan `memcpy` için CWE-120 diyor.
2. **Z03 geriledi:** Kodda hem dosya yükleme hem `exec` var. Tarayıcı iki adayı da buluyor ama model yükleme açığını seçiyor; asıl açık olan komut enjeksiyonu kaçıyor.
2. **Düzeltme kalitesi:** Tür ve CWE doğru olsa da önerilen kod bazen açığı kapatmıyor. Örnekler: `ORDER BY ?` (SQL'de çalışmaz), `exec` kullanmaya devam etme, değiştirilmeden geri verilen kod. Bu, modelin boyutuyla ilgili bir sınır.
3. **Atıf biçimi:** Bazı cevaplar `[1]` yerine kaynak adını yazıyor (geçerli atıf 9 → 7).
4. **Süre:** Ön kontrol, kod sorularına yaklaşık 5–15 sn ekliyor (CPU).

## Olası sonraki adımlar

- Birden çok aday olduğunda (Z03 gibi) adayları önem sırasına koymak: komut çalıştırma > dosya yükleme.
- Daha güçlü bir kod modeli denemek: `qwen2.5-coder:7b`. Hoca Qwen'e izin veriyor. CPU'da daha yavaştır ama düzeltme kalitesini artırması beklenir.
- Tarayıcı kurallarını genişletmek (H03, H10), ardından yeni bir doğrulama setiyle tekrar ölçmek.
