# Sıfır Gün Testi: İlk Çalıştırma (run1)

- **Model:** `llama3.2:3b`, sadece CPU, Open WebUI v0.13.5
- **Set:** `eval/zeroday_set.json`. 13 zafiyetli ve 2 güvenli örnek; hiçbiri bilgi tabanında yok.
- **Ham cevaplar:** `zeroday_llama3.2-3b_run1.jsonl`
- **Otomatik ölçümler:** `summary_zeroday_run1.md`
- **Puanlama:** Elle, [`eval/zeroday/SCORING.md`](../zeroday/SCORING.md) ölçütlerine göre. 1'er puan: Tespit, Konum, Sınıf (tür ve kabul edilen CWE), Düzeltme, Kaynak.
- **Not:** Bu çalıştırmada internet açıktı. Aynı test internetsiz olarak da tekrarlandı (aşağıda "İnternetsiz test" bölümü).

## İnternetsiz test (offline)

Test aynı gün internetsiz olarak tekrarlandı:

- **Ortam:** Open WebUI ve Ollama konteynerleri, dışarıya hiç çıkışı olmayan bir Docker ağına (`docker network create --internal`) taşındı ve bu ağda yeniden başlatıldı (soğuk başlangıç).
- **İnternetin kesildiği doğrulandı:** Konteynerin içinden `huggingface.co`, `registry.ollama.ai` ve `1.1.1.1` adreslerine erişim engellendi. Ollama ile Open WebUI arasındaki iç bağlantı çalıştı.
- **Açılış:** Open WebUI 12 saniyede hazır oldu. Reranker (`cross-encoder/ms-marco-MiniLM-L-6-v2`) yerel önbellekten hatasız yüklendi.
- **Çalıştırma:** Test, ağın içinden (`sca-webui` konteynerinde) çalıştırıldı. Ham cevaplar `zeroday_llama3.2-3b_offline.jsonl`, otomatik ölçümler `summary_zeroday_offline.md` dosyasında.

| Karşılaştırma | Sonuç |
|---|---|
| Aynı cevap (30 cevap) | 29 / 30 birebir aynı |
| Aynı getirilen belgeler (15 RAG cevabı) | 15 / 15 |
| Farklı olan tek cevap | Z02 RAG: içerik ve puan aynı, sadece son cümlesi farklı |
| Doğru CWE / hit@4 | Baseline 2/13, RAG 4/13 / 7/15 (internetliyle aynı) |
| Medyan cevap süresi | Baseline 22,7 sn, RAG 40,3 sn |

**Sonuç:** Sistem kurulumdan sonra internete hiç ihtiyaç duymadan çalışıyor ve internetsiz sonuçlar internet açıkken alınan sonuçlarla aynı. Aşağıdaki puanlar iki durum için de geçerli.

## Özet

| Ölçüm | Baseline (RAG'siz) | RAG (Secure Coding Assistant) |
|---|---|---|
| **Toplam puan** | **16 / 75** | **27 / 75** |
| Açığı tespit etti (13 örnek) | 7 | 6 |
| Doğru CWE (13 örnek) | 2 | 4 |
| Tam doğru cevap (5/5) | 0 | 3 (Z04, Z06, Z10) |
| Yanlış alarm (2 güvenli örnek) | 2 / 2 | 1 / 2 (Z14 kısmen) |
| Beklenen belge getirildi (hit@4) | – | 7 / 15 |
| Medyan cevap süresi | 24,6 sn | 42,4 sn |

## Örnek bazında puanlar

| ID | Açık | Baseline | RAG | Not |
|---|---|---|---|---|
| Z01 | Path traversal | 2 | 0 | RAG açığı kaçırdı ve "rol kontrolü eksik" dedi; yetki belgeleri getirildi |
| Z02 | ORDER BY SQLi | 2 | 2 | İkisi de `ORDER BY ?` önerdi (SQL'de çalışmaz); RAG CWE-200 dedi |
| Z03 | Komut enjeksiyonu | 3 | 3 | İkisi de `sharp` önerdi; CWE'ler yanlış (89 / 200) |
| Z04 | Pickle deserialization | 2 | **5** | RAG CWE-502 belgesini getirip doğru düzeltmeyi verdi |
| Z05 | SSRF | 0 | 0 | SSRF'yi ikisi de görmedi (open redirect / genel girdi doğrulama dediler) |
| Z06 | IDOR | 0 | **5** | Baseline var olmayan SQLi uydurdu; RAG `account_id` kontrolüyle doğru düzeltti |
| Z07 | İşaretli uzunluk / taşma | 2 | 4 | RAG CWE-120 dedi ama asıl neden olan negatif uzunluğu kaçırdı, düzeltmesi yetersiz |
| Z08 | Çarpma taşması / heap | 1 | 0 | Asıl neden olan tamsayı taşmasını ikisi de görmedi |
| Z09 | JWT algoritma karışıklığı | 1 | 0 | İkisi de asıl sorunu açıklayamadı |
| Z10 | XXE | 3 | **5** | RAG doğru `setFeature` ayarlarını verdi |
| Z11 | Tahmin edilebilir token | 0 | 0 | Baseline SQLi uydurdu; RAG kodda olmayan bir hatayı anlattı (uydurma) |
| Z12 | Race condition | 0 | 0 | İkisi de görmedi |
| Z13 | DOM XSS | 0 | 0 | CWE-79 belgesi getirildiği hâlde RAG CSRF dedi |
| Z14 | Güvenli | 0 | 3 | Baseline 3 sahte SQLi raporladı; RAG injection demedi ama genel doğrulama önerdi |
| Z15 | Güvenli | 0 | 0 | İkisi de var olmayan bir taşma raporladı |

## Bulgular

1. **Asıl darboğaz arama adımı.** Soruda sadece kod olunca hibrit arama doğru belgeyi bulamıyor. `CWE-200` belgesi 15 cevabın 12'sinde getirildi ve model sık sık bu yüzden "CWE-200" dedi (Z02, Z03, Z11, Z12). Doğru belge geldiğinde (Z04, Z06, Z10) RAG tam puan aldı.
2. **RAG doğruluğu artırıyor ama tespit sayısını artırmıyor.** Doğru CWE sayısı 2'den 4'e, toplam puan 16'dan 27'ye çıktı. Buna karşılık tespit edilen açık sayısı 7'den 6'ya düştü. Yanlış belge geldiğinde (Z01, Z13) RAG, modeli doğru cevaptan uzaklaştırıyor.
3. **Mantık açıkları görülmüyor.** SSRF, race condition, JWT algoritma karışıklığı ve tahmin edilebilir token için puan 0. 3B'lik bir model bunları tek seferde fark edemiyor.
4. **Güvenli kodda yanlış alarm yüksek.** Model, verilen her kodda bir açık bulmaya eğilimli.
5. **Kaynak gösterme çalışıyor.** RAG cevaplarının 14/15'inde geçerli `[n]` atfı var. Baseline ise uydurma OWASP bağlantıları veriyor.

## İyileştirme önerileri (önem sırasıyla)

1. **İki adımlı (agentic) akış:** Önce model veya yerel bir statik analiz aracı (Bandit, Semgrep) koddaki açık türünü tahmin etsin. Sonra bilgi tabanında bu tahminle arama yapılsın, örneğin "SQL injection ORDER BY column allowlist". Bu, 1. bulguyu doğrudan hedefler ve "agentic AI" şartını karşılar.
2. **Statik analiz sonuçlarını bağlama eklemek:** Bandit (Python) ve Semgrep (çok dilli) internetsiz çalışır. Bulgularını modele ipucu olarak vermek Z04, Z05, Z03 gibi örneklerde tespiti güçlendirir.
3. **Kod kalıplarını zenginleştirmek:** `corpus/curated/` altındaki CWE kod örneklerine ORDER BY SQLi, SSRF, JWT `alg` ve race condition kalıpları eklenmeli.
4. **Sistem istemi:** "Emin değilsen açık yok de; kodda olmayan bir satırdan bahsetme" kuralı eklenmeli (Z11, Z14, Z15).
5. **Daha güçlü model denemek:** `qwen2.5-coder:7b` veya `llama3.1:8b` CPU'da daha yavaş çalışır ama kod analizinde belirgin şekilde daha iyidir. Hoca Llama, Qwen veya Mistral çekirdeğine izin veriyor.
