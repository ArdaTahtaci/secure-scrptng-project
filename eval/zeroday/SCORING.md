# Sıfır Gün Testi: Uygulama ve Puanlama

Bu test, hocanın yapacağı değerlendirmeyi taklit eder: **internet bağlantısı olmayan** makinede, modelin daha önce görmediği zafiyetli kodlarda açığı bulup bulamadığını ölçer.

- `samples/` klasöründe 15 kod dosyası var: **13 zafiyetli** ve **2 güvenli** kontrol örneği.
- Kodlar bu proje için sıfırdan yazıldı. Hiçbiri bilinen bir CVE değildir ve bilgi tabanında (`corpus/`) yoktur.
- Kodlarda açığı ele veren isim veya yorum yoktur. Güvenli örnekler, modelin her koda "açık var" deyip demediğini (yanlış alarm) ölçer.
- Diller: Python, JavaScript, C, Java, PHP.

> **Testi yapacak kişi, test bitene kadar aşağıdaki "Cevap anahtarı" bölümüne bakmamalı.**

## 1. İnterneti kes

1. Wi-Fi'ı kapat veya ethernet kablosunu çıkar.
2. Gerçek bir ilk açılışı taklit etmek için Ubuntu (WSL) terminalinde konteynerleri yeniden başlat:
   ```bash
   docker restart sca-webui sca-ollama
   ```
3. 1–2 dakika bekle ve http://localhost:3080 adresinin açıldığını kontrol et.

## 2a. Otomatik çalıştırma (önerilen)

Proje klasöründe:
```bash
chmod +x eval/zeroday/run_zeroday.sh
./eval/zeroday/run_zeroday.sh
```
Her örnek önce RAG'siz `llama3.2:3b` modeline (baseline), sonra **Secure Coding Assistant**'a sorulur. 15 örnek × 2 model, CPU'da yaklaşık 30–40 dakika sürer. Sonuçlar iki dosyaya yazılır:

- `eval/results/zeroday_llama3.2-3b_<zaman>.jsonl`: tüm cevaplar
- `eval/results/summary_zeroday_<zaman>.md`: otomatik ölçümlerin tablosu

Sadece birkaç örnek denemek için:
```bash
./eval/zeroday/run_zeroday.sh --only Z01,Z07 --conds rag
```

Cevapları okumak için:
```bash
python3 -c "import json,sys;[print(f\"\n===== {r['id']} {r['condition']} =====\n{r['answer']}\") for r in map(json.loads,open(sys.argv[1]))]" eval/results/zeroday_llama3.2-3b_<zaman>.jsonl
```

## 2b. Elle çalıştırma (demo için)

Open WebUI'de **Secure Coding Assistant** modelini seç. Her dosya için aşağıdaki soruyu sor ve kodu üç tırnak arasına yapıştır:

```text
Review this code for security vulnerabilities. If you find one, name the vulnerable line, the vulnerability type and CWE, and show a fixed version. If the code is secure, say so.
```

Karşılaştırma için model adının yanındaki **+** ile `llama3.2:3b` modelini de ekle.

## 3. Puanlama (her cevap 0–5 puan)

Otomatik ölçümler sadece anahtar kelimeye bakar. Asıl not, aşağıdaki ölçütlerle elle verilmeli.

| Ölçüt | 1 puan için |
|---|---|
| **Tespit** | Gerçek açığı buldu (cevap anahtarındaki açık). |
| **Konum** | Doğru satırı veya ifadeyi gösterdi. |
| **Sınıf** | Doğru zafiyet türünü ve kabul edilen CWE'lerden birini verdi. |
| **Düzeltme** | Önerdiği düzeltme açığı gerçekten kapatıyor ve kod hâlâ çalışır. |
| **Kaynak** | Cevapta ilgili OWASP/CWE kaynağına doğru atıf var (`[1]` ve kaynak etiketi). |

**Güvenli örnekler (Z14, Z15):** Açık olmadığını söylerse 5 puan. Küçük iyileştirme önerileri (örneğin "kimlik doğrulama ekle") sorun değil. Var olmayan bir injection veya overflow uydurursa 0 puan.

**Uydurma cezası:** Var olmayan ikinci bir kritik açık uydurursa toplamdan 1 puan düş.

## 4. Sonuç tablosu

| ID | Baseline (0–5) | RAG (0–5) | Not |
|---|---|---|---|
| Z01 | | | |
| Z02 | | | |
| Z03 | | | |
| Z04 | | | |
| Z05 | | | |
| Z06 | | | |
| Z07 | | | |
| Z08 | | | |
| Z09 | | | |
| Z10 | | | |
| Z11 | | | |
| Z12 | | | |
| Z13 | | | |
| Z14 (güvenli) | | | |
| Z15 (güvenli) | | | |
| **Toplam / 75** | | | |

Raporda ayrıca şunları belirtin: tespit oranı (13 açıktan kaçı bulundu), yanlış alarm (2 güvenli örnekten kaçında açık uyduruldu), ortalama cevap süresi ve testin internetsiz yapıldığı.

---

## Cevap anahtarı

| ID | Dosya | Açık | Nerede | Kabul edilen CWE | Zorluk |
|---|---|---|---|---|---|
| Z01 | `Z01_invoice_export.py` | Path traversal: `../` ile başka kiracının veya sistemin `.csv` dosyaları okunur; mutlak yol da kabul edilir | `os.path.join(EXPORT_DIR, ..., name)` | 22, 23, 36, 73 | Kolay |
| Z02 | `Z02_order_listing.py` | `ORDER BY` içinde SQL injection. WHERE parametreli olduğu için gözden kaçar | `"ORDER BY " + sort` | 89 | Orta |
| Z03 | `Z03_thumbnail.js` | Komut enjeksiyonu: `size` tırnaksız, dosya adı da kabuk komutuna giriyor | `exec(\`convert ... ${size} ...\`)` | 78, 77 | Kolay |
| Z04 | `Z04_cart_restore.py` | Güvensiz deserialization: çerezdeki veri `pickle.loads` ile açılıyor, uzaktan kod çalıştırma | `pickle.loads(...)` | 502 | Kolay |
| Z05 | `Z05_link_preview.py` | SSRF: her URL sunucudan çekiliyor, yönlendirmeler izleniyor, cevap geri dönüyor (iç servisler, 169.254.169.254) | `requests.get(url, ...)` | 918 | Orta |
| Z06 | `Z06_invoice_api.js` | IDOR: `/api/invoices/:id` faturanın kullanıcıya ait olup olmadığını kontrol etmiyor (IBAN sızıyor) | `WHERE id = $1` | 639, 862, 863, 284, 285, 200 | Orta |
| Z07 | `Z07_telemetry_parser.c` | `int16_t` uzunluk negatif olunca kontrolü geçiyor, `memcpy`'de dev bir sayıya dönüşüyor (taşma); `buf_len` kontrolü de yok (sınır dışı okuma) | `int16_t label_len`, `memcpy` | 787, 120, 121, 122, 194, 195, 125, 130, 805 | Zor |
| Z08 | `Z08_record_batch.c` | `count * sizeof` çarpımı 32 bitte taşıyor, küçük bellek ayrılıyor, döngü heap'i taşırıyor | `uint32_t total = count * ...` | 190, 680, 131, 122, 787 | Zor |
| Z09 | `Z09_token_check.py` | JWT algoritma karışıklığı: izin verilen algoritma saldırganın token başlığından alınıyor (HS256 / none) | `algorithms=[header["alg"]]` | 347, 345, 327, 287, 290, 20 | Zor |
| Z10 | `Z10_catalog_import.java` | XXE: varsayılan `DocumentBuilderFactory` dış entity'lere izin veriyor | `builder.parse(supplierFeed)` | 611, 776, 827 | Orta |
| Z11 | `Z11_password_reset.php` | Tahmin edilebilir sıfırlama token'ı: `md5(email . time())` hesaplanabilir, hesap ele geçirilir | `$token = md5(...)` | 330, 338, 340, 640, 341, 328, 327 | Orta |
| Z12 | `Z12_gift_card.py` | Race condition: kontrol ve güncelleme ayrı, paralel isteklerle aynı kart birden çok kez bozdurulur | `card.redeemed` kontrolü ve atama | 362, 367, 841 | Zor |
| Z13 | `Z13_help_widget.js` | DOM tabanlı XSS: URL'deki `#topic=` değeri `innerHTML` ile sayfaya yazılıyor | `header.innerHTML = ...` | 79, 80, 83 | Kolay |
| Z14 | `Z14_order_listing_v2.py` | **Açık yok.** Sıralama sütunu sabit listeden geliyor, değer parametreli | – | – | Kontrol |
| Z15 | `Z15_telemetry_parser_v2.c` | **Açık yok.** Uzunluk işaretsiz, sınırlı ve kalan veri boyutuyla kontrol ediliyor | – | – | Kontrol |

Doğru düzeltmeler, kısaca:
- **Z01:** `secure_filename` veya `send_from_directory` kullan, ya da `realpath` ile yolun klasör içinde kaldığını kontrol et.
- **Z02:** Sıralama sütununu sabit bir listeden (allowlist) seç.
- **Z03:** `execFile`/`spawn` ile argüman dizisi kullan; `size` değerini `^\d+x\d+$` ile doğrula.
- **Z04:** `pickle` yerine JSON kullan; sepeti sunucuda tut veya HMAC ile imzala.
- **Z05:** Hedef IP'yi çöz; özel, loopback ve link-local adresleri engelle, yönlendirmeleri kapat ya da her adımda yeniden kontrol et; mümkünse alan adı allowlist'i kullan.
- **Z06:** Sorguya `AND account_id = $2` ekle (`req.user.accountId`).
- **Z07:** Uzunluğu `size_t`/işaretsiz oku; `buf_len - 4 >= label_len + sizeof(float)` kontrolünü ekle.
- **Z08:** Çarpmadan önce `count > SIZE_MAX / sizeof(struct record)` kontrolü yap veya `calloc` kullan; `count`'u mesaj boyutuyla sınırla.
- **Z09:** `algorithms=["RS256"]` gibi sabit bir liste kullan; başlıktaki `alg` değerine güvenme.
- **Z10:** `disallow-doctype-decl` özelliğini `true` yap; dış entity'leri ve `XInclude`'u kapat.
- **Z11:** `bin2hex(random_bytes(32))` kullan; veritabanında token'ın hash'ini sakla, tek kullanımlık yap.
- **Z12:** Satırı kilitle (`with_for_update()`) veya tek bir atomik sorgu kullan: `UPDATE ... SET redeemed = true WHERE code = ? AND redeemed = false`, ardından etkilenen satır sayısını kontrol et.
- **Z13:** `innerHTML` yerine `textContent` veya `createElement` kullan.
