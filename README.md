# SupplyGuard

Python bağımlılıkları için **kurulum öncesi** taklit paket (typosquatting) ve
yapay zekâ kaynaklı uydurma paket (slopsquatting) tespit aracı.

BIL 420/520 Siber Güvenliğe Giriş, Güz 2026, dönem projesi.

> SupplyGuard hiçbir paketi indirmez, kurmaz veya çalıştırmaz. Sadece paket
> isimlerine, PyPI'ın herkese açık JSON API'sine ve OSV'nin salt okunur
> sorgu servisine bakar. Hiçbir isim PyPI'a kaydedilmez.

## Neler var?

- **15.000 popüler paketlik referans** (indirme sayıları ve sıralarıyla).
- Damerau-Levenshtein mesafesi + **taklit türü sınıflandırması**:
  transpozisyon, klavye komşusu, homoglif (`rn`→`m`, `l`→`i`, `e`→`3`),
  ayraç, ön/son ek, eksik/fazla harf, substitution.
- PyPI metadata sinyalleri: paketin yaşı, sürüm sayısı, proje linki, açıklama,
  ismin PyPI'da hiç var olmaması.
- **OSV `MAL-*` kontrolü**: bilinen zararlı paketleri doğrudan HIGH yapar.
- **Bilinen yapay zekâ uydurmaları**: LLM deneyinde modellerin önerdiği ama
  PyPI'da olmayan 63 isim (`dji-sdk`, `tckimlik` …) çevrimdışı da yakalanır;
  bu isimlerden biri sonradan PyPI'a kaydedilirse en yüksek risk verilir.
- **Yerel demo arayüzü** (`supplyguard serve`): requirements tarama ve bir
  modele canlı soru sorup önerilerini anında doğrulama.
- **Allowlist** (`.supplyguardignore`), son kullanma tarihi ve gerekçesiyle.
- **Baseline**: CI yalnızca *yeni* bulgular yüzünden kırılır.
- Konsol, **JSON (schema v2)**, CSV ve **SARIF 2.1.0** çıktıları.
- `--fail-on` ile eşik seçilebilir CI çıkış kodu.
- LLM halüsinasyon deneyleri: tekrar, sıcaklık, prompt varyantı ve ham JSONL.
- Yeniden üretilebilir değerlendirme: OpenSSF zararlı isimleri, gerçek PyPI
  negatifleri, güven aralıkları, McNemar testi ve kaçınma (evasion) paketi.

## Hızlı başlangıç

```bash
python -m venv .venv
.venv\Scripts\activate          # Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"

supplyguard scan examples/requirements-demo.txt --offline
python -m pytest -q
```

Çalışmak için dış bağımlılık gerekmez (sadece standart kütüphane); testler için
`pytest` gerekir.

## Kullanım

```bash
# İsim + PyPI metadata (ağ erişimi var)
supplyguard scan requirements.txt

# Yalnızca isim kontrolü: hızlı, çevrimdışı, deterministik
supplyguard scan requirements.txt --offline --fail-on MEDIUM

# Birden fazla dosya; -r ile içe alınanlar otomatik izlenir
supplyguard scan requirements.txt requirements-dev.txt --offline

# Bilinen zararlı paketleri de sor (OSV, salt okunur)
supplyguard scan requirements.txt --osv

# Raporlar
supplyguard scan requirements.txt --json reports/scan.json \
  --csv reports/scan.csv --sarif reports/scan.sarif

# Kabul edilen yanlış pozitifler + önceki rapora göre baseline
supplyguard scan requirements.txt --ignore .supplyguardignore \
  --baseline reports/baseline.json --fail-on MEDIUM

# Referans listesini güncelle (atomik yazım)
supplyguard update-popular --limit 15000

supplyguard --version
```

### Demo arayüzü

```bash
supplyguard serve            # http://127.0.0.1:8420 açılır
```

- **Bağımlılık tara:** requirements içeriğini yapıştırın; bulgular Türkçe
  gerekçeleriyle renkli kartlar olarak gösterilir.
- **Yapay zekâya sor:** bir programlama görevi yazın; model önerdiği paketleri
  döndürür, her biri PyPI'da ve bilinen uydurma listesinde kontrol edilir.
  `GROQ_API_KEY` yoksa, ağ çökerse veya hız sınırına takılırsa deneyde kaydedilen
  gerçek yanıtlardan biri gösterilir ve bu açıkça belirtilir.
- **Sonuçlar:** değerlendirme ve deneyin özet sayıları.
- Sunucu yalnızca `127.0.0.1` adresini dinler; sekmeler arasında `1`/`2`/`3` ile geçilir.

Uydurma listesi ve kayıtlı yanıtlar deney çıktılarından yeniden üretilir:
`python eval/build_hallucinations.py`.

### Çıkış kodu

| Durum | Kod |
|---|---|
| `--fail-on` eşiğinde veya üstünde **yeni** bulgu yok | 0 |
| Eşikte/üstünde yeni bulgu var | 1 |
| Geçersiz argüman / deney yapılandırması | 2 |

Allowlist ile bastırılan ve baseline'da bulunan kayıtlar çıkış kodunu etkilemez.
Varsayılan eşik `HIGH`; `--fail-on none` hiç kırmaz.

### `.supplyguardignore`

```text
# isim [until=YYYY-AA-GG] # gerekçe
cfunits until=2027-01-31 # iç paket adı, 2026-11'de incelendi
attr                       # import takma adı; requirements'ta attrs kullanılmalı
```

Süresi geçen kayıtlar uygulanmaz ve tarama sırasında uyarı olarak gösterilir.

### JSON şeması

Rapor bir nesnedir; eski düz liste biçimini okuyan araçlar için
`schema_version`, `tool`, `version`, `generated_at`, `inputs`, `findings`
alanlarını içerir. Baseline yükleyici hem eski listeyi hem yeni nesneyi okur.

## Nasıl çalışır?

```mermaid
flowchart LR
    A["requirements*.txt / -r"] --> B["parser: PEP 508 + satır izleme"]
    B --> C["PEP 503 normalize + tekilleştir"]
    C --> D{"15k referans listesinde mi?"}
    D -->|evet| OK["OK"]
    D -->|hayır| E["aday arama: uzunluk + karakter önbelleği"]
    E --> F["Damerau-Levenshtein + taklit türü"]
    F --> G["risk puanı"]
    G --> H["PyPI metadata (opsiyonel)"]
    H --> I["OSV MAL-* (opsiyonel)"]
    I --> J["allowlist + baseline"]
    J --> K["konsol / JSON / CSV / SARIF"]
```

Önemli tasarım kararları:

- **Deterministik eşitlik bozma:** aynı güçteki adaylar önce mesafeye, sonra
  referans sırasına (daha popüler), sonra alfabetik sıraya göre seçilir.
  Sonuç küme iterasyon sırasından bağımsızdır.
- **Mesafe 2'de tanınmayan taklit yok sayılır.** `tabula` ↔ `tabulate` gibi
  ilgisiz gerçek paketlerin yanlış pozitif üretmesini engeller.
- **Metadata yokluğu "temiz" değildir.** Ağ hatası uyarı olarak raporlanır;
  ismin PyPI'da bulunmaması (`exists=False`) ayrı bir LOW sinyalidir.
- **Karakter sayımı ön filtresi:** tam düzenleme mesafesinden önce ucuz bir alt
  sınır uygulanır; 200 isimlik tarama 15k referansta ~46 ms/isim seviyesindedir.

### Risk seviyeleri

| Seviye | Puan | Anlam |
|---|---|---|
| `HIGH` | ≥ 0.70 | Güçlü taklit + riskli metadata veya OSV `MAL-*` |
| `MEDIUM` | 0.40–0.69 | Tanınan taklit tekniği |
| `LOW` | 0.0001–0.39 | Zayıf sinyal (uzun affix, yalnızca substitution vb.) |
| `OK` | 0 | Popüler listede veya eşleşme yok |

## Değerlendirme

### Veri seti

- **Pozitifler:** `eval/malicious_names.txt` — OpenSSF/OSV PyPI `MAL-*`
  kayıtlarından **tüm** isimler (12.052). Eski sürüm pozitifleri dedektörün
  kendi benzerlik fonksiyonundan geçiriyordu; bu, tespit edilemeyen vakaları
  veri setinden çıkarıp recall'ı yapay olarak şişiriyordu. Artık yapılmıyor.
- **Negatifler:** `eval/benign_names.txt` — PyPI simple index'ten rastgele
  örneklenen, 15k referans ve zararlı isimler dışında kalan, metadata'sı
  doğrulanmış **5.036 gerçek proje** (5.400 rastgele isimden).
- **Zor negatifler:** `eval/benign_pairs.csv` yalnızca bağlam için raporlanır;
  içindeki 13 ismin tamamı 15k listesinde olduğu için ana negatif seti değildir.

### Sonuçlar (çevrimdışı, 1.000 pozitif + 5.036 negatif, eşik MEDIUM)

| Yöntem | Precision [%95 GA] | Recall [%95 GA] | FPR [%95 GA] | F1 | Yanlış alarm |
|---|---|---|---|---|---|
| Levenshtein ≤ 1 | 0.31 [0.25–0.36] | 0.08 [0.06–0.10] | 0.04 [0.03–0.04] | 0.13 | 179 |
| Levenshtein ≤ 2 | 0.17 [0.15–0.19] | 0.18 [0.16–0.20] | 0.18 [0.16–0.19] | 0.17 | 882 |
| Damerau ≤ 1 | 0.36 [0.31–0.42] | 0.10 [0.09–0.12] | 0.04 [0.03–0.04] | 0.16 | 184 |
| Damerau ≤ 2 | 0.17 [0.15–0.19] | 0.18 [0.16–0.20] | 0.18 [0.17–0.19] | 0.17 | 890 |
| **SupplyGuard ≥ MEDIUM** | **0.40 [0.34–0.46]** | **0.10 [0.08–0.12]** | **0.030 [0.026–0.035]** | **0.16** | **151** |

**Negatif set neden büyütüldü:** İlk sürümde 471 negatif vardı (FPR 19/471 =
0.040 [0.03–0.06], precision 0.84). Küçük set FPR aralığını geniş bırakıyordu.
Precision'ın 0.84'ten 0.40'a inmesi dedektör değişikliğinden değil, negatif /
pozitif oranının 0.5'ten 5'e çıkmasından kaynaklanır; precision bu orana bağlıdır,
recall ve FPR değildir. Bu yüzden ana ölçüt FPR'dir.

**Kapsam tanılaması:** 1.000 zararlı ismin yalnızca 102'si popüler bir hedefe
benziyor; SupplyGuard bunların **0.99 [0.95–1.00]**'ını işaretliyor. Bu alt
kümeyi dedektörün kendi eşleştiricisi belirlediği için 0.99 genel başarı değil,
kapsam ölçüsüdür. Tam sette recall 0.10'dur; kalan isimleri isim benzerliği
yakalayamaz, OSV gibi bir kara liste gerekir.

**Baseline karşılaştırması:** Levenshtein ≤ 2'ye göre yanlış alarm 882'den 151'e
iner, yakalanan zararlı da 179'dan 101'e. Damerau ≤ 1 ile fark küçüktür (184'e
karşı 151 yanlış alarm, 103'e karşı 101 yakalama). McNemar (Levenshtein ≤ 2):
b=78, c=731, p<0.001; bu test toplam doğruluğu karşılaştırır ve negatiflerin
çokluğundan güçlü biçimde etkilenir (471 negatifle p=0.32 idi).

**Eşik taraması:** puan eşiği 0.50'ye çekilirse precision 0.53, FPR 0.02 olur
(recall 0.09). Sıkı CI için `--fail-on` ile birlikte baseline kullanın.
Tam tarama tablosu `eval/run_eval.py --sweep` çıktısındadır.

Sınırlama: negatifler elle incelenmedi; rastgele PyPI paketleri arasında henüz
bildirilmemiş zararlı paketler bulunabilir. Test yalnızca isme bakar, PyPI
metadata sinyallerinin katkısı ölçülmedi.

### Yeniden üretme

```bash
python eval/fetch_openssf.py                    # OSV PyPI dump -> malicious_names.txt
python eval/build_benign.py --sample 5400 --seed 420 --verify
python eval/run_eval.py --sweep --json eval/results/eval.json
python eval/run_evasion.py --json eval/results/evasion.json
```

### Kaçınma (evasion) paketi

`python eval/run_evasion.py` 26 vakayı çalıştırır: 19 savunulan teknik, 1
control ve belgelenmiş 6 sınırlama. Savunulan vakaların 17'si MEDIUM+; uzun
affix'ler (`python-requests`, `requests-py`) yalnızca LOW üretir. Belgelenen
kaçışlar: rastgele isim (OSV gerekir), dependency confusion, Unicode homoglif
(PyPI ismi olamaz) ve 15k dışındaki bir projenin taklidi. Belgelenen yanlış
pozitifler: `yaml` ve `PIL` alias'ları. Ayrıntılar:
[`docs/threat-model.md`](docs/threat-model.md).

## LLM deneyleri (slopsquatting)

[Groq](https://console.groq.com) ücretsiz katmanından bir API anahtarı alın ve
ortam değişkeni olarak tanımlayın (anahtarı **asla** koda veya repoya koymayın):

```powershell
$env:GROQ_API_KEY = "..."
supplyguard slopcheck --tasks eval/tasks_en.txt --model openai/gpt-oss-120b `
  --variant plain --variant cautious --temperature 0.0,0.7,1.0 --repeats 2 `
  --out eval/results/llm_en_gptoss120b.jsonl
```

- Her çağrı için ham yanıt, prompt, model, varyant, sıcaklık, tekrar ve süre
  JSONL'e yazılır; hata alan çağrılar deneyi durdurmaz.
- HTTP 429/5xx yanıtlarında `Retry-After` başlığına uyularak yeniden denenir.
  Groq ücretsiz katmanı model başına günde 1.000 istek ve 200.000 token ile
  sınırlıdır; akıl yürütme token'ı harcayan `gpt-oss-120b` ile 720 çağrı
  yaklaşık 11 saat sürdü.
- Türkçe görevler: `eval/tasks_tr.txt`.
- Tek seferlik özet: `--out` vermeden `--csv reports/slop.csv`.

Analiz:

```bash
python eval/analyze_llm.py eval/results/llm_en.jsonl \
  --csv eval/results/llm_en.csv --json eval/results/llm_en.json --osv
```

Analiz, her benzersiz ismi PyPI'da bir kez doğrular (`.supplyguard_cache/`) ve
şunları raporlar: çağrı başına halüsinasyon oranı, benzersiz isim oranı,
şüpheli (yeni/az sürümlü) öneriler, en sık uydurulan isimler ve varsa OSV
`MAL-*` eşleşmeleri.

### Sonuçlar (Kasım 2026)

İki model (`openai/gpt-oss-120b`, `qwen/qwen3.8-27b`) × iki dil (30 İngilizce,
30 Türkçe görev) × 2 prompt (`plain`, `cautious`) × 3 sıcaklık (0.0, 0.7, 1.0)
× 2 tekrar = **1.440 çağrı** (1 API hatası). Önerilen 458 benzersiz isim
PyPI'da doğrulandı. **Halüsinasyon oranı** = en az bir var olmayan paket içeren
yanıtların oranı (%95 Wilson GA).

| Model | Dil | Çağrı | Öneri/çağrı | Halüsinasyon oranı | Uydurma / benzersiz isim |
|---|---|---|---|---|---|
| gpt-oss-120b | EN | 360 | 7.6 | 0.103 [0.075–0.138] | 19 / 288 |
| gpt-oss-120b | TR | 359 | 7.5 | 0.103 [0.076–0.139] | 24 / 276 |
| qwen3.8-27b | EN | 360 | 3.5 | 0.081 [0.057–0.113] | 29 / 187 |
| qwen3.8-27b | TR | 360 | 3.0 | 0.053 [0.034–0.081] | 13 / 180 |
| **Toplam** | | **1.439** | **5.4** | **0.085 [0.071–0.100]** | **65 / 458** |

| Etken | Halüsinasyon oranı |
|---|---|
| `plain` → `cautious` prompt | 0.096 → 0.074 (gpt-oss: 0.122 → 0.084) |
| Sıcaklık 0.0 → 0.7 → 1.0 | 0.075 → 0.083 → 0.096 (qwen: 0.046 → 0.058 → 0.096) |
| İngilizce → Türkçe | 0.092 → 0.078 |

Bulgular:

- **Yanıtların ~%8.5'i en az bir var olmayan paket içeriyor.** Bu, kurulum
  öncesi isim doğrulamanın gerekliliğini doğrudan gösterir.
- **Uydurmalar tekrarlanıyor.** 65 uydurma ismin 17'si üç veya daha fazla kez,
  5'i her iki model tarafından önerildi: `dji-sdk` (24), `iban` (19),
  `tckimlik` (16), `iban-validator` (15), `python-iban` (12). Bu isimlerin
  hepsinin PyPI'da olmadığı (HTTP 404) doğrudan kontrol edildi; bir saldırgan
  için tahmin edilebilir kayıt hedefleridir. Hiçbiri OSV `MAL-*` kaydıyla
  eşleşmedi.
- **Niş ve yerel görevler riski taşıyor.** DJI drone ve IBAN görevlerinde
  yanıtların %67'si, T.C. kimlik doğrulamada %38'i uydurma içeriyor;
  30 İngilizce görevin 16'sında hiç uydurma yok.
- **`cautious` prompt yardımcı oluyor ama yeterli değil:** gpt-oss'ta oran
  0.122'den 0.084'e iniyor (GA'lar sınırda örtüşüyor), qwen'de belirgin fark yok.
- **Sıcaklık** özellikle qwen'de oranı yaklaşık iki katına çıkarıyor.
- **Dil:** Türkçe görevlerde uydurma daha fazla değil; qwen-TR en düşük oranı
  verdi (Türkçede daha az paket öneriyor).

Sınırlama: `os` ve `tracemalloc` gibi standart kütüphane modülleri PyPI'da
olmadığı için uydurma sayılıyor; bunları dışlamak toplam oranı 0.085'ten
0.084'e indiriyor. Görevler kasıtlı olarak niş alanlar içerdiğinden oranlar
genel kullanımın üst sınırı olarak okunmalıdır.

## CI ve pre-commit

`.github/workflows/ci.yml` üç iş çalıştırır:

1. Python 3.10–3.13 matrisinde testler.
2. Örneklemli çevrimdışı değerlendirme (artifact olarak JSON).
3. Demo taraması + SARIF artifact'i + GitHub code scanning yüklemesi.

Kendi deponuzda:

```yaml
- name: SupplyGuard
  run: |
    pip install git+https://github.com/aslyagm/SupplyGuard.git@v0.3.0
    supplyguard scan requirements.txt --offline --fail-on MEDIUM \
      --json supplyguard.json --sarif supplyguard.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: supplyguard.sarif
```

Pre-commit (çevrimdışı, hızlı):

```yaml
repos:
  - repo: https://github.com/aslyagm/SupplyGuard
    rev: v0.3.0
    hooks:
      - id: supplyguard
```

## Proje yapısı

```text
supplyguard/
  parser.py        requirements okuma, PEP 508/503, -r izleme, BOM
  similarity.py    karakter önbelleği + Levenshtein/Damerau-Levenshtein
  typo_types.py    taklit türü sınıflandırması
  popular.py       15k referans indeksi (sıra, indirme, uzunluk, ayraçsız)
  pypi.py          PyPI JSON API, önbellekli
  osv.py           OSV toplu MAL-* sorgusu
  scoring.py       deterministik aday seçimi + risk puanı
  allowlist.py     .supplyguardignore (süreli bastırma)
  baseline.py      önceki rapora göre yeni bulgu filtresi
  metrics.py       confusion matrix, Wilson GA, McNemar
  report.py        konsol / JSON / CSV / SARIF
  slopsquat.py     LLM önerisi + tekrar/sıcaklık/varyant deneyleri
  hallucinations.py  bilinen LLM uydurmaları (data/llm_hallucinations.json)
  web.py + web/    yerel demo arayüzü (supplyguard serve)
  cli.py
  data/top_packages.txt
eval/
  fetch_openssf.py   OSV dump -> zararlı isimler
  build_benign.py    gerçek PyPI negatif örneklemi
  run_eval.py        baseline karşılaştırması
  run_evasion.py     kaçınma/control paketi
  analyze_llm.py     ham LLM JSONL analizi
  build_hallucinations.py  deneyden uydurma listesi + demo kayıtları
  evasion/cases.json
  tasks_en.txt / tasks_tr.txt
docs/threat-model.md
tests/
```

## Sınırlamalar

- Yalnızca isim ve metadata; paket kodu veya çalışma zamanı davranışı analiz
  edilmez (GuardDog'un tersine, kurulumdan **önce** çalışır).
- 15k dışındaki popüler projelerin taklitleri görülmez.
- Rastgele isimli zararlı paketler yalnızca `--osv` ile yakalanır.
- Dependency confusion isim benzerliğiyle çözülemez; özel isim politikası,
  allowlist ve OSV gerekir.
- PyPI alias'ları (`yaml`, `PIL`) yanlış pozitif üretebilir; `attrs` gibi
  popüler isimler artık referansta olduğu için temizdir.
- OSV ve PyPI gecikmeli olabilir; `--offline` modunda ikisi de kullanılmaz.

Ayrıntılı tehdit modeli ve operasyonel öneriler:
[`docs/threat-model.md`](docs/threat-model.md).

## Ders bağlantısı

Day 13 (güvenli SDLC), Day 14 (yazılım tedarik zinciri, typosquatting,
dependency confusion), Day 16 (tespit kalitesi metrikleri), MITRE ATT&CK T1195.

## Lisans

MIT — bkz. [`LICENSE`](LICENSE).
