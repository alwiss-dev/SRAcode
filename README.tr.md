# Security Resilience Analyzer (SRA)

[English](README.md) | Türkçe

SRA, sistem topolojileri üzerinde saldırı yolu ve dayanıklılık analizi yapan bir CLI aracıdır.

JSON/YAML topoloji girdisinden saldırı grafiği üretir, ele geçirilme olasılıklarını yayar, dayanıklılık skoru hesaplar ve istenirse yerel AI yorum katmanı çalıştırır.

## Temel Özellikler

- JSON/YAML topolojiden saldırı grafiği üretimi
- Düğüm bazlı olasılıksal risk yayılımı
- Saldırı yolu keşfi ve yol skorlama
- Yanal hareket (lateral movement) ve blast radius analizi
- Security Resilience Score (0-100)
- Opsiyonel yerel AI açıklamaları ve what-if simülasyonu

## Nasıl Çalışır?

```text
topology.json / .yaml
        |
        v
  sra-core (Rust)
  |-- graph builder      - petgraph tabanlı saldırı grafiği
  |-- risk propagation   - düğüm başına Bayesçi P(compromise)
  |-- path finder        - DFS tüm yollar + Dijkstra max-probability
  |-- lateral movement   - blast radius ve pivot skorları
  `-- scorer             - Security Resilience Score [0-100]
        |
        v JSON pipe
  Python AI Katmanı
  |-- agent.py           - 4 bölümlü yapılandırılmış analiz (Ollama)
  |-- explanation_gen.py - anlatımsal saldırı yolu açıklamaları
  |-- policy_auditor.py  - IAM / trust policy denetimi
  `-- whatif_engine.py   - what-if senaryo simülasyonu
```

## Gereksinimler

| Araç | Sürüm | Neden |
|------|-------|-------|
| Rust | >= 1.78 | Core engine |
| Python | >= 3.11 | AI katmanı araçları |
| Ollama | >= 0.3 | Yerel LLM inference (AI özellikleri için opsiyonel) |

```bash
# Ollama kurulum (opsiyonel, AI komutları için gerekli): https://ollama.com
ollama pull llama3.2

# Python bağımlılıklarını kur
pip install -r ai/requirements.txt
```

## Hızlı Başlangıç

### 1. Derle

```bash
cargo build --release
# Binary yolu: target/release/sra
```

### 2. Analiz Çalıştır

```bash
# Okunabilir özet
cargo run -p sra-cli -- analyze --input schemas/examples/web_app_topology.json

# JSON raporu üret
cargo run -p sra-cli -- analyze \
  --input schemas/examples/web_app_topology.json \
  --format json \
  --output report.json

# Bulut altyapısı örneği
cargo run -p sra-cli -- analyze \
  --input schemas/examples/cloud_infra_topology.yaml
```

### 3. Odaklı Komutlar

```bash
# Yalnızca dayanıklılık skoru
cargo run -p sra-cli -- score --input schemas/examples/web_app_topology.json

# Saldırı yollarını listele
cargo run -p sra-cli -- paths \
  --input schemas/examples/web_app_topology.json \
  --from attacker --to secrets
```

## AI Özellikleri (Opsiyonel)

```bash
# Tam analiz + AI yorumu
cargo run -p sra-cli -- ai-analyze \
  --input schemas/examples/web_app_topology.json \
  --model llama3.2

# IAM/trust policy denetimi
python ai/policy_auditor.py --policy my_iam_policy.json

# What-if simülasyonu (önce JSON raporu üret)
cargo run -p sra-cli -- analyze \
  --input schemas/examples/web_app_topology.json \
  --format json --output report.json

python ai/whatif_engine.py \
  --report report.json \
  --scenario "What if the API Gateway is compromised directly by an SSRF attack?"
```

## Topoloji Tanımlama

SRA, JSON veya YAML formatında topoloji girdisi alır. Tam şema: [schemas/topology.schema.json](schemas/topology.schema.json).

```json
{
  "metadata": { "name": "My System", "env": "production" },
  "nodes": [
    {
      "id": "attacker",
      "name": "External Attacker",
      "node_type": "user_role",
      "criticality": 0.1,
      "compromise_probability": 1.0
    },
    {
      "id": "api",
      "name": "API Server",
      "node_type": "backend",
      "criticality": 0.8
    },
    {
      "id": "db",
      "name": "Database",
      "node_type": "database",
      "criticality": 0.95
    }
  ],
  "edges": [
    { "source": "attacker", "target": "api", "edge_type": "access", "weight": 0.7 },
    { "source": "api", "target": "db", "edge_type": "read_write", "weight": 0.8 }
  ]
}
```

### Düğüm Türleri

`service`, `database`, `frontend`, `backend`, `user_role`, `secret_store`, `iot_device`, `api_gateway`, `cloud_function`, `custom`

### Kenar Türleri

`access`, `communicate`, `control`, `read_write`, `trust`, `dependency`, `custom`

### Kenar Ağırlığı Rehberi

| Ağırlık | Anlam |
|--------|-------|
| 0.9-1.0 | Kolayca istismar edilebilir (kimlik doğrulamasız, herkese açık) |
| 0.6-0.8 | Orta zorluk (kimlik bilgisi veya CVE gerekir) |
| 0.3-0.5 | Yüksek zorluk (MFA, kısıtlı ağ) |
| 0.0-0.2 | Neredeyse imkansız (air-gapped, donanımsal güvenlik) |

## Testleri Çalıştırma

```bash
# Rust unit + integration testleri
cargo test --workspace

# sra-core testlerini çıktı ile çalıştır
cargo test -p sra-core -- --nocapture

# Python AI testleri (mocked, Ollama gerekmez)
cd ai && python -m pytest tests/ -v
```

## Proje Yapısı

```text
SRA/
|-- Cargo.toml
|-- crates/
|   |-- sra-core/
|   `-- sra-cli/
|-- ai/
|-- schemas/
|-- config/default.toml
`-- docs/architecture.md
```

## SRA'yı Genişletme

### Yeni Bir Düğüm Türü Ekle
1. `crates/sra-core/src/graph/node.rs` içinde `NodeType`'a bir varyant ekle.
2. `Display` ve `schemas/topology.schema.json` dosyasını güncelle.

### Yeni Bir Kenar Türü Ekle
1. `crates/sra-core/src/graph/edge.rs` içinde `EdgeType`'a bir varyant ekle.
2. Şemayı güncelle.

### Yeni Bir Analiz Aşaması Ekle
1. `crates/sra-core/src/engine/` altında yeni bir modül oluştur.
2. `engine/mod.rs` içinden export et.
3. Sonuçları `output/report.rs` içindeki `AnalysisReport`'a ekle.
4. `analyze` akışına bağla.

### AI Sağlayıcısını Değiştir
`ai/agent.py` içindeki `OllamaClient`'ı OpenAI uyumlu bir istemciyle değiştir.
`SRAAgent.analyze()` arayüzü aynı kalabilir.

## Lisans

MIT
