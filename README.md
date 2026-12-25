# 6G-MCP Authentication Benchmark

[English](#english) | [Türkçe](#türkçe)

---

## English

Reproducible testbed comparing **3 authentication schemes** for **MCP (Model Context Protocol)** AI agents (`none`, `oauth`, and `sacva`, per-request Ed25519 signatures with slice binding) under **5 emulated 6G network profiles** taken from the 5G-MAG 6G-Testbed / 3GPP SA4 catalog. The network is emulated in the kernel with `tc/netem` (delay, jitter, loss, reordering, rate limits), per direction.

### Repository Structure
```text
6g-mcp-lab/
├── Dockerfile, docker-compose.yaml
├── requirements.txt, constraints.txt   # pinned versions (fastmcp 4.2.11)
├── keygen.py                 # agent key pair + OAuth client credentials
├── core/                     # shared by both modes
│   ├── server.py             # mock 6G MCP server, AUTH_MODE = none | oauth | sacva
│   ├── agent.py              # one MCP agent session, prints a RESULT line
│   ├── auth.py               # the three schemes (server and client side)
│   ├── netem.py              # tc/netem shaping per port and direction
│   ├── profiles.py           # 6G profiles (5G-MAG / 3GPP SA4 S4-260848)
│   ├── bench.py, keys.py
├── local/                    # Mode A: single machine
│   ├── benchmark_ed.py
│   └── security_tests.py
├── pi/                       # Mode B: host + Raspberry Pi
│   ├── mac_all_in_one.py     # host: 3 modes x 5 profiles on ports 9000-9014
│   ├── benchmark_pi.py       # Raspberry Pi side
│   └── requirements-pi.txt
├── analysis/summarize.py     # means, bootstrap 95% CIs, differences
└── results/
    ├── local_docker.csv      # Mode A results (this machine, see below)
    ├── security_results.csv  # security test results
    └── legacy_proxy_harness/ # earlier results from the TCP delay proxy (superseded)
```

### What is compared

| Scheme | How it works |
| :--- | :--- |
| `none` | No authentication. |
| `oauth` | OAuth 2.1 client-credentials grant: the agent authenticates to `/token` with its client secret and gets a bearer token (subject, slice scope, audience, expiry; default lifetime 60 s, `OAUTH_TTL_S`). The agent refreshes the token when it is about to expire or is rejected, over the same connection. |
| `sacva` | Every HTTP request is signed with the agent's Ed25519 key. The signature covers agent id, timestamp, a one-time nonce, the slice, method, path and the SHA-256 of the body (the MCP tool name and arguments). The server checks a 30 s window, rejects reused nonces and keeps a registry of agent keys and allowed slices. |

`oauth` and `sacva` both reject a tool call whose `slice_name` does not match the credential's slice. **Not implemented yet:** the slice-adaptive credential lifetime planned for SA-CVA (the window is fixed), a DPoP baseline, and any LLM in the loop (the agent calls a fixed tool sequence).

Benchmark variants: `none`, `oauth_per_session` (the agent gets a new token inside every timed session: the cold-start cost), `oauth_cached` (the token comes from an earlier request and is reused until it expires: normal OAuth use; refreshes still count), and `sacva`.

### Network profiles

Values are copied from the [5G-MAG 6G-Testbed](https://github.com/5G-MAG/6G-Testbed) catalog (3GPP SA4 S4-260848, Table C.Z-1). Delay is one-way and applied to each direction, so RTT is about 2x delay.

| Profile | 5G-MAG name | One-way delay / jitter | Loss | Rate (down / up) |
| :--- | :--- | :--- | :--- | :--- |
| `ideal` | `6g_itu_hrllc` | 1 / 0.2 ms | 0.001 % | 300 Mbit/s |
| `cell_edge` | `cell_edge` | 120 / 30 ms (pareto-normal) | 1 % Gilbert-Elliott | 5 Mbit/s |
| `congested` | `congested` | 200 / 50 ms (pareto) | 3 % Gilbert-Elliott | 1 Mbit/s |
| `ntn_leo` | `satellite_leo` | 22 / 7 ms (uplink 8 ms) | 0.5 % (uplink 0.8 %) | 100 / 15 Mbit/s |
| `ntn_geo` | `satellite_geo` | 340 / 15 ms (uplink 18 ms) | 0.1 % (uplink 0.2 %) | 50 / 3 Mbit/s |

Deviation from 5G-MAG: packet duplication (0.05 % in `cell_edge` and `congested`) is not applied, because recent kernels refuse a duplicating netem when several netems share one qdisc tree.

### Prerequisites
- **Host:** Docker with Compose. Tested on Docker Desktop for Windows (WSL2 kernel 6.18); Docker Desktop for macOS uses its own Linux VM and should behave the same, but was not tested.
- **Mode B:** Raspberry Pi 4/5 (4 GB+, Raspberry Pi OS 64-bit), Ethernet to the host.

### 1. Generate keys (once)
```bash
docker compose build
docker compose run --rm keygen
```
This writes `keys/agent/` (private key + client credentials, **agent side only**) and `keys/server/` (public key, allowed slices, hashed client secret, token key). `keys/` is git-ignored. Re-run with `python keygen.py --force` to replace them.

### 2A. Single-machine benchmark (Mode A)
```bash
docker compose --profile local run --rm benchmark-local
python analysis/summarize.py results/local_docker.csv            # means
python analysis/summarize.py results/local_docker.csv --stat median
```
Default matrix: 5 profiles x 4 variants x {2, 20} tool calls per session x 20 runs (800 sessions, about 2.5 h on the machine below, mostly the slow profiles). One server per scheme runs for the whole benchmark (ports 8000-8002) and the variants are **interleaved**: in every repetition they run in a fresh random order (`SEED`, default 0), with one discarded warm-up session per variant before each profile (`WARMUP`). Running the variants in blocks instead let slow changes on the host (other load, memory pressure) show up as differences between schemes. Override with `PROFILES`, `VARIANTS`, `CALLS`, `RUNS`, e.g. `docker compose --profile local run --rm -e RUNS=5 -e PROFILES=ideal,ntn_leo benchmark-local`. The container is limited to 1 CPU / 1 GB and needs `NET_ADMIN` (set in the compose file) to shape the loopback link.

Each run is a fresh agent process. Columns: `order` (position of the session in its repetition), `wall_ms` (whole session), `cpu_ms`, `auth_ms` (token requests for oauth, signing time for sacva), `auth_requests`, `auth_rejected` (requests answered with 401; the reasons are appended to `error`, and the server logs each one to stderr), `ok` / `error` (failed sessions are kept as data: the task completion rate under bad profiles is a result).

### 2B. Two-device benchmark (Mode B)

**Host:**
```bash
docker compose up testbed-pi
```
Starts 15 servers: ports 9000-9004 `none`, 9005-9009 `oauth`, 9010-9014 `sacva`, each in the profile order above, and shapes each port with `tc/netem` inside the container (downlink on egress, uplink on ingress via IFB). Change the profile set with `PROFILES` on **both** sides.

**Raspberry Pi:**
```bash
git clone <this repo> && cd 6g-mcp-lab
# copy keys/agent/ from the host into keys/agent/ here (keys/server/ is not needed)
python3 -m venv .venv && source .venv/bin/activate
pip install -r pi/requirements-pi.txt
MAC_IP=<HOST_IP> python pi/benchmark_pi.py
```
Results go to `results/pi_results.csv`; the variants are interleaved the same way as in Mode A. If pip cannot install the pinned versions on the Pi's Python, run the same Docker image on the Pi instead (`docker compose build`, then `docker run --rm --network host -v "$PWD:/app" -w /app -e MAC_IP=<HOST_IP> 6g-mcp-server python pi/benchmark_pi.py`). By default only the `urllc` slice is used: in this testbed the slice does not change the network conditions, so more slices only add repetitions (`SLICES=urllc,embb,mmtc` to restore).

### 3. Security tests
```bash
docker compose --profile local run --rm security-tests
```
Runs the same attacks against all three modes over a real MCP session (initialize first, so `valid_request` must return a tool result in every mode; the script fails if it does not).

### Results (Mode A)

Measured on Windows 11 with Docker Desktop (WSL2 kernel 6.18), container limited to 1 CPU / 1 GB, December 2026: default matrix, 800 sessions, variants interleaved (seed 0). Raw data: `results/local_docker.csv` (recorded just before the `auth_rejected` column was added). The table gives medians, because on lossy profiles a few TCP retransmission stalls dominate the mean; Δ is the difference to `none` in ms with its bootstrap 95 % CI, n.s. = the CI contains 0. Reproduce with `python analysis/summarize.py results/local_docker.csv --stat median` (without `--stat` for means).

| Profile | Calls | `none` median (ms) | Δ `oauth_per_session` | Δ `oauth_cached` | Δ `sacva` | Failed |
| :--- | ---: | ---: | :--- | :--- | :--- | ---: |
| ideal | 2 | 272 | +8 [-22, +33] n.s. | +9 [-21, +31] n.s. | +36 [-7, +56] n.s. | 0/80 |
| ideal | 20 | 494 | +13 [-20, +29] n.s. | -14 [-36, +6] n.s. | +0 [-22, +26] n.s. | 0/80 |
| cell_edge | 2 | 1567 | +338 [+187, +538] | +101 [-66, +895] n.s. | +31 [-82, +265] n.s. | 0/80 |
| cell_edge | 20 | 7889 | +765 [-1110, +3148] n.s. | -446 [-2100, +3636] n.s. | -865 [-2470, +1427] n.s. | 2/80 |
| congested | 2 | 2798 | +1782 [-765, +4036] n.s. | +49 [-2097, +1230] n.s. | +394 [-2053, +1815] n.s. | 2/80 |
| congested | 20 | 19182 | +220 [-4951, +5155] n.s. | -1528 [-6292, +7742] n.s. | +2460 [-4212, +11212] n.s. | 5/80 |
| ntn_leo | 2 | 402 | +35 [-71, +78] n.s. | +8 [-104, +63] n.s. | -10 [-120, +44] n.s. | 0/80 |
| ntn_leo | 20 | 1618 | +27 [-28, +131] n.s. | +24 [-20, +107] n.s. | +14 [-78, +80] n.s. | 0/80 |
| ntn_geo | 2 | 3721 | +703 [+653, +738] | +12 [-23, +56] n.s. | +19 [-29, +69] n.s. | 0/80 |
| ntn_geo | 20 | 16514 | +651 [+565, +745] | -55 [-135, +109] n.s. | -14 [-147, +40] n.s. | 0/80 |

- A token request inside the session (`oauth_per_session`) costs one extra round trip: about +0.65-0.70 s on `ntn_geo` and +0.34 s on `cell_edge` with 2 calls. A reused token (`oauth_cached`) and per-request signatures (`sacva`) are not distinguishable from `none` on any profile; signing costs about 0.25 ms per request (`auth_ms`).
- On `cell_edge` and `congested` the spread is large and 9 of 800 sessions failed (timeouts, closed connections), spread over all variants including `none`. One of them, a `sacva` session on `congested`, ended with a 401; most likely a request that reached the server after the fixed 30 s window during a retransmission stall. Rejections were not logged in this run; they are now (server stderr, `auth_rejected`, `error`).
- These are single-machine numbers (agent and server share one CPU); Mode B on a Raspberry Pi has not been re-run with this code yet.

### Security test results

| Attack | `none` | `oauth` | `sacva` |
| :--- | :--- | :--- | :--- |
| Valid request (control) | accepted | accepted | accepted |
| No credentials | accepted | rejected | rejected |
| Forged credential | accepted | rejected | rejected |
| Credential with the slice changed | accepted | rejected | rejected |
| Expired token / 60 s old signature | accepted | rejected | rejected |
| Request pre-signed with a future timestamp | n/a | n/a | rejected |
| Credential for `mmtc` used on `urllc` | accepted | rejected | rejected |
| Token request without client credentials | n/a | rejected | n/a |
| Captured request replayed | accepted | accepted | rejected |
| Captured request replayed with changed arguments | accepted | accepted | rejected |

`oauth` accepting a replayed or modified request is the bearer-token property: whoever holds a valid token can use it until it expires. Proof-of-possession for OAuth (DPoP, RFC 9449) is the natural stronger baseline and is not compared yet. Rejection reasons per row: `results/security_results.csv`.

### Limitations
- Emulation, not a 6G network: there is no radio, base station or core network; slices are labels the auth layer checks.
- In Mode A agent and server share one CPU-limited container; Mode B measures the agent on real Pi hardware.
- In Mode B on Docker Desktop, traffic also passes Docker's port forwarding before reaching the shaped interface.
- `oauth` is a simplified client-credentials implementation (HMAC token instead of a JWT library); it is meant as a realistic bearer-token baseline, not a full authorization server.

---

## Türkçe

**MCP (Model Context Protocol)** kullanan AI ajanları için **3 kimlik doğrulama yöntemini** (`none`, `oauth` ve dilime bağlı, her isteği Ed25519 ile imzalayan `sacva`) 5G-MAG 6G-Testbed / 3GPP SA4 kataloğundan alınan **5 emüle 6G ağ profili** altında karşılaştıran, tekrar üretilebilir test ortamı. Ağ, çekirdek düzeyinde `tc/netem` ile her yön için ayrı emüle edilir (gecikme, jitter, kayıp, sıra bozulması, bant sınırı).

### Klasör Yapısı
Yukarıdaki İngilizce bölüme bakın. Kısaca: `core/` iki modun ortak kodu (sunucu, ajan, kimlik doğrulama, netem, profiller), `local/` tek bilgisayar testi ve güvenlik testleri, `pi/` iki cihazlı test, `analysis/` %95 güven aralıklı özet, `results/legacy_proxy_harness/` eski TCP gecikme köprüsüyle alınmış (artık geçersiz) sonuçlar.

### Neler karşılaştırılıyor

| Yöntem | Nasıl çalışır |
| :--- | :--- |
| `none` | Kimlik doğrulama yok. |
| `oauth` | OAuth 2.1 client-credentials: ajan `/token` uç noktasına istemci sırrıyla kimliğini kanıtlar ve taşıyıcı (bearer) token alır (konu, dilim kapsamı, hedef, süre; varsayılan 60 sn, `OAUTH_TTL_S`). Süresi dolmak üzereyken ya da reddedildiğinde ajan token'ı aynı bağlantı üzerinden yeniler. |
| `sacva` | Her HTTP isteği ajanın Ed25519 anahtarıyla imzalanır. İmza ajan kimliğini, zaman damgasını, tek kullanımlık numarayı (nonce), dilimi, yöntemi, yolu ve gövdenin SHA-256 özetini (MCP araç adı ve parametreleri) kapsar. Sunucu 30 sn'lik pencereyi kontrol eder, tekrar kullanılan numarayı reddeder, ajan anahtarlarını ve izinli dilimleri bir kayıtta tutar. |

`oauth` ve `sacva`, `slice_name` parametresi kimlik bilgisinin dilimiyle uyuşmayan çağrıyı reddeder. **Henüz yok:** SA-CVA için planlanan dilime göre uyarlanan kimlik süresi (pencere sabit), DPoP karşılaştırması ve döngüde bir LLM (ajan sabit bir araç dizisini çağırır).

Benchmark varyantları: `none`, `oauth_per_session` (ajan her ölçülen oturumda yeni token alır: ilk bağlantı maliyeti), `oauth_cached` (token daha önce alınmıştır ve süresi dolana kadar kullanılır: normal OAuth kullanımı; yenilemeler yine ölçüme girer) ve `sacva`.

### Ağ profilleri
Değerler ve tablo için İngilizce bölüme bakın. Gecikme tek yönlüdür ve her yöne ayrı uygulanır, yani gidiş-dönüş yaklaşık 2 katıdır. 5G-MAG'den tek sapma: yeni çekirdekler aynı ağaçta birden fazla netem varken paket çoğaltmaya izin vermediği için %0,05'lik çoğaltma uygulanmaz.

### 1. Anahtarları üret (bir kez)
```bash
docker compose build
docker compose run --rm keygen
```
`keys/agent/` (özel anahtar ve istemci bilgileri, **yalnızca ajan tarafı**) ve `keys/server/` (açık anahtar, izinli dilimler, istemci sırrının özeti, token anahtarı) oluşturulur. `keys/` git'e girmez.

### 2A. Tek bilgisayarda test (Mod A)
```bash
docker compose --profile local run --rm benchmark-local
python analysis/summarize.py results/local_docker.csv
```
Varsayılan: 5 profil x 4 varyant x oturum başına {2, 20} araç çağrısı x 20 tekrar (800 oturum, aşağıdaki makinede yaklaşık 2,5 saat). Her yöntem için bir sunucu test boyunca açık kalır (8000-8002 portları) ve varyantlar **iç içe** çalışır: her tekrarda yeni bir rastgele sırayla (`SEED`, varsayılan 0); her profilden önce varyant başına bir ısınma oturumu atılır (`WARMUP`). Varyantlar bloklar halinde art arda çalıştırıldığında ana makinedeki yavaş değişimler (başka yük, bellek baskısı) yöntemler arası fark gibi görünüyordu. `order` sütunu oturumun kendi tekrarındaki sırasıdır. `PROFILES`, `VARIANTS`, `CALLS`, `RUNS` ile değiştirilebilir. Konteyner 1 CPU / 1 GB ile sınırlıdır ve loopback bağlantısını şekillendirmek için `NET_ADMIN` yetkisi alır (compose dosyasında ayarlı). Başarısız oturumlar `ok` / `error` sütunlarıyla veri olarak kaydedilir: kötü profillerde görev tamamlama oranı da bir sonuçtur.

### 2B. İki cihazlı test (Mod B)
**Ana makinede:** `docker compose up testbed-pi`. 15 sunucu açılır (9000-9004 `none`, 9005-9009 `oauth`, 9010-9014 `sacva`) ve her port konteyner içinde kendi profiliyle `tc/netem` ile şekillendirilir (aşağı yön çıkışta, yukarı yön IFB ile girişte).

**Raspberry Pi'de:** repoyu klonlayın, ana makinedeki `keys/agent/` klasörünü kopyalayın (`keys/server/` gerekmez), sonra:
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r pi/requirements-pi.txt
MAC_IP=<ANA_MAKINE_IP> python pi/benchmark_pi.py
```
Sonuçlar `results/pi_results.csv` dosyasına yazılır; varyantlar Mod A'daki gibi iç içe çalışır. Sabitlenmiş sürümler Pi'deki Python'a kurulamazsa aynı Docker imajını Pi'de `--network host` ile çalıştırın (İngilizce bölümdeki komut). Varsayılan olarak yalnızca `urllc` dilimi kullanılır, çünkü bu test ortamında dilim ağ koşullarını değiştirmez (`SLICES=urllc,embb,mmtc` ile eski hale döner).

### 3. Güvenlik testleri
```bash
docker compose --profile local run --rm security-tests
```
Aynı saldırılar üç moda gerçek bir MCP oturumu üzerinden uygulanır (önce oturum açılır; kontrol isteği `valid_request` her modda araç sonucu döndürmek zorundadır, döndürmezse betik hata verir).

### Sonuçlar (Mod A)

Windows 11, Docker Desktop (WSL2 çekirdeği 6.18), konteyner 1 CPU / 1 GB ile sınırlı, Aralık 2026: varsayılan matris, 800 oturum, varyantlar iç içe (seed 0). Ham veri: `results/local_docker.csv` (`auth_rejected` sütunu eklenmeden hemen önce kaydedildi). Tabloda medyan verilir, çünkü kayıplı profillerde birkaç TCP yeniden iletim takılması ortalamayı belirler; Δ, `none`'a göre fark (ms) ve bootstrap %95 güven aralığıdır, n.s. = aralık 0'ı içeriyor. Üretmek için: `python analysis/summarize.py results/local_docker.csv --stat median` (ortalama için `--stat` olmadan).

| Profile | Calls | `none` median (ms) | Δ `oauth_per_session` | Δ `oauth_cached` | Δ `sacva` | Failed |
| :--- | ---: | ---: | :--- | :--- | :--- | ---: |
| ideal | 2 | 272 | +8 [-22, +33] n.s. | +9 [-21, +31] n.s. | +36 [-7, +56] n.s. | 0/80 |
| ideal | 20 | 494 | +13 [-20, +29] n.s. | -14 [-36, +6] n.s. | +0 [-22, +26] n.s. | 0/80 |
| cell_edge | 2 | 1567 | +338 [+187, +538] | +101 [-66, +895] n.s. | +31 [-82, +265] n.s. | 0/80 |
| cell_edge | 20 | 7889 | +765 [-1110, +3148] n.s. | -446 [-2100, +3636] n.s. | -865 [-2470, +1427] n.s. | 2/80 |
| congested | 2 | 2798 | +1782 [-765, +4036] n.s. | +49 [-2097, +1230] n.s. | +394 [-2053, +1815] n.s. | 2/80 |
| congested | 20 | 19182 | +220 [-4951, +5155] n.s. | -1528 [-6292, +7742] n.s. | +2460 [-4212, +11212] n.s. | 5/80 |
| ntn_leo | 2 | 402 | +35 [-71, +78] n.s. | +8 [-104, +63] n.s. | -10 [-120, +44] n.s. | 0/80 |
| ntn_leo | 20 | 1618 | +27 [-28, +131] n.s. | +24 [-20, +107] n.s. | +14 [-78, +80] n.s. | 0/80 |
| ntn_geo | 2 | 3721 | +703 [+653, +738] | +12 [-23, +56] n.s. | +19 [-29, +69] n.s. | 0/80 |
| ntn_geo | 20 | 16514 | +651 [+565, +745] | -55 [-135, +109] n.s. | -14 [-147, +40] n.s. | 0/80 |

- Oturum içinde token almak (`oauth_per_session`) bir ek gidiş-dönüş demektir: `ntn_geo`'da yaklaşık +0,65-0,70 sn, `cell_edge`'de 2 çağrıyla +0,34 sn. Tekrar kullanılan token (`oauth_cached`) ve her isteğin imzalanması (`sacva`) hiçbir profilde `none`'dan ayırt edilemiyor; imzalama istek başına yaklaşık 0,25 ms (`auth_ms`).
- `cell_edge` ve `congested`'da dağılım geniştir ve 800 oturumun 9'u başarısız oldu (zaman aşımı, kapanan bağlantı); bunlar `none` dahil tüm varyantlara dağılmış durumda. Biri, `congested`'daki bir `sacva` oturumu, 401 ile bitti: büyük olasılıkla yeniden iletim takılması sırasında sunucuya sabit 30 sn'lik pencereden sonra ulaşan bir istek. Bu koşuda redler kaydedilmiyordu; artık kaydediliyor (sunucu stderr, `auth_rejected`, `error`).
- Bunlar tek bilgisayar sonuçlarıdır (ajan ve sunucu aynı CPU'yu paylaşıyor); Mod B bu kodla Raspberry Pi'de henüz yeniden koşulmadı.

### Güvenlik testi sonuçları

| Saldırı | `none` | `oauth` | `sacva` |
| :--- | :--- | :--- | :--- |
| Geçerli istek (kontrol) | kabul | kabul | kabul |
| Kimlik bilgisi yok | kabul | ret | ret |
| Sahte kimlik bilgisi | kabul | ret | ret |
| Dilimi değiştirilmiş kimlik bilgisi | kabul | ret | ret |
| Süresi dolmuş token / 60 sn'lik imza | kabul | ret | ret |
| Gelecek tarihli önceden imzalanmış istek | yok | yok | ret |
| `mmtc` kimliğiyle `urllc` çağrısı | kabul | ret | ret |
| İstemci bilgisi olmadan token isteği | yok | ret | yok |
| Yakalanan isteğin tekrarı | kabul | kabul | ret |
| Yakalanan isteğin parametreleri değiştirilmiş tekrarı | kabul | kabul | ret |

`oauth`'un tekrarlanan veya değiştirilen isteği kabul etmesi taşıyıcı token'ın doğasıdır: geçerli token'ı elinde tutan, süresi dolana kadar onu kullanabilir. OAuth için anahtara bağlı token (DPoP, RFC 9449) doğal ve daha güçlü karşılaştırma noktasıdır, henüz eklenmedi. Satır satır red nedenleri: `results/security_results.csv`.

### Sınırlılıklar
- Bu bir emülasyondur, 6G ağı değil: radyo, baz istasyonu ya da çekirdek ağ yok; dilimler kimlik doğrulama katmanının kontrol ettiği etiketlerdir.
- Mod A'da ajan ve sunucu aynı CPU sınırlı konteyneri paylaşır; Mod B ajanı gerçek Pi donanımında ölçer.
- Docker Desktop'ta Mod B trafiği şekillendirilen arayüze ulaşmadan önce Docker'ın port yönlendirmesinden de geçer.
- `oauth`, basitleştirilmiş bir client-credentials uygulamasıdır (JWT kütüphanesi yerine HMAC token); tam bir yetkilendirme sunucusu değil, gerçekçi bir taşıyıcı token karşılaştırma noktasıdır.
