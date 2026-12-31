<p align="center"><img src="docs/logo.png" width="96" alt="Xenon Analyzer"></p>

# Xenon Analyzer

FortiGate güvenlik duvarlarından **syslog** ile log toplayan, saklayan ve FortiAnalyzer benzeri paneller sunan, **kurulumlu bir Windows uygulaması**.

- **Windows servisi:** Arka planda log toplar (UDP/TCP 514, FortiGate "reliable" modu için TCP 601), ayrıştırır ve SQLite veritabanına yazar.
- **Web panel:** `https://<sunucu>:8443` adresinden, ağdaki her bilgisayardan erişilebilir.
- **Masaüstü uygulaması (`XenonAnalyzer.exe`):** Paneli kendi penceresinde açar, sistem tepsisinde durur, servis durursa bildirim gösterir.
- **Kurulum (`XenonAnalyzer-Setup-x.y.z.exe`):** Servisi kurar, güvenlik duvarı kurallarını ekler, yönetici hesabını oluşturur.

> Durum: **v0.3 (geliştirme sürümü).** Şartnamenin ([docs/SPEC.md](docs/SPEC.md)) 1–4. ve 6. aşamaları ile 5. aşamanın büyük kısmı tamamlandı. Ayrıntılar için aşağıdaki "Yol haritası" bölümüne bakın.

## Ekranlar

**FortiGate Monitoring** (salt okunur REST API + syslog)

| Sayfa | İçerik |
|---|---|
| Genel Bakış | Tüm cihazların sağlığı: CPU/RAM/disk, oturum, sıcaklık, uptime, HA, WAN/VPN durumu, cihaz karşılaştırması |
| Firewall Cihazları | Cihaz ekleme, HTTPS sertifikası inceleme ve onay (parmak izi / CA yükleme / sistem güveni), bağlantı testleri, salt okunur profil ve syslog CLI komutları |
| CPU / RAM | CPU, RAM, disk, oturum ve sıcaklık geçmişi; günlük/haftalık/aylık önceki dönemle karşılaştırma |
| WAN / LAN | WAN kartları (bağlantı, hız, kullanım, SD-WAN gecikme/kayıp/jitter), tüm arayüzler, arayüz grafikleri |
| VPN | Site-to-site ve dial-up IPsec tünelleri, SSL-VPN kullanıcıları, geçmiş |
| Firewall Sessions | Aktif oturum, yeni oturum/sn, protokol ve arayüz dağılımı |
| Security Events | IPS, virüs, web filtre, engellenen bağlantı ve giriş olayları; INFO/LOW/MEDIUM/HIGH/CRITICAL önem derecesi |
| Traffic Analyzer | Saatlik/günlük kullanım, en çok trafik yapan IP/kullanıcı, hedef, port, protokol, uygulama, arayüz |
| Syslog | Tüm loglarda filtreli arama |
| FortiGate Alerts | Alarmlar ve kurallar (ulaşılamıyor, CPU/RAM eşiği, WAN koptu, VPN düştü, HA değişti, kaba kuvvet, kritik IPS…) |
| Device Reports | Yazdırılabilir / PDF olarak kaydedilebilir günlük sağlık raporu |

**SOC** (v0.7.0)

| Sayfa | İçerik |
|---|---|
| Vakalar | Uyarıları vakada toplama, durum (açık / inceleniyor / çözüldü / kapandı), atama, notlar, zaman çizelgesi |
| Tehdit İstihbaratı | Ücretsiz listeler (Feodo Tracker, URLhaus, Spamhaus DROP, Emerging Threats, OpenPhish) + özel liste/istisnalar; iç ağdan zararlı adreslere giden bağlantılar, geriye dönük tarama |
| MITRE ATT&CK | Uyarıların taktik/teknik matrisi, tekniğe tıklayınca ilgili uyarılar |
| Shadow IT / Yapay Zekâ | ChatGPT, Claude, Gemini, Copilot, DeepSeek…; WeTransfer, Drive, Dropbox…; AnyDesk, TeamViewer…; VPN/proxy; kim, hangi servise ne kadar veri yükledi |
| Varlık Envanteri | MAC, IP, bilgisayar adı, işletim sistemi, üretici; yeni cihaz uyarısı (ilk 24 saat öğrenme), cihaz başına saatlik trafik |
| Otomasyon | Uyarıda otomatik vaka açma, e-posta, Telegram, webhook, yapay zekâ incelemesi; isteğe bağlı yapay zekâ asistanı (Anthropic API) |
| Raporlar | 10 hazır şablon (yönetici özeti, güvenlik, bant genişliği, kullanıcı, web, VPN, tehdit/anomali, Shadow IT, vakalar/MITRE, cihaz sağlığı); PDF (Edge), Excel, HTML; Türkçe/İngilizce; zamanlanmış e-posta |

Yeni uyarılar: tehdit listesi eşleşmesi, korelasyonlar (kaba kuvvet → başarılı giriş, tarama → saldırı, virüs → zararlı sunucu), olağandışı yükleme/indirme/bağlantı sayısı (cihazın kendi 14 günlük geçmişine göre), yapay zekâ/dosya paylaşımına büyük yükleme, ağda yeni cihaz.

**Yapılandırma Denetimi** (v0.9.0): FortiGate yedeğini (`.conf`) çevrimdışı inceler.

- Kurallar (internete açık servis, her şeye izin, profilsiz veya logsuz kural, hiç çalışmayan ve gereksiz kural), yönetim erişimi, API kullanıcıları, SNMP, VPN şifrelemesi, iki aşamalı giriş, LDAP, loglama ve ana internet yolunu ezebilecek yedek hat.
- İki yedek arasındaki farklar, önceki denetime göre yeni ve kapanan bulgular, gerekçeli risk kabulü, HTML/PDF rapor.
- Cihaza bağlanmaz ve hiçbir ayar yazmaz. Ham yedek saklanmaz; parola, anahtar, sertifika ve SNMP community değerleri okuma sırasında atılır, karşılaştırma özeti şifrelenir. Sayfa yalnızca yöneticilere açıktır.
- Yedekte yazmayan ayarlar için FortiOS 7.4 varsayılanları esas alınır. Puan Xenon'un kendi değerlendirmesidir.

**Log Analizi**: Güvenlik Özeti, Saldırılar (IPS), Giriş Denemeleri, Taramalar, VPN Olayları, Web Kullanımı. **Xenon**: Sistem Durumu.

### Salt okunur ilke

Xenon FortiGate'e **hiçbir koşulda yazmaz**: istemci yalnızca `GET` gönderir (diğer metotlar kod seviyesinde reddedilir), token yalnızca `Authorization: Bearer` başlığıyla gider, yönlendirmeler izlenmez. Kendinden imzalı sertifikalar otomatik güvenilmez; kullanıcı panelde parmak izini onaylar veya CA yükler. Bağlantı testi API kullanıcısının profilini okur; `super_admin`/`prof_admin` veya herhangi bir `read-write` yetkisi varsa hata verir, Trusted Hosts tanımlı değilse uyarır. Syslog ayarı v0.4.0'dan itibaren panelden yapılmaz, gösterilen CLI komutlarıyla yöneticinin kendisi yapar.

**NOC ve platform** (v0.8.0)

| Sayfa | İçerik |
|---|---|
| Panolarım | Kullanıcıya özel gösterge panelleri: kart kütüphanesi (uyarılar, vakalar, cihaz durumu, FortiGate sağlığı, zaman çizelgesi, Top N, ülkeler, Shadow IT, zafiyet, SLA, not), sürükle-bırak, boyutlandırma |
| Cihaz İzleme | Ping, TCP port, HTTP(S), SNMP v2c (salt okunur GET) ve RTSP (kamera/NVR) kontrolleri; gecikme, erişilebilirlik, kesinti geçmişi; ağ tarama (/24'e kadar) ile kamera/NVR/yazıcı bulma; üst cihaz kapalıyken alt cihaz alarmları bastırılır |
| Topoloji | FortiGate'ler, aralarındaki site-to-site VPN'ler ve izlenen cihazların bağlantı ağacı, canlı durum renkleri |
| SLA / Performans | Cihaz erişilebilirlik oranı, kesinti sayısı/süresi, MTTR; vakalarda MTTA/MTTR; uyarı hacmi ve en gürültülü kurallar |
| Tehdit Haritası | Saldırı kaynağı ülkeler (dünya haritası, canlı akış), içeriden zararlı adreslere giden bağlantılar |
| Keşif ve Davranış | Olay, tehdit, kaynak, hedef, kullanıcı, ülke ve cihaza göre çok sütunlu süzme; kullanıcı/IP davranış paneli (girişler, mesai dışı, uygulamalar, servisler, ülkeler, saatlik etkinlik) |
| Zafiyetler | FortiOS sürümünü etkileyen CVE'ler (NVD), aktif istismar edilenler (CISA KEV), FortiGuard Outbreak ve PSIRT duyuruları, desteği bitmiş işletim sistemleri |
| E-posta Takibi | Trafik loglarından: kim hangi e-posta servisini kullanıyor (Microsoft 365, Gmail, kendi sunucunuz…), gönderilen/alınan veri, port 25'ten doğrudan gönderen cihazlar, şifresiz olabilecek POP3/IMAP. E-posta filtresi açıksa ayrıca ileti listesi (gönderen, alıcı, konu), spam ve virüs |
| Bilgi Bankası | Uyarı türlerine bağlı müdahale adımları (hazır 14 makale, düzenlenebilir); uyarı ve vaka ekranlarında önerilir |
| Yönetim | Kullanıcılar ve roller, TOTP iki aşamalı doğrulama, LDAPS / Active Directory (grup → rol), denetim kaydı, yapılandırma yedeği (günlük otomatik), log bütünlüğü (günlük SHA-256 zinciri), başka SIEM'e log iletme (UDP/TCP/TLS) |

Bildirim kanallarına **SMS** (HTTP API'li her sağlayıcı: Netgsm, İleti Merkezi, Twilio…) ve **WhatsApp** (Meta Cloud API) eklendi. Otomasyon sayfasında **eskalasyon** (vaka X dakika ele alınmazsa / çözülmezse üst kişiye) ve **otomatik kapatma** (VPN/WAN/cihaz düzelince ilgili vaka çözülür) ayarları var.

Sunucunun internete çıkması gereken adresler (yalnızca HTTPS, isteğe bağlı): services.nvd.nist.gov, www.cisa.gov, filestore.fortinet.com (zafiyetler); tehdit listeleri için önceki sürümde belirtilen adresler; SMS sağlayıcınız ve graph.facebook.com (WhatsApp).

## Proje yapısı

```
src/
  XenonAnalyzer.Core/      Parser, syslog alıcı (UDP/TCP), log işleme hattı, olay sınıflandırıcı
  XenonAnalyzer.Data/      SQLite şeması, toplu yazıcı, sorgular, saklama süresi, kullanıcılar
  XenonAnalyzer.Service/   ASP.NET Core host: Windows servisi, REST API, HTTPS, giriş sistemi
  XenonAnalyzer.Web/       React + TypeScript + ECharts panel (derlenince Service/wwwroot'a gider)
  XenonAnalyzer.Desktop/   WinForms + WebView2 masaüstü/tepsi uygulaması (yalnızca Windows)
tests/XenonAnalyzer.Core.Tests/   xUnit testleri (parser, çerçeveleme, uçtan uca hat, veritabanı)
tools/FortiLogSimulator/   Gerçekçi FortiGate syslog trafiği üreten test aracı
installer/XenonAnalyzer.iss  Inno Setup kurulum betiği
.github/workflows/build.yml  Test + yayımlama + Setup.exe derleme
```

## Geliştirme

Gereksinimler: .NET 8 SDK, Node.js 20+.

```bash
# Web paneli derle (çıktı: src/XenonAnalyzer.Service/wwwroot)
cd src/XenonAnalyzer.Web && npm ci && npm run build && cd ../..

# Testler
dotnet test tests/XenonAnalyzer.Core.Tests

# Servisi geliştirme modunda çalıştır (yönetici gerekmesin diye yüksek portlar)
set XENON_Xenon__Syslog__UdpPort=5514
set XENON_Xenon__Syslog__TcpPorts__0=5601
dotnet run --project src/XenonAnalyzer.Service -- --create-admin admin "Guclu-Sifre-2026!"
dotnet run --project src/XenonAnalyzer.Service

# Başka bir terminalde: sahte log gönder
dotnet run --project tools/FortiLogSimulator -- --port 5514 --rate 200 --duration 60
```

Panel: `https://localhost:8443` (kendinden imzalı sertifika, tarayıcı uyarısını geçin).

Web paneli canlı geliştirmek için servis çalışırken `cd src/XenonAnalyzer.Web && npm run dev` (API istekleri servise yönlendirilir).

> `XenonAnalyzer.Desktop` projesi Windows Desktop SDK gerektirdiği için solution'a eklenmedi. Windows'ta `dotnet build src/XenonAnalyzer.Desktop` ile ayrıca derlenir (CI bunu yapar).

### Ayarlar

Servis ayarları şu sırayla okunur (sonraki öncekini ezer):

1. `appsettings.json` (kurulum klasörü)
2. `%ProgramData%\XenonAnalyzer\config.json` (kurulum programı yazar)
3. `XENON_` önekli ortam değişkenleri (ör. `XENON_Xenon__Web__HttpsPort=9443`)

Önemli ayarlar: `Xenon:Syslog:AllowedSources` (izinli FortiGate IP'leri; boşsa her kaynak kabul edilir), `Xenon:Retention:*Days` (saklama süreleri), `Xenon:Web:HttpsPort`, `Xenon:Web:CertificatePath` (kendi PFX sertifikanız).

### Komut satırı

```
XenonAnalyzer.Service.exe --create-admin <kullanıcı> <şifre>
XenonAnalyzer.Service.exe --create-admin <kullanıcı> --password-env <ORTAM_DEĞİŞKENİ>
XenonAnalyzer.Service.exe --reset-password <kullanıcı> <yeni şifre>
XenonAnalyzer.Service.exe --version
```

## Sürüm yayımlama

Her gönderimde GitHub Actions testleri çalıştırır, her şeyi self-contained olarak yayımlar ve `XenonAnalyzer-Setup-<sürüm>.exe`
dosyasını üretir (Actions → ilgili çalışma → Artifacts). `v0.2.0` gibi bir etiket gönderildiğinde ayrıca bir GitHub Release oluşturulur.

```bash
git tag v0.2.0 && git push origin v0.2.0
```

## Kapasite planlama

Simülatörle ölçülen değerler (gerçek trafikte değişir):

- Ayrıştırma: tek çekirdekte ≈90.000+ log/sn. Sürekli 2.000 log/sn yükte kayıp yok, servis belleği ≈250 MB.
- Disk: log başına ≈0,7–0,9 KB (indeksler dahil). Örnek: ortalama 100 log/sn → günde ≈8,6 milyon log → ≈6–8 GB/gün.
  Trafik loglarının saklama süresi (`TrafficDays`) disk kullanımını en çok etkileyen ayardır.

## Güvenlik notları

- Panel yalnızca HTTPS ile çalışır; çerezler `HttpOnly`, `Secure`, `SameSite=Strict`.
- Durum değiştiren API isteklerinde `X-Xenon-Request` başlığı zorunludur (CSRF koruması).
- Şifreler PBKDF2-SHA256 (210.000 tur) ile saklanır; 5 hatalı denemede hesap 15 dk kilitlenir; giriş ucu IP başına dakikada 10 istekle sınırlıdır.
- Tüm SQL sorguları parametrelidir; gruplama alanları beyaz listeden seçilir.
- Veri klasörü (`%ProgramData%\XenonAnalyzer`) yalnızca yöneticilere ve SYSTEM'e açıktır. Oturum anahtarları DPAPI ile korunur.
- İlk yönetici hesabı yalnızca sunucunun kendisinden (localhost) oluşturulabilir.

## Yol haritası

- [x] 1. İskelet, CI, kurulum betiği
- [x] 2. Syslog alıcı (UDP/TCP/octet-counting), parser, SQLite yazıcı, saklama görevi
- [x] 3. Log simülatörü (≈90.000+ log/sn ayrıştırma ölçüldü; hedef 5.000)
- [x] 4. Web panel: giriş, Genel Bakış, Log Gezgini, Sistem Durumu
- [x] 5. Analiz sayfaları, dünya tehdit haritası, keşif ve davranış paneli
- [x] 6. Alarm motoru ve bildirimler: 7 hazır kural (kaba kuvvet, kritik IPS, virüs, yapılandırma değişikliği, cihaz sessiz…), Telegram, e-posta, webhook (Windows masaüstü bildirimi sonraki sürümde)
- [x] 7. FortiGate izleme (salt okunur REST API): CPU/RAM/disk, WAN/LAN, SD-WAN, VPN, oturum, HA, trafik analizi, izleme alarmları
- [-] Otomatik engelleme: salt okunur ilkeyle çeliştiği için yapılmayacak
- [x] 8. Raporlar: hazır şablonlar, özel rapor tasarımcısı, zamanlanmış PDF/Excel, Türkçe/İngilizce
- [x] SOC: vakalar, korelasyon, tehdit istihbaratı, MITRE, otomasyon, anomali, Shadow IT, varlık envanteri, zamanlanmış PDF/Excel raporlar, yapay zekâ asistanı
- [ ] SNMPv3 ve NetFlow/IPFIX toplayıcı, syslog TLS
- [x] NOC: cihaz izleme (ping/TCP/HTTP/SNMP/RTSP), topoloji, SLA/MTTR, eskalasyon, bilgi bankası, SMS/WhatsApp
- [x] Kullanıcı yönetimi, TOTP 2FA, LDAPS, denetim kaydı, yedekleme, log bütünlüğü, log iletme, kişisel panolar, zafiyet takibi
- [ ] PostgreSQL, İngilizce arayüz, SNMPv3
