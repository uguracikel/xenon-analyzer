# XENON ANALYZER — Geliştirme İstemi (Prompt)

> Bu dosyayı bir yapay zekâ kodlama aracına (ör. Claude Code) olduğu gibi ver. Kodlama aracı bunu proje şartnamesi olarak kullanacak. Depoya `docs/SPEC.md` olarak da koyabilirsin.

---

## 0. Rolün ve görevin

Sen deneyimli bir .NET ve web geliştiricisisin. Benim için **Xenon Analyzer** adında, FortiGate güvenlik duvarlarından **syslog** ile log toplayan, bu logları saklayan, analiz eden ve FortiAnalyzer'a benzer paneller ve raporlar sunan, **kurulumlu bir Windows uygulaması** geliştireceksin.

- Ürün sahibi: Uğur Açıkel (BT yöneticisi, kendi yazılım ürünlerini "Xenon" markasıyla geliştiriyor)
- Depo: **private GitHub reposu `uguracikel/xenon-analyzer`**
- Derleme: **GitHub Actions** ile her sürümde kurulum dosyası (`XenonAnalyzer-Setup-x.y.z.exe`) üretilsin ve Releases'e eklensin.
- **Sadece ücretsiz / açık kaynak bileşenler** kullan. Ücretli lisans gerektiren hiçbir kütüphane, servis veya API kullanma. Lisansı belirsiz bir bileşen kullanmadan önce bana sor.
- Arayüz dili **Türkçe** (varsayılan), İngilizce de seçilebilsin. Kod, değişken ve commit mesajları İngilizce.

İşe başlamadan önce bu şartnameyi oku, belirsiz bir nokta varsa **tek seferde toplu olarak** sor, sonra Bölüm 10'daki aşamalara göre ilerle. Her aşamanın sonunda çalışan, derlenen bir sürüm bırak.

---

## 1. Ürün özeti

| Bileşen | Açıklama |
|---|---|
| **Xenon Analyzer Service** | Windows servisi olarak arka planda çalışır. Syslog dinler, logları ayrıştırır, veritabanına yazar, alarmları ve otomatik aksiyonları çalıştırır, web paneli sunar. |
| **Web Panel** | Tarayıcıdan erişilen yönetim ve analiz arayüzü (`https://<sunucu>:8443`). Ağdaki başka bilgisayarlardan da açılabilir. |
| **Xenon Analyzer.exe** (masaüstü) | Web paneli **WebView2** içinde açan masaüstü uygulaması. Sistem tepsisinde (tray) durur, kritik alarmlarda Windows bildirimi gösterir, servisi başlatır, durdurur ve durumunu gösterir. |
| **Kurulum (Setup.exe)** | Tek dosyalık kurulum sihirbazı. Servisi kurar, Windows Güvenlik Duvarı kurallarını ekler, ilk yönetici hesabını oluşturur, kısayolları yerleştirir. |

---

## 2. Teknoloji yığını (zorunlu tercihler)

- **Backend:** .NET 8 (LTS), ASP.NET Core Minimal API + `BackgroundService`'ler, `Microsoft.Extensions.Hosting.WindowsServices`
- **Veritabanı:**
  - Varsayılan: **SQLite** (WAL modu, toplu insert, günlük tablo ve dosya bölümleme). Kurulumda ek bir şey gerektirmez.
  - İsteğe bağlı: **PostgreSQL** (kullanıcı ayarlardan bağlantı dizesi verirse). Erişim katmanı soyut olsun (EF Core veya Dapper, iki sağlayıcıyı da desteklesin).
- **Frontend:** React + TypeScript + Vite. Derlenip backend'in `wwwroot` klasörüne gömülür.
  - Grafikler: **Apache ECharts** (dünya haritası dahil, harita verisi uygulamaya gömülü, internet gerektirmez)
  - UI: ücretsiz bir bileşen kütüphanesi (Mantine veya Ant Design). Koyu ve açık tema olsun.
- **Masaüstü exe:** .NET 8 WinForms veya WPF + **WebView2**. Tray ikonu ve Windows toast bildirimleri olsun.
- **PDF rapor:** QuestPDF (Community lisansı; lisans koşullarını README'de belirt) veya ücretsiz bir alternatif
- **Kurulum:** **Inno Setup** (ücretsiz). GitHub Actions'ta derlensin.
- **Testler:** xUnit (backend) ve Vitest (frontend)

---

## 3. Log toplama (Syslog alıcı)

### 3.1 Dinleme
- **UDP 514**, **TCP 514** ve **TCP 601** (FortiGate'in "reliable" syslog modu, RFC 6587 octet-counting ve non-transparent framing'in ikisini de destekle). Portlar ayarlardan değiştirilebilsin.
- Saniyede en az **5.000 log** işleyebilmeli. Alıcı ile veritabanı yazıcısı arasında **sınırlı kapasiteli bir kuyruk** (`System.Threading.Channels`) olsun. Veritabanına toplu yazılsın (ör. 500 kayıt veya 1 saniye, hangisi önce gelirse).
- Kuyruk dolarsa ve log kaybı olursa bu sayılsın ve panelde gösterilsin.
- **İzin listesi:** Sadece ayarlarda tanımlı IP'lerden (FortiGate cihazları) gelen loglar kabul edilsin, diğerleri reddedilip sayılsın.

### 3.2 Ayrıştırma (Parser)
FortiGate varsayılan formatı `anahtar=değer` çiftleridir. Değerler tırnaklı olabilir ve içinde boşluk veya `=` bulunabilir. Örnek:

```
date=2026-12-25 time=15:20:11 devname="FortiGate-80F" devid="FGT80FTK25002596" eventtime=1798186811000000000 tz="+0300" logid="0419016384" type="utm" subtype="ips" eventtype="signature" level="alert" vd="root" severity="high" srcip=185.216.145.180 srccountry="Netherlands" dstip=84.44.76.118 srcintf="wan1" dstintf="root" policyid=0 sessionid=12345 action="dropped" proto=6 service="HTTPS" attack="Fortinet.FortiOS.SSL.VPN.Heap.Buffer.Overflow" srcport=44321 dstport=9443 attackid=53212 ref="http://www.fortinet.com/ids/VID53212" msg="web_server: Fortinet.FortiOS.SSL.VPN.Heap.Buffer.Overflow" crscore=50 craction=4096
```

- Satır başındaki syslog başlığını (RFC 3164 veya 5424 `<PRI>`) ayıkla.
- Tüm alanları ayrıştır. **Sık kullanılan alanları** ayrı kolonlara yaz, **geri kalanların hepsini** ham JSON kolonunda sakla (hiçbir veri kaybolmasın).
- Ayrıştırılamayan satırları `parse_errors` tablosuna yaz ve panelde göster.
- `eventtime` nanosaniye/mikrosaniye olabilir, `tz` ile birlikte UTC'ye çevir. Panelde kullanıcının saat diliminde göster (varsayılan Europe/Istanbul).

**Ayrı kolon olacak alanlar (en az):**
`ts, devid, devname, vd, logid, type, subtype, eventtype, level, action, srcip, srcport, srcintf, srccountry, dstip, dstport, dstintf, dstcountry, policyid, service, proto, app, appcat, user, group, sentbyte, rcvdbyte, duration, attack, attackid, severity, virus, url, hostname, catdesc, msg, logdesc, remip, tunneltype, tunnelid, status, reason, raw_json`

### 3.3 Log türleri ve yönlendirme
`type` ve `subtype`'a göre sınıflandır:
- `traffic/forward`: geçen trafik
- `traffic/local`: cihaza gelen trafik, özellikle **engellenen tarama ve deneme bağlantıları**
- `utm/ips`, `utm/virus`, `utm/webfilter`, `utm/app-ctrl`, `utm/dns`, `utm/ssl`: güvenlik olayları
- `event/system`: admin girişleri (`logdesc` içinde "Admin login failed" ve "successful"), yapılandırma değişiklikleri, firmware
- `event/vpn`: IPsec ve SSL-VPN bağlantıları, başarısız denemeler (Phase 1 hataları vb.)
- `event/user`: kimlik doğrulama olayları

Trafik logları çok yer kaplar. **Saklama süreleri türe göre ayrı ayrı** ayarlanabilsin (ör. trafik 30 gün, güvenlik olayları 365 gün, olaylar 180 gün). Süresi dolan veriyi silen bir gece görevi olsun. Disk doluluğu panelde gösterilsin, belirlenen eşik aşılınca uyarı verilsin.

---

## 4. Web panel — sayfalar

1. **Genel Bakış (Dashboard):** Son 24 saat ve 7 gün için; toplam log, engellenen saldırı, virüs, başarısız giriş sayıları; zaman çizelgesi grafiği; en çok saldıran 10 IP ve ülke; **saldırı dünya haritası**; cihaz durum kartları (son log zamanı, log/saniye; 5 dakikadan uzun süre log gelmezse kırmızı).
2. **Saldırılar (IPS):** Saldırı imzası, şiddet, kaynak IP ve ülke, hedef ve port bazında listeleme ve grafikler. İmzaya tıklayınca Fortinet referans linki.
3. **Giriş Denemeleri:** Yönetim paneline (`event/system`) ve VPN'e (`event/vpn`, `event/user`) yapılan başarılı ve başarısız girişler. Kaynak IP bazında gruplama, "kaba kuvvet şüphesi" etiketi.
4. **Tarama ve Engellenen Bağlantılar:** `traffic/local` + `action=deny`. Hangi IP'ler hangi portları taramış, ülke bazında dağılım.
5. **VPN Raporu:** Kullanıcı bazında bağlantı geçmişi; bağlanma ve ayrılma zamanları, süre, aktarılan veri, bağlandığı IP ve ülke. Normalde bağlanmadığı bir ülkeden bağlanan kullanıcı için uyarı.
6. **Virüsler:** Tespit edilen ve engellenen dosyalar, kullanıcı ve IP.
7. **Web Kullanımı:** Kategori (`catdesc`) ve site bazında ziyaretler, engellenenler, en çok trafik kullanan kullanıcılar ve IP'ler.
8. **Uygulamalar:** `app` ve `appcat` bazında bant genişliği.
9. **Log Gezgini:** Tüm loglarda alan bazlı filtre (ör. `srcip=1.2.3.4 AND type=utm`), zaman aralığı seçimi, sayfalama, ham log görünümü, CSV dışa aktarma.
10. **Alarmlar:** Kural listesi, tetiklenen alarmların geçmişi, onaylama ("gördüm") butonu.
11. **Otomatik Engelleme:** Engellenen IP listesi, bekleyen onaylar, beyaz liste.
12. **Raporlar:** Günlük, haftalık ve aylık PDF rapor oluşturma ve zamanlama, e-postayla gönderme.
13. **Ayarlar:** Cihazlar (FortiGate ekleme: ad, IP, opsiyonel API token), syslog portları, saklama süreleri, veritabanı, bildirim kanalları, kullanıcılar, dil, tema, saat dilimi, yedekleme.
14. **Kurulum Rehberi sayfası:** FortiGate'te syslog'u açmak için kopyalanabilir CLI komutlarını, sunucunun kendi IP'siyle doldurulmuş şekilde göstersin (Bölüm 8).

Tüm listelerde: hızlı filtre, sıralama, CSV dışa aktarma, IP'ye tıklayınca "bu IP'nin tüm hareketleri" görünümü.

---

## 5. Alarm ve bildirim motoru

- Hazır kurallar (açılıp kapatılabilir, eşikleri düzenlenebilir):
  - Aynı IP'den X dakikada Y başarısız **admin girişi**
  - Aynı IP'den X dakikada Y başarısız **VPN girişi**
  - **Başarılı admin girişi** (her seferinde bildir, isteğe bağlı)
  - Kritik veya yüksek şiddetli **IPS saldırısı**
  - **Virüs tespiti**
  - **Yapılandırma değişikliği** (`event/system` config change)
  - Cihazdan **N dakikadır log gelmiyor**
  - Disk doluluğu eşiği
- Özel kural: alan, operatör, değer, zaman penceresi ve sayı eşiğiyle kullanıcı kendi kuralını yazabilsin.
- **Bildirim kanalları:** E-posta (SMTP), **Telegram bot**, Windows bildirimi (masaüstü exe), webhook.
- Aynı alarm için tekrar bildirim süresi (ör. 30 dk) olsun, spam yapmasın.

---

## 6. Otomatik engelleme (FortiGate REST API)

- Her FortiGate cihazı için opsiyonel bir **REST API token** girilebilsin. Token, Windows **DPAPI** ile şifrelenerek saklansın, panelde asla açık gösterilmesin.
- Engelleme yöntemi: Xenon Analyzer, FortiGate'te `XENON_BLOCK_<ip>` adlı adres nesneleri oluşturup bunları **`XENON_BLOCKLIST`** adres grubuna ekler. Kullanıcı bu grubu bir kez, kendisi bir deny policy'sine (veya local-in policy'sine) bağlar. Rehber sayfası bunun nasıl yapılacağını göstersin.
- Modlar: **Kapalı (varsayılan)**, **Onaylı** (alarm tetiklenince panelde "Engelle" butonu çıkar), **Otomatik**.
- **Güvenlik önlemleri (zorunlu):**
  - Beyaz liste (iç ağlar, yönetici IP'leri, kendi WAN IP'si) asla engellenmez. Özel IP aralıkları varsayılan olarak beyaz listededir.
  - Süreli engelleme (ör. 24 saat, 7 gün, kalıcı). Süre bitince nesne otomatik silinir.
  - Tüm API işlemleri denetim günlüğüne (audit log) yazılır.
  - API hatasında tekrar deneme yapılır, kullanıcıya bildirilir, sistem çökmez.

---

## 7. Güvenlik (uygulamanın kendisi)

- Web panel **HTTPS** üzerinden çalışır. Kurulumda kendinden imzalı sertifika üretilir, kullanıcı kendi sertifikasını (PFX) yükleyebilir.
- Panel girişi: kullanıcı adı ve şifre (**Argon2 veya bcrypt** ile hash), isteğe bağlı **TOTP 2FA**, başarısız giriş kilitleme, oturum zaman aşımı.
- Roller: **Yönetici** (her şey), **İzleyici** (sadece görüntüleme).
- Tüm yönetim işlemleri audit log'a yazılır.
- Syslog portları Windows Güvenlik Duvarı'nda sadece tanımlı FortiGate IP'lerine açılır (kurulum ve ayarlar bunu yönetir).
- Gizli bilgiler (SMTP şifresi, Telegram token, FortiGate API token) DPAPI ile şifrelenir.
- API uçlarında yetki kontrolü, CSRF koruması, girdi doğrulama olmalı. SQL sorguları parametreli yazılmalı (Log Gezgini'ndeki filtre dili dahil, asla string birleştirme yapılmamalı).

---

## 8. FortiGate tarafı (rehber sayfasında gösterilecek komutlar)

```
config log syslogd setting
    set status enable
    set server "<XENON_SUNUCU_IP>"
    set mode reliable
    set port 601
    set facility local7
    set format default
end

config log syslogd filter
    set severity information
    set forward-traffic enable
    set local-traffic enable
end

config log setting
    set local-in-deny-unicast enable
end
```

Not: UDP kullanılacaksa `set mode udp` ve `set port 514`. Rehber sayfası iki seçeneği de göstersin ve hangisinin seçildiğini ayarlardan alsın.

---

## 9. Kurulum (Setup.exe) gereksinimleri

- Inno Setup ile tek dosya: `XenonAnalyzer-Setup-x.y.z.exe`. **Yönetici yetkisi ister.**
- Sihirbaz adımları: Lisans/Hoş geldiniz → Kurulum klasörü → Veri klasörü (veritabanı ve loglar için, ayrı diske konabilsin) → Web panel portu (varsayılan 8443) ve syslog portları → İlk yönetici kullanıcı adı ve şifresi → Kur.
- Yapılacaklar: .NET 8 runtime ve WebView2 runtime kontrolü (yoksa uygulamayla birlikte gelen kurulumla yüklenir veya self-contained publish kullanılır, **tercihen self-contained**); Windows servisini kurup otomatik başlatma; güvenlik duvarı kurallarını ekleme; Başlat menüsü ve masaüstü kısayolları; kurulum sonunda paneli açma.
- **Güncelleme:** Yeni sürüm kurulumu verileri ve ayarları korur, veritabanı migration'larını otomatik çalıştırır.
- **Kaldırma:** Servisi ve güvenlik duvarı kurallarını kaldırır. Verileri silmeden önce sorar.
- Masaüstü exe açılışta GitHub Releases'ten yeni sürüm kontrolü yapabilsin (private repo için bu özellik ayarlardan kapatılabilir olsun veya ayrı bir public `xenon-analyzer-releases` reposu kullanılsın).

---

## 10. Geliştirme aşamaları

Her aşama sonunda: derlenen kod, geçen testler, güncel README, commit ve push.

1. **İskelet:** Çözüm yapısı (Bölüm 11), servis + boş web panel + masaüstü exe + Inno Setup betiği + GitHub Actions (build, test, setup.exe artifact).
2. **Syslog alıcı + parser + veritabanı:** UDP/TCP/601 dinleme, parser ve birim testleri (gerçekçi FortiGate örnek loglarıyla), SQLite yazıcı, saklama görevi.
3. **Log simülatörü:** `tools/FortiLogSimulator`: Gerçekçi FortiGate logları (trafik, IPS, virüs, web filtre, admin ve VPN başarılı/başarısız girişleri, farklı ülkelerden IP'ler) üreten ve syslog'la gönderen bir CLI aracı. Geliştirme ve testler bununla yapılır, performans testi (5.000 log/sn) bununla doğrulanır.
4. **Web panel temel:** Giriş, kullanıcılar, Genel Bakış, Log Gezgini, Ayarlar → Cihazlar.
5. **Analiz sayfaları:** Saldırılar, Giriş Denemeleri, Tarama, VPN, Virüs, Web, Uygulamalar, dünya haritası.
6. **Alarm motoru ve bildirimler:** E-posta, Telegram, Windows bildirimi, webhook.
7. **Otomatik engelleme:** FortiGate REST API entegrasyonu ve güvenlik önlemleri.
8. **Raporlar:** PDF ve zamanlanmış e-posta.
9. **Sertleştirme ve son dokunuşlar:** HTTPS, 2FA, audit log, PostgreSQL desteği, İngilizce dil, kurulum ve güncelleme testleri, kullanım kılavuzu (Türkçe).

---

## 11. Önerilen çözüm yapısı

```
xenon-analyzer/
├─ src/
│  ├─ XenonAnalyzer.Core/        # Modeller, parser, kurallar, ortak servisler
│  ├─ XenonAnalyzer.Data/        # DB erişimi, migration'lar (SQLite + PostgreSQL)
│  ├─ XenonAnalyzer.Service/     # ASP.NET Core host, syslog alıcı, API, BackgroundService'ler
│  ├─ XenonAnalyzer.Desktop/     # WebView2 + tray masaüstü exe
│  └─ XenonAnalyzer.Web/         # React + Vite frontend (build → Service/wwwroot)
├─ tests/
│  ├─ XenonAnalyzer.Core.Tests/
│  └─ XenonAnalyzer.Service.Tests/
├─ tools/FortiLogSimulator/
├─ installer/XenonAnalyzer.iss   # Inno Setup betiği
├─ docs/ (SPEC.md, KULLANIM.md, FORTIGATE-KURULUM.md)
└─ .github/workflows/build.yml
```

---

## 12. Kabul kriterleri

- [ ] Temiz bir Windows 10/11 veya Windows Server 2019+ makinesinde Setup.exe ile kurulum, ek bir şey yüklemeden 5 dakikadan kısa sürede tamamlanır.
- [ ] Gerçek bir FortiGate (FortiOS 7.4) syslog'u açıldıktan sonra loglar 10 saniye içinde panelde görünür.
- [ ] Simülatörle saniyede 5.000 log, 10 dakika boyunca kayıpsız işlenir. CPU ve RAM kullanımı panelde görünür.
- [ ] Başarısız admin ve VPN giriş denemeleri doğru IP, kullanıcı ve ülkeyle listelenir ve eşik aşılınca Telegram'a bildirim düşer.
- [ ] Onaylı modda "Engelle" butonu FortiGate'te `XENON_BLOCKLIST` grubuna IP ekler, süre bitince kaldırır. Beyaz listedeki IP hiçbir modda engellenmez.
- [ ] Servis yeniden başlatılınca veri kaybı olmaz, kuyrukta bekleyen kayıtlar diske yazılmış olur.
- [ ] Güncelleme kurulumu ayarları ve verileri korur.
- [ ] Tüm parser ve kural testleri GitHub Actions'ta geçer.

---

## 13. Çalışma kuralları

- Büyük kararlarda (yığın değişikliği, yeni bağımlılık, veritabanı şeması değişikliği) önce kısa bir gerekçe yaz, sonra uygula.
- Gerçek ortam bilgilerini (IP'ler, token'lar, şifreler) **asla** koda veya depoya yazma. Örnek yapılandırmalarda yer tutucu kullan.
- Her aşama sonunda bana şunları özetle: ne yapıldı, nasıl test edilir, bilinen eksikler.
