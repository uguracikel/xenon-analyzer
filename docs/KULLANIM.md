# Xenon Analyzer — Kullanım Kılavuzu

## Kurulum

1. `XenonAnalyzer-Setup-x.y.z.exe` dosyasını yönetici olarak çalıştırın.
2. Sihirbazda:
   - **Veri klasörü:** Log veritabanının duracağı yer. Yoğun ağlarda veritabanı günde yüzlerce MB büyüyebilir; geniş bir disk seçin.
   - **Portlar:** Web panel (varsayılan 8443), syslog UDP (514) ve TCP (601).
   - **FortiGate cihazları:** Log gönderecek FortiGate'lerin IP adresleri. Diğer kaynaklardan gelen loglar reddedilir.
   - **Yönetici hesabı:** Panele giriş bilgileri.
3. Kurulum bitince servis otomatik başlar ve masaüstü uygulaması açılır.
4. FortiGate'te syslog'u açın: [FORTIGATE-KURULUM.md](FORTIGATE-KURULUM.md).

## Panele erişim

- **Bu bilgisayardan:** Başlat menüsü → *Xenon Analyzer* (veya sistem tepsisindeki simgeye çift tıklayın).
- **Ağdaki başka bir bilgisayardan:** Tarayıcıda `https://<sunucu-adı-veya-IP>:8443`. Sertifika kendinden imzalı
  olduğu için tarayıcı bir kez uyarı gösterir. Kendi sertifikanızı kullanmak için `config.json` içinde
  `Xenon:Web:CertificatePath` ve `CertificatePassword` ayarlarını verin.

## Sistem tepsisi

Sağ tık menüsünden: paneli açma, tarayıcıda açma, servisi başlatma/durdurma (yönetici onayı ister), log klasörünü açma.
Servis beklenmedik şekilde durursa Windows bildirimi gösterilir.

## Saklama süreleri

Varsayılan: trafik logları 30 gün, güvenlik olayları (IPS, virüs, web) 365 gün, sistem/VPN olayları 180 gün.
Temizlik her gece 03:30'da çalışır. Değiştirmek için `%ProgramData%\XenonAnalyzer\config.json`:

```json
{
  "Xenon": {
    "Retention": { "TrafficDays": 30, "SecurityDays": 365, "EventDays": 180 }
  }
}
```

Ayarı değiştirdikten sonra servisi yeniden başlatın (tepsi menüsü → Servisi durdur / başlat).

## Şifremi unuttum

Sunucuda yönetici komut isteminde:

```
"C:\Program Files\Xenon Analyzer\service\XenonAnalyzer.Service.exe" --reset-password admin "Yeni-Guclu-Sifre-2026!"
```

## Sorun giderme

| Belirti | Kontrol |
|---|---|
| Panel açılmıyor | Servis çalışıyor mu? (tepsi simgesi → durum). Log: `%ProgramData%\XenonAnalyzer\logs` |
| Log gelmiyor | Sistem Durumu → "İzinsiz kaynak" sayacı artıyorsa FortiGate IP'sini `AllowedSources`'a ekleyin |
| "Kuyruk dolu (kayıp)" artıyor | Disk çok yavaş veya log hacmi çok yüksek; veri klasörünü SSD'ye taşıyın |
| Ayrıştırma hatası | Sistem Durumu sayfasının altındaki örnek satırları geliştiriciye iletin |
