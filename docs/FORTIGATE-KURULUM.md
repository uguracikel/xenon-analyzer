# FortiGate'te Syslog'u Açma

> **Kolay yol (v0.3+):** Panelde **Cihazlar** sayfasından FortiGate'i REST API anahtarıyla ekleyip
> **Syslog'u yapılandır** düğmesine basın; aşağıdaki ayarların hepsi otomatik yapılır.
> Anahtarın nasıl oluşturulacağı aynı sayfada anlatılıyor. Aşağıdaki adımlar elle yapmak isteyenler içindir.

Xenon Analyzer'ın log alabilmesi için FortiGate'in loglarını Xenon sunucusuna göndermesi gerekir.
Aşağıdaki komutları FortiGate web arayüzünde sağ üstteki **>_** (CLI Console) simgesinden çalıştırın.
`<XENON_SUNUCU_IP>` yerine Xenon Analyzer'ın kurulu olduğu bilgisayarın IP adresini yazın.

> Panelde **Sistem Durumu** sayfası bu komutları sunucunun IP'si ve portlarıyla doldurulmuş olarak gösterir.

## 1. Syslog sunucusu (önerilen: TCP "reliable" modu)

```
config log syslogd setting
    set status enable
    set server "<XENON_SUNUCU_IP>"
    set mode reliable
    set port 601
    set facility local7
    set format default
end
```

UDP kullanmak isterseniz (`reliable` yerine): `set mode udp` ve `set port 514`.
UDP'de yoğun trafikte log kaybı olabilir; TCP önerilir.

## 2. Hangi loglar gönderilsin

```
config log syslogd filter
    set severity information
    set forward-traffic enable
    set local-traffic enable
end
```

## 3. Cihaza yapılan engellenen bağlantıları da logla

Taramalar ve yönetim/VPN portlarına yapılan denemeler varsayılan olarak loglanmaz:

```
config log setting
    set local-in-deny-unicast enable
end
```

## 4. Güvenlik profilleri

Saldırı, virüs ve web logları yalnızca ilgili firewall policy'sinde güvenlik profilleri (IPS, AntiVirus, Web Filter)
açıksa oluşur. Policy & Objects → Firewall Policy altında LAN → WAN policy'lerinizi kontrol edin.

## Doğrulama

Komutlardan birkaç saniye sonra Xenon Analyzer panelinde **Sistem Durumu → Cihazlar** tablosunda FortiGate'in IP'si
ve artan log sayısı görünmelidir. Görünmüyorsa:

- Xenon sunucusunda Windows Güvenlik Duvarı'nda syslog portunun açık olduğunu kontrol edin (kurulum bunu otomatik ekler).
- `config.json` içindeki `AllowedSources` listesinde FortiGate'in IP'sinin olduğunu kontrol edin
  (**İzinsiz kaynak** sayacı artıyorsa sorun budur).
- FortiGate'te: `diagnose log test` komutu test logları üretir.
