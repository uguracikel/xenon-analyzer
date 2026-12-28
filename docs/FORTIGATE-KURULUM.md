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

## Salt okunur REST API kullanıcısı (izleme için)

Xenon izleme için yalnızca okuma yetkisi ister. `super_admin` kullanmayın.

```
config system accprofile
    edit "xenon-readonly"
        set sysgrp read
        set netgrp read
        set loggrp read
        set vpngrp read
        set ftviewgrp read
        set fwgrp none
        set authgrp none
        set utmgrp none
        set wanoptgrp none
        set wifi none
    next
end
config system api-user
    edit "xenon-api"
        set accprofile "xenon-readonly"
        config trusthost
            edit 1
                set ipv4-trusthost <XENON_SUNUCU_IP> 255.255.255.255
            next
        end
    next
end
execute api-user generate-key xenon-api
```

Çıkan anahtarı **Firewall Cihazları** sayfasına girin, **Sertifika** düğmesiyle FortiGate'in HTTPS sertifika parmak izini tarayıcıdaki değerle karşılaştırıp onaylayın, sonra **Bağlantı testlerini çalıştır**'a basın. Panel her cihaz için bu komutları IP'si doldurulmuş olarak da gösterir.
