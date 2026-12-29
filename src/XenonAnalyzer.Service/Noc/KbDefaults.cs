using XenonAnalyzer.Data;

namespace XenonAnalyzer.Service.Noc;

/// <summary>Hazır bilgi bankası makaleleri (müdahale adımları). Kullanıcı düzenleyebilir veya silebilir.</summary>
public static class KbDefaults
{
    public static IEnumerable<KbArticle> All() =>
    [
        A("Yönetim paneline kaba kuvvet saldırısı", "admin-bruteforce,corr-admin-brute-success,admin-login", "fortigate,giriş,kaba kuvvet", """
            1. Kaynak IP'yi Saldırılar / Giriş Denemeleri sayfasında inceleyin: kaç deneme, hangi kullanıcı adları, hangi ülke.
            2. FortiGate yönetim arayüzünün internete açık olup olmadığını kontrol edin (System → Administrators → Trusted Hosts; WAN arayüzünde HTTPS/SSH yönetim erişimi kapalı olmalı).
            3. Denenen kullanıcı adı gerçek bir hesapsa şifresini değiştirin ve iki aşamalı doğrulamayı açın.
            4. Ardından başarılı giriş geldiyse ("kaba kuvvet sonrası başarılı giriş" korelasyonu): hesabı hemen kilitleyin, yapılandırma değişikliklerini (Log → Event → System) inceleyin, yedekle karşılaştırın.
            5. Gerekirse kaynak IP'yi FortiGate'te adres nesnesi + engelleme kuralı ile engelleyin (bu adım FortiGate üzerinde elle yapılır; Xenon FortiGate'e yazmaz).
            """),
        A("VPN'e kaba kuvvet / şüpheli VPN girişi", "vpn-bruteforce,corr-vpn-brute-success", "vpn,giriş", """
            1. Denenen kullanıcı adlarını ve kaynak ülkeleri inceleyin. Tek IP'den çok kullanıcı adı = parola püskürtme.
            2. SSL-VPN kullanılmıyorsa kapalı olduğundan emin olun (IPsec dial-up önerilir).
            3. VPN kullanıcılarında iki aşamalı doğrulama (FortiToken) kullanın.
            4. Başarılı giriş şüpheliyse: kullanıcının oturumunu sonlandırın (Dashboard → VPN), şifresini değiştirin, aynı kullanıcıdan iç ağa giden trafiği Davranış panelinde inceleyin.
            5. Yalnızca belirli ülkelerden bağlantı gerekiyorsa coğrafi engelleme kuralı ekleyin.
            """),
        A("Kritik IPS saldırısı", "ips-critical,corr-scan-exploit", "ips,saldırı", """
            1. Saldırı adını FortiGuard'da arayın (fortiguard.com/encyclopedia): hangi ürünü/açığı hedefliyor?
            2. Hedef IP iç ağdaki bir sunucuysa o yazılımın güncel olup olmadığını kontrol edin.
            3. Aksiyon "dropped/blocked" ise saldırı engellenmiştir; "detected/pass" ise IPS profili yalnızca izleme modunda olabilir — politikayı gözden geçirin.
            4. Aynı kaynaktan çok sayıda farklı saldırı = otomatik tarayıcı. Kaynağı engellemeyi düşünün.
            5. Hedef cihazda olağandışı süreç/bağlantı varsa ağdan ayırın ve olay müdahalesi başlatın.
            """),
        A("Virüs tespiti", "virus,corr-virus-ioc", "antivirüs,zararlı yazılım", """
            1. Dosya engellendiyse (blocked) kullanıcıyı bilgilendirin; kaynağı (site/e-posta) inceleyin.
            2. Aynı bilgisayarda tekrar eden tespitler veya ardından tehdit listesi eşleşmesi varsa cihaz enfekte olabilir: ağdan ayırın, uç nokta antivirüsüyle tam tarama yapın.
            3. Davranış panelinde cihazın son 24 saatte bağlandığı ülkelere ve yüklediği veri miktarına bakın.
            4. Aynı dosya adı başka cihazlarda da görüldüyse yayılım olabilir.
            """),
        A("Tehdit listesindeki adresle iletişim", "ioc-hit", "ioc,tehdit istihbaratı,c2", """
            1. Eşleşen listeyi kontrol edin: Feodo/URLhaus (botnet, zararlı yazılım) en ciddi; OpenPhish (oltalama) kullanıcı tıklaması olabilir.
            2. Cihazın bilgisayar adını ve kullanıcısını belirleyin (Varlık Envanteri).
            3. Tek seferlik bir web isteğiyse ve engellendiyse kullanıcıyı uyarın.
            4. Düzenli aralıklarla tekrar ediyorsa (beaconing) cihaz botnete dahil olabilir: ağdan ayırın, tarayın, şifreleri değiştirin.
            5. Yanlış pozitif ise adresi Tehdit İstihbaratı → istisnalar listesine ekleyin.
            """),
        A("Yapılandırma değişikliği", "config-change", "fortigate,değişiklik", """
            1. Değişikliği kimin yaptığını ve kaynak IP'yi kontrol edin; planlı bir değişiklik mi?
            2. Planlı değilse: yönetici hesaplarını gözden geçirin, şifreleri değiştirin, FortiGate yedeğiyle karşılaştırın.
            3. Yeni oluşturulan yönetici hesapları, açılan portlar (VIP), kapatılan güvenlik profilleri en tehlikeli değişikliklerdir.
            """),
        A("Syslog gelmiyor", "device-silent", "syslog,bağlantı", """
            1. FortiGate'e erişilebiliyor mu? (FortiGate bağlantısı kesildi uyarısı da var mı?)
            2. FortiGate'te: Log & Report → Log Settings → Remote Logging → syslog sunucusu açık mı, IP ve port doğru mu?
            3. Xenon sunucusunda Windows Güvenlik Duvarı'nda syslog portu (514/UDP, 601/TCP) açık mı?
            4. Sistem Durumu sayfasında "reddedilen kaynak" sayacı artıyorsa izin verilen kaynak listesine FortiGate IP'sini ekleyin.
            5. Uzak şube ise VPN tüneli ayakta mı ve syslog kaynağı (source-ip) doğru mu?
            """),
        A("WAN hattı koptu", "fg-wan-down", "wan,internet,noc", """
            1. Hangi arayüz/üye koptu? SD-WAN varsa trafik yedek hatta geçmiş olmalı (WAN / LAN sayfası).
            2. Modem/ONT'nin elektriğini ve ışıklarını kontrol edin; PPPoE ise oturum düşmüş olabilir.
            3. Hat sağlayıcısının arıza hattını arayın; arıza numarasını vaka notuna yazın.
            4. Hat geri gelince Xenon "WAN hattı geri geldi" uyarısıyla ilgili vakayı otomatik çözer (eskalasyon ayarlarında açıksa).
            """),
        A("VPN tüneli düştü", "fg-vpn-down", "vpn,şube,noc", """
            1. Karşı uçtaki FortiGate'e ulaşılabiliyor mu (Firewall Cihazları)? İnternet hattı çalışıyor mu?
            2. Her iki uçta Phase 1/2 durumunu kontrol edin (VPN → IPsec Tunnels). Ön paylaşımlı anahtar veya IP değiştiyse tünel kurulamaz.
            3. Karşı uç dinamik IP ise DDNS kaydını kontrol edin.
            4. Yedek tünel (ör. IPsec-Yedek dial-up) varsa kullanıcılara geçici olarak onu kullanmalarını bildirin.
            """),
        A("FortiGate'e ulaşılamıyor", "fg-unreachable", "fortigate,api,noc", """
            1. FortiGate'e ping atın ve yönetim arayüzünü tarayıcıda açmayı deneyin.
            2. Cihaz açık ama API yanıt vermiyorsa: API kullanıcısının güvenilen adres (trusted host) listesinde Xenon sunucusu var mı, anahtar süresi doldu mu?
            3. Cihaz tamamen kapalıysa elektrik/UPS durumunu kontrol edin.
            4. Bu süre boyunca syslog da gelmiyorsa sorun ağ bağlantısındadır.
            """),
        A("İzlenen cihaz erişilemiyor (kamera, NVR, sunucu, switch)", "mon-down", "noc,kamera,nvr,izleme", """
            1. Aynı anda birçok cihaz kapandıysa önce bağlı oldukları switch'i / PoE switch'i kontrol edin (Topoloji sayfası; üst cihaz kapalıyken alt cihazların alarmı bastırılır).
            2. Kamera ise: PoE portunda güç var mı, kablo/konnektör sağlam mı? NVR kayıt alıyor mu?
            3. Sunucu ise: uzak masaüstü/konsol ile erişin, servisin çalıştığını doğrulayın.
            4. IP değişmiş olabilir: DHCP rezervasyonu yoksa cihaz farklı IP almış olabilir (Varlık Envanteri'nde MAC ile arayın).
            5. Cihaz düzelince vaka otomatik çözülür.
            """),
        A("FortiGate sürümünde aktif istismar edilen açık", "vuln-kev,vuln-critical,eol-os", "zafiyet,firmware,güncelleme", """
            1. Zafiyetler sayfasında CVE'leri inceleyin; CISA KEV işaretliler saldırganların aktif kullandığı açıklardır ve öncelikli kapatılmalıdır.
            2. Fortinet PSIRT duyurusunda (fortiguard.com/psirt) düzeltilmiş sürümü bulun.
            3. Güncellemeden önce yapılandırma yedeği alın; Fortinet yükseltme yolunu (upgrade path) kontrol edin.
            4. Güncelleme hemen yapılamıyorsa duyurudaki geçici çözümü (ör. SSL-VPN'i kapatmak, yönetimi internete kapatmak) uygulayın.
            """),
        A("Olağandışı veri yükleme / veri sızıntısı şüphesi", "anomaly-upload,anomaly-download,anomaly-sessions,shadow-ai-upload", "anomali,veri sızıntısı,shadow it", """
            1. Davranış panelinde cihazın hangi servislere (bulut depolama, yapay zekâ, dosya paylaşımı) ne kadar yüklediğine bakın.
            2. Bilinen bir yedekleme/eşitleme işi mi? (OneDrive ilk eşitleme, yedek yazılımı vb.)
            3. Değilse kullanıcıyla görüşün; şirket verisinin onaysız servise yüklenmesi KVKK açısından risklidir.
            4. Gerekirse FortiGate uygulama kontrolüyle ilgili servisi kısıtlayın.
            """),
        A("Ağda yeni cihaz", "new-asset", "envanter,yeni cihaz", """
            1. Cihazın MAC üreticisine, bilgisayar adına ve bağlandığı arayüze bakın.
            2. Tanıdık bir cihazsa (yeni personel bilgisayarı, telefon) Varlık Envanteri'nde not ekleyin.
            3. Tanınmayan cihaz kablolu ağdaysa fiziksel konumunu bulun; misafir cihazların misafir ağında olması gerekir.
            """),
    ];

    private static KbArticle A(string title, string rules, string tags, string body) => new()
    {
        Title = title, RuleIds = rules, Tags = tags, Body = string.Join('\n', body.Split('\n').Select(l => l.Trim())).Trim(),
    };
}
