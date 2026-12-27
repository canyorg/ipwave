# IPWave

Masaüstünde duran küçük bir panel: genel IP, bayraklı konum, ISP, DNS, VPN durumu, ping, işletim sistemi ve dalga şeklinde canlı trafik. Linux ve Windows.

[English](README.md)

![IPWave, kapalı ve açık](assets/screenshot.png)

- **VPN ışığı.** Trafik VPN'den gidiyorsa yeşil, gitmiyorsa kırmızı. VPN düşünce bildirim gelir.
- **DNS sızıntı testi.** DNS sorgularını gerçekte kimin yanıtladığını gösterir.
- **Ping ve paket kaybı** (1.1.1.1, son bir dakika).
- **En çok trafik yapan uygulama**, root gerekmez.
- **Bugün ve bu ay kullanılan veri**, **yerel IP** ve **Wi-Fi adı**.
- **IP geçmişi**: ne zaman, hangi ülkede, hangi adresteydin.

Paneli istediğin yere sürükle, yerini hatırlar. Ayrıntılar için küçük oka, kopyalamak için IP'ye tıkla. Gerisi sağ tık menüsünde.

## Kurulum

**Fedora, Ubuntu, Debian**

```bash
git clone https://github.com/canyorg/ipwave.git
cd ipwave
bash install.sh
```

Kaldırmak için: `bash install.sh --uninstall`

**Windows**: [Releases](https://github.com/canyorg/ipwave/releases) sayfasından `IPWave.exe` dosyasını indir. İmzalı olmadığı için SmartScreen uyarı verebilir.

## DNS testi nasıl okunur

| Sonuç | Anlamı |
|---|---|
| Yalnızca isim | VPN yok. DNS sorgularını bu firma yanıtlıyor. |
| Sızıntı yok | Sorguları VPN sağlayıcısı yanıtlıyor. |
| Kontrol et | Başka biri yanıtlıyor; örneğin Google veya Cloudflare'i sen seçmişsindir. |
| SIZINTI | VPN açık ama sorguları kendi internet sağlayıcın yanıtlıyor. |

"Kontrol et" ile "SIZINTI" ayrımı için IPWave'in bağlantını bir kez VPN'siz görmesi gerekir.

## Gizlilik

Hesap ve telemetri yok. IP geçmişi ve veri toplamları bilgisayarında kalır: `~/.local/share/ipwave-data` (Windows: `%LOCALAPPDATA%\ipwave-data`). Geçmişi menüden silebilir veya kapatabilirsin.

Bağlandığı servisler (her web sitesi gibi IP'ni görürler):

| Servis | Neden |
|---|---|
| `api.ipify.org` (yedek `checkip.amazonaws.com`, `icanhazip.com`) | genel adresin |
| `ipwho.is` (yedek `ipinfo.io`) | bu adresin ve DNS çözümleyicinin konumu ve ISP'si |
| `whoami.ds.akahelp.net` | çözümleyicinin adresini döndüren DNS sorgusu |
| `1.1.1.1` | ping |

## Sınırlar

- Konum IP'den tahmindir, şehir yanlış çıkabilir.
- DNS testi **sistemin** DNS'ini ölçer. Tarayıcının kendi "güvenli DNS"i farklı olabilir.
- VPN, ağ bağdaştırıcısından tanınır. Router'da çalışan VPN veya kendi bağdaştırıcısı olmayan IPsec görülmez.
- En çok trafik yapan uygulama Linux'ta kendi programlarının TCP trafiğini sayar. QUIC/UDP trafiği root olmadan uygulamaya bağlanamaz; çoğunluk oysa panel bunu yazar. Windows'ta uygulama başına bayt yönetici yetkisi istediği için en çok açık bağlantısı olan uygulama gösterilir.
- Veri toplamı yalnızca IPWave çalışırken ve etkin bağdaştırıcıda sayılır.
- Windows 11, konum erişimi kapalıysa Wi-Fi adını gizleyebilir.
- IPv6 yalnızca genel IPv4 yoksa gösterilir.

## Teşekkür

Claude ile vibe-coding yapılarak yazıldı. Bayraklar: [flag-icons](https://github.com/lipis/flag-icons) (MIT). IPWave MIT lisanslıdır.
