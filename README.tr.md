# IPWave

[English](README.md) · **Türkçe** · [Deutsch](README.de.md) · [Русский](README.ru.md)

Masaüstünde duran ve tek bakışta şu soruyu yanıtlayan küçük bir panel: **şu an internete nasıl bağlıyım, güvenli ve hızlı mı?** Linux ve Windows için.

![Kapalı panel, açık panel ve menü](assets/screenshot.tr.png)

## Ne işe yarar

- **VPN gerçekten açık mı, görürsün.** Trafik VPN'den gidiyorsa ışık yeşil, gitmiyorsa kırmızıdır. VPN 8 saniyeden uzun düşerse bildirim gelir, geri gelince bir tane daha.
- **DNS sızıntısını yakalar.** VPN açıkken bile internet sağlayıcın hangi sitelere girdiğini görüyor olabilir.
- **İnternetini ölçer.** İndirme, yükleme ve ping, geçmişiyle birlikte. Hattın gerçek hızını sağlayıcına gösterebilirsin.
- **Neyin yavaş olduğunu buldurur.** Ping, paket kaybı ve en çok trafik yapan uygulama; sorun hatta mı, bir indirmede mi, yoksa tek bir sitede mi, gösterir.
- **Nerede göründüğünü söyler.** Sitelerin gördüğü IP, ülke, şehir ve sağlayıcı.

## Kurulum

**Fedora, Ubuntu, Debian**

```bash
git clone https://github.com/canyorg/ipwave.git
cd ipwave
bash install.sh
```

Güncelleme: `git pull && bash install.sh`. Kaldırma: `bash install.sh --uninstall`.

**Windows**: [Releases](https://github.com/canyorg/ipwave/releases) sayfasından `IPWave.exe` dosyasını indir. İmzalı olmadığı için SmartScreen uyarı verebilir.

## Nasıl kullanılır

1. **Taşı**: paneli istediğin yere sürükle. Yerini hatırlar.
2. **Ayrıntıları aç**: küçük oka tıkla.
3. **IP'yi kopyala**: üstüne tıkla.
4. **Hızını ölç**: **Hız** satırına (▶) tıkla. Durdurmak için tekrar tıkla. Yaklaşık 17 saniye sürer.
5. **Geçmişe bak**: sağ tık → **Geçmiş**. Bir sekmede hız testleri, diğerinde IP adresleri var.
6. **Diğer her şey**: sağ tık. Ekranını paylaşmadan önce IP'yi gizle, günlük testi veya açılışta başlamayı aç/kapat, dili değiştir.

**İlk açılış:** Bir kez VPN **kapalıyken** aç. IPWave böylece kendi sağlayıcını öğrenir ve sızıntıyı sonra tanıyabilir.

### Satırlar ne anlama gelir

| Satır | Anlamı |
|---|---|
| ISP | Sitelerin gördüğü sağlayıcı. VPN açıkken VPN'in ağıdır. |
| DNS | Sisteminde ayarlı DNS sunucusu |
| OS | İşletim sistemin ve sürümü |
| Test | DNS sorgularını gerçekte kimin yanıtladığı |
| Hız | Son veya o anda süren hız testi |
| App | En çok trafik yapan uygulama (Windows'ta en çok bağlantısı olan) |
| Veri | Bugün ve bu ay kullanılan veri |
| LAN | Ev ağındaki adresin ve Wi-Fi adı |
| ↓ ms ↑ | Anlık trafik; ortada ping ve paket kaybı |

Mavi dalga gelen, turuncu dalga giden trafiktir (son 30 saniye).

### DNS testi sonuçları

| Sonuç | Anlamı |
|---|---|
| Yalnızca isim | VPN yok. Sorguları bu firma yanıtlıyor. |
| Sızıntı yok | Sorguları VPN'in yanıtlıyor. |
| Kontrol et | Başka biri yanıtlıyor, örneğin Google veya Cloudflare. Sen seçtiysen sorun yok. |
| **SIZINTI** | VPN açık ama sorguları kendi internet sağlayıcın yanıtlıyor. |

### Hız testi geçmişi

![Geçmiş penceresi](assets/history.tr.png)

**Yük altında**, hat doluyken ölçülen pingdir. Normal pingden çok yüksekse evde biri bir şey indirdiğinde görüşmeler ve oyunlar takılır. Buna bufferbloat denir.

## Günlük kontrol ve rapor

IPWave **günde bir kez kendisi hız testi yapar**. Aynı ağda beş dakika geçmesini ve hattı kimsenin kullanmamasını bekler, kotalı olarak işaretlenmiş bağlantılarda test yapmaz. İyi sonuçlar sessizce geçmişe yazılır.

Sonuç düşükse üç dakika sonra tekrar ölçer. Ancak yine düşükse bildirim gelir. **Önerileri göster** raporu açar; rapora sağ tık → **Bağlantı raporu** ile de ulaşırsın.

![Bağlantı raporu](assets/report.tr.png)

Öneriler durumuna göre yazılır: Wi-Fi bandı ve sinyali, Linux güç tasarrufu, kablo hızı, VPN ve yük altındaki ping.

**Ne zaman "düşük" sayılır?** Genelde aldığın hızın yarısının altına inince. Yalnızca aynı koşuldaki (VPN açık veya kapalı) testlerle karşılaştırır. Bunun için üç eski test gerekir; o zamana kadar yalnızca çok yavaş hat bildirilir (indirme 5, yükleme 1 Mbps altı). Daha iyisi: sağ tık → **Sözleşmedeki hızım** ile hızını gir. Yüksek ping, paket kaybı ve bufferbloat da bildirilir.

IPWave **bilgisayar açılınca kendiliğinden başlar**. Bunu da "Günlük hız testi"ni de menüden kapatabilirsin.

## İdeal sistem nasıl olmalı

Bunlar resmi standart değil, pratik ölçülerdir.

| | İyi | Kabul edilebilir | İncele |
|---|---|---|---|
| Ping | 30 ms altı | 30–80 ms | 100 ms üstü |
| Paket kaybı | %0 | %1 altı, kısa süreli | sürekli %1 ve üstü |
| Yük altında ping artışı | 30 ms altı | 30–100 ms | 100 ms üstü |
| Kabloyla indirme | sözleşmedeki hızın %90'ı ve üstü | %70–90 | %50 altı |
| VPN ile hız | VPN'siz hızın %80'i ve üstü | %50–80 | %50 altı |

**İdeal kurulum**

- **VPN açık, ışık yeşil, DNS testi "sızıntı yok".** VPN uygulamanda kill switch'i aç. IPWave düşüşü haber verir ama trafiği engelleyemez.
- **VPN açılışta başlasın**, IPWave de.
- **VPN açıkken VPN'in kendi DNS'ini kullan.** VPN'siz kullanımda güvendiğin bir DNS sağlayıcısı seç.
- **Önemli bilgisayarı kabloyla bağla** ya da router'a yakın, 5 GHz / 6 GHz Wi-Fi kullan.
- **Router'ı güncel tut.** WPA3 veya WPA2 ve değiştirilmiş yönetici şifresi olsun. Yük altında ping çok artıyorsa router'da SQM veya QoS'u aç.

**Nelere dikkat edilmeli**

- **Tarayıcının "güvenli DNS"i.** Sistemin DNS'ini atlayabilir. IPWave bunu görmez, tarayıcı ayarlarından kontrol et.
- **Halka açık Wi-Fi.** Her şeyden önce VPN'i aç. Beklemediğin bir ülke veya sağlayıcı görürsen dur.
- **Adil bir hız testi.** İndirmeleri durdur, kablo kullan, günün farklı saatlerinde ölç, VPN açık ve kapalıyken karşılaştır. Tek sonuç az şey söyler.
- **Veri kotası.** 100 Mbps hatta bir test yaklaşık 100 MB indirir, yükleme buna eklenir. Bir test 750 MB'ı pek geçmez. Mobil veride yapma.
- **Ekran görüntüleri.** "IP'yi gizle"yi kullan. Konum, sağlayıcı ve Wi-Fi adı görünmeye devam eder.

## Yenilenme sıklığı

Trafik 0,5 sn · ping 2 sn · ağ ve VPN değişimi 1,5 sn · en çok trafik yapan uygulama 4 sn (ayrıntılar açıkken) · DNS 15 sn · genel IP 60 sn · DNS testi IP değişince ve 10 dakikada bir · konum yalnızca yeni adreste · hız testi günde bir ve sen başlatınca.

## Gizlilik

Hesap ve telemetri yok. Geçmiş ve toplamlar bilgisayarında kalır: `~/.local/share/ipwave-data` (Windows: `%LOCALAPPDATA%\ipwave-data`). Geçmiş penceresinden silebilir veya "Geçmişi kaydet"i kapatabilirsin.

Şu servisler, her web sitesi gibi, IP'ni görür:

| Servis | Neden |
|---|---|
| `api.ipify.org` (yedek `checkip.amazonaws.com`, `icanhazip.com`) | genel adresin |
| `ipwho.is` (yedek `ipinfo.io`) | bu adresin ve DNS çözümleyicinin konumu ve sağlayıcısı |
| `whoami.ds.akahelp.net` | çözümleyicinin adresini döndüren DNS sorgusu |
| `1.1.1.1` | ping |
| `speed.cloudflare.com` | hız testi, günde bir (kapatılabilir) ve sen başlatınca |

## Sınırlar

- Konum tahmindir, şehir yanlış çıkabilir.
- VPN, ağ bağdaştırıcısından tanınır. Router'da çalışan VPN veya kendi bağdaştırıcısı olmayan IPsec görülmez.
- Root olmadan QUIC ve diğer UDP trafiği bir uygulamaya bağlanamaz. Trafiğin çoğu buysa panel bunu yazar.
- Veri toplamı yalnızca IPWave çalışırken sayılır.
- Windows 11, konum erişimi kapalıysa Wi-Fi adını gizleyebilir.
- Hız testi en yakın Cloudflare sunucusuna giden yolu ölçer. Başka testler başka sunucu kullanır ve farklı sonuç verir. IPWave'in Cloudflare ile bağlantısı yoktur.
- IPv6 yalnızca genel IPv4 yoksa gösterilir.

## Geliştiriciler için

`pip install . pytest && pytest` · `ipwave --speed-test` testi terminalde yapar · metinler `ipwave/i18n.py` içinde · `assets/screenshot.py` görselleri yeniden çizer. Görsellerdeki veriler örnektir.

Claude ile vibe-coding yapılarak yazıldı. Bayraklar: [flag-icons](https://github.com/lipis/flag-icons) (MIT). IPWave MIT lisanslıdır.
