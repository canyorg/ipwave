<img src="assets/icon.svg" alt="SysNet Monitoring logo" width="96">

# SysNet Monitoring

[English](README.md) · **Türkçe** · [Deutsch](README.de.md) · [Русский](README.ru.md)

SysNet Monitoring tek bir bilgisayarın ağını, güvenliğini ve sistemini izler. Masaüstündeki küçük panel internete nasıl bağlandığını tek bakışta gösterir; bir tıkla da **hangi programın kiminle konuştuğunu, bunun tehlikeli olup olmadığını ve nasıl durduracağını** söyler. Linux ve Windows için.

2.3 sürümüne kadar adı IPWave'di.

![Kapalı panel, açık panel ve menü](assets/screenshot.tr.png)

**İçindekiler**

- [Ne işe yarar](#ne-işe-yarar)
- [Kurulum](#kurulum)
- [Nasıl kullanılır](#nasıl-kullanılır)
  - [Neyi nerede bulurum?](#neyi-nerede-bulurum)
  - [Satırlar ne anlama gelir](#satırlar-ne-anlama-gelir)
  - [Bilgisayarın kiminle konuşuyor](#bilgisayarın-kiminle-konuşuyor)
  - [Geçmiş, en çok bağlanılan siteler ve beaconing](#geçmiş-en-çok-bağlanılan-siteler-ve-beaconing)
  - [Tam görünüm (root yetkisi)](#tam-görünüm-root-yetkisi)
  - [Risk puanı](#risk-puanı)
  - [IP veya site bloklama](#ip-veya-site-bloklama)
  - [DNS testi sonuçları](#dns-testi-sonuçları)
  - [Hız raporu ve geçmiş](#hız-raporu-ve-geçmiş)
- [Sistem ve prosesler](#sistem-ve-prosesler)
- [Güvenlik izleme: otomatik başlayanlar, kamera, USB, girişler](#güvenlik-izleme-otomatik-başlayanlar-kamera-usb-girişler)
- [Haftalık özet](#haftalık-özet)
- [Güvenlik: puan, kill switch, yeni programlar, ev ağı](#güvenlik-puan-kill-switch-yeni-programlar-ev-ağı)
- [Trafik raporu: kime ne kadar gitti](#trafik-raporu-kime-ne-kadar-gitti)
- [Tarayıcı kaydı: her adresin arkasındaki gerçek site](#tarayıcı-kaydı-her-adresin-arkasındaki-gerçek-site)
- [Otomatik kontrol ve rapor](#otomatik-kontrol-ve-rapor)
- [Yapay zekâyı güvenlik analistin olarak bağla](#yapay-zekâyı-güvenlik-analistin-olarak-bağla)
- [Kelimeler ne demek?](#kelimeler-ne-demek)
- [İdeal sistem nasıl olmalı](#i̇deal-sistem-nasıl-olmalı)
- [Yenilenme sıklığı](#yenilenme-sıklığı)
- [Gizlilik](#gizlilik)
- [Sınırlar](#sınırlar)
- [SysNet kendini nasıl korur](#sysnet-kendini-nasıl-korur)
- [Geliştiriciler için](#geliştiriciler-için)

## Ne işe yarar

- **VPN gerçekten açık mı, görürsün.** Trafik VPN'den gidiyorsa ışık yeşil, gitmiyorsa kırmızıdır. VPN 8 saniyeden uzun düşerse bildirim gelir, geri gelince bir tane daha.
- **DNS sızıntısını yakalar.** VPN açıkken bile internet sağlayıcın hangi sitelere girdiğini görüyor olabilir.
- **İnternetini ölçer.** İndirme, yükleme ve ping, geçmişiyle birlikte. Hattın gerçek hızını sağlayıcına gösterebilirsin.
- **Neyin yavaş olduğunu buldurur.** Ping, paket kaybı ve en çok trafik yapan uygulama; sorun hatta mı, bir indirmede mi, yoksa tek bir sitede mi, gösterir.
- **İstemediğini bloklar.** Bir IP adresini veya siteyi 15 dakika, bir hafta ya da sen kaldırana kadar (Linux).
- **Verinin nereye gittiğini gösterir.** Site, IP, uygulama ve ülkeye göre indirme ve yükleme; bugün, bu hafta veya bu ay (Linux).
- **Tehlikeli adresleri gösterir.** Her bağlantı 1'den (yeşil) 10'a (kırmızı) risk puanı alır, tehlikeli olunca bildirim gelir.
- **Bilgisayarına da bakar.** İşlemci, çekirdekler, sıcaklık, bellek, disk, batarya ve sağlığı, ayrıca prosesler. İşlemci fazla ısınınca uyarır.
- **Güvenliğini puanlar.** 100 üzerinden puan, neyin eksik olduğu ve nasıl düzelteceğin.
- **VPN düşünce interneti keser** (kill switch), istersen (Linux).
- **Her programı adıyla gösterir**, ilk kez internete çıkan programı haber verir ve programı tamamen bloklayabilir (Linux).
- **İstersen yapay zekâyı güvenlik analistin yapar.** Claude veya ChatGPT, senin API anahtarınla tüm bağlantıları inceler. Kapalı gelir.
- **Nerede göründüğünü söyler.** Sitelerin gördüğü IP, ülke, şehir ve sağlayıcı.

## Kurulum

**Fedora, Ubuntu, Debian**

```bash
git clone https://github.com/canyorg/sysnet-monitoring.git
cd sysnet-monitoring
bash install.sh
```

Güncelleme: `git pull && bash install.sh`. IPWave'den geçiyorsan ayarların, geçmişin ve blokların kendiliğinden taşınır. Kaldırma: `bash install.sh --uninstall`.

**Windows**: [Releases](https://github.com/canyorg/sysnet-monitoring/releases) sayfasından `SysNetMonitoring.exe` dosyasını indir. İmzalı olmadığı için SmartScreen uyarı verebilir.

## Nasıl kullanılır

![Numaralı açık panel](assets/panel.tr.png)

| No. | Ne görürsün | Tıklayınca ne olur |
|---|---|---|
| 1 | Sitelerin gördüğü genel IP adresin | Kopyalanır |
| 2 | ↻ Yeni IP | Kabuğundaki `newip` alias'ını çalıştırır, yoksa `nordvpn connect` veya Mullvad'ın komutunu. Başka komut: sağ tık → **Ayarlar** → **Yeni IP komutu**. Komut arka planda çalışır, yani şifre soramaz. |
| 3 | Robot: yapay zekâ | Yapay zekâ penceresini açar |
| 4 | **Menü** | Bütün özellikleri açar. Panelin herhangi bir yerine sağ tıklamak da aynısını yapar. |
| 5 | VPN ışığı: yeşil açık, kırmızı kapalı; kill switch açıkken çevresinde halka olur | |
| 6 | Küçük ok | Ayrıntıları açar veya kapatır |
| 7 | Son hız testi | Testi başlatır (yaklaşık 17 saniye), ikinci tıklama durdurur |
| 8 | En çok trafik yapan program | Onu sistem penceresinde gösterir |
| 9 | En çok indirdiğin (↓) ve en çok yüklediğin (↑) sunucu | Geçmiş ve beaconing ile birlikte bağlantıları açar |
| 10 | Yerel IP'n ve Wi-Fi adı | Ev ağındaki cihazları gösterir |
| 11 | İşlemci, sıcaklık, bellek, pil | Sistem penceresini açar |
| 12 | Son 30 saniyenin trafiği: mavi gelen, turuncu giden | |

**Bilmende fayda var**

- **Paneli taşımak için** sürükle. Yerini hatırlar.
- **Ekranını mı paylaşacaksın?** Önce Menü → **IP'yi gizle**.
- Menüdeki **Ayarlar**: hız testinin sıklığı, sıcaklık alarmı, uyarılar, açılışta başlatma. Dil de menüde.

**İlk açılış:** Bir kez VPN **kapalıyken** aç. SysNet böylece kendi sağlayıcını öğrenir ve sızıntıyı sonra tanıyabilir.

### Neyi nerede bulurum?

| Şunu öğrenmek istiyorsan … | Buraya bak |
|---|---|
| VPN'im açık mı, DNS sızıntısı var mı? | Panel: VPN ışığı ve **Test** satırı |
| Şu an hangi program kiminle konuşuyor? | Menü → **Bağlantılar** → **Şu an** |
| Dün gece saat 3'te ne oldu? | **Bağlantılar** → **Geçmiş** |
| En çok hangi sitelere ve IP'lere bağlanıyorum? | **Bağlantılar** → **En çok bağlanılanlar** |
| Düzenli olarak dışarıya haber veren bir zararlı var mı? | **Bağlantılar** → **Düzenli (beaconing)** |
| Ev ağımda kim var, hangi işletim sistemini kullanıyor? | **LAN** satırı veya Menü → **Ev ağım** |
| İnternet paketimi ne bitirdi? | Menü → **Trafik raporu** |
| İnternet neden yavaş? | Menü → **Bağlantı raporu** ve **Hız raporu** |
| Bilgisayar neden sıcak veya yavaş? | Menü → **Sistem ve prosesler** |
| Bilgisayarı nasıl daha serin ve sessiz yaparım? | **Sistem ve prosesler** → **Güç** |
| Dün saat 15'te bilgisayarı ne ısıttı? | **Sistem ve prosesler** → **Sıcaklık**, sonra grafikte o noktaya tıkla |
| Bilgisayarla birlikte başlayan yeni bir şey mi kuruldu? | Menü → **Güvenlik izleme** |
| Kameramı veya mikrofonumu kim kullandı? | **Güvenlik izleme** → **Kamera ve mikrofon** |
| Diskim bozuluyor mu, doluyor mu? | **Sistem ve prosesler** → **Diskler** |
| Bilgisayar neden yavaş açılıyor? | **Sistem ve prosesler** → **Açılış** |
| Bu hafta ne oldu? | Menü → **Haftalık özet** |
| Ne kadar korunuyorum? | Menü → **Güvenlik** |
| Bir adresi, siteyi veya programı nasıl durdururum? | Bağlantı listesinde sağ tıkla veya Menü → **Blokla** |
| Bütün bunlar benim için ne anlama geliyor? | Robot simgesi: **Yapay zeka bağla** |

**Örnek: bilgisayarda bir tuhaflık var, ne yapmalı?**

1. **Güvenlik** penceresini aç, kırmızı olanları düzelt.
2. **Bağlantılar** → **Şu an**'ı aç. Kırmızı satırlar en üsttedir. Tanımadığın programa çift tıkla.
3. **Düzenli (beaconing)** sekmesine bak. "Şüpheli" ve "kurulu bir pakete ait değil" birlikteyse en güçlü işaret budur.
4. Sağ tık → **programını blokla**. Hiçbir şeyi silmeden onu hemen durdurur.
5. Emin değil misin? Yapay zekâya incelet ya da geçmişi JSON olarak kaydedip bilen birine göster.

### Satırlar ne anlama gelir

| Satır | Anlamı |
|---|---|
| Konum | IP adresinin ülkesi ve şehri |
| ISP | Sitelerin gördüğü sağlayıcı. VPN açıkken VPN'in ağıdır. |
| DNS | Sisteminde ayarlı DNS sunucusu |
| OS | İşletim sistemin ve sürümü |
| Test | DNS sorgularını gerçekte kimin yanıtladığı |
| Hız | Son veya o anda süren hız testi |
| App | En çok trafik yapan uygulama. Tıklayınca proseslerini gösterir. (Windows'ta en çok bağlantısı olan) |
| ↓ ve ↑ | En çok indirdiğin ve en çok yüklediğin sunucu: site, IP adresi ve port |
| Veri | Bugün ve bu ay kullanılan veri |
| LAN | Ev ağındaki adresin ve Wi-Fi adı. Tıklayınca ağındaki cihazları gösterir. |
| Sistem | İşlemci, sıcaklık, bellek ve batarya. Tıklayınca Sistem penceresi açılır. Bataryada `+` şarj oluyor, `=` prizde demektir. |
| ↓ ms ↑ | Anlık trafik; ortada ping ve paket kaybı |

Mavi dalga gelen, turuncu dalga giden trafiktir (son 30 saniye).

### Bilgisayarın kiminle konuşuyor

![Bağlantılar penceresi](assets/connections.tr.png)

**Nedir?** Bilgisayarının şu an açık olan bütün bağlantılarının canlı listesi.

**Ne işe yarar?** Verinin kime gittiğini görmek, tanımadığın bir programı bulmak ya da her şeyin gerçekten VPN'den geçtiğini kontrol etmek için.

**Nasıl kullanılır?** ↓ veya ↑ satırına tıkla ya da sağ tık → **Bağlantılar**. Liste canlıdır ve her bağlantı için uygulamayı, siteyi, IP'yi, portu, gelen ve giden hızı gösterir. VPN açıkken tünelin **içindeki** bağlantıları listeler, VPN sunucusunu ayrıca yazar.

- **Siteler adreslerinden tanınır.** Pek çok site Cloudflare, Fastly veya Amazon arkasındadır. SysNet, yaklaşık 400 popüler adresten oluşan sabit bir listeyi DNS'te arayıp karşılaştırır; böylece `chatgpt.com (Cloudflare)` görürsün. Listede olmayan site "site bilinmiyor (Cloudflare)" diye çıkar, aynı adresi başka bir site de kullanabilir.
- **Ülke ve bayrak**, adresin kayıtlı olduğu yeri gösterir. Tablo uygulamanın içindedir, internette sorgu yapılmaz. Cloudflare, Google gibi firmalar aynı adresi bütün dünyada kullanır, yani yanıt veren sunucu çok daha yakında olabilir.
- **"VPN/proxy"** (198.18.x.x) bilgisayarının içindeki sanal bir adrestir, genelde VPN veya proxy'den gelir.
- **Port 443** normal şifreli web trafiğidir, 22 SSH, 53 DNS'tir. Tanımadığın bir uygulama veya bilmediğin bir adrese çok upload görürsen incelemeye değer.
- **Bir satıra çift tıkla: "Bu ne?"** Programın dosyasını, hangi paketle kurulduğunu, hangi servis olduğunu, kimin çalıştırdığını ve kendin kontrol etmek için komutu gösterir. Tanımadığın bir isim gördüğünde önce buraya bak.
- **"(sistem)"** sistem servisidir, örneğin `nordvpnd (sistem)` NordVPN'in kendisidir. **"Çekirdek ya da yeni kapandı"** yazan satırın programı artık yoktur.
- **Altta soluk yazılanlar** VPN'in yanından gider: tünelin kendisi ve ev ağın. Sarı **"VPN DIŞINDAN"** yazan bir satır VPN'i kullanmıyor demektir, ona bak.
- **"IP'yi gizle"** ↓ ve ↑ satırlarını da gizler, çünkü hangi siteleri kullandığını gösterirler.

### Geçmiş, en çok bağlanılan siteler ve beaconing

![Bağlantı geçmişi](assets/past.tr.png)

**Nedir?** Son 90 günün bütün bağlantılarının günlüğü; sıralamalar ve beaconing araması da içinde. Beaconing, bir programın aynı adrese hep aynı aralıkla tekrar tekrar haber vermesidir.

**Ne işe yarar?** "Bilgisayarım dün gece ne yaptı?" sorusunu yanıtlamak, en çok hangi sitelere bağlandığını görmek ve düzenli ritmiyle kendini ele veren gizli zararlı yazılımı bulmak için.

**Nasıl kullanılır?** Bağlantılar penceresinde dört sekme var. **Şu an** canlı listedir. Diğerleri son 1 saate, 24 saate, 7 güne, 30 güne veya tümüne bakar; site, IP, uygulama veya port arayabilirsin.

- **Geçmiş** her bağlantıyı gösterir: tarih ve saat, ne kadar sürdüğü, hangi program, nereye ve ne kadar veri. Çift tıklayınca program açılır, sağ tıklayınca bloklarsın.
- **En çok bağlanılanlar** bağlantıları siteye ve IP adresine göre sayar. Satıra çift tıklayınca geçmişte hepsini görürsün.
- **Düzenli (beaconing)** bir adresi sabit aralıklarla arayan programları bulur; zararlı yazılımlar sunucusuna böyle komut sorar. Her biri için aralığı, ne kadar düzenli olduğunu, son 60 bağlantının resmini ve lehine ya da aleyhine olanları gösterir: kara liste, paketsiz program, bilinmeyen site, alışılmadık port.
- **JSON indir** seçtiğin dönemi bağlantılar, sıralamalar ve düzenli bağlantılarla kaydeder; örneğin bir SIEM veya kendi betiğin için.

![En çok bağlanılan siteler ve adresler](assets/top.tr.png)

![Düzenli bağlantılar](assets/beacons.tr.png)

**Ne kadar güvenmeli?** E-posta, sohbet, bildirim ve güncellemeler de düzenlidir, yani düzen tek başına bir şey kanıtlamaz; "büyük ihtimalle normal" de garanti değildir. En az 11 bağlantı gerekir ve 25 saniyeden kısa aralıklar sürekli trafikten ayırt edilemez. Simülasyonlarda, aralığı %20'ye kadar oynayanlar neredeyse her seferinde bulundu, rastgele trafik ise en fazla 100'de 2 kez düzenli sanıldı. Aralık yarı yarıya oynuyorsa 30 veya daha fazla bağlantı gerekir. İki bakış arasındaki 10 saniyeden kısa bağlantılar süresiz görünür; **tam görünüm** başka kimsenin göremediklerini de sayar, ama program adını her zaman bilemez.

### Tam görünüm (root yetkisi)

![Bu ne? penceresi](assets/details.tr.png)

**Nedir?** SysNet'e, Linux'ta yalnızca yöneticinin (root) görebildiklerini görme izni.

**Ne işe yarar?** Her satırın bir adı olsun diye. Bu izin olmadan bazı sistem servisleri belirsiz kalır, insan da boşuna paniğe kapılır.

**Nasıl kullanılır?** Linux, başkasının programlarını yalnızca root'a tam olarak gösterir. SysNet ilk açılışta izin ister; şifreni **bir kez** girersen her bağlantının programı, dosyası ve kullanıcısı görünür, YouTube gibi QUIC siteleri de adres adres sayılır. Sonra değiştirmek için: sağ tık → **Tam görünüm**.

SysNet'in penceresi root olarak **çalışmaz**, çünkü öyle büyük bir programda tek bir hata bütün bilgisayarı ele verirdi. Onun yerine küçük bir servis (`sysnet-view`) root olarak çalışır ve bilgisayarla başlar. Yalnızca senin kullanıcına cevap verir, komut kabul etmez, program parametrelerini göstermez. Değişiklikler her zaman şifreni ister. İzin vermezsen SysNet sistem servislerinin adını yine gösterir.

### Risk puanı

**Nedir?** Her adres için yeşilden kırmızıya, 1 ile 10 arasında bir puan.

**Ne işe yarar?** IP adreslerinden hiç anlamasan bile hangi bağlantıya bakman gerektiğini tek bakışta görmek için.

| Puan | Anlamı |
|---|---|
| 1–3, yeşil | Aleyhine bilinen bir şey yok. Bilinmeyen sahip, şifresiz port ve alışılmadık port birer puan ekler. |
| 4–6, sarı | Bir veya iki kara listede. Çoğu zaman yanlış alarmdır. |
| 7–10, kırmızı | Üç ve daha fazla kara listede ya da suçluların yönettiği bir ağda (Spamhaus DROP). Satır kırmızı olur ve en üste çıkar. |

**Nasıl kullanılır?** Nedeni görmek için fareyi puanın üstüne getir. SysNet [IPsum](https://github.com/stamparm/ipsum) ve [Spamhaus DROP](https://www.spamhaus.org/drop/) listelerini günde bir indirir ve karşılaştırmayı **senin bilgisayarında** yapar; hangi adresleri kullandığını kimse öğrenmez. Pencere kapalıyken de 10 saniyede bir bakar ve her kırmızı adres için en çok günde bir bildirim gönderir. Aradaki çok kısa bağlantılar gözden kaçabilir. 1 puan adresin güvenli olduğunu, kırmızı da virüs olduğunu kanıtlamaz: önce uygulamaya bak. Kapatmak için sağ tık → **Ayarlar** → **Riskli adreslerde uyar**.

### IP veya site bloklama

![Blokla penceresi](assets/block.tr.png)

**Nedir?** Bir adresi veya siteyi bir süreliğine ya da tamamen bilgisayarından kesen bir anahtar.

**Ne işe yarar?** Şüpheli bir bağlantıyı hemen durdurmak veya ders çalışırken dikkatini dağıtan siteleri kapatmak için.

**Nasıl kullanılır?** Yalnızca Linux'ta. Bağlantılar listesinde bir satıra sağ tıklayıp IP'sini blokla ya da panele sağ tık → **Blokla** de ve bir IP, bir aralık (`203.0.113.0/24`) veya site yaz. Süre olarak 15 dakika, 1, 3 veya 8 saat, 1 veya 7 gün ya da süresiz seçebilirsin. Süreyi sonradan değiştirmek, örneğin sınırsız yapmak için satırı seç, yeni süreyi seç ve **Süreyi değiştir**'e bas ya da satıra sağ tıkla. Linux her değişiklikte şifreni sorar.

- **IP adresleri** güvenlik duvarında iki yönde bloklanır, VPN açıkken de. Açık bağlantılar hemen kopar. Tek bir adres birçok siteye hizmet edebilir; adres Cloudflare, Google gibi bir firmanınsa veya senin DNS ya da VPN sunucunsa SysNet önce uyarır.
- **Siteler** adlarıyla `/etc/hosts` üzerinden, `www.` ve `m.` ile birlikte bloklanır. Diğer alt alan adlarının ve sitenin video yüklediği sunucuların adı başkadır. Bir siteyi bloklamak için IP'sini değil adını yaz.
- **Süre zamanında biter** (en çok bir dakika gecikmeyle), SysNet kapalı olsa bile; yeniden başlatınca da blok sürer. Bunu küçük bir systemd zamanlayıcısı yapar. Son blok bitince SysNet güvenlik duvarı tablosunu, `/etc/hosts` satırlarını ve zamanlayıcıyı siler.
- **Yardımcıdır, kilit değildir.** Yönetici şifresini bilen kaldırabilir; kendi proxy'si veya VPN eklentisi olan bir tarayıcı da site blokunu aşabilir.

### DNS testi sonuçları

**Nedir?** DNS, `example.com` gibi adları IP adresine çevirir. Test, bunu senin için kimin yaptığını bulur.

**Ne işe yarar?** Sorguyu kim yanıtlıyorsa girdiğin her siteyi görür. VPN açıkken yanıt kendi sağlayıcından geliyorsa buna DNS sızıntısı denir.

**Nasıl kullanılır?** Adres her değiştiğinde kendiliğinden çalışır. Hemen başlatmak için: sağ tık → **DNS testini çalıştır**. Sonuç **Test** satırında yazar.

| Sonuç | Anlamı |
|---|---|
| Yalnızca isim | VPN yok. Sorguları bu firma yanıtlıyor. |
| Sızıntı yok | Sorguları VPN'in yanıtlıyor. |
| Kontrol et | Başka biri yanıtlıyor, örneğin Google veya Cloudflare. Sen seçtiysen sorun yok. |
| **SIZINTI** | VPN açık ama sorguları kendi internet sağlayıcın yanıtlıyor. |

### Hız raporu ve geçmiş

![Hız raporu](assets/speeds.tr.png)

**Nedir?** Hız testlerinin grafik ve ortalamalarla kaydı.

**Ne işe yarar?** Hattın yavaş olduğunu sağlayıcına kanıtlamak, suçun VPN'de mi yoksa akşam yoğunluğunda mı olduğunu görmek için.

**Nasıl kullanılır?** Rapor son günün, haftanın, ayın veya tüm zamanların hızlarını gösterir: grafik, VPN'li ve VPN'siz ortalamalar, günün saatlerine göre ortalamalar ve kaç testin yavaş olduğu. Tek bir testi görmek için fareyi grafiğin üstüne getir. Raporu kopyalayabilir veya örneğin sağlayıcına göndermek için CSV olarak kaydedebilirsin.

![Geçmiş penceresi](assets/history.tr.png)

**Yük altında**, hat doluyken ölçülen pingdir. Normal pingden çok yüksekse evde biri bir şey indirdiğinde görüşmeler ve oyunlar takılır. Buna bufferbloat denir.

## Sistem ve prosesler

![Sistem penceresi](assets/system.tr.png)

**Nedir?** btop tarzı bir görev yöneticisi: işlemci, bellek, disk, batarya ve çalışan bütün programlar.

**Ne işe yarar?** Fanın neden bağırdığını, bilgisayarın neden yavaşladığını ve pilin ne kadar sağlıklı olduğunu görmek, takılan programı kapatmak için.

**Nasıl kullanılır?** Paneldeki **App** düğmesine ya da **Sistem** satırına tıkla veya sağ tık → **Sistem ve prosesler**.

- **İşlemci**: toplam kullanım, her çekirdeğin kullanımı ve sıcaklığı, hızı ve yük ortalaması. İki iş parçacığı bir çekirdeği paylaşır, bu yüzden sıcaklıkları aynıdır. Yük ortalaması, son 1, 5 ve 15 dakikada kaç işin aynı anda çalışmak istediğidir; çekirdek sayısının altındaysa sorun yoktur.
- **Bellek ve disk**: ne kadar dolu, ne kadar boş. "Boş" bellek, programların hemen alabileceği miktardır.
- **Batarya**: şu anki kullanıma göre kalan süre, çektiği güç, döngü sayısı ve **sağlık**, yani yeniyken aldığı şarjın yüzde kaçını hâlâ alabildiği. %80 ve üstü iyi, %60 altı yıpranmıştır. Windows yalnızca yüzdeyi ve kalan süreyi verir. Pil çok döngüye rağmen yeni gibi olduğunu söylüyorsa SysNet buna inanmaz ve **Sağlık belirsiz** yazar. Pili bir kez doluyken %20'nin altına kadar kullan (SysNet açıkken, en az 50 puan): verdiği enerjiyi ölçüp gerçek sağlığı gösterir.
- **Prosesler**: ara, sütuna tıklayıp sırala, programa göre grupla. Çift tıklama ne olduğunu gösterir, sağ tık programı internetten bloklar. **Prosesi kapat** nazikçe ister, **Zorla kapat** beklemez. Sistemin prosesleri için şifren gerekir; bilgisayarın çalışması için gerekenleri SysNet kapatmaz.
- **Sıcaklık alarmı**: işlemci 15 saniye boyunca 90 °C veya üstünde kalırsa bildirim gelir ve en çok yoran programı söyler. Sınırı sağ tık → **Ayarlar** → **Sıcaklık alarmı**'ndan değiştir veya kapat. İşlemci hiç o sınıra çıkmasa da 10 dakika boyunca ortalama 80 °C'nin (sınırın 10 altının) üstünde kalırsa ayrıca uyarır. Windows'ta sıcaklık okunamaz.
- **Sıcaklık** sekmesi: son 24 saat, hafta, ay ve yıl için ortalama, en yüksek ve en düşük sıcaklık, 80 °C üstünde geçen süre, grafik ve bilgisayarın hangi sıcaklıkta ne kadar çalıştığı. Yalnızca SysNet açıkken ölçer, kapalı ve uykudaki süre sayılmaz. 80 °C'ye kadar laptop işlemcileri için rahattır.

![Sıcaklık raporu](assets/heat.tr.png)

### CPU kullanım raporu

![CPU kullanım raporu](assets/cpu.tr.png)

**Nedir?** İşlemcinin bütün çekirdekleriyle ne kadar meşgul olduğunun kaydı.

**Ne işe yarar?** Bilgisayar ısındığında gerçekten işi var mıydı, onu görürsün. Boştayken sıcaksa toz veya kapanmış fan, doluyken sıcaksa bir program akla gelir.

**Nasıl kullanılır?** **CPU** sekmesini aç; 24 saat, hafta, ay veya yıl seç. Grafik ortalamayı, en düşüğü ve en yükseği, alttaki çubuklar hangi kullanımda ne kadar çalıştığını gösterir. **Raporu kopyala** metin verir, **Raporu kaydet…** CSV veya JSON dosyası; ikisinde de seçtiğin dönemin kullanımı ve sıcaklığı vardır. Yalnızca SysNet açıkken ölçer ve kayıt 3.3 sürümüyle başlar.

### İşlemci sınırı

![İşlemci sınırı](assets/limit.tr.png)

**Nedir?** İşlemcinin çıkabileceği en yüksek hız, tam hızının yüzdesi olarak.

**Ne işe yarar?** Bilgisayar daha az ısınır, fan daha sessiz çalışır, pil daha uzun gider, çünkü en çok elektriği en yüksek hızlar harcar. İnternet, video ve yazı işlerinde farkı pek anlamazsın; oyun, video dışa aktarma ve ağır hesaplar daha uzun sürer.

**Nasıl kullanılır?** **Güç** sekmesini aç, değeri **−**, **+**, kaydırıcı veya dört düğmeden biriyle azalt ya da artır, sonra **Uygula**'ya bas. Çok ısınan bir laptop için %70 iyi bir başlangıçtır. **Sınırı kaldır** %100'e döndürür.

- **Kalıcıdır.** SysNet her açılışta yeniden ayarlar, panel kapalıyken de. Güç servisleri değiştirebildiği için dakikada bir bakar. Bu yüzden sınır açıkken terminalden elle yazdığın değer de geri döner.
- Intel işlemcili Linux'ta `echo 70 | sudo tee /sys/devices/system/cpu/intel_pstate/max_perf_pct` ile aynı işi yapar; o komut tek başına yeniden başlatmada kaybolur. Diğer işlemciler `scaling_max_freq` ile sınırlanır. Linux şifreni sorar.
- Windows'ta etkin güç planındaki "En yüksek işlemci durumu"nu değiştirir.
- Sanal makineler genelde buna izin vermez; sayfa bunu söyler.
- Linux'ta uygulamayı kaldırınca sınır da kalkar. Windows'ta önce **Sınırı kaldır**'a bas.

**Otomatik.** **Otomatik** kutusunu işaretlersen pilde ve fişte ayrı sınır geçerli olur. Linux'ta işlemci 90 °C'ye ulaşınca üçüncü bir sınır başlar ve 75 °C'ye inince biter. Bunu SysNet'in küçük bir servisi 3 saniyede bir kontrol eder; servisin ağ erişimi yoktur.

### Pil koruması

**Nedir?** Şarj %60, 70, 80 veya 90'da durur.

**Ne işe yarar?** Lityum pil, sürekli dolu ve sıcak dururken en hızlı yıpranır. Çoğunlukla fişte duran bir laptop için %80 iyi bir değerdir. Uzun yolculuktan önce **Tam doldur**'u seç.

**Nasıl kullanılır?** **Güç** sekmesinde işlemci sınırının altında. Yeniden başlatınca da kalır. Laptopun bunu desteklemesi gerekir (birçok ThinkPad, ASUS ve başkaları destekler); desteklemiyorsa sayfa bunu söyler. Windows'ta bunu yalnızca üreticinin programı yapabilir.

### Hangi programdı?

SysNet 30 saniyede bir her programın ne kadar yorduğunu not eder. Sıcaklık, CPU, RAM veya fan grafiğinde bir noktaya tıkla: sağda o anın programlarını görürsün. Tıklamazsan bütün dönemin en çok yoranları çıkar. Kayıtlar 90 gün geriye gider ve yalnızca program adlarını içerir.

### RAM ve fan

![RAM](assets/memory.tr.png)
![Fan](assets/fan.tr.png)

- **RAM**, belleğin ne kadar dolduğunu ve en çok hangi programların yer tuttuğunu gösterir. Sık sık %90'ın üstündeyse bilgisayar takas kullanmak zorunda kalır ve yavaşlar.
- **Fan**, dönüş hızını gösterir. SysNet yalnızca bakar, fanı asla ayarlamaz. İşlemci sıcakken fan duruyorsa bunu söyler. Bazı laptoplar ve Windows bu hızı bildirmez.

### Diskler

![Diskler](assets/disks.tr.png)

**Nedir?** Disklerin kendi sağlıkları hakkında söyledikleri (SMART) ve ne kadar hızlı doldukları.

**Ne işe yarar?** Disk bozulmadan önce yedek almanı sağlar. Bir disk bozulduğunu bildirince haber gelir.

**Nasıl kullanılır?** **Diskler** sekmesini aç. "Tüketilen ömür", SSD üreticisinin tahminidir. 5 günlük kayıttan sonra SysNet diskin ne zaman dolacağını tahmin eder. Disk haber vermeden de bozulabilir, yani yedek her zaman gerekir.

### Açılış

![Açılış](assets/start.tr.png)

**Nedir?** Son açılışın ne kadar sürdüğü, hangi servisin ne kadar zaman aldığı ve oturum açınca hangi programların başladığı.

**Nasıl kullanılır?** **Açılış** sekmesini aç. Bir servis seç ve **Açılışta başlatma**'ya bas. SysNet bunu yalnızca çalışmak, oturum açmak ve internete girmek için gerekmeyen belirli servislerde (örneğin `NetworkManager-wait-online`) sunar ve her birinin ne olduğunu yazar. Oturum açınca başlayan programları alttaki tablodan kapatabilirsin. İkisi de aynı yerden geri açılır. Windows açılış süresini yalnızca yöneticilere gösterir.

## Güvenlik izleme: otomatik başlayanlar, kamera, USB, girişler

![Güvenlik izleme](assets/autostarts.tr.png)

**Nedir?** Saldırganların geride bıraktıklarını not eden dört liste. İlk bakışta yalnızca öğrenir, sonra yeni bir şey çıkınca haber verir. Her türün bildirimi ayrı kapatılabilir.

**Ne işe yarar?** Antivirüsün söylemediğini fark etmeni sağlar: yeni bir cron görevi, tuhaf bir klavye, mikrofonu açan bir program.

**Nasıl kullanılır?** Sağ tık → **Güvenlik izleme**.

- **Kendiliğinden başlayanlar** (kalıcılık): otomatik başlatma dosyaları, systemd servis ve zamanlayıcıları, cron, `.bashrc` gibi kabuk dosyaları, SSH anahtarları, `ld.so.preload`, çekirdek modülleri, udev, PAM ve günde bir kez SUID programları. Windows'ta Run anahtarları, başlangıç klasörü, servisler, zamanlanmış görevler ve Winlogon. Her satırda [MITRE ATT&CK](https://attack.mitre.org/) numarası vardır. **Sıra dışı**, `curl … | sh` gibi komutları veya `/tmp` içindeki dosyaları işaretler; bu bir ipucudur, kanıt değildir. Kurulu bir pakete ait olanlar için bildirim gelmez. Kayıt seninse **Bunları tanıyorum**'a bas.
- **Kamera ve mikrofon**: hangi programın, ne zaman ve ne kadar kullandığı. SysNet ne kaydedildiğini asla görmez ve duymaz.
- **USB**: hangi cihazın ne zaman takıldığı. Klavye gibi davranan yeni bir cihaz için uyarı gelir, çünkü bir bellek klavye taklidi yapıp komut yazabilir (BadUSB).
- **Girişler**: yanlış şifreler (giriş ekranı, `sudo`, SSH) ve SSH girişleri. 10 dakikada 5 yanlış şifrede veya yeni bir adresten SSH girişinde bildirim gelir. Yalnızca Linux.

![Kamera ve mikrofon](assets/camera.tr.png)
![USB](assets/usb.tr.png)
![Girişler](assets/logins.tr.png)

USB ve kameraya 5 saniyede bir, otomatik başlayanlara ve girişlere 5 dakikada bir (Windows'ta 15) bakar. Arada gelip giden bir şey gözden kaçabilir.

## Haftalık özet

![Haftalık özet](assets/week.tr.png)

Son 7 günün sıcaklığı, kullanımı, verisi, yeni programları, olayları ve güvenlik puanı tek sayfada; bakmaya değer olanlar en üstte. Sağ tık → **Haftalık özet**. Haftada bir hazır olduğuna dair bildirim gelir. Kopyalayabilir veya internetten hiçbir şey yüklemeyen bir web sayfası olarak kaydedebilirsin.

## Güvenlik: puan, kill switch, yeni programlar, ev ağı

![Güvenlik penceresi](assets/security.tr.png)

**Nedir?** Güvenliğinin genel kontrolü, internete çıkmış programların listesi ve ev ağındaki cihazların listesi.

**Ne işe yarar?** Neyin eksik olduğunu görüp düzeltmek, yeni bir programı veya yabancı bir cihazı fark etmek ve VPN düştüğünde de korunmak için.

**Nasıl kullanılır?** Sağ tık → **Güvenlik**.

- **Puan.** Güncellemeler, disk şifreleme, güvenlik duvarı, ağa açık servisler, SELinux/AppArmor, ekran kilidi, Wi-Fi şifrelemesi, DNS sızıntısı, kill switch ve daha fazlası. Bir satırı seçince neden önemli olduğu ve ne yapacağın yazar; bazılarını SysNet **Şimdi düzelt** ile kendisi yapar. Yalnızca okuyabildiklerini sayar, yüksek puan garanti değildir. Windows'ta daha az şey kontrol edilir.
- **Kill switch** (Linux). Menüden, VPN'e bağlıyken aç. VPN düşerse programlar internete çıkamaz, VPN gelince devam ederler. Yeniden başlatınca da geçerlidir. VPN noktasının çevresindeki halka açık olduğunu gösterir. Ev ağın çalışır; VPN'in yeniden bağlanabilmesi için sistem servisleri de çıkabilir. Sanal makineler ve konteynerler kapsam dışıdır. **Otel veya kafe Wi-Fi'ında giriş yapmadan önce kapat.**
- **Yeni programlar.** SysNet bir gün boyunca programlarını öğrenir, sonra ilk kez internete çıkan her programı haber verir. **Programlar** sekmesinde hepsi, kurulduğu paket ve verisiyle durur. "Paket yok" kendi indirdiğin bir şey olabilir; tanımıyorsan incele.

  ![İnternete çıkmış programlar](assets/programs.tr.png)

- **Bir programı bloklama** (Linux). Programa ya da bağlantısına sağ tık → **programını blokla**. Hangi adresi denerse denesin çıkamaz, açık bağlantıları hemen kopar, başlattığı programlar da bloklanır. Dosyasını kopyalayıp başka adla çalıştıran bir program bunu aşabilir.
- **Ev ağım.** **Cihazları ara**, ağındaki cihazları yerel IP'si, işletim sistemi, üreticisi ve adıyla gösterir; paneldeki **LAN** satırına tıklamak da aynısını yapar. 15 dakikada bir bakıp yeni cihazı bildirir. Bu özellik açık gelir, ama SysNet yeni bir ağda önce "bu senin ağın mı?" diye bir kez sorar; hayır dediğin ağı hiç taramaz. **Yalnızca kendi ağında kullan**, yurtta veya iş yerinde değil. NordVPN ev ağını engelliyorsa: `nordvpn set lan-discovery on`.

  İşletim sistemi dikkatli bir tahmindir: SysNet cihaza ping atar, Windows adını (NetBIOS), Bonjour ve UPnP bilgisini sorar. Port taramaz, hiçbir yere giriş yapmaz. Neye göre anlaşıldığını görmek için sistemin üstüne gel. Telefonlar çoğu zaman her şeyi gizler, bu yüzden tahminlerin yanında "(tahmin)" yazar.

  ![Ev ağındaki cihazlar](assets/network.tr.png)

## Trafik raporu: kime ne kadar gitti

![Trafik raporu](assets/traffic.tr.png)

**Nedir?** Verinin faturası: kimden ne kadar aldın, kime ne kadar gönderdin.

**Ne işe yarar?** İnternet paketini neyin bitirdiğini ve bir programın gereğinden fazla veri yükleyip yüklemediğini görmek için.

**Nasıl kullanılır?** Yalnızca Linux'ta. Sağ tık → **Trafik raporu**, her siteden ne kadar indirdiğini ve oraya ne kadar yüklediğini gösterir. Bugün, 7 gün, 30 gün veya tümünü seç; siteye, IP adresine, uygulamaya veya ülkeye göre grupla. Sıralamak için sütuna tıkla: **↑ Upload** verinin en çok kime gittiğini gösterir. Arama yapabilir, "+2" yazan hücrenin üstüne gelip hepsini görebilir, satıra sağ tıklayıp bloklayabilir veya raporu CSV olarak kaydedebilirsin.

- **TCP bağlantılarını çekirdek sayar**, bu yüzden miktarlar gerçeğe çok yakındır. Paket başlıkları ve iki bakış arasındaki 10 saniyede açılıp kapanan bağlantılar eksik kalır.
- **UDP/QUIC.** YouTube, Google ve pek çok Cloudflare sitesi tarayıcıda bunu kullanır. **Tam görünüm** açıkken adres adres sayılır; kapalıyken hangi siteye gittiği görülemez ve kendi satırında durur. Tam site adları için tarayıcı kaydını kullan.
- SysNet yalnızca açıkken sayar. 90 günden eski günler silinir. **Bu listeyi sil** hepsini siler, "Geçmişi kaydet" kapalıyken hiçbir şey kaydedilmez.

## Tarayıcı kaydı: her adresin arkasındaki gerçek site

![Tarayıcı kaydı](assets/browser.tr.png)

**Nedir?** Tarayıcının birkaç dakika boyunca kendi bağlantılarını yazdığı kayıt.

**Ne işe yarar?** Siteyi tahmin etmek yerine kesin bilmek ve verini bir yere gönderen eklentileri yakalamak için.

**Nasıl kullanılır?** SysNet dışarıdan bakınca siteyi yalnızca adresinden tahmin edebilir. Tarayıcı ise, QUIC dahil, kesin bilir. Sağ tık → **Tarayıcı kaydı**; Brave, Chrome, Chromium, Edge ve Vivaldi'nin yazabildiği ağ kaydını okur.

- **Kayıtla başlat** (Linux): tarayıcıyı ve 1–15 dakikalık süreyi seç. Tarayıcı açıksa SysNet önce sorar, onu düzgünce kapatır ve sekmelerinle yeniden açar. Kayıt kendiliğinden biter ve okunduktan sonra silinir. Yeniden başlatırken gizli pencereler ve göndermediğin yazılar kaybolur. Eski tarayıcılarda (137 öncesi) kaydı bitirmek için tarayıcıyı kapat.
- **Elle**: `brave://net-export` (`chrome://net-export`) sayfasını aç, "Strip private information" seçili kalsın, kaydı başlat ve durdur. Pencere açıkken SysNet dosyayı İndirilenler'de bulur. Dosyada gezdiğin sayfalar yazar, işin bitince sil.

Her sunucuyu istek sayısı, miktar, adres, ülke, risk ve **onu hangi sayfanın çağırdığı** ile görürsün. Önemli olanlar en üstte yazar: riskli adresler, sertifika hataları, şifresiz istekler, **hangi eklentinin nereye bağlandığı** ve tarayıcının VPN'inin DNS'ini atlayıp atlamadığı. SysNet yalnızca site adlarını ve miktarları saklar, sayfa adreslerini saklamaz. Bu adları bir hafta boyunca bağlantılar listesinde ve trafik raporunda da kullanır.

## Otomatik kontrol ve rapor

**Nedir?** Kendi kendine çalışan ve yalnızca bir sorun olunca haber veren hız testi.

**Ne işe yarar?** Elle test etmeden hattın bozulduğunu fark etmek ve ne yapacağına dair öneri almak için.

**Nasıl kullanılır?** SysNet açıkken **üç saatte bir kendisi hız testi yapar**. Sağ tık → **Ayarlar** → **Otomatik hız testi** ile 1, 6, 12 veya 24 saat seçebilir ya da kapatabilirsin. Aynı ağda beş dakika geçmesini ve hattı kimsenin kullanmamasını bekler, kotalı olarak işaretlenmiş bağlantılarda test yapmaz. İyi sonuçlar sessizce geçmişe yazılır.

Sonuç düşükse üç dakika sonra tekrar ölçer. Ancak yine düşükse bildirim gelir; aynı sorun için en çok 12 saatte bir. **Önerileri göster** raporu açar; rapora sağ tık → **Bağlantı raporu** ile de ulaşırsın.

![Bağlantı raporu](assets/report.tr.png)

Öneriler durumuna göre yazılır: Wi-Fi bandı ve sinyali, Linux güç tasarrufu, kablo hızı, VPN ve yük altındaki ping.

**Ne zaman "düşük" sayılır?** Genelde aldığın hızın yarısının altına inince. Yalnızca aynı koşuldaki (VPN açık veya kapalı) testlerle karşılaştırır. Bunun için üç eski test gerekir; o zamana kadar yalnızca çok yavaş hat bildirilir (indirme 5, yükleme 1 Mbps altı). Daha iyisi: sağ tık → **Ayarlar** → **Sözleşmedeki hızım** ile hızını gir. Yüksek ping, paket kaybı ve bufferbloat da bildirilir.

SysNet **bilgisayar açılınca kendiliğinden başlar**. Bunu menüden kapatabilirsin.

## Yapay zekâyı güvenlik analistin olarak bağla

![Yapay zekâ güvenlik analisti](assets/ai.tr.png)

**Nedir?** Kendi API anahtarınla Claude veya ChatGPT bağlantısı.

**Ne işe yarar?** Neyin neden şüpheli olduğunu ve ne yapman gerektiğini sana sade bir dille anlatsın, onay verirsen düzeltsin diye.

**Nasıl kullanılır?** Claude veya ChatGPT bilgisayarını L3 seviyesinde bir güvenlik analisti gibi inceler. **Kapalı gelir.** IP'nin sağındaki robot simgesine tıkla ya da sağ tık → **Yapay zeka bağla**. Simge yerine kendi resmini de koyabilirsin: sağ tık → **Ayarlar** → **Yapay zeka simgesi**.

1. Claude veya ChatGPT'yi seç, **Anahtar al**'a tıkla. API kullanımı Claude ve ChatGPT aboneliğinden ayrı ücretlendirilir.
2. Anahtarı yapıştır, **Bağla**'ya bas. Masaüstünün anahtarlığı varsa (`secret-tool`) oraya, yoksa yalnızca senin okuyabildiğin bir dosyaya kaydedilir.
3. Önce **Gönderileni göster** ile tam olarak ne gideceğini oku, sonra **Şimdi her şeyi incele**.
4. **Otomatik incele ve beni uyar** kutusunu işaretlersen 6 saatte bir (1–24 seçilebilir) ve kırmızı bir adres çıkınca kendisi inceler.

**Neye bakar**

- SysNet'in son bir günde gördüğü **tüm bağlantılar**: program, site, sahip, ülke, port, risk, ne sıklıkla ve ne kadar veri. Tek seferde en çok 200 tane, riskliler önce.
- **Arkalarındaki programlar**: dosya nerede, hangi paketle geldi, onu ne başlattı.
- **Kendiliğinden başlayanlar**, açık portlar, hosts dosyası, `ld.so.preload`, SSH anahtarlarının sayısı, güvenlik duvarı, SELinux ve hatalı servisler.
- **Son bir haftanın raporları**: kime ne kadar veri gitti, günün saatlerine göre hız, ağ ve VPN değişiklikleri, önceki incelemelerin bulguları.
- Son bir günün **tarayıcı kaydı**, aldıysan. Bir tarayıcı bağlantısı şüpheli görünürse yapay zekâ senden kayıt isteyebilir.
- VPN, DNS, hat kalitesi, sistem yükü, bellek ve disk.

**Ne alırsın**: her sorun için önem derecesi, yapay zekânın ne kadar emin olduğu, ayrıntılı neden, neye dayandığı, MITRE ATT&CK tekniği, nasıl emin olacağın ve ne yapman gerektiği. Ayrıca kayıtlarda neler olduğunun özeti ve tüm bağlantılar için tek tek karar. Simgenin yanında son sonuç yazar: `✓` ya da örneğin `8/10`. Önem derecesi 5'ten itibaren bildirim gelir, aynı sorun için en çok günde bir.

**Düzeltmesine izin vermek.** Raporun altında yapay zekâ düzeltmeler önerebilir ve her birinin nedenini yazar: bir adresi bloklamak veya blokunu kaldırmak, güvenlik duvarını açmak, Wi-Fi güç tasarrufunu kapatmak, SysNet uyarılarını açmak, tarayıcı kaydı almak, bir programı bloklamak ya da kill switch'i açmak. **Sen işaretleyip Seçilenleri uygula'ya basmadan hiçbir şey yapılmaz.** Linux ardından şifreni bir kez sorar. Her blokun nedeni Blokla penceresinde görünür; oradan değiştirebilir veya kaldırabilirsin. SysNet yalnızca bu tür düzeltmeleri, yalnızca verilerinde gerçekten geçen adresler için kabul eder; kullandığın VPN ve DNS sunucusunu asla bloklatmaz. Sen yokken bildirim, önerilerin beklediğini söyler.

Geri almak için: blokları Blokla penceresinden kaldır, `/etc/NetworkManager/conf.d/wifi-powersave-off.conf` dosyasını sil ya da güvenlik duvarını `sudo systemctl disable --now firewalld` ile kapat (Ubuntu: `sudo ufw disable`). Güvenlik duvarı, başka cihazların bağlandığı programları engelleyebilir.

- **Bilgisayarından ne çıkar**: tam olarak bu veriler, yani son bir haftada hangi site ve uygulamaları kullandığın da. Kendi IP'n, Wi-Fi adı, kullanıcı adı, dosyalar, sayfa içerikleri ve program parametreleri gitmez.
- **Ücreti**: hazır seçili küçük modellerle genelde bir sent civarında veya altında. Büyük modeller daha ayrıntılı inceler ve çok daha pahalıdır. Harcanan token sayısı her raporun altında yazar.
- **Ne yapamaz**: paketlerin içeriğini görmez, iki yönde de yanılabilir. SysNet onun yazdığı komutları asla çalıştırmaz. Bir komutu kullanmadan önce kontrol et.

## Kelimeler ne demek?

| Kelime | Kısaca |
|---|---|
| IP adresi | Bir ağdaki bilgisayarı tanıtan numara. **Genel** olanı siteler görür, **yerel** olanı yalnızca ev ağın. |
| VPN | Başka bir bilgisayara giden şifreli tünel. Siteler senin yerine onun adresini görür. |
| DNS | İnternetin telefon rehberi: bir adın IP adresini bulur. |
| Ping | Küçük bir paketin sunucuya gidip dönme süresi. Görüşme ve oyun için düşük olması iyidir. |
| Paket kaybı | Yerine hiç ulaşmayan paketlerin oranı. |
| Port | Bilgisayardaki numaralı kapı. 443 şifreli web trafiği, 22 SSH'tır. |
| TCP, UDP, QUIC | Veri gönderme yolları. QUIC, örneğin YouTube'un kullandığı, UDP üstünde çalışan hızlı web protokolüdür. |
| Güvenlik duvarı | Hangi bağlantının girip çıkabileceğine karar verir. |
| Kill switch | VPN düşünce programlarının internetini keser, böylece gerçek adresini ele vermezler. |
| Beaconing | Bir programın sunucuya düzenli aralıklarla haber vermesi. Zararlı yazılımlar için tipiktir, ama e-posta ve sohbet de böyle yapar. |
| Kara liste | Başkalarına saldırmış adreslerin herkese açık listesi. |
| Proses | Çalışan program. Tek programın birçok prosesi olabilir. |
| Root | Linux'un yönetici hesabı. |
| MAC adresi | Ağ kartının sabit numarası. Başındaki kısım üreticiyi gösterir. |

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

- **VPN açık, ışık yeşil, DNS testi "sızıntı yok", kill switch açık.** VPN uygulamanın kendi kill switch'i de olur; ikisi birlikte de çalışır.
- **VPN açılışta başlasın**, SysNet de.
- **VPN açıkken VPN'in kendi DNS'ini kullan.** VPN'siz kullanımda güvendiğin bir DNS sağlayıcısı seç.
- **Önemli bilgisayarı kabloyla bağla** ya da router'a yakın, 5 GHz / 6 GHz Wi-Fi kullan.
- **Router'ı güncel tut.** WPA3 veya WPA2 ve değiştirilmiş yönetici şifresi olsun. Yük altında ping çok artıyorsa router'da SQM veya QoS'u aç.

**Nelere dikkat edilmeli**

- **Tarayıcının "güvenli DNS"i.** Sistemin DNS'ini atlayabilir. DNS testi bunu görmez, ama tarayıcı kaydı gösterir.
- **Halka açık Wi-Fi.** Her şeyden önce VPN'i aç. Beklemediğin bir ülke veya sağlayıcı görürsen dur.
- **Adil bir hız testi.** İndirmeleri durdur, kablo kullan, günün farklı saatlerinde ölç, VPN açık ve kapalıyken karşılaştır. Tek sonuç az şey söyler.
- **Veri kotası.** 100 Mbps hatta bir test yaklaşık 100 MB indirir, yükleme buna eklenir. Bir test 750 MB'ı pek geçmez. 100 Mbps hatta üç saatte bir yapılan otomatik test günde yaklaşık 1 GB'ı bulabilir; kotan varsa daha uzun aralık seç.
- **Ekran görüntüleri.** "IP'yi gizle"yi kullan. Konum, sağlayıcı ve Wi-Fi adı görünmeye devam eder.

## Yenilenme sıklığı

Trafik 0,5 sn · ping 2 sn · ağ ve VPN değişimi 1,5 sn · uygulamalar ve bağlantılar görünürken 3 sn, değilken risk kontrolü ve trafik raporu için 10 sn · kara listeler günde bir · DNS 15 sn · genel IP 60 sn · DNS testi IP değişince ve 10 dakikada bir · konum yalnızca yeni adreste · hız testi 3 saatte bir ve sen başlatınca.

## Gizlilik

Hesap ve telemetri yok. Bağlantı geçmişi saat, program, adres ve miktarla (90 gün, yalnızca sen okuyabilirsin), trafik raporu için gün, uygulama ve adres başına miktarlar (90 gün, yalnızca sen okuyabilirsin), son bir günde uyarılan adresler ve kullanıyorsan yapay zekâ raporları kaydedilir. Geçmiş, toplamlar ve sıcaklıklar (13 ay) bilgisayarında kalır: `~/.local/share/sysnet-data` (Windows: `%LOCALAPPDATA%\sysnet-data`). Geçmiş ve trafik pencerelerinden silebilir veya "Geçmişi kaydet"i kapatabilirsin. Blok listesi `/var/lib/sysnet` içindedir ve bilgisayarın tüm kullanıcıları okuyabilir. İnternete çıkmış programların ve ev ağındaki cihazların listesi de yalnızca sende kalır. Yapay zekâya ev ağındaki cihazlar gitmez. Kullanım ve program kayıtları, otomatik başlayanlar, USB cihazları, kamera, mikrofon ve giriş kayıtları da bu bilgisayarda kalır (olaylar en çok 400 gün). Yapay zekâya hangi USB cihazlarının, kameraların, mikrofonların veya girişlerin olduğu söylenmez.

Şu servisler, her web sitesi gibi, IP'ni görür:

| Servis | Neden |
|---|---|
| `api.ipify.org` (yedek `checkip.amazonaws.com`, `icanhazip.com`) | genel adresin |
| `ipwho.is` (yedek `ipinfo.io`) | bu adresin ve DNS çözümleyicinin konumu ve sağlayıcısı |
| `whoami.ds.akahelp.net` | çözümleyicinin adresini döndüren DNS sorgusu |
| `1.1.1.1` | ping |
| kendi DNS sunucun | bağlantı listesindeki ve trafik raporundaki adreslerin adları |
| kendi DNS sunucun | ayrıca: herkes için aynı olan sabit bir popüler site listesi (3 saatte bir) ve adı olmayan adreslerin ağ sahibi (`asn.cymru.com`) |
| `raw.githubusercontent.com`, `www.spamhaus.org` | kara listeler, günde bir (kapatılabilir) |
| `api.anthropic.com` veya `api.openai.com` | yapay zekâ incelemesi, yalnızca sen bağlarsan |
| `speed.cloudflare.com` | hız testi, üç saatte bir (değiştirilebilir veya kapatılabilir) ve sen başlatınca |

## Sınırlar

- Konum tahmindir, şehir yanlış çıkabilir.
- VPN, ağ bağdaştırıcısından tanınır. Router'da çalışan VPN veya kendi bağdaştırıcısı olmayan IPsec görülmez.
- Tam görünüm kapalıyken QUIC ve diğer UDP trafiği bir uygulamaya bağlanamaz. Trafiğin çoğu buysa panel bunu yazar.
- Tam görünüm, kill switch ve program bloklama nftables ve systemd ister; program bloklama ayrıca cgroup v2 (Fedora, Ubuntu 22.04+, Debian 11+).
- Windows bağlantı başına hızı yalnızca yöneticilere gösterir, bu yüzden orada listede hız, geçmişte de veri miktarı yoktur.
- Bloklama nftables ve systemd olan Linux'ta çalışır (Fedora, Ubuntu, Debian), Windows'ta yoktur.
- Veri toplamı yalnızca SysNet çalışırken sayılır.
- Windows 11, konum erişimi kapalıysa Wi-Fi adını gizleyebilir.
- Hız testi en yakın Cloudflare sunucusuna giden yolu ölçer. Başka testler başka sunucu kullanır ve farklı sonuç verir. SysNet'in Cloudflare ile bağlantısı yoktur.
- IPv6 yalnızca genel IPv4 yoksa gösterilir.
- Güvenlik izleme, kamerayı kullanan başka kullanıcıların programlarını görmez; root yetkili zararlı yazılım ondan gizlenebilir.

## SysNet kendini nasıl korur

Güvenliğini izleyen bir araç, kendisi zayıf nokta olmamalı. Her değişiklik GitHub'da otomatik saldırı testlerinden geçer.

- **Az yetki.** Pencere senin kullanıcınla çalışır. Yalnızca iki küçük parça, şifrenden sonra root olarak çalışır; hiçbir şey ağdan bağlantı beklemez.
- **Her şeye şüpheyle bakar.** Bir program sahte bir adın veya başka bir dosyanın arkasına saklanamaz ("other file" yazar). Bir sunucu da, ad gerçekten ona ait değilse kendini Google diye tanıtamaz.
- **Yalnızca bilinen dosyalar.** `install.sh` her kütüphaneyi bilinen özetiyle (checksum) karşılaştırır, güncelleme başarısız olursa eski sürümü korur.
- **Hatalar** veri klasöründeki `errors.log` dosyasına yazılır. Birine göndermeden önce içine bak, program ve klasör adları içerebilir.

Virüs tarayıcısı değildir; zaten ele geçirilmiş bir bilgisayar ona yalan söyleyebilir. Ayrıntılar ve sorun bildirme: [SECURITY.md](SECURITY.md).

## Geliştiriciler için

`pip install . pytest && pytest` · `sysnet --speed-test` testi terminalde yapar · metinler `sysnet/i18n.py` içinde · `assets/screenshot.py` görselleri yeniden çizer · `assets/update_geo.py` ülke tablosunu yeniler. Görsellerdeki veriler örnektir.

Claude ile vibe-coding yapılarak yazıldı. Bayraklar: [flag-icons](https://github.com/lipis/flag-icons) (MIT). Ülkeler: [ip-location-db](https://github.com/sapics/ip-location-db) (CC0), Haziran 2026 verisi. SysNet MIT lisanslıdır.
