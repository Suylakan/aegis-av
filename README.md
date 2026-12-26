# AegisAV v2.0

**AegisAV**, Windows Home dahil tüm modern Windows sistemleri için %100 yerel (native) **Rust** ile geliştirilmiş masaüstü antivirüs, bellek (RAM) tarayıcısı, gerçek zamanlı koruma, güvenlik duvarı, izole sandbox ve şifreli karantina çözümüdür. Harici çalışma zamanı (JVM/.NET/Electron) gerektirmez; tek bir derlenmiş Win32 yürütülebilir dosyası (`AegisAV.exe`) olarak çalışır.

---

## Öne Çıkan Özellikler (v2.0)

### Tarama ve Tehdit Algılama Motoru
- **Turbo Tarayıcı, Büyük Dosya Akış Motoru & Akıllı RAM Tarama Önbelleği (Smart Scan Cache):** Çok iş parçacıklı paralel tarama motoru; 128 baytlık hızlı sihirli bayt triyajı ile büyük medya/veri dosyalarını sıfır bellek maliyetiyle geçer, 50 MB üzeri şişirilmiş yürütülebilir dosyaları 64 KB akışlı SHA-256 ve **File Pumping (Binary Padding)** düşük entropili overlay tespitiyle yakalar; temiz dosyaları boyut ve son değiştirilme zamanına (`size + mtime`) göre önbelleğe alarak tekrarlı taramaları hızlandırır.
- **Bellek İçi (In-Memory RAM) Süreç Tarayıcısı (`memscan`):** Çalışan Windows süreçlerinin sanal bellek bölgelerini (`ReadProcessMemory`) analiz ederek RWX / şifresiz kabuk kodu (shellcode), enjekte edilmiş PE/MZ başlıkları ve dosya-dışı (fileless) zararlı izlerini tespit eder.
- **`.zip` Arşiv Tarayıcı:** Sıkıştırılmış arşivlerin içindeki dosyaları bellekte açarak statik/sezgisel analiz ve imza kontrolünden geçirir.
- **Authenticode & CIRCL NSRL Doğrulama:** Windows dijital imzalarını (Authenticode) doğrular; bilinen güvenli sistem/yazılım hash'lerini CIRCL NSRL üzerinden kontrol ederek yanlış pozitifleri (false positive) en aza indirir.
- **YARA-X, YARA Forge Core (`.aydb`) & Özel YARA Kural Editörü / Şifreli Test Laboratuvarı:** `yara-x` motoru ile YARA Forge Core kural paketini indirir, derler ve **AES-256** ile şifrelenmiş `.aydb` veritabanında saklar. Kullanıcılar GUI üzerinden kendi özel YARA kurallarını yazabilir, sözdizimi doğrulaması yapabilir, seçilen dosyalar üzerinde anında test edebilir ve şifreli olarak kaydedebilir. İsteğe bağlı Abuse.ch MalwareBazaar SHA-256 imza entegrasyonunu destekler.
- **İsteğe Bağlı VirusTotal API v3 SHA-256 Sorgulama:** Dosya Müfettişi üzerinden herhangi bir dosyanın SHA-256 özetini (dosyanın kendisini yüklemeden) VirusTotal API v3 ile sorgulayarak çoklu motor tespit özetini görüntüler.

### İzolasyon ve Karantina
- **Windows Home Sandbox v3 (stdout/stderr Yakalama):** Hyper-V veya Windows Pro gerektirmeden **Restricted Token**, **Low Integrity Level** ve **Win32 Job Object** (bellek/süreç/zaman aşımı limitleri) kullanarak şüpheli dosyaları izole ortamda çalıştırır; süreç davranış raporunun yanı sıra standart çıktı (`stdout`) ve hata (`stderr`) akışlarını yakalar.
- **AES-256-GCM Karantina Kasası & Toplu İşlemler (Bulk Quarantine):** Tehdit olarak işaretlenen dosyaları orijinal konumlarından alıp AES-256-GCM ile şifreleyerek kasada saklar; tekli veya toplu geri yükleme ve kalıcı silme desteği sunar.

### Gerçek Zamanlı Koruma ve Ağ Güvenliği
- **Gerçek Zamanlı Klasör Koruması & Fidye Yazılımı (Ransomware) Canary Kalkanı:** Seçilen kritik klasörleri anlık dosya sistemi olaylarıyla izler; tuzak (canary) dosyalarına yönelik yetkisiz şifreleme/değişiklik girişimlerini anında yakalar.
- **Gerçek Zamanlı USB Tak-Çalıştır Otomatik Tarayıcısı (USB Plug-In Auto-Scanner):** Yeni bir çıkarılabilir USB sürücü takıldığında otomatik olarak algılar ve arka planda hızlı tehdit taraması başlatır.
- **Güvenlik Duvarı v2 (JSON Dışa/İçe Aktarım & Toplu C2 Engelleme):** Windows Güvenlik Duvarı kurallarını yönetir, özel kuralları **JSON** olarak dışa/içe aktarır ve Abuse.ch Feodo Tracker botnet/C2 IP listelerini senkronize ederek tek tıkla toplu IP engelleme (Bulk C2 Block) uygular.
- **DNS Önbellek & DGA Denetçisi:** Windows DNS önbelleğini Feodo C2 IP eşleşmeleri ve DGA benzeri yüksek entropili şüpheli alan adları için denetler; tek tıkla IP engelleme ve DNS önbelleği temizleme (`ipconfig /flushdns`) sunar.

### Sistem Denetimi ve Güvenlik Araçları
- **Sistem Güvenlik Skoru & Tek Tıkla Hızlı Düzeltme (1-Click Quick-Fix):** Sistem yapılandırmasını (UAC, hosts dosyası, güvenlik duvarı, YARA durumu vb.) 0–100 arası puanlar; tespit edilen yapılandırma eksiklikleri için doğrudan tek tıkla düzeltme (Quick-Fix) eylemleri sunar.
- **Canlı Süreç, Başlangıç ve Zamanlanmış Görev (Persistence) Denetçisi:** Çalışan süreçleri, Registry başlangıç anahtarlarını ve Windows Görev Zamanlayıcı kalıcılık kayıtlarını analiz eder.
- **Tarayıcı Eklenti Güvenlik Denetçisi:** Google Chrome, Microsoft Edge ve Brave tarayıcılarındaki yüklü eklentileri yüksek riskli izinler açısından tarar.
- **Güvenli 3 Geçişli Dosya Öğütücü & PE/Hash Müfettişi:** Hassas dosyaları 3 geçişli üzerine yazma (shredding) ile kurtarılamaz şekilde siler; PE başlıkları, entropi, SHA-256/SHA-512 hash, Authenticode ve VirusTotal bilgilerini detaylı inceler.

### Masaüstü Deneyimi ve Raporlama
- **Tek Örnek Koruması (Single-Instance Guard):** İkinci bir `AegisAV.exe` başlatıldığında yeni pencere açmak yerine mevcut pencereyi öne getirir; sistem kaynaklarını korur.
- **Dinamik Sistem Tepsisi (Dynamic Tray Tooltip) & Otomatik Başlatma:** Sistem tepsisi ipucunda anlık koruma, kalkan ve tehdit durumunu dinamik olarak gösterir; Windows başlangıcında otomatik açılabilir.
- **Klavye Kısayolları (`Ctrl+1..9` / `F5`):** Sekmeler arasında hızlı geçiş için `Ctrl+1`–`Ctrl+9` ve aktif görünümü yenilemek/taramayı tetiklemek için `F5` kısayollarını destekler.
- **Windows Gezgini Sağ Tık Menüsü:** Herhangi bir dosya veya klasöre sağ tıklayıp doğrudan AegisAV ile tarama başlatma (`--scan-gui`) desteği sunar.
- **Masaüstü Bildirimleri & Tarama Geçmişi Dışa Aktarımı:** Tehdit ve tarama olaylarını bildirimle raporlar; tarama geçmişini **HTML** ve **JSON** formatlarında dışa aktarır.

---

## Komut Satırı (CLI) Kullanımı

AegisAV hem grafik arayüz (GUI) hem de kapsamlı bir CLI ile kullanılabilir:

| Komut | Açıklama |
| --- | --- |
| `AegisAV.exe` | Grafik kontrol panelini (Dashboard) başlatır. |
| `AegisAV.exe --scan-gui <YOL>` | Belirtilen dosya veya klasörü taramak üzere doğrudan GUI'yi açar (Gezgin sağ tık menüsü). |
| `AegisAV.exe scan <YOL> [-q\|--quarantine]` | Dosya veya klasörü statik/sezgisel tarar (`-q` ile tehditleri otomatik karantinaya alır). |
| `AegisAV.exe memscan` | Çalışan süreçlerin RAM bellek bölgelerini RWX/enjekte PE ve dosya-dışı tehditler için tarar. |
| `AegisAV.exe sandbox <YOL> [-t\|--timeout <SN>]` | Şüpheli dosyayı Windows Home Sandbox v3 içinde çalıştırıp davranış ve `stdout`/`stderr` raporu üretir (varsayılan: `6` sn). |
| `AegisAV.exe update-db [--mb-key <ANAHTAR>]` | YARA Forge Core kurallarını indirip derler; anahtar verilirse MalwareBazaar imzalarını günceller. |
| `AegisAV.exe status` | Veri dizini, yüklü YARA Forge Core kural sayısı ve SHA-256 imza veritabanı durumunu gösterir. |
| `AegisAV.exe audit` | Sistem güvenlik sağlığı denetimini (0–100 skor, hosts, UAC, firewall, USB sürücüler) çalıştırır. |
| `AegisAV.exe inspect <YOL>` | Dosyanın SHA-256/SHA-512 hash, entropi, Authenticode imza ve PE bölüm bilgilerini inceler. |
| `AegisAV.exe quarantine <list\|restore <ID>\|delete <ID>>` | AES-256-GCM şifreli karantina kasasındaki öğeleri listeler, geri yükler veya siler. |
| `AegisAV.exe add-sig <SHA256> <AD>` | Yerel imza veritabanına özel bir zararlı SHA-256 hash kaydı ekler. |
| `AegisAV.exe --version` | Kurulu AegisAV sürüm bilgisini yazdırır. |

---

## Derleme ve Test

Gereksinimler: **Windows 10/11 (x64)** ve güncel **Rust / Cargo** araç zinciri (`msvc` hedefi).

```powershell
# PowerShell üzerinde Cargo'nun PATH'te olduğundan emin olun
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"

# Birim ve entegrasyon testlerini çalıştırın
cargo test

# Optimize edilmiş sürüm (Release) derlemesini oluşturun
cargo build --release
```

Derleme tamamlandığında çalıştırılabilir dosya `target\release\AegisAV.exe` konumunda oluşturulur.
