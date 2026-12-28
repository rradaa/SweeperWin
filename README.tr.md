# SweeperWin

[English](README.md)

Rust, Tauri v2 ve Vanilla JavaScript ile geliştirilmiş; yerel ve çevrimdışı çalışan Windows program kaldırıcı, otomatik kalıntı tarayıcı, sistem temizlik araçları ve güvenli dosya parçalayıcı.

## Sorumluluk reddi

SweeperWin, [MIT Lisansı](LICENSE) kapsamında olduğu gibi ve garanti verilmeden sunulur. Program kaldırma, kayıt defteri değişiklikleri, temizlik ve dosya parçalama işlemleri veri kaybına yol açabilir veya Windows ile diğer uygulamaların çalışmasını etkileyebilir. İşlemden önce önemli dosyalarınızı yedekleyin. Seçili öğeleri gözden geçirin ve emin olmadıklarınızı seçmeyin. Kayıt defteri yedeği silinen dosyaları geri getirmez.

İlk sürümün GitHub etiketi **v0.01**, Windows paket sürümü **0.1.0** olarak belirlenmiştir.

## Özellikler

- **Program Kaldırıcı**
  - Win32 masaüstü uygulamalarını, Windows Uygulamalarını (UWP/MSIX) ve tarayıcı eklentilerini yönetir.
  - Kaldırma öncesinde çalışan süreçleri kontrol eder ve isteğe bağlı Sistem Geri Yükleme Noktası oluşturur.
  - Üretici kaldırıcısı eksik veya bozuk olduğunda kritik yol güvenlik kontrolleriyle zorla kaldırma desteği sunar.

- **Otomatik Kaldırma Sonrası Kalıntı Taraması**
  - Doğrulanmış bir kaldırma işleminden sonra otomatik olarak açılıp taramayı başlatır (Ayarlar'dan kapatılabilir).
  - Üç tarama derinliği seviyesi: **Güvenli**, **Dengeli** ve **Derin**.
  - Kurulum klasörünü, kırık kısayolları, 32 ve 64 bit kayıt defteri girdilerini, üçüncü taraf servislerini ve zamanlanmış görevleri tarar.
  - Derin tarama AppData, ProgramData, Program Files, Temp, VirtualStore ve kullanıcıya ait uygulama ayar dizinlerinde güncelleme önbelleklerini, .NET ayarlarını ve günlükleri arar. Belgeler klasöründe ad araması yapmaz.
  - Derin tarama ayrıca uygulamaya özel Windows uyumluluk ve grafik tercihlerini denetler. Kurulum yolu eksikse standart program dizinlerindeki kaldırma komutunu uygulama adıyla karşılaştırır. Bu yolla bulunan sonuçları elle seçmeniz gerekir.
  - Çökme dökümlerini toplu olarak seçebilirsiniz. Temizlik sonucu, dosya adları yerine her işlem durumu için döküm sayısını gösterir.
  - Her bulgu için güven seviyesi ve risk bayrağı gösterir; yalnızca risk bayrağı olmayan güvenli eşleşmeler otomatik seçilir.

- **Avcı Modu (Hunter Mode)**
  - Açık bir pencereyi veya kısayolu hedefleyerek doğrudan inceleme ve kaldırma işlemi başlatır.

- **Sistem Temizleme ve Bakım Araçları**
  - **Gereksiz Dosya Temizleyici:** Geçici dosyalar, tarayıcı önbellekleri, Windows Update indirmeleri ve hata dökümleri.
  - **Başlangıç Yöneticisi:** Otomatik başlayan öğeleri listeler ve açıp kapatır.
  - **Büyük Dosya Bulucu** ve **Yinelenen Dosya Bulucu:** Paralel hash hesaplama (`rayon`) ve istisna listesi desteğiyle.
  - **Sağ Tık Menü Yöneticisi** ve **Kayıt Defteri Bakımı:** Doğrudan native `winreg` çağrılarıyla çalışır.

- **Güvenli Dosya Parçalayıcı**
  - DoD 5220.22-M ve CSPRNG desenleriyle çok geçişli üzerine yazma ve dosya bazlı geçiş raporu.

- **Yerel Tema ve Görünüm Kişiselleştirme**
  - Dört tema modu: **Koyu**, **Açık**, **Saf Siyah (AMOLED)** ve **Sistemle Eşitle**.
  - Otomatik kontrast hesaplamalı hazır ve özel vurgu renkleri.
  - Yüzey stili (**Düz** / **Yumuşak Cam**), liste yoğunluğu (**Rahat** / **Kompakt**) ve animasyonları azaltma seçeneği.

## Güvenlik ve Gizlilik Mimarisi

- **%100 Yerel ve Çevrimdışı:** SweeperWin yalnızca Tauri v2 IPC üzerinden çalışır; yerel HTTP sunucusu veya TCP portu açmaz ve telemetri göndermez.
- **Zorunlu Kayıt Defteri Yedeği:** Herhangi bir kayıt defteri anahtarı silinmeden önce `.reg` yedeği alınır. Yedekleme başarısız olursa silme işlemi durdurulur. Yedekler Ayarlar üzerinden görüntülenebilir, geri yüklenebilir ve temizlenebilir.
- **Varsayılan Çöp Kutusu Kullanımı:** Dosya ve klasör silme işlemleri varsayılan olarak Windows Çöp Kutusu'na gönderilir. Kalıcı silme isteğe bağlıdır ve açık bir uyarı gösterir.
- **Veto ve Sistem Koruma Motoru:** Kritik Windows sistem yollarını engeller, Microsoft/işletim sistemi bileşenlerini korur, çapraz uygulama kurulum yolu çakışmalarını önler ve kullanıcı istisna/beyaz listesine uyar.
- **Yerel Veri Saklama:** Ayarlar, yedekler, ikon önbelleği ve günlükler `%APPDATA%\SweeperWin\` altında yerelde tutulur. Bozuk JSON dosyaları otomatik yedeklenerek güvenli varsayılana sıfırlanır.

## Windows SmartScreen Notu

SweeperWin açık kaynaklıdır ve ticari bir kod imzalama sertifikasına sahip olmadığı için **imzasızdır (unsigned)**. İlk çalıştırmada Windows Defender SmartScreen *"Tanınmayan uygulama"* uyarısı gösterebilir. **Ek bilgi → Yine de çalıştır** seçeneğiyle devam edebilir, indirilen dosyaları sürümdeki `SHA256SUMS.txt` ile doğrulayabilir veya aşağıdaki adımlarla uygulamayı doğrudan kaynak koddan derleyebilirsiniz.

> **Yönetici Yetkisi:** SweeperWin, korumalı sistem klasörlerini temizlemek, `HKLM` kaldırma kayıtlarını, servisleri ve zamanlanmış görevleri yönetmek ve geri yükleme noktası oluşturmak için Windows'ta yönetici yetkisi ister.

## Kaynak Koddan Derleme

### Ön Koşullar

- Windows 10 veya Windows 11 (x64)
- [Rust](https://www.rust-lang.org/tools/install) (stable toolchain)
- [Node.js](https://nodejs.org/) 20 veya üzeri
- Microsoft Edge WebView2 Runtime (Windows 11'de varsayılan olarak kuruludur)

### Komutlar

```bash
# Frontend bağımlılıklarını kur
npm ci

# Frontend paketini dist/ altına derle
npm run build

# Rust birim ve entegrasyon testlerini çalıştır
cargo test --manifest-path rust/Cargo.toml

# Release binary dosyalarını derle (masaüstü ve CLI)
cargo build --manifest-path rust/Cargo.toml --release
```

Windows kurulum paketlerini (`.exe` NSIS ve `.msi`) üretmek için:

```bash
cd rust/crates/sweeper-desktop
npx @tauri-apps/cli@^2 build
```

Üretilen kurulum dosyaları `rust/target/release/bundle/` klasöründe oluşur.

## Lisans

[MIT Lisansı](LICENSE) ile lisanslanmıştır.
