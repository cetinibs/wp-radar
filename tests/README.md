# Entegrasyon testleri

Gerçek bir WordPress'e HTTP ile saldırır. Önce eklenti **kapalıyken** saldırıların işe yaradığını gösterir, sonra eklentiyi açıp aynı istekleri tekrarlar.

> **Yalnızca atılabilir bir kurulumda çalıştırın.** `lab-mu.php` bilerek açık uçlar içerir; testler ayarları, günlükleri ve kullanıcı rollerini değiştirir. Bu klasör eklenti paketine girmez.

## Hazırlık

1. Boş bir WordPress kurun (Apache, `AllowOverride All`, kalıcı bağlantılar açık, site adı `Lab`).
2. `labadmin` (yönetici) ve `labsubscriber` (abone) hesaplarını aynı parolayla oluşturun; parolayı bir metin dosyasına yazın.
3. `wp-config.php`:

   ```php
   define( 'WPGK_TEST_LAB', true );
   define( 'WP_ENVIRONMENT_TYPE', 'local' ); // HTTP üzerinden uygulama parolası için.
   define( 'WP_HTTP_BLOCK_EXTERNAL', true );
   define( 'DISABLE_WP_CRON', true );
   ```

4. Eklentiyi `wp-content/plugins/ck-radar-security/` klasörüne, `lab-mu.php` dosyasını `wp-content/mu-plugins/`, `lab-model.php` dosyasını `wp-content/` içine kopyalayın.

## Çalıştırma

```
php tests/entegrasyon.php <wp-kök> <url> <parola-dosyası> [node] [parça]
```

`mysqli`, `curl`, `mbstring` ve `dom` PHP eklentileri ile Node.js gerekir; Node, giriş formundaki hesaplama betiğini (`assets/js/login-pow.js`) çalıştırır. Web sunucusunda opcache açık olmalı, yoksa paket dakikalar sürer.

`parça` 1 (yamalar, ajanlar, AI), 2 (sürü, giriş, dosya, yükseltme) ya da 3 (davranış analizi) olabilir; verilmezse bütün testler çalışır. Parçalar ayrı kurulumlarda aynı anda çalıştırılabilir.

7.0.1 gibi eski bir sürümde çekirdek açıklarının kontrol testleri de çalışır; güncel sürümlerde atlanır.

Kök dizine yazılan arka kapı örnekleri etkisizdir (kural, yorum satırındaki kalıpla eşleşir). Gerçek bir web shell örneği antivirüs tarafından kilitlenir ve karantina testlerini bozar.

## Sınanmayanlar

- Slider Revolution ve Betheme'nin gerçek kodu (ticari).
- Gerçek bir AI sağlayıcısı ya da MCP istemcisi: model sahtedir, araçlar REST üzerinden çağrılır.
- Nginx, LiteSpeed ve çoklu site.
- PHP 7.x ile çalıştırma.
