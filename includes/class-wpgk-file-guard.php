<?php
/**
 * Dosya koruması: root klasöre/uploads'a kötü amaçlı dosya yazılmasını engeller,
 * dosya bütünlüğünü izler ve dosya düzenleyiciyi kapatır.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WPGK_File_Guard {

	const BASELINE_OPSIYON = 'wpgk_dosya_baseline';

	/**
	 * İstekten gelen veriyi çalıştıran kod: meşru bir uygulamada bulunmaz, dosyayı
	 * taşımak için yeterli kanıttır.
	 */
	const ISTEK_IMZA = '/\b(eval|assert|system|shell_exec|passthru|exec|popen|proc_open)\s*\(\s*@?\$_(GET|POST|REQUEST|COOKIE)|\$_(GET|POST|REQUEST|COOKIE)\[[^\]]*\]\(/i';

	/**
	 * Yukarıdakine ek olarak gizlenmiş kodu çalıştırma. Kök klasörlerde tek başına
	 * taşıma nedeni değildir: ticari yazılımların lisans koruması da böyle görünür.
	 */
	const KANIT_IMZA = '/\b(eval|assert)\s*\(\s*@?(\$_(GET|POST|REQUEST|COOKIE|SERVER)|base64_decode|gzinflate|str_rot13|gzuncompress|gzdecode|strrev)|\b(system|shell_exec|passthru|exec|popen|proc_open)\s*\(\s*@?\$_(GET|POST|REQUEST|COOKIE)|\$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]]*\]\s*\(/i';

	/**
	 * Backdoor/web shell DAVRANIŞ imzaları — salt "<?php" açılış etiketini yakalamaz,
	 * bu yüzden meşru bir PHP dosyasını yanlışlıkla zararlı saymaz. Yalnızca gerçek
	 * arka kapı davranışlarını (kod çalıştırma, gizleme, kullanıcı girdisiyle dinamik
	 * çağrı, dosya yükleme) tespit eder.
	 */
	const BACKDOOR_IMZA = '/eval\s*\(\s*\$|eval\s*\(\s*(base64_decode|gzinflate|str_rot13|gzuncompress|gzdecode)|base64_decode\s*\(|gzinflate\s*\(|str_rot13\s*\(|gzuncompress\s*\(|assert\s*\(\s*\$|shell_exec\s*\(|\bsystem\s*\(|passthru\s*\(|popen\s*\(|proc_open\s*\(|create_function\s*\(|preg_replace\s*\(\s*["\'].*\/e|\$_(GET|POST|REQUEST|COOKIE|SERVER)\s*\[[^\]]*\]\s*\(|move_uploaded_file\s*\(/i';

	/** Tehlikeli kabul edilen uzantılar. */
	protected static $yasak_uzantilar = array(
		'php', 'php3', 'php4', 'php5', 'php7', 'phtml', 'pht', 'phar',
		'shtml', 'cgi', 'pl', 'asp', 'aspx', 'jsp', 'htaccess',
	);

	public function __construct() {
		// Medya/yükleme sırasında tehlikeli dosyaları engelle.
		add_filter( 'wp_handle_upload_prefilter', array( $this, 'yukleme_on_denetimi' ), 1, 1 );
		add_filter( 'wp_check_filetype_and_ext', array( $this, 'tip_dogrula' ), 10, 4 );

		// Dosya editörlerini ve eklenti/tema kurulumunu (ayara göre) kilitle.
		add_action( 'init', array( $this, 'dosya_duzenleme_kilitle' ) );

		// Günlük bütünlük + uploads içi shell taraması.
		add_action( 'wpgk_gunluk_tarama', array( $this, 'uploads_shell_tara' ) );
		add_action( 'wpgk_gunluk_tarama', array( $this, 'butunluk_kontrol' ) );
		// Bütünlük + root backdoor taramasını saatlik de çalıştır (hızlı müdahale).
		add_action( 'wpgk_saatlik_tarama', array( $this, 'butunluk_kontrol' ) );

		// Kök klasör spam koruması: saatlik + günlük + admin girişinde (kısıtlı).
		add_action( 'wpgk_saatlik_tarama', array( __CLASS__, 'kok_klasor_tara' ) );
		add_action( 'wpgk_gunluk_tarama', array( __CLASS__, 'kok_klasor_tara' ) );
		add_action( 'admin_init', array( $this, 'admin_kok_tara' ) );

		// WordPress klasör yapısı koruması.
		add_action( 'wpgk_gunluk_tarama', array( $this, 'yapi_kontrol' ) );

		// Çekirdek dosya bütünlüğü (WordPress.org checksums).
		add_action( 'wpgk_gunluk_tarama', array( $this, 'cekirdek_butunluk_kontrol' ) );
	}

	/**
	 * Yönetici panel yüklemesinde kök klasörü tara (10 dakikada bir, performans için).
	 */
	public function admin_kok_tara() {
		// Yetki kontrolü: admin_init her oturum açmış kullanıcı için (abone dahil)
		// çalışır. Tarama + karantina eylemini yalnızca yöneticiler tetikleyebilir.
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		if ( get_transient( 'wpgk_kok_tara_kilit' ) ) {
			return;
		}
		set_transient( 'wpgk_kok_tara_kilit', 1, 10 * MINUTE_IN_SECONDS );
		self::kok_klasor_tara();
	}

	/**
	 * Yükleme öncesi: yasak uzantı ve çift uzantı (shell.php.jpg) denetimi.
	 */
	public function yukleme_on_denetimi( $file ) {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		if ( empty( $ayarlar['dosya_korumasi'] ) ) {
			return $file;
		}

		$ad     = isset( $file['name'] ) ? strtolower( $file['name'] ) : '';
		$parcalar = explode( '.', $ad );

		// Tüm uzantı bileşenlerini kontrol et (çift uzantı saldırısı).
		foreach ( $parcalar as $p ) {
			if ( in_array( $p, self::$yasak_uzantilar, true ) ) {
				WPGK_Logger::kaydet( 'dosya', 'tehlikeli_yukleme', 'Engellenen dosya yükleme: ' . $ad, 'kritik' );
				$file['error'] = 'Güvenlik nedeniyle bu dosya türünün yüklenmesine izin verilmiyor.';
				return $file;
			}
		}

		// İçerik imzası: PHP açılış etiketi taşıyan dosyaları reddet.
		if ( ! empty( $file['tmp_name'] ) && is_readable( $file['tmp_name'] ) ) {
			$ornek = file_get_contents( $file['tmp_name'], false, null, 0, 8192 );
			if ( false !== $ornek && preg_match( '/<\?php|<\?=|eval\s*\(|base64_decode\s*\(/i', $ornek ) ) {
				WPGK_Logger::kaydet( 'dosya', 'gizli_php_yukleme', 'PHP kodu içeren dosya yükleme engellendi: ' . $ad, 'kritik' );
				$file['error'] = 'Dosya içeriği güvenlik taramasından geçemedi.';
			}
		}

		return $file;
	}

	/**
	 * Uzantı/MIME doğrulaması: WordPress'in izin verdiği türlerle sınırla.
	 */
	public function tip_dogrula( $data, $file, $filename, $mimes ) {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		if ( empty( $ayarlar['dosya_korumasi'] ) ) {
			return $data;
		}

		$uzanti = strtolower( pathinfo( $filename, PATHINFO_EXTENSION ) );
		if ( in_array( $uzanti, self::$yasak_uzantilar, true ) ) {
			$data['ext']             = false;
			$data['type']            = false;
			$data['proper_filename'] = false;
			WPGK_Logger::kaydet( 'dosya', 'tip_reddi', 'Reddedilen uzantı: ' . $filename, 'kritik' );
		}
		return $data;
	}

	/**
	 * wp-config sabitleriyle dosya düzenlemeyi kapat.
	 */
	public function dosya_duzenleme_kilitle() {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		if ( empty( $ayarlar['dosya_duzenleme_kapat'] ) ) {
			return;
		}
		if ( ! defined( 'DISALLOW_FILE_EDIT' ) ) {
			define( 'DISALLOW_FILE_EDIT', true );
		}
	}

	/**
	 * Etkinleştirmede çekirdek dizinlerin bütünlük temelini (hash) kaydet.
	 */
	public static function baseline_olustur() {
		$hedefler = array(
			ABSPATH . 'wp-config.php',
			ABSPATH . 'index.php',
			ABSPATH . '.htaccess',
		);

		$baseline = array();
		foreach ( $hedefler as $yol ) {
			if ( is_readable( $yol ) ) {
				$baseline[ $yol ] = md5_file( $yol );
			}
		}
		update_option( self::BASELINE_OPSIYON, $baseline );
	}

	/**
	 * Kritik dosyalarda değişiklik / yeni .php dosyası tespiti.
	 */
	public function butunluk_kontrol() {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		if ( empty( $ayarlar['dosya_korumasi'] ) ) {
			return;
		}

		$baseline    = get_option( self::BASELINE_OPSIYON, array() );
		$guncellendi = false;
		foreach ( $baseline as $yol => $eski_hash ) {
			if ( ! is_readable( $yol ) ) {
				WPGK_Logger::kaydet( 'dosya', 'kritik_dosya_silindi', 'Kritik dosya kayıp: ' . $yol, 'kritik' );
				continue;
			}
			$yeni = md5_file( $yol );
			if ( $yeni === $eski_hash ) {
				continue;
			}

			// Değişiklik var: içerik analiziyle ZARARLI mı yoksa MEŞRU güncelleme mi
			// (permalink/eklenti/WP yeniden yazması) olduğuna karar ver. .htaccess ve
			// wp-config.php meşru olarak sık değişir; körlemesine "kritik" demek gürültü üretir.
			$neden = self::degisiklik_zararli_mi( $yol );
			if ( '' !== $neden ) {
				WPGK_Logger::kaydet( 'dosya', 'kritik_dosya_degisti', 'Kritik dosyada ŞÜPHELİ değişiklik: ' . $yol . ' — ' . $neden, 'kritik' );
			} else {
				WPGK_Logger::kaydet( 'dosya', 'kritik_dosya_guncellendi', 'Kritik dosya değişti (zararlı içerik bulunamadı; muhtemelen meşru güncelleme): ' . $yol, 'uyari' );
			}

			// Temeli yenile: aynı değişiklik için her taramada tekrar alarm üretme.
			$baseline[ $yol ] = $yeni;
			$guncellendi      = true;
		}
		if ( $guncellendi ) {
			update_option( self::BASELINE_OPSIYON, $baseline );
		}

		// Root dizininde beklenmeyen yeni .php dosyaları (sızma kalıcılığı).
		$beklenen_root = array( 'index.php', 'wp-config.php', 'wp-load.php', 'wp-blog-header.php', 'wp-cron.php', 'wp-settings.php', 'wp-login.php', 'wp-links-opml.php', 'wp-comments-post.php', 'wp-signup.php', 'wp-activate.php', 'wp-trackback.php', 'wp-mail.php', 'xmlrpc.php', 'wp-config-sample.php' );
		$otomatik      = ! empty( $ayarlar['root_php_otomatik'] );
		$root_dosyalar = glob( ABSPATH . '*.php' );
		foreach ( (array) $root_dosyalar as $dosya ) {
			$ad = basename( $dosya );
			if ( in_array( $ad, $beklenen_root, true ) ) {
				continue;
			}

			// Beklenmeyen root .php: içeriğinde backdoor/web shell DAVRANIŞ imzası var mı?
			// (Salt "<?php" değil; gerçek arka kapı davranışı aranır → meşru özel
			// dosyalar yanlışlıkla karantinaya alınmaz.)
			$icerik  = @file_get_contents( $dosya, false, null, 0, 65536 );
			$zararli = ( false !== $icerik && preg_match( self::BACKDOOR_IMZA, $icerik ) );

			// Taşımak için kesin kanıt aranır: yalnızca base64_decode() ya da dosya yükleme
			// kullanan bir ödeme bildirimi / form dosyası yerinde kalır, bildirilir.
			if ( $zararli && $otomatik && self::kesin_arka_kapi_mi( $icerik ) && self::karantinaya_al( $dosya ) ) {
				WPGK_Logger::kaydet( 'dosya', 'root_php_karantina', 'Root dizinindeki backdoor karantinaya alındı ve çalıştırılamaz hale getirildi: ' . $ad, 'kritik' );
			} elseif ( $zararli ) {
				WPGK_Logger::kaydet( 'dosya', 'supheli_root_php', 'Root dizininde arka kapılarda görülen işlevleri kullanan PHP dosyası: ' . $ad . ' — tanımıyorsanız kaldırın.', 'kritik' );
			} else {
				// Backdoor davranış imzası YOK: hosting yer tutucusu (ör. Hostinger'ın
				// default.php'si) veya meşru özel dosya olabilir. Kritik e-posta
				// göndermek gürültü üretir; "uyari" olarak logla, incelemeye bırak.
				WPGK_Logger::kaydet( 'dosya', 'supheli_root_php', 'Root dizininde beklenmeyen PHP dosyası: ' . $ad . ' (backdoor imzası bulunamadı; hosting yer tutucusu veya meşru dosya olabilir, inceleyin).', 'uyari' );
			}
		}
	}

	/**
	 * İçerik, istekten gelen ya da gizlenmiş kodu çalıştırıyor mu?
	 */
	protected static function kesin_arka_kapi_mi( $icerik ) {
		return preg_match( self::KANIT_IMZA, $icerik )
			|| ( preg_match( '/\b(eval|assert|create_function)\s*\(\s*[@$]/i', $icerik )
				&& preg_match( '/base64_decode|gzinflate|str_rot13|gzuncompress|gzdecode|strrev|\$_(GET|POST|REQUEST|COOKIE)/i', $icerik ) );
	}

	/**
	 * Zararlı bir dosyayı ÇALIŞTIRILAMAZ hale getirir: uploads altındaki, tüm
	 * erişime kapalı "wpgk-karantina" klasörüne, .php OLMAYAN bir adla (.txt) taşır.
	 * Böylece adli inceleme için içerik korunur ama dosya artık sunucuda yürütülemez.
	 * rename başarısızsa içeriği kopyalar ve orijinali zararsız bir stub ile ezer.
	 *
	 * @return bool Başarılıysa true.
	 */
	protected static function karantinaya_al( $yol ) {
		if ( ! is_file( $yol ) || ! is_readable( $yol ) ) {
			return false;
		}
		// SYMLINK GÜVENLİĞİ: $yol bir sembolik bağsa, rename başarısız olduğunda
		// devreye giren file_put_contents() fallback'i bağı TAKİP EDEREK hedef
		// dosyanın içeriğini stub ile ezerdi. Bağları asla karantinaya almayız;
		// yalnızca raporlanır.
		if ( is_link( $yol ) ) {
			WPGK_Logger::kaydet( 'dosya', 'karantina_atlandi_symlink', 'Sembolik bağ karantinaya alınmadı (hedef dosyayı bozabilir): ' . $yol, 'uyari' );
			return false;
		}

		$kdir = self::karantina_dizini();
		if ( '' === $kdir ) {
			return false;
		}

		$damga = gmdate( 'Ymd-His' );
		// Rastgele ek: aynı saniyede taşınan aynı adlı iki dosya birbirini ezmesin.
		$hedef = $kdir . '/' . $damga . '-' . wp_generate_password( 6, false ) . '-' . basename( $yol ) . '.karantina.txt';

		$tasindi = @rename( $yol, $hedef );
		if ( ! $tasindi ) {
			// rename başarısız (izin/farklı disk): içeriği kopyala, orijinali etkisizleştir.
			$icerik = @file_get_contents( $yol );
			if ( false !== $icerik && false !== @file_put_contents( $hedef, $icerik ) ) {
				$stub    = '<?php /* WP Radar: bu dosya ' . $damga . ' tarihinde karantinaya alındı. */' . "\n";
				$tasindi = ( false !== @file_put_contents( $yol, $stub ) );
			}
		}
		if ( $tasindi ) {
			@chmod( $hedef, 0400 );
		}
		return (bool) $tasindi;
	}

	/**
	 * Karantina dizinini (uploads/wpgk-karantina) hazırlar ve yolunu döndürür.
	 * Klasör içinde her türlü web erişimi, çalıştırma ve listeleme engellenir.
	 *
	 * @return string Hazır dizin yolu; hata durumunda boş string.
	 */
	protected static function karantina_dizini() {
		$upload = wp_get_upload_dir();
		if ( empty( $upload['basedir'] ) ) {
			return '';
		}
		$kdir = trailingslashit( $upload['basedir'] ) . 'wpgk-karantina';
		if ( ! is_dir( $kdir ) && ! wp_mkdir_p( $kdir ) ) {
			return '';
		}
		if ( ! file_exists( $kdir . '/.htaccess' ) ) {
			@file_put_contents( $kdir . '/.htaccess', "Require all denied\nDeny from all\nOptions -Indexes\n" );
		}
		if ( ! file_exists( $kdir . '/index.php' ) ) {
			@file_put_contents( $kdir . '/index.php', "<?php // Silence is golden.\n" );
		}
		return $kdir;
	}

	/**
	 * Değişen bir baseline dosyasının içeriğini inceleyerek zararlı olup olmadığına
	 * karar verir. .htaccess için PHP çalıştırmayı etkinleştiren/kod içeren
	 * direktifleri, PHP dosyaları için web shell / gizlenmiş kod imzalarını arar.
	 *
	 * @return string Zararlı işaret bulunursa neden metni; aksi halde boş string.
	 */
	protected static function degisiklik_zararli_mi( $yol ) {
		$ad     = strtolower( basename( $yol ) );
		$icerik = @file_get_contents( $yol, false, null, 0, 65536 );
		if ( false === $icerik || '' === $icerik ) {
			return '';
		}

		// .htaccess: yanlış pozitifi önlemek için yalnızca GERÇEK tehlikeler kritik
		// sayılır. Standart PHP sürüm handler'ı (AddHandler ... .php .phtml) ve
		// php_value/php_flag gibi direktifler paylaşımlı hostingde (Hostinger/cPanel)
		// olağandır ve TEK BAŞINA zararlı değildir.
		if ( '.htaccess' === $ad ) {
			// 1) Doğrudan PHP kodu veya gizleme → kesinlikle zararlı.
			if ( preg_match( '/<\?php|<\?=|eval\s*\(|base64_decode\s*\(|gzinflate\s*\(|str_rot13\s*\(|gzuncompress\s*\(|assert\s*\(|shell_exec\s*\(|system\s*\(|passthru\s*\(|create_function\s*\(/i', $icerik ) ) {
				return 'kod / gizlenmiş içerik';
			}
			// 2) auto_prepend_file / auto_append_file → her isteğe dosya enjekte eden
			//    kalıcılık (persistence) tekniği.
			if ( preg_match( '/auto_(prepend|append)_file/i', $icerik ) ) {
				return 'auto_prepend/append_file enjeksiyonu';
			}
			// 3) PHP yürütmeyi PHP-OLMAYAN bir uzantıya açan handler/type satırı
			//    (gizlenmiş .jpg/.png shell'lerini çalıştırma). Satır bazında bakılır;
			//    yalnızca .php/.phtml/.php7 hedefleyen meşru handler'lar yakalanmaz.
			$gizli_uzanti = '/\.(jpg|jpeg|png|gif|bmp|ico|svg|webp|txt|html?|pdf|zip|csv|xml|json|css|js)\b/i';
			foreach ( preg_split( '/\r\n|\r|\n/', $icerik ) as $satir ) {
				if ( preg_match( '/(AddHandler|AddType|SetHandler)/i', $satir )
					&& preg_match( '/x-httpd-php|application\/x-httpd|php\d?\b/i', $satir )
					&& preg_match( $gizli_uzanti, $satir ) ) {
					return 'PHP yürütmeyi PHP-olmayan uzantıya açan handler';
				}
			}
			// Aksi halde (standart PHP sürüm bloğu, php_value, rewrite kuralları) → meşru.
			return '';
		}

		// PHP / diğer dosyalar: web shell ve gizlenmiş kod imzaları.
		if ( preg_match( '/eval\s*\(\s*\$|base64_decode\s*\(|gzinflate\s*\(|str_rot13\s*\(|gzuncompress\s*\(|assert\s*\(\s*\$|shell_exec\s*\(|system\s*\(|passthru\s*\(|create_function\s*\(|preg_replace\s*\(\s*["\'].*\/e/i', $icerik ) ) {
			return 'gizlenmiş kod / web shell imzası';
		}
		return '';
	}

	/**
	 * uploads klasöründe web shell / php dosyası taraması.
	 */
	public function uploads_shell_tara() {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		if ( empty( $ayarlar['dosya_korumasi'] ) ) {
			return;
		}

		$upload = wp_get_upload_dir();
		if ( empty( $upload['basedir'] ) || ! is_dir( $upload['basedir'] ) ) {
			return;
		}

		$iter = new RecursiveIteratorIterator(
			new RecursiveDirectoryIterator( $upload['basedir'], FilesystemIterator::SKIP_DOTS ),
			RecursiveIteratorIterator::LEAVES_ONLY,
			RecursiveIteratorIterator::CATCH_GET_CHILD // Okunamayan tek bir klasör taramayı durdurmasın.
		);

		// Gerçekten sunucuda çalıştırılabilen script uzantıları (.htaccess HARİÇ; o bir yapılandırma dosyasıdır).
		$script_uzantilari = array( 'php', 'php3', 'php4', 'php5', 'php7', 'phtml', 'pht', 'phar', 'shtml', 'cgi', 'pl', 'asp', 'aspx', 'jsp' );

		// Metin dosyaları için geniş shell imzası.
		$imza_metin = '/<\?php|<\?=|eval\s*\(\s*\$|base64_decode\s*\(|gzinflate\s*\(|str_rot13\s*\(|assert\s*\(\s*\$|system\s*\(|shell_exec\s*\(/i';
		// İkili/görsel dosyalar (jpg, png, gif vb.): kısa "<?=" etiketi (3 bayt) ikili
		// görüntü verisinde TESADÜFEN oluşabilir; tek başına imza değildir. Gerçek
		// polyglot shell HEM bir PHP açılış etiketi HEM de tehlikeli bir çağrı taşır.
		$imza_ikili_etiket = '/<\?php|<\?=/';
		$imza_ikili_yuk    = '/eval\s*\(|base64_decode\s*\(|gzinflate\s*\(|str_rot13\s*\(|gzuncompress\s*\(|assert\s*\(|shell_exec\s*\(|system\s*\(|passthru\s*\(|\$_(GET|POST|REQUEST|COOKIE|SERVER)/i';
		// Metin sayılan uzantılar (geniş imza güvenle uygulanabilir).
		$metin_uzantilari = array( 'txt', 'html', 'htm', 'xml', 'js', 'css', 'svg', 'json', 'csv', 'md', 'ini', 'log', 'xhtml' );

		// VirusTotal otomatik doğrulama (oran sınırı: bu çalışmada en fazla 4 sorgu).
		$vt_otomatik = ! empty( $ayarlar['vt_otomatik'] ) && class_exists( 'WPGK_VirusTotal' ) && WPGK_VirusTotal::aktif();
		$vt_kalan    = 4;

		foreach ( $iter as $dosya ) {
			if ( ! $dosya->isFile() ) {
				continue;
			}
			$uzanti = strtolower( $dosya->getExtension() );
			$ad     = strtolower( $dosya->getFilename() );
			$yol    = $dosya->getPathname();

			// 0a) WP Radar karantina klasörünü atla: içindeki dosyalar zaten
			//     etkisizleştirilmiştir; yeniden alarm üretmesi gürültü olur.
			if ( false !== strpos( str_replace( '\\', '/', $yol ), '/wpgk-karantina/' ) ) {
				continue;
			}

			// 0) Meşru koruma/guard dosyalarını atla: boş "silence" index.php.
			if ( self::guvenli_koruma_dosyasi( $dosya, $uzanti, $ad ) ) {
				continue;
			}

			// 1) Gerçek script uzantıları → çalıştırılabilir dosya (kritik).
			if ( in_array( $uzanti, $script_uzantilari, true ) ) {
				if ( self::zararsiz_gorunen_index( $dosya, $ad ) ) {
					WPGK_Logger::kaydet( 'dosya', 'uploads_index_incele', 'uploads içinde tanınmayan küçük index.php (zararlı imza yok, inceleyin): ' . $yol, 'uyari' );
					continue;
				}
				WPGK_Logger::kaydet( 'dosya', 'uploads_php_tespit', 'uploads içinde çalıştırılabilir dosya: ' . $yol, 'kritik' );
				if ( $vt_otomatik && $vt_kalan > 0 ) {
					$vt_kalan--;
					WPGK_VirusTotal::dosyayi_dogrula( $yol );
				}
				continue;
			}

			// 2) .htaccess: yalnızca PHP çalıştırmayı YENİDEN ETKİNLEŞTİREN direktif içeriyorsa tehlikeli.
			//    Aksi halde (deny/koruma kuralları) bu bir güvenlik dosyasıdır, atlanır.
			if ( 'htaccess' === $uzanti || '.htaccess' === $ad ) {
				$icerik = @file_get_contents( $yol, false, null, 0, 8192 );
				if ( false !== $icerik && self::htaccess_php_aciyor_mu( $icerik ) ) {
					WPGK_Logger::kaydet( 'dosya', 'uploads_htaccess_tehlikeli', 'uploads içinde PHP çalıştırmayı etkinleştiren .htaccess: ' . $yol, 'kritik' );
				}
				continue;
			}

			// 3) Diğer dosyalar (görsel/medya/metin): içerik imzası taraması.
			if ( $dosya->getSize() > 0 && $dosya->getSize() < 2097152 ) {
				$ornek = file_get_contents( $yol, false, null, 0, 8192 );
				if ( false !== $ornek ) {
					if ( in_array( $uzanti, $metin_uzantilari, true ) ) {
						// Metin dosyaları: geniş imza güvenle uygulanabilir.
						$supheli = (bool) preg_match( $imza_metin, $ornek );
					} else {
						// İkili/görsel dosyalar: yanlış pozitifi önlemek için HEM PHP
						// açılış etiketi HEM de tehlikeli bir çağrı bulunmalı.
						$supheli = preg_match( $imza_ikili_etiket, $ornek )
							&& preg_match( $imza_ikili_yuk, $ornek );
					}
					if ( $supheli ) {
						WPGK_Logger::kaydet( 'dosya', 'uploads_shell_imza', 'uploads içinde şüpheli kod imzası: ' . $yol, 'kritik' );
						if ( $vt_otomatik && $vt_kalan > 0 ) {
							$vt_kalan--;
							WPGK_VirusTotal::dosyayi_dogrula( $yol );
						}
					}
				}
			}
		}
	}

	/**
	 * Bir .htaccess içeriğinin PHP ÇALIŞTIRMAYI ETKİNLEŞTİRİP etkinleştirmediğine
	 * YÖN DUYARLI karar verir.
	 *
	 * Koruyucu direktifler tehlikeli DEĞİLDİR ve birçok eklenti (WPForms,
	 * WooCommerce vb.) bunları uploads alt klasörlerine bilerek koyar:
	 *   RemoveHandler .php ...      → PHP handler'ını KALDIRIR (koruma)
	 *   php_flag engine off         → PHP motorunu KAPATIR (koruma)
	 *   SetHandler none/default-handler, Options -ExecCGI → koruma
	 *
	 * Tehlikeli olanlar yalnızca PHP yürütmeyi AÇAN yönlü direktiflerdir.
	 *
	 * @return bool Tehlikeliyse true.
	 */
	protected static function htaccess_php_aciyor_mu( $icerik ) {
		foreach ( preg_split( '/\r\n|\r|\n/', (string) $icerik ) as $satir ) {
			$satir = trim( $satir );
			if ( '' === $satir || '#' === $satir[0] ) {
				continue; // Boş satır ve yorumları atla.
			}
			// 1) PHP handler'ı EKLEYEN direktif (RemoveHandler değil).
			if ( preg_match( '/^(AddHandler|AddType|SetHandler)\b/i', $satir )
				&& preg_match( '/x-httpd|application\/x-httpd-php|\bphp\d?\b|\.php\b|\bphtml\b/i', $satir ) ) {
				return true;
			}
			// 2) PHP motorunu AÇAN veya her isteğe dosya enjekte eden php_* direktifi.
			if ( preg_match( '/^php_(flag|value|admin_flag|admin_value)\b/i', $satir )
				&& preg_match( '/engine\s+on|auto_(prepend|append)_file|allow_url_include\s+on/i', $satir ) ) {
				return true;
			}
			// 3) .htaccess içine gömülü kod / gizleme (hiçbir meşru senaryosu yok).
			if ( preg_match( '/<\?php|<\?=|base64_decode\s*\(|eval\s*\(/i', $satir ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Meşru "silence is golden" guard dosyalarını (boş/önemsiz index.php) tanır.
	 * Birçok eklenti uploads alt klasörlerine dizin listelemeyi engellemek için
	 * boş bir index.php koyar; bunlar tehdit değildir.
	 *
	 * Dosya, içinde bilinen bir zararlı ifade OLMADIĞI için değil, yalnızca bilinen
	 * zararsız deyimlerden (ABSPATH denetimi, exit, 403/404 başlığı) oluştuğu için
	 * güvenli sayılır. Aksi halde include ya da değişken işlev çağrısı kullanan
	 * küçük bir arka kapı sessizce atlanırdı.
	 *
	 * @return bool Dosya benign bir koruma dosyasıysa true.
	 */
	protected static function guvenli_koruma_dosyasi( $dosya, $uzanti, $ad ) {
		if ( 'php' !== $uzanti || 'index.php' !== $ad || $dosya->getSize() > 2048 || ! function_exists( 'token_get_all' ) ) {
			return false;
		}
		$icerik = @file_get_contents( $dosya->getPathname(), false, null, 0, 2048 );
		if ( false === $icerik ) {
			return false;
		}
		$kod = '';
		foreach ( token_get_all( $icerik ) as $parca ) {
			if ( ! is_array( $parca ) ) {
				$kod .= $parca;
			} elseif ( ! in_array( $parca[0], array( T_OPEN_TAG, T_CLOSE_TAG, T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ), true ) ) {
				$kod .= T_INLINE_HTML === $parca[0] ? trim( $parca[1] ) : $parca[1];
			}
		}
		$metin = '(?:\'[^\'\\\\]*\'|"[^"\\\\$]*")';
		$deyim = '(?:if\(!defined\(' . $metin . '\)\)\{?|defined\(' . $metin . '\)(?:\|\||or))?(?:exit|die|return)(?:\((?:' . $metin . '|\d*)\))?;\}?'
			. '|header\((?:\$_SERVER\[\'SERVER_PROTOCOL\'\]\.)?(?![\'"]\s*location)' . $metin . '(?:,(?:true|false))?(?:,\d+)?\);'
			. '|http_response_code\(\d+\);';
		return (bool) preg_match( '~^(?:' . $deyim . ')*$~i', $kod );
	}

	/**
	 * Koruma dosyası olarak tanınmayan ama bilinen bir zararlı ifade de taşımayan
	 * küçük index.php. Kritik alarm yerine uyarı olarak kaydedilir.
	 */
	protected static function zararsiz_gorunen_index( $dosya, $ad ) {
		if ( 'index.php' !== $ad || $dosya->getSize() > 2048 ) {
			return false;
		}
		$icerik = @file_get_contents( $dosya->getPathname(), false, null, 0, 2048 );
		return false !== $icerik
			&& ! preg_match( '/eval|assert|base64_|gzinflate|gzuncompress|str_rot13|exec|system|passthru|popen|proc_open|include|require|file_put_contents|fwrite|curl_|call_user_func|create_function|`|\$\w+\s*\(|\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)/i', $icerik );
	}

	/**
	 * Kök dizinde bulunmasına izin verilen klasör adları.
	 *
	 * Normal bir WordPress kurulumunda kök dizinde yalnızca çekirdek klasörler
	 * fiziksel olarak bulunur. "category", "tag", "2024", "portfolio" gibi
	 * kalıcı bağlantı (permalink) adlarını taşıyan FİZİKSEL klasörler WordPress
	 * tarafından OLUŞTURULMAZ; bunlar tipik SEO spam / doorway saldırısıdır.
	 */
	public static function izinli_kok_klasorler() {
		$varsayilan = array(
			'wp-admin', 'wp-content', 'wp-includes',
			'cgi-bin', 'cgi-sys',          // hosting
			'.well-known',                 // SSL/ACME doğrulaması
		);

		// Kullanıcının panelden eklediği izinli klasörler.
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		if ( ! empty( $ayarlar['kok_izinli'] ) ) {
			$ekstra = preg_split( '/[\r\n,]+/', (string) $ayarlar['kok_izinli'] );
			foreach ( $ekstra as $e ) {
				$e = trim( $e );
				if ( '' !== $e ) {
					$varsayilan[] = $e;
				}
			}
		}

		/**
		 * İzinli kök klasör listesini filtrelemeye izin ver.
		 */
		return array_unique( apply_filters( 'wpgk_izinli_kok_klasorler', $varsayilan ) );
	}

	/**
	 * Kök dizini ÖNCE tarar (içerik analizi), SONRA yalnızca zararlı kanıtı
	 * bulunan klasörleri (ayar açıksa) karantinaya taşır. Kanıt yoksa raporlar.
	 *
	 * Bu sıralama, meşru ama izin listesinde olmayan bir klasörün yanlışlıkla
	 * yayından kalkmasını önler.
	 *
	 * @return array Bulgular listesi (rapor amaçlı).
	 */
	public static function kok_klasor_tara() {
		$bulgular = array();
		$ayarlar  = get_option( 'wpgk_ayarlar', array() );
		if ( empty( $ayarlar['kok_klasor_korumasi'] ) ) {
			return $bulgular;
		}

		$kok = untrailingslashit( ABSPATH );
		if ( ! is_dir( $kok ) ) {
			return $bulgular;
		}

		$izinli   = self::izinli_kok_klasorler();
		// Kurulumun ilk gününde yalnızca bildirilir: yönetici izin listesini düzenlemeden
		// hiçbir klasöre dokunulmaz.
		$otomatik = ! empty( $ayarlar['kok_klasor_otomatik_sil'] ) && ! get_transient( 'wpgk_kok_ilk_gun' );
		$girisler = @scandir( $kok );
		if ( false === $girisler ) {
			return $bulgular;
		}

		foreach ( $girisler as $ad ) {
			if ( '.' === $ad || '..' === $ad || '.' === $ad[0] ) {
				continue; // . .. ve gizli sistem klasörlerini atla.
			}
			$tam = $kok . DIRECTORY_SEPARATOR . $ad;
			// Sembolik bağları asla tarama/silme hedefi yapma (kaçış riski).
			if ( ! is_dir( $tam ) || is_link( $tam ) || in_array( $ad, $izinli, true ) ) {
				continue;
			}

			// 1) ADIM: TARA — klasör içeriğini analiz et.
			$analiz = self::klasor_zararli_mi( $tam, $ad );

			if ( $analiz['zararli'] ) {
				// 2) ADIM: ETKİSİZLEŞTİR — kalıcı SİLME yerine KARANTİNA.
				// Kalıcı özyinelemeli silme, yanlış pozitifte geri dönüşü olmayan
				// veri kaybı demekti (ör. sitenin meşru "/page" ya da "/2024"
				// klasörü ad kalıbına takılabilir). Karantina hem spam'i web
				// kökünden çıkarır hem de geri almayı mümkün kılar.
				// Klasör ayrı bir WordPress kurulumuysa tek bir zararlı dosya yüzünden
				// bütün site taşınmaz; yalnızca bildirilir.
				$ayri_site = is_file( $tam . '/wp-config.php' ) || is_file( $tam . '/wp-load.php' );
				if ( $otomatik && ! $ayri_site && $analiz['dosyalar'] ) {
					// Arka kapıda klasörün tamamı değil yalnızca o dosyalar taşınır.
					$toplam = count( $analiz['dosyalar'] );
					$duran  = array();
					foreach ( $analiz['dosyalar'] as $yol ) {
						if ( ! self::karantinaya_al( $yol ) ) {
							$duran[] = str_replace( '\\', '/', substr( $yol, strlen( $kok ) ) );
						}
					}
					if ( count( $duran ) < $toplam ) {
						WPGK_Logger::kaydet( 'dosya', 'kok_arka_kapi_karantina', sprintf( 'Kök klasördeki arka kapı dosyaları (%d/%d) karantinaya alındı: /%s — %s', $toplam - count( $duran ), $toplam, $ad, $analiz['neden'] ), 'kritik' );
					}
					if ( $duran ) {
						WPGK_Logger::kaydet( 'dosya', 'kok_spam_klasor_tespit', sprintf( 'Karantinaya alınamayan %d arka kapı dosyası hâlâ sitede, elle kaldırın: %s — %s', count( $duran ), implode( ', ', array_slice( $duran, 0, 20 ) ), $analiz['neden'] ), 'kritik' );
					}
					$bulgular[] = array( 'klasor' => $ad, 'durum' => $duran ? 'tespit' : 'karantina', 'neden' => $analiz['neden'] );
				} elseif ( $otomatik && ! $ayri_site && $analiz['doorway'] && self::klasor_karantinaya_al( $tam ) ) {
					WPGK_Logger::kaydet( 'dosya', 'kok_spam_klasor_karantina', sprintf( 'Zararlı kök klasör karantinaya alındı (uploads/wpgk-karantina): /%s — %s', $ad, $analiz['neden'] ), 'kritik' );
					$bulgular[] = array( 'klasor' => $ad, 'durum' => 'karantina', 'neden' => $analiz['neden'] );
				} else {
					WPGK_Logger::kaydet( 'dosya', 'kok_spam_klasor_tespit', sprintf( 'Zararlı kök klasör tespit edildi: /%s — %s', $ad, $analiz['neden'] ), 'kritik' );
					$bulgular[] = array( 'klasor' => $ad, 'durum' => 'tespit', 'neden' => $analiz['neden'] );
				}
			} else {
				// Kanıt yok: silme, yalnızca incelenmek üzere bildir.
				$ek = $analiz['neden'] ? ' ' . $analiz['neden'] . '.' : '';
				WPGK_Logger::kaydet( 'dosya', 'kok_bilinmeyen_klasor', sprintf( 'İzin listesinde olmayan kök klasör (zararlı kanıtı yok): /%s.%s Meşruysa izin listesine ekleyin.', $ad, $ek ), 'uyari' );
				$bulgular[] = array( 'klasor' => $ad, 'durum' => 'supheli', 'neden' => 'İzin listesinde değil, zararlı kanıtı bulunamadı' );
			}
		}

		return $bulgular;
	}

	/**
	 * Bir kök klasörün içeriğini tarayarak zararlı olup olmadığına karar verir.
	 *
	 *  - Arka kapı kodu yalnızca ÇALIŞTIRILABİLİR dosyalarda aranır. Aksi halde bir
	 *    uygulamanın metin kaydına "eval($_POST[x])" yazdıran ziyaretçi, o
	 *    uygulamayı yayından kaldırtabilirdi.
	 *  - Klasör ancak sayfalarının çoğu spam ise doorway sayılır. Klasörün adı ya da
	 *    içinde PHP bulunması TEK BAŞINA kanıt değildir.
	 *
	 * @return array zararli (bool), neden (string), dosyalar (taşınabilecek arka
	 *               kapıların yolları), doorway (bool: klasörün tamamı taşınabilir).
	 */
	protected static function klasor_zararli_mi( $dir, $ad ) {
		$taklit = (bool) preg_match( '/^(\d{4}|category|tag|author|page|feed|embed|comments|trackback|portfolio|portfolio-tag|product-tag|amp)$/i', $ad );
		$sonuc  = array( 'zararli' => false, 'neden' => '', 'dosyalar' => array(), 'doorway' => false );
		$spam   = 0;
		$sayfa  = 0;
		$sayac  = 0;
		$ornek  = '';

		try {
			$iter = new RecursiveIteratorIterator(
				new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ),
				RecursiveIteratorIterator::LEAVES_ONLY,
				RecursiveIteratorIterator::CATCH_GET_CHILD
			);
			foreach ( $iter as $dosya ) {
				$uzanti = strtolower( $dosya->getExtension() );
				$betik  = in_array( $uzanti, array( 'php', 'php5', 'php7', 'phtml', 'phar' ), true );
				if ( ! $dosya->isFile() || ( ! $betik && ! in_array( $uzanti, array( 'html', 'htm' ), true ) ) ) {
					continue;
				}
				if ( ++$sayac > 200 ) {
					break;
				}
				$icerik = (string) @file_get_contents( $dosya->getPathname(), false, null, 0, 65536 );
				if ( $betik && preg_match( self::ISTEK_IMZA, $icerik ) ) {
					$sonuc['zararli']    = true;
					$sonuc['neden']      = 'istekten gelen veriyi çalıştıran kod: ' . $dosya->getFilename();
					$sonuc['dosyalar'][] = $dosya->getPathname();
					continue;
				}
				if ( $betik && ! $sonuc['zararli'] && preg_match( self::KANIT_IMZA, $icerik ) ) {
					$sonuc['zararli'] = true;
					$sonuc['neden']   = 'gizlenmiş kod çalıştıran dosya (lisans koruması da olabilir, inceleyin): ' . $dosya->getFilename();
				}
				if ( ! preg_match( '/<(html|body|a)\b/i', $icerik ) ) {
					continue;
				}
				$sayfa++;
				if ( preg_match( '/href\s*=\s*["\']?https?:\/\//i', $icerik ) && 2 === WPGK_Content_Guard::spam_gucu( $icerik ) ) {
					$spam++;
					$ornek = $dosya->getFilename();
				}
			}
		} catch ( Exception $e ) {
			return array( 'zararli' => false, 'neden' => 'Klasör okunamadı', 'dosyalar' => array(), 'doorway' => false );
		}

		if ( ! $sonuc['dosyalar'] && $spam >= ( $taklit ? 1 : 3 ) ) {
			$sonuc['zararli'] = true;
			$sonuc['neden']   = sprintf( 'SEO spam sayfaları (%d/%d, ör. %s)', $spam, $sayfa, $ornek );
			$sonuc['doorway'] = $spam * 2 > $sayfa;
		} elseif ( $taklit && '' === $sonuc['neden'] ) {
			$sonuc['neden'] = 'Adı bir WordPress kalıcı bağlantısını taklit ediyor, içeriğini inceleyin';
		}
		return $sonuc;
	}

	/**
	 * WordPress.org resmi checksum'larıyla çekirdek dosyaları karşılaştırır.
	 * Değiştirilmiş/enjekte edilmiş çekirdek dosyalarını tespit eder.
	 */
	public function cekirdek_butunluk_kontrol() {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		if ( empty( $ayarlar['cekirdek_butunluk'] ) ) {
			return;
		}

		global $wp_version;
		if ( empty( $wp_version ) ) {
			return;
		}
		if ( ! function_exists( 'get_core_checksums' ) ) {
			require_once ABSPATH . 'wp-admin/includes/update.php';
		}

		$locale    = get_locale();
		$checksums = get_core_checksums( $wp_version, empty( $locale ) ? 'en_US' : $locale );
		if ( ! is_array( $checksums ) || empty( $checksums ) ) {
			$checksums = get_core_checksums( $wp_version, 'en_US' );
		}
		if ( ! is_array( $checksums ) || empty( $checksums ) ) {
			return; // API erişilemedi; sessizce çık.
		}

		$degisen   = 0;
		$limit     = 30;
		$ingilizce = null; // Yalnızca uyuşmayan dosya çıkarsa indirilir.
		foreach ( $checksums as $dosya => $hash ) {
			// Kullanıcıya ait wp-content'i atla (tema/eklenti/upload meşru değişir).
			if ( 0 === strpos( $dosya, 'wp-content/' ) ) {
				continue;
			}
			$yol = ABSPATH . $dosya;
			if ( ! file_exists( $yol ) ) {
				continue; // Eksik isteğe bağlı dosyalar (ör. dil) için gürültü yapma.
			}
			$ozet = md5_file( $yol );
			if ( $ozet !== $hash ) {
				// Barındırıcılar çoğu kez İngilizce paketi kurup site dilini sonradan
				// değiştirir; o durumda version.php gibi dosyalar yerel pakete uymaz
				// ama resmi İngilizce pakete uyar. İkisine de uymayan dosya değişmiştir.
				if ( null === $ingilizce ) {
					$ingilizce = 'en_US' === $locale ? array() : get_core_checksums( $wp_version, 'en_US' );
					$ingilizce = is_array( $ingilizce ) ? $ingilizce : array();
				}
				if ( isset( $ingilizce[ $dosya ] ) && $ozet === $ingilizce[ $dosya ] ) {
					continue;
				}
				// Hostinger'ın ortak çekirdekli planı wp-load.php'ye yalnızca bu ifadeyi ekler.
				// İfade çıkarılınca dosyanın kalanı resmi özete birebir uymalıdır.
				if ( 'wp-load.php' === $dosya ) {
					$sade = md5( str_replace( "defined( 'H5G_ABSPATH' ) ? H5G_ABSPATH : ", '', (string) file_get_contents( $yol ) ) );
					if ( $sade === $hash || ( isset( $ingilizce[ $dosya ] ) && $sade === $ingilizce[ $dosya ] ) ) {
						continue;
					}
				}
				if ( $degisen < $limit ) {
					WPGK_Logger::kaydet( 'dosya', 'cekirdek_dosya_degisti', 'Çekirdek dosya resmi sürümden farklı (enjeksiyon şüphesi): ' . $dosya, 'kritik' );
				}
				$degisen++;
			}
		}

		if ( $degisen > $limit ) {
			WPGK_Logger::kaydet( 'dosya', 'cekirdek_butunluk_ozet', sprintf( 'Toplam %d çekirdek dosya resmi sürümden farklı. Çekirdeği yeniden yüklemeniz önerilir.', $degisen ), 'kritik' );
		} elseif ( 0 === $degisen ) {
			WPGK_Logger::kaydet( 'dosya', 'cekirdek_butunluk_temiz', 'Çekirdek dosya bütünlüğü doğrulandı (değişiklik yok).', 'bilgi' );
		}
	}

	/**
	 * WordPress çekirdek klasör yapısını doğrular (yapı koruması).
	 */
	public function yapi_kontrol() {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		if ( empty( $ayarlar['yapi_korumasi'] ) ) {
			return;
		}

		$cekirdek = array( 'wp-admin', 'wp-includes', WP_CONTENT_DIR );
		$kok      = untrailingslashit( ABSPATH );

		foreach ( array( 'wp-admin', 'wp-includes' ) as $dir ) {
			if ( ! is_dir( $kok . DIRECTORY_SEPARATOR . $dir ) ) {
				WPGK_Logger::kaydet( 'dosya', 'yapi_bozuk', 'Çekirdek WordPress klasörü eksik/bozuk: ' . $dir, 'kritik' );
			}
		}
		if ( ! is_dir( WP_CONTENT_DIR ) ) {
			WPGK_Logger::kaydet( 'dosya', 'yapi_bozuk', 'wp-content klasörü bulunamadı.', 'kritik' );
		}
	}

	/**
	 * Zararlı bir KÖK KLASÖRÜ kalıcı olarak silmek yerine karantinaya taşır.
	 *
	 * Neden: kalıcı özyinelemeli silme, yanlış pozitifte geri dönüşü olmayan veri
	 * kaybı demektir (ör. sitenin meşru "/page" veya "/2024" klasörü). Tek bir
	 * rename() ile klasör web kökünden çıkarılır (spam artık sunulmaz) ama
	 * uploads altındaki, erişimi tamamen kapalı karantina klasöründe saklanır.
	 *
	 * @return bool Başarılıysa true.
	 */
	protected static function klasor_karantinaya_al( $hedef ) {
		$kok    = realpath( untrailingslashit( ABSPATH ) );
		$gercek = realpath( $hedef );
		if ( false === $kok || false === $gercek || ! is_dir( $gercek ) ) {
			return false;
		}
		// Yalnızca ABSPATH'in DOĞRUDAN alt klasörü (symlink/üst dizin kaçışı engeli).
		if ( dirname( $gercek ) !== $kok ) {
			return false;
		}
		if ( in_array( basename( $gercek ), array( 'wp-admin', 'wp-content', 'wp-includes' ), true ) ) {
			return false;
		}

		$kdir = self::karantina_dizini();
		if ( '' === $kdir ) {
			return false;
		}
		$hedef_yol = $kdir . '/' . gmdate( 'Ymd-His' ) . '-' . wp_generate_password( 6, false ) . '-klasor-' . basename( $gercek );
		return @rename( $gercek, $hedef_yol );
	}
}
