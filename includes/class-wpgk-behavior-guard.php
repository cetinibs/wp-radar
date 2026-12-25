<?php
/**
 * Davranış analizi, 1. bölüm: trafik özetini toplar ve onaylanmış kuralları uygular.
 *
 * Tek tek zararsız görünen istekler birlikte bir saldırı olabilir: yüzlerce IP önce
 * hassas dosya adlarını yoklar, sonra birkaç açık dener, sonra parola dener. Bunu
 * görmek için istekler 10 dakikalık dilimlerde özetlenir; WPGK_Behavior_Analysis bu
 * özeti sitenin kendi normaliyle karşılaştırır ve gerekirse süreli bir kural önerir.
 *
 *  - Toplama  : şüpheli istekler hep, normal istekler örneklenerek yazılır. Örneğe
 *               girmeyen sayfa görüntülemesi veritabanına HİÇ yazmaz.
 *  - Gizlilik : IP yazılmaz, yalnızca anahtarlı özeti (HMAC) tutulur. Sorgu dizesi
 *               atılır; yoldaki sayı, e-posta ve belirteç benzeri parçalar maskelenir.
 *  - Uygulama : kural ancak yönetici onaylarsa çalışır ve süresi dolunca kalkar.
 *
 * Toplama, geçmişte deneme ve uygulama AYNI ozellikler() çıktısını kullanır; yoksa
 * denenen kural ile uygulanan kural farklı istekleri yakalayabilirdi.
 *
 * SINIR: Önbellekten sunulan sayfalar PHP'ye ulaşmadığı için görülmez.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WPGK_Behavior_Guard {

	const TABLO        = 'wpgk_trafik';
	const DILIM_SN     = 600;   // Bir dilimin uzunluğu: 10 dakika.
	const SUPHELI_KOTA = 2000;  // Dilim başına en çok yeni şüpheli satır.
	const NORMAL_KOTA  = 300;   // Dilim başına en çok yeni normal satır.
	const ORTAK_IP     = 'ortak'; // Tek ziyaretçiye bağlanamayan adresler.

	const KURAL_SECENEK = 'wpgk_davranis_kurallar';
	const DURUM_SECENEK = 'wpgk_davranis_durum';

	/** Normal sayılan sınıflar; kural denemesinde "zarar görecek" trafik bunlardır. */
	protected static $normal_turler = array( 'normal', 'gonderim', 'giris_basarili' );

	/** Bu isteğin özellikleri (bir kez hesaplanır). */
	protected static $ozellik = null;

	/** Bu istekte görülen işaretler: giris_hata, giris_basarili, sifirlama, saldiri, kesif. */
	protected static $isaret = array();

	public function __construct() {
		if ( ! self::aktif() ) {
			return;
		}
		// Sürü engelinden sonra, imza taramasından (0) önce.
		add_action( 'init', array( $this, 'kural_uygula' ), -1 );

		add_action( 'wpgk_olay', array( $this, 'olay_isaretle' ), 10, 3 );
		add_action( 'wp_login_failed', array( $this, 'giris_hatasi_isaretle' ), 20, 2 );
		add_action( 'wp_login', array( $this, 'giris_basarisi_isaretle' ), 1 );
		add_action( 'lostpassword_post', array( $this, 'sifirlama_isaretle' ), 1 );
		add_action( 'shutdown', array( $this, 'topla' ), 100 );
	}

	/**
	 * Ayar anahtarı 3.1.0 yükseltmesinde tablodan SONRA eklenir; anahtar yoksa
	 * tablo da olmayabilir ve hiçbir şey yazılmaz.
	 */
	public static function aktif() {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		return ! empty( $ayarlar['davranis_analizi'] );
	}

	public static function tablo() {
		global $wpdb;
		return $wpdb->prefix . self::TABLO;
	}

	public static function normal_turler() {
		return self::$normal_turler;
	}

	public static function dilim( $zaman = null ) {
		return (int) floor( ( null === $zaman ? time() : (int) $zaman ) / self::DILIM_SN );
	}

	/* ===================== İSTEĞİN ÖZELLİKLERİ ===================== */

	/**
	 * İsteğin kural yazılabilen özellikleri. Yalnızca isteğin BAŞINDA bilinen
	 * bilgiler kullanılır; yanıt kodu gibi sonradan belli olanlar kural koşulu olamaz.
	 *
	 * @return array ua_ozet, ua, yontem, kalip, kapsam
	 */
	public static function ozellikler() {
		if ( null === self::$ozellik ) {
			$yol    = WPGK_Logger::istek_yolu();
			$ham_ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? trim( (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Yalnızca özeti alınır; gösterilen metin aşağıda temizlenir.
			$yontem = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';

			self::$ozellik = array(
				'ua_ozet' => self::ua_ozeti( $ham_ua ),
				'ua'      => substr( trim( preg_replace( '/[^\x20-\x7E]+/', ' ', sanitize_text_field( $ham_ua ) ) ), 0, 160 ),
				'yontem'  => substr( $yontem, 0, 8 ),
				'kalip'   => self::yol_kalibi( $yol ),
				'kapsam'  => self::kapsam( $yol ),
			);
		}
		return self::$ozellik;
	}

	/**
	 * Tarayıcı kimliğinin özeti. Gerçek tarayıcıların her zaman gönderdiği üç
	 * başlığın varlığı da katılır: kendini Chrome diye tanıtan bir betik çoğu zaman
	 * bunları göndermez ve böylece gerçek Chrome kullanıcılarından ayrılır.
	 */
	protected static function ua_ozeti( $ua ) {
		$iz = '';
		foreach ( array( 'HTTP_ACCEPT_LANGUAGE', 'HTTP_SEC_FETCH_MODE', 'HTTP_SEC_CH_UA' ) as $baslik ) {
			$iz .= empty( $_SERVER[ $baslik ] ) ? '0' : '1';
		}
		return substr( hash( 'sha256', $iz . '|' . $ua ), 0, 16 );
	}

	/**
	 * Yolu, kişisel veri ve belirteç taşımayan bir kalıba indirger:
	 * /siparis/18422/ yolu /siparis/#/ olur; belirteç taşıyan parçanın yerine yıldız yazılır.
	 */
	public static function yol_kalibi( $yol ) {
		$parcalar = explode( '/', (string) $yol );
		$cikti    = array();
		foreach ( array_slice( $parcalar, 0, 8 ) as $i => $p ) {
			$onceki = $i > 1 ? strtolower( $parcalar[ $i - 2 ] . '/' . $parcalar[ $i - 1 ] ) : '';
			if ( self::belirtec_mi( $p ) || ( 'mcp/v1' === $onceki && '' !== $p ) ) {
				$cikti[] = '*';
				continue;
			}
			$cikti[] = preg_match( '/^v\d{1,2}$/', $p ) ? $p : preg_replace( '/\d+/', '#', strtolower( $p ) );
		}
		$kalip = implode( '/', $cikti ) . ( count( $parcalar ) > 8 ? '/*' : '' );
		return '' === $kalip ? '/' : substr( $kalip, 0, 120 );
	}

	/**
	 * Yol parçası bir e-posta, UUID ya da erişim belirteci gibi mi görünüyor?
	 */
	protected static function belirtec_mi( $p ) {
		if ( false !== strpos( $p, '@' ) || false !== stripos( $p, '%40' ) || preg_match( '/^[0-9a-f-]{24,}$/i', $p ) ) {
			return true;
		}
		foreach ( preg_split( '/[-_.]/', $p ) as $kelime ) {
			if ( strlen( $kelime ) >= 32
				|| ( strlen( $kelime ) >= 16 && preg_match( '/[a-z]/i', $kelime ) && ( preg_match( '/\d/', $kelime ) || ( preg_match( '/[a-z]/', $kelime ) && preg_match( '/[A-Z]/', $kelime ) ) ) ) ) {
				// Yüzde kodlu Türkçe/Arapça/Kiril yollar uzun ve rakamlıdır ama belirteç değildir.
				return false === strpos( $kelime, '%' );
			}
		}
		return false;
	}

	/**
	 * İsteğin hedef sınıfı: giris | xmlrpc | ozel | rest | kesif | diger.
	 * "ozel" için hiçbir zaman engel kuralı önerilmez: ana sayfa, yönetim, AJAX, ödeme bildirimi.
	 */
	protected static function kapsam( $yol ) {
		$cozuk = strtolower( rawurldecode( (string) $yol ) );
		// Aşağıdaki ayrıcalıklar yalnızca WordPress'in o ucu GERÇEKTEN sunduğu adrese
		// tanınır. Yolun herhangi bir yerine ya da bir parametreye bakılsaydı, saldırgan
		// isteğine "?wc-api=x" ekleyerek onaylanmış her kuraldan kaçabilirdi.
		$ana    = rtrim( strtolower( (string) wp_parse_url( home_url( '/' ), PHP_URL_PATH ) ), '/' );
		$goreli = '' === $ana || 0 === strpos( $cozuk, $ana . '/' ) ? (string) substr( $cozuk, strlen( $ana ) ) : $cozuk;
		$goreli = preg_replace( '#^/index\.php(?=/|$)#', '', $goreli );
		$sayfa = isset( $GLOBALS['pagenow'] ) ? $GLOBALS['pagenow'] : '';
		if ( 'wp-login.php' === $sayfa ) {
			return 'giris';
		}
		if ( ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) || '/xmlrpc.php' === $goreli ) {
			return 'xmlrpc';
		}
		// Doğrudan çağrılan, sunucuda GERÇEKTEN var olan bir betik (bir eklentinin ödeme
		// bildirimi gibi). Seyrek çağrıldığı için denemede görünmeyebilir; kural yazılmaz.
		if ( 'index.php' !== $sayfa ) {
			return 'ozel';
		}
		// WooCommerce'in ?wc-api= ve ?wc-ajax= uçları ana sayfa adresinde çalışır; o da aşağıda ayrılır.
		if ( is_admin() || 0 === strpos( $goreli, '/wc-api/' ) ) {
			return 'ozel';
		}
		if ( ! empty( $_GET['rest_route'] ) || 0 === strpos( $goreli . '/', '/' . strtolower( rest_get_url_prefix() ) . '/' ) ) { // phpcs:ignore WordPress.Security.NonceVerification -- Yalnızca parametrenin varlığına bakılır.
			return 'rest';
		}
		if ( '' === trim( $goreli, '/' ) || $cozuk === $ana ) {
			return 'ozel';
		}
		return self::kesif_yolu_mu( $cozuk ) ? 'kesif' : 'diger';
	}

	/**
	 * Sıradan bir ziyaretçinin istemeyeceği, tarama araçlarının yokladığı bir yol mu?
	 */
	public static function kesif_yolu_mu( $yol ) {
		return (bool) preg_match(
			'#/\.(env|git|svn|hg|aws|ssh|vscode|idea|ds_store|htpasswd|npmrc|docker)'
			. '|/(wp-config|configuration|config|settings|database|db|dump|backup|backups|yedek|site|www|public_html)[^/]*\.(bak|old|orig|save|swp|txt|sql|zip|tar|gz|tgz|rar|7z|php~|inc)$'
			. '|\.(sql|bak|old|swp|php~|php\.\w+)$'
			. '|/(phpmyadmin|pma|adminer|phpinfo|info|test|shell|cmd|wso|alfa|upload|uploader|filemanager)[^/]*\.php$'
			. '|/(phpmyadmin|pma|myadmin|vendor/phpunit|cgi-bin|actuator|solr|telescope|_ignition|hnap1|boaform)(/|$)'
			. '|/wp-content/(plugins|themes|mu-plugins)/.*\.(php|txt|md|json|log)$'
			. '|/wp-(includes|admin)/.*\.php$'
			. '|/(readme\.html|license\.txt|debug\.log|error_log|wp-config\.php)$#',
			(string) $yol
		);
	}

	/**
	 * Arama motoru gibi, engellenmesi siteye zarar verecek bir kimlik mi? Kimlik
	 * taklit edilebilir; bu yüzden isteğe ayrıcalık vermez, yalnızca KURAL önerisini durdurur.
	 */
	public static function korunan_bot_mu( $ua ) {
		return (bool) preg_match( '/googlebot|google-inspectiontool|adsbot|mediapartners|storebot-google|bingbot|yandex(bot|images)|duckduckbot|applebot|baiduspider|slurp|facebookexternalhit|facebot|twitterbot|linkedinbot|whatsapp|telegrambot|jetpack|wordpress/i', (string) $ua );
	}

	/** Milyonlarca kişinin paylaştığı sıradan bir tarayıcı kimliği mi? */
	public static function tarayici_mi( $ua ) {
		return (bool) preg_match( '#^Mozilla/5\.0 .*(Chrome|CriOS|Firefox|FxiOS|Safari|Edg)/#', (string) $ua )
			&& ! preg_match( '#bot|crawl|spider|headless|python|curl|scan#i', (string) $ua );
	}

	/* ===================== İŞARETLER ===================== */

	/** Başka modüllerin bu istekte kaydettiği saldırı olayını sınıflandırır. */
	public function olay_isaretle( $modul, $olay, $seviye ) {
		if ( ! in_array( $modul, array( 'exploit', 'ai' ), true ) || 'bilgi' === $seviye ) {
			return;
		}
		if ( in_array( $olay, array( 'author_enum', 'rest_kullanici_enum' ), true ) ) {
			self::$isaret['kesif'] = true;
		} elseif ( 'ajan_parola_hatasi' === $olay ) {
			self::$isaret['giris_hata'] = true;
		} elseif ( ! in_array( $olay, array( 'yetkisiz_kurulum', 'bos_ua_post', 'ai_yorum_enjeksiyon' ), true ) ) {
			self::$isaret['saldiri'] = true;
		}
	}

	public function giris_hatasi_isaretle( $kullanici_adi, $hata = null ) {
		if ( ! is_wp_error( $hata ) || 'wpgk_pow' !== $hata->get_error_code() ) {
			self::$isaret['giris_hata'] = true;
		}
	}

	public function giris_basarisi_isaretle() {
		self::$isaret['giris_basarili'] = true;
	}

	public function sifirlama_isaretle() {
		self::$isaret['sifirlama'] = true;
	}

	/* ===================== TOPLAMA ===================== */

	/**
	 * İsteğin sınıfı; kaydedilmeyecekse ''.
	 */
	protected static function siniflandir( $o, $kod ) {
		foreach ( array( 'giris_basarili', 'giris_hata', 'sifirlama' ) as $i ) {
			if ( isset( self::$isaret[ $i ] ) ) {
				return $i;
			}
		}
		if ( 'xmlrpc' === $o['kapsam'] && 'POST' === $o['yontem'] ) {
			// Mobil uygulama gibi, kimliği doğrulanmış kullanım kural denemesinde görünmeli.
			return is_user_logged_in() ? 'giris_basarili' : 'xmlrpc';
		}
		foreach ( array( 'saldiri', 'kesif' ) as $i ) {
			if ( isset( self::$isaret[ $i ] ) ) {
				return $i;
			}
		}
		// Zaten engellenmiş istek (sürü, oran sınırı, kara liste, kural) yazılmaz:
		// yoksa koruma, saldırının veritabanı yükünü artırırdı.
		if ( WPGK_Util::engellendi_mi() ) {
			return '';
		}
		// Doğrulaması eksik giriş gibi, sonuçlanmamış form gönderimleri normal trafik değildir.
		if ( 'giris' === $o['kapsam'] && 'POST' === $o['yontem'] && $kod < 400 ) {
			return '';
		}
		if ( $kod >= 500 ) {
			return 'hata';
		}
		if ( $kod >= 400 ) {
			if ( 'giris' === $o['kapsam'] ) {
				return 'POST' === $o['yontem'] ? 'giris_hata' : '';
			}
			if ( 'rest' === $o['kapsam'] ) {
				return 'rest_red';
			}
			if ( 'kesif' === $o['kapsam'] ) {
				return 'kesif';
			}
			// Silinmiş bir görselin 404'ü gerçek ziyaretçilerden gelir; tarama belirtisi değildir.
			if ( preg_match( '/\.(jpe?g|png|gif|webp|avif|svg|ico|css|js|map|woff2?|ttf|eot|mp[34]|webm|pdf)$/', $o['kalip'] ) ) {
				return '';
			}
			return 404 === $kod || 410 === $kod ? 'kayip' : '';
		}
		return 'POST' === $o['yontem'] ? 'gonderim' : 'normal';
	}

	/**
	 * İsteği dilim özetine ekler (yanıt kodu belli olduktan sonra, shutdown'da).
	 */
	public function topla() {
		if ( ( defined( 'DOING_CRON' ) && DOING_CRON ) || ( defined( 'WP_CLI' ) && WP_CLI ) || 'cli' === PHP_SAPI ) {
			return;
		}
		$o   = self::ozellikler();
		$kod = (int) http_response_code();
		if ( 'rest' === $o['kapsam'] && self::kimlikli_istemci_mi() ) {
			// Uygulama parolasıyla bağlanan otomasyon, kuralların uygulandığı anda henüz
			// tanınmaz ve muaf tutulamaz. Kaydı tutulur ki ona takılacak kural önerilmesin.
			self::yaz( $o, 'normal', $kod, 1, true, 'dav_b_' );
			return;
		}
		$tur = self::siniflandir( $o, $kod );
		if ( '' === $tur ) {
			return;
		}

		$normal = in_array( $tur, self::$normal_turler, true );
		$agirlik = 1;
		if ( $normal && 'giris_basarili' !== $tur ) {
			$agirlik = self::ornek_orani();
			if ( $agirlik > 1 && 1 !== wp_rand( 1, $agirlik ) ) {
				return;
			}
		}

		$uye = is_user_logged_in();
		if ( ( $uye && 'giris_basarili' !== $tur && current_user_can( 'edit_posts' ) ) || WPGK_Login_Security::beyaz_listede_mi() ) {
			return;
		}
		// Girişin ayrı kotası vardır: sayfa isteği yağdıran saldırgan, kendi başarılı
		// girişinin kaydedilmesini önleyemesin.
		self::yaz( $o, $tur, $kod, $agirlik, $uye, 'giris_basarili' === $tur ? 'dav_b_' : ( $normal ? 'dav_n_' : 'dav_s_' ) );
	}

	/** İstek, Authorization başlığıyla GEÇERLİ bir kullanıcı olarak mı yapıldı? */
	protected static function kimlikli_istemci_mi() {
		return ( ! empty( $_SERVER['PHP_AUTH_USER'] ) || ! empty( $_SERVER['HTTP_AUTHORIZATION'] ) || ! empty( $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ) )
			&& is_user_logged_in();
	}

	/** Normal isteklerin kaçta biri yazılsın? Çözümleme görevi trafiğe göre ayarlar. */
	protected static function ornek_orani() {
		$durum = get_option( self::DURUM_SECENEK, array() );
		return isset( $durum['oran'] ) ? max( 1, min( 500, (int) $durum['oran'] ) ) : 5;
	}

	protected static function yaz( $o, $tur, $kod, $agirlik, $uye, $kota ) {
		global $wpdb;
		$dilim = self::dilim();
		$sinir = 'dav_n_' === $kota ? self::NORMAL_KOTA : self::SUPHELI_KOTA;
		$kota .= $dilim;
		// Normal ve şüpheli kotası ayrıdır: istek seli, kuralın deneneceği normal
		// örnekleri dışarıda bırakamasın.
		if ( WPGK_Logger::sayac_oku( $kota ) >= $sinir ) {
			return;
		}
		$ip    = self::ip_ozeti( WPGK_Logger::ip_al() );
		$tablo = self::tablo();
		$durum = (int) floor( $kod / 100 );
		$ozet  = md5( implode( '|', array( $ip, $o['ua_ozet'], $tur, $o['yontem'], $o['kalip'], $o['kapsam'], $durum, $uye ? 1 : 0 ) ) );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Tablo adı sabittir.
		$sonuc = $wpdb->query(
			$wpdb->prepare(
				"INSERT INTO {$tablo} (dilim, ozet, tur, ip, ua_ozet, ua, yontem, kalip, kapsam, durum, uye, adet)
				VALUES (%d, %s, %s, %s, %s, %s, %s, %s, %s, %d, %d, %d)
				ON DUPLICATE KEY UPDATE adet = adet + %d",
				$dilim,
				$ozet,
				$tur,
				$ip,
				$o['ua_ozet'],
				$o['ua'],
				$o['yontem'],
				$o['kalip'],
				$o['kapsam'],
				$durum,
				$uye ? 1 : 0,
				$agirlik,
				$agirlik
			)
		);
		// phpcs:enable
		// Yeni satırda 1, var olan satır artırıldığında 2 döner.
		if ( 1 === $sonuc ) {
			WPGK_Logger::sayac_arttir( $kota, 2 * self::DILIM_SN );
		}
	}

	/**
	 * IP yerine saklanan anahtarlı özet. Tek ziyaretçiye bağlanamayan istekler ortak
	 * bir değer alır: CDN/proxy adresleri ve başka bir sayfanın, ziyaretçinin
	 * tarayıcısına yaptırdığı istekler. Böylece kimse bu isteklerden sorumlu tutulmaz.
	 */
	public static function ip_ozeti( $ip ) {
		if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) || '0.0.0.0' === $ip || WPGK_Swarm_Guard::ortak_adres_mi( $ip ) || WPGK_Util::tarayici_alt_istegi_mi() ) {
			return self::ORTAK_IP;
		}
		return substr( hash_hmac( 'sha256', 'wpgk_trafik|' . $ip, wp_salt( 'auth' ) ), 0, 16 );
	}

	/* ===================== KURALLAR ===================== */

	/**
	 * Süresi dolmamış kurallar.
	 *
	 * @param bool $taze Listeyi DEĞİŞTİRECEK olan, önbelleği atlayıp güncel hâlini okur.
	 */
	public static function kurallar( $taze = false ) {
		if ( $taze ) {
			wp_cache_delete( 'alloptions', 'options' );
			wp_cache_delete( self::KURAL_SECENEK, 'options' );
		}
		$kurallar = get_option( self::KURAL_SECENEK, array() );
		$etkin    = array();
		foreach ( is_array( $kurallar ) ? $kurallar : array() as $id => $k ) {
			if ( isset( $k['bitis'], $k['kosul'], $k['eylem'] ) && $k['bitis'] > time() ) {
				$etkin[ $id ] = $k;
			}
		}
		return $etkin;
	}

	/**
	 * İstek kuralın bütün koşullarına uyuyor mu? Koşulsuz kural hiçbir şeyle eşleşmez.
	 */
	public static function kosul_uyar_mi( $kosul, $o ) {
		if ( ! is_array( $kosul ) || ! $kosul ) {
			return false;
		}
		foreach ( $kosul as $alan => $deger ) {
			if ( ! isset( $o[ $alan ] ) || $o[ $alan ] !== $deger ) {
				return false;
			}
		}
		return true;
	}

	/** Kural bu ziyaretçiye uygulanmaz mı? */
	protected static function muaf_mi() {
		return ( defined( 'DOING_CRON' ) && DOING_CRON ) || ( defined( 'WP_CLI' ) && WP_CLI )
			|| ( is_user_logged_in() && current_user_can( 'edit_posts' ) )
			|| WPGK_Login_Security::beyaz_listede_mi();
	}

	/**
	 * Onaylanmış engel kurallarını uygular.
	 */
	public function kural_uygula() {
		$kurallar = self::kurallar();
		if ( ! $kurallar ) {
			return;
		}
		$o = self::ozellikler();
		// Giriş ve özel uçlar hiçbir zaman 403 ile kapatılmaz: site sahibi kilitlenmesin.
		if ( in_array( $o['kapsam'], array( 'giris', 'ozel' ), true ) ) {
			return;
		}
		foreach ( $kurallar as $id => $k ) {
			if ( 'engelle' !== $k['eylem'] || ! self::kosul_uyar_mi( $k['kosul'], $o ) ) {
				continue;
			}
			if ( self::muaf_mi() ) {
				return;
			}
			WPGK_Logger::sayac_arttir( 'dkural_' . $id, max( 60, $k['bitis'] - time() ) );
			WPGK_Util::engel_yaniti( 403, __( 'Bu istek, site yöneticisinin onayladığı geçici bir güvenlik kuralıyla engellendi.', 'ck-radar-security' ), max( 60, $k['bitis'] - time() ) );
		}
	}

	/**
	 * Onaylanmış bir kural giriş formunda tarayıcı doğrulaması istiyor mu?
	 * (Formu ve doğrulamayı WPGK_Swarm_Guard yürütür.)
	 */
	public static function giris_dogrulama_mi() {
		if ( ! self::aktif() ) {
			return false;
		}
		foreach ( self::kurallar() as $k ) {
			if ( 'dogrula' === $k['eylem'] ) {
				return true;
			}
		}
		return false;
	}
}
