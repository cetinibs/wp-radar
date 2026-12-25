<?php
/**
 * Sürü koruması: çok sayıda IP'ye dağılmış, her biri az istek gönderen otomatik
 * saldırılara (AI ajan sürüsü, botnet) karşı savunma.
 *
 * IP başına sınırlar bu saldırıyı görmez: 500 IP'nin üçer denemesi 1500 denemedir
 * ama hiçbir IP eşiğe ulaşmaz. Bu modül aynı olayları üç düzeyde daha sayar:
 *
 *  - IP       : kısa sürede çok sayıda SALDIRI olayı üreten IP kısa süre engellenir.
 *  - IP bloğu : aynı /24 (IPv6 /64) içindeki en az üç IP birlikte eşiği aşarsa blok
 *               engellenir. Başarısız girişler yalnızca girişi kapatır, siteyi değil.
 *  - Site     : toplam eşik aşılırsa "kuşatma modu" açılır.
 *
 * Kuşatma modu HİÇ KİMSEYİ toptan engellemez. Aksi halde saldırgan, birkaç hatalı
 * istekle site sahibini kendi sitesinden kilitleyebilirdi. Bunun yerine giriş, kayıt
 * ve şifre sıfırlama formları tarayıcıdan küçük bir hesaplama (proof-of-work) ister:
 * insan için bir saniyeden kısa, binlerce deneme yapan sürü için pahalıdır.
 *
 * Sayaçlar yalnızca hassas uçlarda yazılır; normal sayfa görüntülemesi veritabanına
 * yazma yapmaz (aksi halde koruma, saldırının yükünü artırırdı).
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WPGK_Swarm_Guard {

	const PENCERE_SN     = 600;   // Olayların sayıldığı pencere: 10 dakika.
	const ENGEL_SN       = 1800;  // IP / blok engeli ve kuşatma modu süresi: 30 dakika.
	const IP_OLAY_ESIK   = 10;    // Tek IP'nin pencere içindeki saldırı olayı sınırı.
	const BLOK_IP_ESIK   = 3;     // Blok engeli için gereken en az farklı IP.
	const SITE_IP_ESIK   = 5;     // Kuşatma modu için gereken en az farklı IP.
	const POW_OMUR_SN    = 900;   // Hesaplama sorusunun geçerlilik süresi.

	/** Kuşatma durumu (istek başına bir kez okunur). */
	protected static $kusatma = null;

	public function __construct() {
		if ( ! self::aktif() ) {
			return;
		}
		// İmza taramasından (0) önce: engellenmiş IP günlüğe yazmaya devam etmesin.
		add_action( 'init', array( $this, 'engel_uygula' ), -1 );

		// Olay sayımı.
		add_action( 'wpgk_olay', array( $this, 'olay_say' ), 10, 3 );
		add_action( 'wp_login_failed', array( $this, 'giris_hatasi_say' ), 20, 2 );

		// Giriş denetimi: parola denetimi 20'de çalışır ve önceki hataları ezer, bu
		// yüzden ondan sonra karar verilir. Parola doğru olsa da olmasa da aynı mesaj döner.
		add_filter( 'authenticate', array( $this, 'giris_denetle' ), 51, 2 );

		// Kuşatma modunda formlara hesaplama sorusu ekle.
		add_action( 'login_form', array( $this, 'pow_alani' ) );
		add_action( 'register_form', array( $this, 'pow_alani' ) );
		add_action( 'lostpassword_form', array( $this, 'pow_alani' ) );
		add_filter( 'registration_errors', array( $this, 'kayit_denetle' ), 5 );
		add_action( 'lostpassword_post', array( $this, 'sifirlama_denetle' ), 0 );

		// Yorum seli.
		add_filter( 'pre_comment_approved', array( $this, 'yorum_seli' ), 98, 2 );
	}

	public static function aktif() {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		return ! empty( $ayarlar['suru_koruma'] );
	}

	protected static function esik( $anahtar, $varsayilan ) {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		return max( 10, (int) ( isset( $ayarlar[ $anahtar ] ) ? $ayarlar[ $anahtar ] : $varsayilan ) );
	}

	/**
	 * Bu isteğin IP'si güvenle sayılabilir mi?
	 *
	 * Site bir CDN / ters proxy arkasındaysa ve gerçek ziyaretçi IP'si çözülemiyorsa
	 * REMOTE_ADDR bütün ziyaretçiler için ortaktır; onu engellemek siteyi herkese
	 * kapatır. Bu durumda yalnızca site düzeyi (engellemeyen) koruma çalışır.
	 */
	protected static function ip_sayilabilir_mi( $ip ) {
		if ( ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
			return (bool) apply_filters( 'wpgk_yerel_ip_say', false, $ip );
		}
		return ! WPGK_Logger::vekil_adresi_mi( $ip );
	}

	/**
	 * İstek, tanımadığımız bir CDN / proxy üzerinden mi gelmiş görünüyor?
	 *
	 * Bir proxy başlığı varsa ve REMOTE_ADDR'dan farklı bir adres taşıyorsa, REMOTE_ADDR
	 * büyük olasılıkla ortak bir proxy adresidir. Listenin TAMAMINA bakılır: ilk adresi
	 * ziyaretçi uydurabilir. Başlık sahte olabilir, o yüzden yalnızca YENİ engel
	 * koymaktan kaçınmak için kullanılır; konmuş bir engeli kaldırmaz. Başlığı uyduran
	 * saldırgan ağ engelinden kaçar ama istekleri yine reddedilir ve kuşatma sayımına girer.
	 */
	public static function ortak_adres_mi( $ip ) {
		if ( WPGK_Logger::vekil_adresi_mi( $ip ) ) {
			return true;
		}
		// Tanınan bir proxy'nin bildirdiği gerçek ziyaretçi adresi ortak değildir.
		if ( ! isset( $_SERVER['REMOTE_ADDR'] ) || trim( sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) ) !== $ip ) {
			return false;
		}
		if ( ! empty( $_SERVER['HTTP_VIA'] ) || ! empty( $_SERVER['HTTP_FORWARDED'] ) ) {
			return true;
		}
		foreach ( array( 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP', 'HTTP_CF_CONNECTING_IP', 'HTTP_TRUE_CLIENT_IP', 'HTTP_CLIENT_IP' ) as $baslik ) {
			$deger = isset( $_SERVER[ $baslik ] ) ? sanitize_text_field( wp_unslash( $_SERVER[ $baslik ] ) ) : '';
			foreach ( array_filter( array_map( 'trim', explode( ',', $deger ) ) ) as $adres ) {
				if ( $adres !== $ip ) {
					return true;
				}
			}
		}
		return false;
	}

	/* ===================== SAYIM ===================== */

	/**
	 * Saldırı niteliğindeki olayları sayar (WPGK_Logger::kaydet tetikler).
	 */
	public function olay_say( $modul, $olay, $seviye ) {
		if ( ! in_array( $modul, array( 'exploit', 'ai' ), true ) || 'bilgi' === $seviye ) {
			return;
		}
		// Meşru kullanıcının da üretebileceği olaylar sayılmaz.
		if ( in_array( $olay, array( 'yetkisiz_kurulum', 'bos_ua_post', 'ai_yorum_enjeksiyon', 'author_enum', 'rest_kullanici_enum' ), true ) ) {
			return;
		}
		$this->say( 'o', true );
	}

	public function giris_hatasi_say( $kullanici_adi, $hata = null ) {
		// Yalnızca hesaplama doğrulaması eksik olan deneme parola denemesi sayılmaz.
		if ( ! is_wp_error( $hata ) || 'wpgk_pow' !== $hata->get_error_code() ) {
			$this->say( 'g', false );
		}
	}

	/**
	 * Bir olayı IP, blok ve site düzeyinde sayar; aşılan eşiğin önlemini uygular.
	 *
	 * @param string $tur        Sayaç öneki ("o" saldırı olayı, "g" başarısız giriş).
	 * @param bool   $site_engeli Blok eşiği siteyi mi (true) yalnızca girişi mi kapatır.
	 */
	protected function say( $tur, $site_engeli ) {
		if ( ( function_exists( 'wp_doing_cron' ) && wp_doing_cron() ) || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return;
		}
		$ip = WPGK_Logger::ip_al();
		if ( WPGK_Login_Security::beyaz_listede_mi( $ip ) ) {
			return;
		}

		$ip_sayisi = WPGK_Logger::sayac_arttir( $tur . 'ip_' . md5( $ip ), self::PENCERE_SN );
		$ilk       = 1 === $ip_sayisi;

		// Başka bir sayfanın ziyaretçinin tarayıcısına yaptırdığı istek ağ engeli doğurmaz.
		$kandirilmis = $site_engeli && WPGK_Util::tarayici_alt_istegi_mi();
		if ( self::ip_sayilabilir_mi( $ip ) && ! self::ortak_adres_mi( $ip ) && ! $kandirilmis ) {
			$blok        = WPGK_Util::ip_blogu( $ip );
			$blok_md     = md5( $blok );
			$blok_sayisi = WPGK_Logger::sayac_arttir( $tur . 'bl_' . $blok_md, self::PENCERE_SN );
			$farkli      = $ilk
				? WPGK_Logger::sayac_arttir( $tur . 'bf_' . $blok_md, self::PENCERE_SN )
				: WPGK_Logger::sayac_oku( $tur . 'bf_' . $blok_md );

			if ( $site_engeli && $ip_sayisi >= self::IP_OLAY_ESIK ) {
				$this->engelle( 'engel_' . md5( $ip ), 'suru_ip_engel', sprintf( 'IP %s, 10 dakikada %d saldırı olayı üretti; 30 dakika engellendi.', $ip, $ip_sayisi ), 'uyari' );
			}
			if ( $blok_sayisi >= self::esik( 'suru_blok_esik', 25 ) && $farkli >= self::BLOK_IP_ESIK ) {
				$this->engelle(
					( $site_engeli ? 'engel_' : 'girisblok_' ) . $blok_md,
					$site_engeli ? 'suru_blok_engel' : 'suru_giris_blok',
					sprintf( '%s bloğundaki %d IP birlikte %d %s üretti; blok 30 dakika %s.', $blok, $farkli, $blok_sayisi, $site_engeli ? 'saldırı olayı' : 'başarısız giriş', $site_engeli ? 'engellendi' : 'girişe kapatıldı' ),
					'kritik'
				);
			}
		}

		// Hem saldıran hem hatalı giriş yapan bir adres site düzeyinde tek adres sayılır.
		$site_ilk    = 1 === WPGK_Logger::sayac_arttir( 'suru_adres_' . md5( $ip ), self::PENCERE_SN );
		$site_ip     = $site_ilk ? WPGK_Logger::sayac_arttir( 'suru_ip', self::PENCERE_SN ) : WPGK_Logger::sayac_oku( 'suru_ip' );
		$site_sayisi = WPGK_Logger::sayac_arttir( 'suru_site', self::PENCERE_SN );
		if ( $site_sayisi >= self::esik( 'suru_site_esik', 30 ) && $site_ip >= self::SITE_IP_ESIK ) {
			$this->engelle( 'kusatma', 'suru_kusatma', sprintf( 'Dağıtık saldırı: 10 dakikada %d IP toplam %d saldırı/başarısız giriş üretti. Kuşatma modu 30 dakika açık; giriş formları hesaplama doğrulaması istiyor.', $site_ip, $site_sayisi ), 'kritik' );
			self::$kusatma = true;
		}
	}

	/**
	 * Süreli bir engel işareti koyar; yalnızca ilk koyan istek kayıt düşer.
	 */
	protected function engelle( $anahtar, $olay, $mesaj, $seviye ) {
		if ( 1 === WPGK_Logger::sayac_arttir( $anahtar, self::ENGEL_SN ) ) {
			WPGK_Logger::kaydet( 'suru', $olay, $mesaj, $seviye );
		}
	}

	/* ===================== ENGELLER ===================== */

	/**
	 * Engellenmiş IP / bloktan gelen isteği reddeder. Tek dizinli sorgu yapar,
	 * yazma ve kayıt yapmaz.
	 */
	public function engel_uygula() {
		if ( ( defined( 'DOING_CRON' ) && DOING_CRON ) || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return;
		}
		if ( is_user_logged_in() && current_user_can( 'edit_posts' ) ) {
			return;
		}
		$ip = WPGK_Logger::ip_al();
		if ( ! self::ip_sayilabilir_mi( $ip ) || WPGK_Login_Security::beyaz_listede_mi( $ip ) ) {
			return;
		}
		if ( WPGK_Logger::sayac_oku( array( 'engel_' . md5( $ip ), 'engel_' . md5( WPGK_Util::ip_blogu( $ip ) ) ) ) > 0 ) {
			WPGK_Util::engel_yaniti( 403, __( 'Ağınızdan gelen saldırı trafiği nedeniyle erişim geçici olarak kapatıldı.', 'ck-radar-security' ), self::ENGEL_SN );
		}
	}

	/**
	 * Kuşatma modu açık mı?
	 */
	public static function kusatma_mi() {
		if ( null === self::$kusatma ) {
			self::$kusatma = self::aktif() && WPGK_Logger::sayac_oku( 'kusatma' ) > 0;
		}
		return self::$kusatma;
	}

	/**
	 * Girişe kapatılmış bloktan gelen ya da kuşatma modunda hesaplama doğrulaması
	 * taşımayan denemeyi reddeder.
	 */
	public function giris_denetle( $kullanici, $kullanici_adi = '' ) {
		if ( '' === (string) $kullanici_adi ) {
			return $kullanici; // Form gönderimi değil, sayfanın ilk açılışı.
		}
		$ip = WPGK_Logger::ip_al();
		if ( WPGK_Login_Security::beyaz_listede_mi( $ip ) ) {
			return $kullanici;
		}
		if ( self::ip_sayilabilir_mi( $ip ) && WPGK_Logger::sayac_oku( 'girisblok_' . md5( WPGK_Util::ip_blogu( $ip ) ) ) > 0 ) {
			return new WP_Error( 'wpgk_giris_blok', esc_html__( 'Ağınızdan çok fazla başarısız giriş yapıldı. Lütfen 30 dakika sonra tekrar deneyin.', 'ck-radar-security' ) );
		}
		if ( self::pow_gerekli_mi() && ! self::pow_dogrula() ) {
			return new WP_Error( 'wpgk_pow', esc_html( self::pow_mesaji() ) );
		}
		return $kullanici;
	}

	/* ===================== HESAPLAMA DOĞRULAMASI ===================== */

	/**
	 * Doğrulama yalnızca alanı çizebildiğimiz wp-login.php formlarında istenir;
	 * başka bir formda istemek o formu çalışmaz hale getirirdi.
	 */
	protected static function pow_gerekli_mi() {
		return isset( $GLOBALS['pagenow'] ) && 'wp-login.php' === $GLOBALS['pagenow']
			&& ( self::kusatma_mi() || WPGK_Behavior_Guard::giris_dogrulama_mi() )
			&& ! WPGK_Login_Security::beyaz_listede_mi();
	}

	protected static function pow_mesaji() {
		return __( 'Site şu an otomatik bir saldırı altında. Lütfen formu yeniden gönderin; tarayıcınız kısa bir doğrulama yapacak (JavaScript açık olmalı).', 'ck-radar-security' );
	}

	protected static function pow_imza( $govde ) {
		return hash_hmac( 'sha256', 'wpgk_pow|' . $govde, wp_salt( 'nonce' ) );
	}

	/**
	 * Forma imzalı soruyu ve çözücü betiği ekler. Soru sunucuda saklanmaz: form
	 * sayfasını tekrar tekrar açmak veritabanını dolduramaz.
	 */
	public function pow_alani() {
		if ( ! self::pow_gerekli_mi() ) {
			return;
		}
		$zorluk = max( 8, min( 22, (int) apply_filters( 'wpgk_pow_zorluk', 16 ) ) );
		$govde  = ( time() + self::POW_OMUR_SN ) . '.' . $zorluk . '.' . bin2hex( random_bytes( 12 ) );
		wp_enqueue_script( 'ck-radar-security-pow', WPGK_URL . 'assets/js/login-pow.js', array(), WPGK_VERSION, true );
		printf(
			'<input type="hidden" name="wpgk_pow_soru" value="%s" data-zorluk="%d" /><input type="hidden" name="wpgk_pow_yanit" value="" /><p class="wpgk-pow" role="status">%s</p>',
			esc_attr( $govde . '.' . self::pow_imza( $govde ) ),
			(int) $zorluk,
			esc_html__( 'Tarayıcı doğrulanıyor…', 'ck-radar-security' )
		);
	}

	/**
	 * Gönderilen çözümü doğrular. Her soru yalnızca bir kez kullanılabilir.
	 */
	public static function pow_dogrula() {
		// phpcs:disable WordPress.Security.NonceVerification -- Soru kendi HMAC imzasını taşır.
		$soru  = isset( $_POST['wpgk_pow_soru'] ) && is_string( $_POST['wpgk_pow_soru'] ) ? sanitize_text_field( wp_unslash( $_POST['wpgk_pow_soru'] ) ) : '';
		$yanit = isset( $_POST['wpgk_pow_yanit'] ) && is_string( $_POST['wpgk_pow_yanit'] ) ? sanitize_text_field( wp_unslash( $_POST['wpgk_pow_yanit'] ) ) : '';
		// phpcs:enable
		$parca = explode( '.', $soru );
		if ( 4 !== count( $parca ) || ! preg_match( '/^\d{1,12}$/', $yanit ) ) {
			return false;
		}
		$govde = $parca[0] . '.' . $parca[1] . '.' . $parca[2];
		if ( ! hash_equals( self::pow_imza( $govde ), $parca[3] ) || (int) $parca[0] < time() ) {
			return false;
		}
		$ozet  = hash( 'sha256', $soru . ':' . $yanit, true );
		$bitler = '';
		for ( $i = 0; $i < 3; $i++ ) {
			$bitler .= str_pad( decbin( ord( $ozet[ $i ] ) ), 8, '0', STR_PAD_LEFT );
		}
		if ( strspn( $bitler, '0' ) < (int) $parca[1] ) {
			return false;
		}
		return 1 === WPGK_Logger::sayac_arttir( 'pow_' . md5( $soru ), self::POW_OMUR_SN );
	}

	/* ===================== KAYIT, SIFIRLAMA, YORUM ===================== */

	/**
	 * Kayıt: blok başına saatte 5; kuşatma modunda hesaplama doğrulaması.
	 */
	public function kayit_denetle( $hatalar ) {
		if ( ! is_wp_error( $hatalar ) || WPGK_Login_Security::beyaz_listede_mi() ) {
			return $hatalar;
		}
		$ip = WPGK_Logger::ip_al();
		if ( self::ip_sayilabilir_mi( $ip ) && ! self::ortak_adres_mi( $ip )
			&& WPGK_Logger::sayac_arttir( 'kayit_' . md5( WPGK_Util::ip_blogu( $ip ) ), HOUR_IN_SECONDS ) > 5 ) {
			$hatalar->add( 'wpgk_kayit_limit', esc_html__( 'Ağınızdan çok fazla kayıt denemesi yapıldı. Lütfen daha sonra tekrar deneyin.', 'ck-radar-security' ) );
		} elseif ( self::pow_gerekli_mi() && ! self::pow_dogrula() ) {
			$hatalar->add( 'wpgk_pow', esc_html( self::pow_mesaji() ) );
		}
		return $hatalar;
	}

	/**
	 * Şifre sıfırlama: kuşatma modunda hesaplama doğrulaması.
	 */
	public function sifirlama_denetle( $hatalar = null ) {
		if ( ! self::pow_gerekli_mi() || self::pow_dogrula() ) {
			return;
		}
		if ( is_wp_error( $hatalar ) ) {
			$hatalar->add( 'wpgk_pow', esc_html( self::pow_mesaji() ) );
			return;
		}
		WPGK_Util::engel_yaniti( 429, self::pow_mesaji() );
	}

	/**
	 * Ziyaretçi yorumlarında sel: 10 dakikada site eşiği aşılırsa sonraki yorumlar
	 * reddedilmez, onaya düşer.
	 */
	public function yorum_seli( $onay, $yorum ) {
		if ( ! is_numeric( $onay ) || 1 !== (int) $onay || ! empty( $yorum['user_ID'] ) ) {
			return $onay;
		}
		$sayi = WPGK_Logger::sayac_arttir( 'yorum_site', self::PENCERE_SN );
		$esik = self::esik( 'suru_site_esik', 30 );
		if ( $sayi === $esik + 1 ) {
			WPGK_Logger::kaydet( 'suru', 'suru_yorum_seli', sprintf( 'Yorum seli: 10 dakikada %d ziyaretçi yorumu. Yeni yorumlar onaya düşüyor.', $sayi ), 'uyari' );
		}
		return $sayi > $esik ? 0 : $onay;
	}
}
