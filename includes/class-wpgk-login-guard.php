<?php
/**
 * Giriş koruması: brute-force / credential-stuffing saldırılarına karşı
 * IP bazlı oran sınırlama, geçici kilitleme ve kullanıcı adı sızdırmayan
 * jenerik hata mesajları.
 *
 * WordPress'e yönelik en yaygın saldırı, wp-login.php / XML-RPC üzerinden
 * otomatik şifre denemeleridir. Bu modül belirli sayıda başarısız denemeden
 * sonra ilgili IP'yi geçici olarak engeller.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WPGK_Login_Guard {

	public function __construct() {
		// Kilitli IP'leri giriş denemesinden önce engelle.
		add_filter( 'authenticate', array( $this, 'kilit_kontrol' ), 50, 2 );

		// Başarısız / başarılı giriş takibi.
		add_action( 'wp_login_failed', array( $this, 'basarisiz_giris' ), 10, 2 );
		add_action( 'wp_login', array( $this, 'basarili_giris' ), 10, 2 );

		// Kullanıcı adı/e-posta sızdırmamak için jenerik hata.
		add_filter( 'login_errors', array( $this, 'jenerik_hata' ) );

		// Şifre sıfırlama (lostpassword) flood koruması: bu akış wp_authenticate()
		// üzerinden geçmediği için brute-force sayacına takılmıyordu; korumasız
		// bırakıldığında sınırsız wp_mail() tetiklenerek hedef posta kutusu
		// bombalanabilir ve DB sorgusu üretilebilir.
		add_action( 'lostpassword_post', array( $this, 'sifirlama_limiti' ), 1 );
	}

	/**
	 * Şifre sıfırlama isteklerini IP başına sınırlar (pencere başına en çok 5).
	 */
	public function sifirlama_limiti( $errors = null ) {
		if ( ! $this->aktif() ) {
			return;
		}
		$ip = WPGK_Logger::ip_al();
		if ( class_exists( 'WPGK_Login_Security' ) && WPGK_Login_Security::beyaz_listede_mi( $ip ) ) {
			return;
		}

		$max     = max( 1, (int) $this->ayar( 'giris_max_deneme', 5 ) );
		$pencere = max( 15, (int) $this->ayar( 'giris_kilit_dk', 15 ) );
		$sayi    = WPGK_Logger::sayac_arttir( 'sifirla_' . $this->kimlik( isset( $_POST['user_login'] ) && is_string( $_POST['user_login'] ) ? sanitize_text_field( wp_unslash( $_POST['user_login'] ) ) : '' ), $pencere * MINUTE_IN_SECONDS ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Yalnızca sayaç anahtarı üretilir.

		if ( $sayi > $max ) {
			WPGK_Logger::kaydet(
				'giris',
				'sifirlama_flood',
				sprintf( 'IP %s, %d dk içinde %d şifre sıfırlama isteği gönderdi; sınırlandırıldı.', $ip, $pencere, $sayi ),
				'uyari'
			);
			if ( is_wp_error( $errors ) ) {
				$errors->add( 'wpgk_sifirlama_limit', esc_html__( 'Çok fazla şifre sıfırlama isteği. Lütfen daha sonra tekrar deneyin.', 'ck-radar-security' ) );
				return;
			}
			wp_die(
				esc_html__( 'Çok fazla şifre sıfırlama isteği. Lütfen daha sonra tekrar deneyin.', 'ck-radar-security' ),
				esc_html__( 'Çok Fazla İstek', 'ck-radar-security' ),
				array( 'response' => 429 )
			);
		}
	}

	protected function ayar( $anahtar, $varsayilan = null ) {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		return isset( $ayarlar[ $anahtar ] ) ? $ayarlar[ $anahtar ] : $varsayilan;
	}

	protected function aktif() {
		return ! empty( $this->ayar( 'giris_korumasi' ) );
	}

	/**
	 * Sayacın ve kilidin kime uygulanacağı.
	 *
	 * Normalde IP. Site bir CDN arkasındaysa ve gerçek ziyaretçi IP'si çözülmüyorsa
	 * adres bütün ziyaretçiler için ortaktır; yalnız IP'ye bakılsaydı beş hatalı deneme
	 * herkesin girişini kapatırdı. Bu durumda kullanıcı adı da anahtara katılır.
	 *
	 * Doğrudan bağlanan bir saldırgan proxy başlığı uydurarak bu duruma geçebilir; o
	 * zaman da her hesap için aynı deneme sınırına ve kuşatma sayımına tabidir.
	 */
	protected function kimlik( $kullanici_adi ) {
		$ip = WPGK_Logger::ip_al();
		return md5( WPGK_Swarm_Guard::ortak_adres_mi( $ip ) ? $ip . '|' . WPGK_Util::kucuk_harf( trim( (string) $kullanici_adi ) ) : $ip );
	}

	protected function kilit_anahtari( $kullanici_adi ) {
		return 'wpgk_kilit_' . $this->kimlik( $kullanici_adi );
	}

	/**
	 * IP kilitliyse her giriş denemesini reddet.
	 */
	public function kilit_kontrol( $user, $kullanici_adi = '' ) {
		if ( ! $this->aktif() ) {
			return $user;
		}
		if ( get_transient( $this->kilit_anahtari( $kullanici_adi ) ) ) {
			$dk = (int) $this->ayar( 'giris_kilit_dk', 15 );
			return new WP_Error(
				'wpgk_giris_kilit',
				sprintf(
					/* translators: %d: dakika */
					esc_html__( 'Çok fazla başarısız giriş denemesi. Lütfen %d dakika sonra tekrar deneyin.', 'ck-radar-security' ),
					$dk
				)
			);
		}
		return $user;
	}

	/**
	 * Başarısız girişte sayacı artır; eşik aşılırsa kilitle.
	 */
	public function basarisiz_giris( $username, $hata = null ) {
		if ( ! $this->aktif() ) {
			return;
		}
		if ( is_wp_error( $hata ) && 'wpgk_pow' === $hata->get_error_code() ) {
			return; // Yalnızca tarayıcı doğrulaması eksik; parola denemesi değil.
		}

		$max   = max( 1, (int) $this->ayar( 'giris_max_deneme', 5 ) );
		$dk    = max( 1, (int) $this->ayar( 'giris_kilit_dk', 15 ) );
		$pencere = max( $dk, 15 );

		// ATOMİK sayaç: get/set transient kalıbı bir yarış koşuluydu; paralel
		// gönderilen N deneme aynı değeri okuyup 1 olarak sayılabiliyor ve kilit
		// atlatılabiliyordu. Artık tek MySQL ifadesiyle atomik artırılıyor.
		$anahtar = 'giris_' . $this->kimlik( $username );
		$sayi    = WPGK_Logger::sayac_arttir( $anahtar, $pencere * MINUTE_IN_SECONDS );

		if ( $sayi >= $max ) {
			set_transient( $this->kilit_anahtari( $username ), 1, $dk * MINUTE_IN_SECONDS );
			WPGK_Logger::sayac_sifirla( $anahtar );
			WPGK_Logger::kaydet(
				'giris',
				'brute_force_kilit',
				sprintf( 'IP %s %d başarısız denemeden sonra %d dakika kilitlendi. Son kullanıcı adı: %s', WPGK_Logger::ip_al(), $sayi, $dk, sanitize_user( (string) $username ) ),
				'kritik'
			);
		} else {
			WPGK_Logger::kaydet( 'giris', 'basarisiz_giris', sprintf( 'Başarısız giriş (%d/%d). Kullanıcı: %s', $sayi, $max, sanitize_user( (string) $username ) ), 'uyari' );
		}
	}

	/**
	 * Başarılı girişte sayaçları temizle.
	 */
	public function basarili_giris( $user_login, $user = null ) {
		WPGK_Logger::sayac_sifirla( 'giris_' . $this->kimlik( $user_login ) );
		delete_transient( $this->kilit_anahtari( $user_login ) );
	}

	/**
	 * Giriş hatalarını jenerik hale getir (kullanıcı enumerasyonunu önler).
	 */
	public function jenerik_hata( $hata ) {
		if ( ! $this->aktif() || empty( $this->ayar( 'giris_jenerik_hata' ) ) ) {
			return $hata;
		}
		// Eklentinin kendi mesajları (kilit, 2FA kodu, CAPTCHA, doğrulama) gösterilir:
		// gizlenirlerse kullanıcı ne yapması gerektiğini anlayamaz.
		if ( isset( $GLOBALS['errors'] ) && is_wp_error( $GLOBALS['errors'] ) && 0 === strpos( (string) $GLOBALS['errors']->get_error_code(), 'wpgk_' ) ) {
			return $hata;
		}
		return esc_html__( 'Giriş bilgileri hatalı.', 'ck-radar-security' );
	}
}
