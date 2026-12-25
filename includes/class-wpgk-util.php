<?php
/**
 * Yardımcı fonksiyonlar.
 *
 * mbstring eklentisi her sunucuda bulunmayabilir; bu sınıf varsa mb_*
 * fonksiyonlarını, yoksa ASCII karşılıklarını kullanarak her PHP
 * sürümünde/ortamında çalışacak güvenli sarmalayıcılar sağlar.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WPGK_Util {

	/** mbstring kullanılabilir mi? (bir kez hesaplanır) */
	protected static $mb = null;

	/** Bu istek engel_yaniti() ile mi sonlandırıldı? */
	protected static $engellendi = false;

	protected static function mb_var() {
		if ( null === self::$mb ) {
			self::$mb = function_exists( 'mb_strtolower' )
				&& function_exists( 'mb_strpos' )
				&& function_exists( 'mb_substr' );
		}
		return self::$mb;
	}

	/**
	 * Güvenli küçük harfe çevirme.
	 */
	public static function kucuk_harf( $metin ) {
		$metin = (string) $metin;
		if ( self::mb_var() ) {
			return mb_strtolower( $metin, 'UTF-8' );
		}
		return strtolower( $metin );
	}

	/**
	 * $samanlik içinde $igne geçiyor mu? (büyük/küçük harf duyarsız değil;
	 * çağıran taraf gerekiyorsa kucuk_harf ile normalize eder)
	 */
	public static function icerir( $samanlik, $igne ) {
		$samanlik = (string) $samanlik;
		$igne     = (string) $igne;
		if ( '' === $igne ) {
			return false;
		}
		if ( self::mb_var() ) {
			return false !== mb_strpos( $samanlik, $igne );
		}
		return false !== strpos( $samanlik, $igne );
	}

	/**
	 * Güvenli alt dize.
	 */
	public static function kes( $metin, $baslangic, $uzunluk = null ) {
		$metin = (string) $metin;
		if ( self::mb_var() ) {
			return mb_substr( $metin, $baslangic, $uzunluk, 'UTF-8' );
		}
		return null === $uzunluk ? substr( $metin, $baslangic ) : substr( $metin, $baslangic, $uzunluk );
	}

	/**
	 * Bir isteği engelleme sayfasıyla sonlandırır.
	 *
	 * Engel yanıtı ASLA önbelleğe girmemelidir: tam sayfa önbelleği (LiteSpeed Cache
	 * vb.) tek bir saldırgana verilen 403/429 sayfasını saklarsa aynı adresi açan
	 * gerçek ziyaretçilere de onu sunar.
	 *
	 * @param int    $kod        HTTP durum kodu.
	 * @param string $mesaj      Gösterilecek mesaj (burada kaçırılır).
	 * @param int    $bekle_sn   Retry-After değeri; 0 ise başlık gönderilmez.
	 */
	public static function engel_yaniti( $kod, $mesaj, $bekle_sn = 0 ) {
		self::$engellendi = true;
		foreach ( array( 'DONOTCACHEPAGE', 'DONOTCACHEOBJECT', 'DONOTCACHEDB' ) as $sabit ) {
			if ( ! defined( $sabit ) ) {
				define( $sabit, true );
			}
		}
		do_action( 'litespeed_control_set_nocache', 'ck-radar-security' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- LiteSpeed Cache'in kendi kancası.
		if ( ! headers_sent() ) {
			status_header( $kod );
			nocache_headers();
			header( 'X-LiteSpeed-Cache-Control: no-cache' );
			if ( $bekle_sn > 0 ) {
				header( 'Retry-After: ' . (int) $bekle_sn );
			}
		}
		wp_die(
			esc_html( $mesaj ),
			esc_html__( 'Erişim Engellendi', 'ck-radar-security' ),
			array( 'response' => (int) $kod )
		);
	}

	public static function engellendi_mi() {
		return self::$engellendi;
	}

	/**
	 * İstek, ziyaretçinin kendi seçimi olmadan bir sayfa tarafından mı yaptırıldı?
	 *
	 * Yabancı bir sayfa <img src="https://site/?a=../../etc/passwd"> ile her
	 * ziyaretçisinin tarayıcısından "saldırı" gönderip onu engelletebilir. Tarayıcılar
	 * böyle istekleri Sec-Fetch başlıklarıyla işaretler. Saldırgan başlığı kendisi de
	 * ekleyebilir; bu yüzden yalnızca IP engeli SAYIMINDA kullanılır, isteği reddetmekten
	 * asla vazgeçirmez.
	 */
	public static function tarayici_alt_istegi_mi() {
		$kaynak = isset( $_SERVER['HTTP_SEC_FETCH_SITE'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['HTTP_SEC_FETCH_SITE'] ) ) ) : '';
		$hedef  = isset( $_SERVER['HTTP_SEC_FETCH_DEST'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['HTTP_SEC_FETCH_DEST'] ) ) ) : '';
		return in_array( $kaynak, array( 'cross-site', 'same-site' ), true ) || ! in_array( $hedef, array( '', 'document', 'empty' ), true );
	}

	/**
	 * rest_pre_dispatch kancasından dönülecek hata yanıtını üretir.
	 *
	 * WP_Error yerine yanıt nesnesi döndürülür: WordPress 7.0.1 ve öncesi, toplu
	 * istekteki bir alt istek için WP_Error dönülürse onu yanıt sanıp ölümcül hata verir.
	 */
	public static function rest_hata( $kod, $mesaj, $durum ) {
		return new WP_REST_Response(
			array(
				'code'    => $kod,
				'message' => $mesaj,
				'data'    => array( 'status' => (int) $durum ),
			),
			(int) $durum
		);
	}

	/**
	 * IP'nin verilen IP/CIDR kuralına uyup uymadığını söyler (IPv4 ve IPv6).
	 */
	public static function ip_agda_mi( $ip, $kural ) {
		$parcalar = explode( '/', trim( (string) $kural ), 2 );
		$ip_ikili = self::ip_ikili( $ip );
		$ag_ikili = self::ip_ikili( $parcalar[0] );
		if ( false === $ip_ikili || false === $ag_ikili || strlen( $ip_ikili ) !== strlen( $ag_ikili ) ) {
			return false;
		}
		$en_cok = strlen( $ip_ikili ) * 8;
		if ( ! isset( $parcalar[1] ) ) {
			return $ip_ikili === $ag_ikili;
		}
		if ( ! ctype_digit( $parcalar[1] ) || (int) $parcalar[1] > $en_cok ) {
			return false;
		}
		$bit = (int) $parcalar[1];
		return self::ip_maskele( $ip_ikili, $bit ) === self::ip_maskele( $ag_ikili, $bit );
	}

	/**
	 * IP'yi ağ bloğuna indirger: IPv4 /24, IPv6 /64. Geçersiz girdi aynen döner.
	 */
	public static function ip_blogu( $ip ) {
		$ikili = self::ip_ikili( $ip );
		if ( false === $ikili ) {
			return (string) $ip;
		}
		$bit = 4 === strlen( $ikili ) ? 24 : 64;
		return inet_ntop( self::ip_maskele( $ikili, $bit ) ) . '/' . $bit;
	}

	/**
	 * IP metnini ikili biçime çevirir; IPv4-eşlemeli IPv6 (::ffff:a.b.c.d) IPv4 sayılır.
	 */
	protected static function ip_ikili( $ip ) {
		if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return false;
		}
		$ikili = inet_pton( $ip );
		if ( false !== $ikili && 16 === strlen( $ikili ) && 0 === strpos( $ikili, str_repeat( "\0", 10 ) . "\xff\xff" ) ) {
			$ikili = substr( $ikili, 12 );
		}
		return $ikili;
	}

	/**
	 * İkili IP'nin ilk $bit bitini korur, kalanını sıfırlar.
	 */
	protected static function ip_maskele( $ikili, $bit ) {
		$cikti = '';
		for ( $i = 0, $n = strlen( $ikili ); $i < $n; $i++ ) {
			$kalan  = max( 0, min( 8, $bit - $i * 8 ) );
			$cikti .= chr( ord( $ikili[ $i ] ) & ( ( 0xFF << ( 8 - $kalan ) ) & 0xFF ) );
		}
		return $cikti;
	}

	/**
	 * Jetpack etkin mi? Jetpack, WordPress.com ile xmlrpc.php üzerinden konuşur;
	 * bu dosya tamamen kapatılırsa bağlantısı kopar. Eklenti sınıfları bu aşamada
	 * henüz yüklenmemiş olabileceğinden etkin eklenti listesine bakılır.
	 */
	public static function jetpack_etkin_mi() {
		$etkin = (array) get_option( 'active_plugins', array() );
		if ( is_multisite() ) {
			$etkin = array_merge( $etkin, array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) );
		}
		foreach ( $etkin as $dosya ) {
			// WooPayments ve WooCommerce Shipping & Tax aynı bağlantıyı Jetpack olmadan da kullanır.
			if ( preg_match( '#^(jetpack|woocommerce-payments/|woocommerce-services/)#', (string) $dosya ) ) {
				return true;
			}
		}
		return false;
	}
}
