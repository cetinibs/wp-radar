<?php
/**
 * Sanal yamalar: güncellenmemiş bir sitede, bilinen ve istismar edilen açıkların
 * zafiyetli kod yoluna ulaşmasını engeller.
 *
 * Bu kurallar istek metninde imza aramaz; WordPress'in kendi düzeltmesinin yaptığı
 * işi kancalar üzerinden tekrarlar. Güncellemenin yerine geçmez, güncelleme
 * yapılana kadar geçen süreyi güvenli kılar.
 *
 *  - CVE-2026-63030: REST toplu istek (batch) uç noktasında rota karışıklığı.
 *  - CVE-2026-60137: WP_Query "author__not_in" üzerinden SQL enjeksiyonu.
 *  - CVE-2026-64638: giriş hata mesajında kullanıcı adı üzerinden XSS.
 *  - CVE-2026-6692 / CVE-2026-6261 / CVE-2026-6262: Slider Revolution ve Betheme
 *    dosya yükleme/silme eylemlerinin düşük yetkili kullanıcılara kapatılması.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WPGK_Virtual_Patch {

	public function __construct() {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		if ( empty( $ayarlar['sanal_yama'] ) ) {
			return;
		}

		add_filter( 'rest_pre_dispatch', array( $this, 'toplu_istek_dogrula' ), 1, 3 );
		add_action( 'pre_get_posts', array( $this, 'yazar_haric_tut_temizle' ), PHP_INT_MAX );
		add_filter( 'authenticate', array( $this, 'giris_hatasi_kacir' ), PHP_INT_MAX, 2 );
		add_action( 'init', array( $this, 'eklenti_eylemlerini_sinirla' ), 0 );
	}

	/**
	 * CVE-2026-63030: ayrıştırılamayan bir alt yol, 7.0.1 ve öncesinde rota ile
	 * istek dizilerinin birbirine göre kaymasına yol açar; sonraki alt istek başka
	 * bir rotanın işleyicisiyle (ve onun yetki denetimiyle) çalışır. Böyle bir yol
	 * içeren toplu istek hiç işlenmeden reddedilir.
	 *
	 * Rota adına değil "requests" parametresine bakılır: aynı çekirdek yöntemi
	 * /batch/v1 dışında WooCommerce Store API gibi eklentilerce de kullanılır.
	 */
	public function toplu_istek_dogrula( $sonuc, $sunucu, $istek ) {
		if ( ! empty( $sonuc ) || ! ( $istek instanceof WP_REST_Request ) ) {
			return $sonuc;
		}
		$altlar = $istek->get_param( 'requests' );
		if ( ! is_array( $altlar ) ) {
			return $sonuc;
		}
		foreach ( $altlar as $alt ) {
			if ( ! is_array( $alt ) || ! isset( $alt['path'] ) ) {
				continue; // Şema denetimi eksik alanı zaten reddeder.
			}
			$cozulen = is_string( $alt['path'] ) ? wp_parse_url( $alt['path'] ) : false;
			if ( false === $cozulen || empty( $cozulen['path'] ) ) {
				WPGK_Logger::kaydet( 'exploit', 'sanal_yama_rest_batch', 'REST toplu isteğinde ayrıştırılamayan alt yol engellendi (CVE-2026-63030).', 'kritik' );
				return WPGK_Util::rest_hata( 'wpgk_batch_yol', 'Toplu istekte geçersiz yol.', 400 );
			}
		}
		return $sonuc;
	}

	/**
	 * CVE-2026-60137: dizi olmayan "author__not_in" değeri sorguya ham eklenir.
	 * Değer, çekirdeğin düzeltmesinde olduğu gibi tam sayı listesine indirgenir.
	 * REST dışındaki çağıranlar (tema, eklenti) da kapsanır.
	 */
	public function yazar_haric_tut_temizle( $sorgu ) {
		$deger = $sorgu->get( 'author__not_in' );
		if ( empty( $deger ) || is_array( $deger ) ) {
			return; // Dizi değerler tüm sürümlerde absint() ile temizlenir.
		}
		$temiz = wp_parse_id_list( $deger );
		if ( ! preg_match( '/^[\s\d,]*$/', (string) $deger ) ) {
			WPGK_Logger::kaydet( 'exploit', 'sanal_yama_author_not_in', 'author__not_in üzerinden SQL enjeksiyonu engellendi (CVE-2026-60137).', 'kritik' );
		}
		$sorgu->set( 'author__not_in', $temiz );
	}

	/**
	 * CVE-2026-64638: kullanıcı adı hata mesajına kaçırılmadan yazılır. Kullanıcı
	 * adında HTML açısından özel bir karakter varsa çekirdeğin ürettiği mesaj
	 * atılır ve sabit bir mesajla değiştirilir. "Jenerik giriş hatası" ayarından
	 * bağımsızdır; WooCommerce gibi login_errors kullanmayan formları da kapsar.
	 */
	public function giris_hatasi_kacir( $kullanici, $kullanici_adi = '' ) {
		if ( ! is_wp_error( $kullanici ) ) {
			return $kullanici;
		}
		$ham = (string) $kullanici_adi;
		if ( isset( $_POST['log'] ) && is_string( $_POST['log'] ) ) {
			$ham .= wp_unslash( $_POST['log'] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Yalnızca özel karakter varlığı denetlenir; değer hiçbir yere yazılmaz.
		}
		if ( ! preg_match( '/[<>"\'&]/', $ham ) ) {
			return $kullanici;
		}

		$temiz = new WP_Error();
		foreach ( $kullanici->get_error_codes() as $kod ) {
			$cekirdek = in_array( $kod, array( 'invalid_username', 'invalid_email', 'incorrect_password' ), true );
			foreach ( $kullanici->get_error_messages( $kod ) as $mesaj ) {
				$temiz->add( $kod, $cekirdek ? esc_html__( 'Giriş bilgileri hatalı.', 'ck-radar-security' ) : $mesaj );
			}
		}
		if ( preg_match( '/<[a-z!\/]/i', $ham ) ) {
			WPGK_Logger::kaydet( 'exploit', 'sanal_yama_giris_xss', 'Giriş formunda kullanıcı adı üzerinden HTML enjeksiyonu engellendi (CVE-2026-64638).', 'kritik' );
		}
		return $temiz;
	}

	/**
	 * Slider Revolution ve Betheme'nin yönetim amaçlı dosya eylemleri, bu açıklarda
	 * abone/yazar gibi düşük yetkili hesaplara açık kalıyordu. Eylemler yalnızca
	 * yöneticiye bırakılır; eklentinin diğer eylemlerine dokunulmaz. Eylem ve
	 * parametre adları açık kayıtlarından alınmıştır (ticari koda erişim yoktur).
	 */
	public function eklenti_eylemlerini_sinirla() {
		if ( current_user_can( 'manage_options' ) ) {
			return;
		}
		// phpcs:disable WordPress.Security.NonceVerification -- Yalnızca eylem adı okunur ve istek reddedilir; durum değiştirilmez.
		$slider  = isset( $_REQUEST['client_action'] ) && is_string( $_REQUEST['client_action'] )
			&& 'library.load.image' === strtolower( sanitize_text_field( wp_unslash( $_REQUEST['client_action'] ) ) );
		$betheme = isset( $_REQUEST['mfn-icon-upload'] ) || isset( $_FILES['mfn-icon-upload'] );
		// phpcs:enable
		if ( ! $slider && ! $betheme ) {
			return;
		}
		WPGK_Logger::kaydet( 'exploit', 'sanal_yama_yukleme', 'Düşük yetkili kullanıcının tema/slider dosya eylemi engellendi: ' . ( $slider ? 'library.load.image' : 'mfn-icon-upload' ), 'kritik' );
		WPGK_Util::engel_yaniti( 403, __( 'Bu işlem için yönetici yetkisi gerekir.', 'ck-radar-security' ) );
	}
}
