<?php
/**
 * AI ajan güvenlik duvarı: siteye BAĞLANAN ajanların ne yapabileceğini ve sitenin
 * AI modellerine ne gönderebileceğini denetler.
 *
 * WPGK_AI_Guard kimliksiz botlarla ilgilenir; bu modül ise kimliği doğrulanmış
 * ajanlarla. Uygulama parolası verilen bir ajan, o kullanıcının BÜTÜN yetkisini alır.
 * Okuduğu bir yorum ya da sayfadaki gizli komutla kandırılan (prompt injection) veya
 * parolası çalınan ajan, yönetici hesabı açabilir ya da eklenti kurabilir.
 *
 *  1) En az yetki : ajan isteğinde yönetim yetkileri map_meta_cap ile kaldırılır.
 *                   REST, toplu istek, XML-RPC, Abilities ve MCP aynı denetimden geçer.
 *  2) Araç denetimi: Abilities API araçlarının izin denetimi sarmalanır.
 *  3) Frenler      : ajan başına yazma ve silme sınırı.
 *  4) İstem duvarı : WordPress AI istemcisinden çıkan istemde gizli anahtar varsa istem
 *                   gönderilmez; ziyaretçi kaynaklı istem sayısı sınırlanır.
 *  5) Denetim izi  : ajanların yazma işlemleri olay günlüğüne düşer.
 *
 * SINIR: Tarayıcıda yöneticinin kendi oturumuyla çalışan bir ajan, yöneticiden ayırt
 * edilemez. JWT/OAuth eklentileriyle bağlanan istemciler de yalnızca MCP uçlarını
 * kullandıklarında ya da kendilerini AI istemcisi olarak tanıttıklarında ajan sayılır.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WPGK_Agent_Firewall {

	const PENCERE_SN  = 600; // Frenlerin sayım penceresi: 10 dakika.
	const SILME_LIMIT = 20;  // Ajan başına pencere içindeki silme sınırı.

	/** Etkin ajan: array( 'kullanici' => int, 'kimlik' => string, 'ad' => string ) ya da null. */
	protected static $ajan = null;

	/** Bu istekte yazma niteliğinde bir çağrı işlendi mi? Bir kez true olunca geri dönmez. */
	protected static $yazma = false;

	/** Salt okunur olarak beyan edilmiş bir yetenek mi çalışıyor? */
	protected static $okuma_araci = false;

	/** @var string izle | korumali | salt_okunur */
	protected $politika = 'korumali';

	public function __construct() {
		$ayarlar = get_option( 'wpgk_ayarlar', array() );

		if ( ! empty( $ayarlar['ajan_duvari'] ) ) {
			if ( isset( $ayarlar['ajan_politika'] ) && in_array( $ayarlar['ajan_politika'], self::politikalar(), true ) ) {
				$this->politika = $ayarlar['ajan_politika'];
			}
			add_action( 'application_password_did_authenticate', array( $this, 'uygulama_parolasi' ), 10, 2 );
			add_filter( 'rest_pre_dispatch', array( $this, 'istek_denetle' ), 4, 3 );
			add_action( 'xmlrpc_call', array( $this, 'xmlrpc_denetle' ) );
			add_filter( 'map_meta_cap', array( $this, 'yetki_kis' ), PHP_INT_MAX, 3 );
			add_filter( 'wp_register_ability_args', array( $this, 'yetenek_sarmala' ), PHP_INT_MAX, 2 );
			add_filter( 'rest_request_after_callbacks', array( $this, 'denetim_izi' ), 99, 3 );
			add_action( 'wp_create_application_password', array( $this, 'yeni_parola_bildir' ), 10, 2 );
			add_action( 'application_password_failed_authentication', array( $this, 'parola_hatasi' ) );
		}
		if ( ! empty( $ayarlar['ai_istem_koru'] ) ) {
			add_filter( 'wp_ai_client_prevent_prompt', array( $this, 'istem_siniri' ), 20 );
			add_action( 'wp_ai_client_before_generate_result', array( $this, 'istem_denetle' ) );
		}
	}

	public static function politikalar() {
		return array( 'izle', 'korumali', 'salt_okunur' );
	}

	/* ===================== AJAN KİMLİĞİ ===================== */

	/**
	 * Uygulama parolasıyla doğrulanan her istemci bir ajandır.
	 */
	public function uygulama_parolasi( $kullanici, $parola ) {
		self::$ajan = array(
			'kullanici' => (int) $kullanici->ID,
			'kimlik'    => isset( $parola['uuid'] ) ? (string) $parola['uuid'] : 'u' . $kullanici->ID,
			'ad'        => isset( $parola['name'] ) ? WPGK_Util::kes( sanitize_text_field( $parola['name'] ), 0, 60 ) : '',
		);
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			self::$yazma = true; // Yetki denetimi, hangi metodun çağrıldığı bilinmeden başlar.
		}
	}

	/**
	 * Hatalı uygulama parolası. WordPress bu yolda wp_login_failed tetiklemez, yani
	 * giriş kilidi denemeleri görmez; olay sürü korumasınca sayılır ve 10 dakikada
	 * 10 denemede IP engellenir.
	 *
	 * Yalnızca var olan kullanıcı adları sayılır: site sunucu parolasıyla (htpasswd)
	 * korunuyorsa tarayıcı ilgisiz bir Basic başlığını her istekte gönderir.
	 */
	public function parola_hatasi( $hata ) {
		static $kaydediliyor = false;
		if ( $kaydediliyor || ! is_wp_error( $hata ) || 'incorrect_password' !== $hata->get_error_code() ) {
			return;
		}
		// Günlük, etkin kullanıcıyı sorar; kullanıcı henüz belirlenmediği için WordPress
		// parolayı yeniden doğrular ve buraya döner. Bayrak bu sonsuz döngüyü keser.
		$kaydediliyor = true;
		WPGK_Logger::kaydet( 'exploit', 'ajan_parola_hatasi', 'Hatalı uygulama parolasıyla API erişimi denendi.', 'uyari' );
		$kaydediliyor = false;
	}

	/**
	 * Uygulama parolası dışındaki yollarla oturum açmış ajanları tanır.
	 */
	protected function ajani_belirle( $rota ) {
		if ( null !== self::$ajan || ! is_user_logged_in() ) {
			return;
		}
		list( , $ad ) = WPGK_AI_Guard::istemci();
		if ( '' === $ad && preg_match( '#^/mcp(/|$)#i', $rota ) ) {
			$ad = 'MCP';
		}
		if ( '' !== $ad ) {
			$id         = get_current_user_id();
			self::$ajan = array( 'kullanici' => $id, 'kimlik' => 'u' . $id . $ad, 'ad' => $ad );
			// WordPress içerik süzgecini ajan tanınmadan önce kurdu; ajan yetkisiyle yeniden kur.
			kses_init();
		}
	}

	/* ===================== REST İSTEĞİ ===================== */

	/**
	 * Ajanın REST isteğini işlenmeden önce sınıflandırır, frenleri uygular.
	 * Toplu isteğin her alt isteği de bu kancadan geçer.
	 */
	public function istek_denetle( $sonuc, $sunucu, $istek ) {
		if ( ! empty( $sonuc ) || ! ( $istek instanceof WP_REST_Request ) ) {
			return $sonuc;
		}
		$rota = (string) $istek->get_route();
		$this->ajani_belirle( $rota );
		if ( null === self::$ajan ) {
			return $sonuc;
		}
		// Yöntem istek nesnesinden okunur: WordPress, ?_method=DELETE taşıyan bir GET
		// isteğini DELETE olarak işler.
		$yontem = strtoupper( (string) $istek->get_method() );
		if ( in_array( $yontem, array( 'GET', 'HEAD', 'OPTIONS' ), true ) ) {
			return $sonuc;
		}
		self::$yazma = true;

		// Araç çağrıları okuma için de POST kullanır; onları yetenek sarmalayıcısı ayırır.
		$arac = (bool) preg_match( WPGK_AI_Guard::AI_ROTA, $rota );
		$ret  = $this->yazma_reddi( $yontem . ' ' . $rota, 'DELETE' === $yontem, $arac );
		return $ret ? WPGK_Util::rest_hata( $ret[0], $ret[1], $ret[2] ) : $sonuc;
	}

	/**
	 * Ajanın XML-RPC yazma çağrısına aynı politikayı ve frenleri uygular. WordPress bu
	 * kancayı oturum açıldıktan sonra, değişiklikten önce çalıştırır.
	 */
	public function xmlrpc_denetle( $metot ) {
		// wp.newPage ve wp.editPage işi metaWeblog metotlarına devreder; orada sayılırlar.
		if ( null === self::$ajan || in_array( $metot, array( 'wp.newPage', 'wp.editPage' ), true ) || preg_match( '/\.(get|suggest|supported)/', $metot ) ) {
			return;
		}
		$ret = $this->yazma_reddi( 'XML-RPC ' . $metot, false !== strpos( $metot, '.delete' ), false );
		if ( $ret ) {
			$GLOBALS['wp_xmlrpc_server']->error( $ret[2], $ret[1] ); // Yanıtı yazar ve isteği bitirir.
		}
	}

	/**
	 * Bir yazma işlemini sayar ve reddedilip reddedilmeyeceğine karar verir.
	 *
	 * @return array|null Ret varsa array( kod, mesaj, HTTP durumu ).
	 */
	protected function yazma_reddi( $islem, $silme, $arac ) {
		if ( 'salt_okunur' === $this->politika && ! $arac ) {
			$this->olay( 'ajan_yazma_engel', sprintf( 'Salt okunur politika: %s engellendi.', $islem ), $islem );
			return array( 'wpgk_ajan_salt_okunur', 'Bu site ajanlara yalnızca okuma izni veriyor.', 403 );
		}

		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		$sinir   = max( 10, (int) ( isset( $ayarlar['ajan_yazma_limit'] ) ? $ayarlar['ajan_yazma_limit'] : 120 ) );
		$kimlik  = md5( self::$ajan['kimlik'] );
		$asildi  = WPGK_Logger::sayac_arttir( 'ajan_y_' . $kimlik, self::PENCERE_SN ) > $sinir;
		if ( $silme ) {
			$asildi = WPGK_Logger::sayac_arttir( 'ajan_s_' . $kimlik, self::PENCERE_SN ) > (int) apply_filters( 'wpgk_ajan_silme_limiti', self::SILME_LIMIT ) || $asildi;
		}
		if ( $asildi ) {
			$this->olay( 'ajan_fren', sprintf( 'Ajan 10 dakikalık %s sınırını aştı.', $silme ? 'silme/yazma' : 'yazma' ), 'fren', 'kritik' );
			if ( 'izle' !== $this->politika ) {
				return array( 'wpgk_ajan_fren', 'Ajan işlem sınırı aşıldı; daha sonra yeniden deneyin.', 429 );
			}
		}
		return null;
	}

	/* ===================== EN AZ YETKİ ===================== */

	/**
	 * Ajanlara verilmeyen yetkiler: hesap, kod, ayar ve veri aktarımı yönetimi.
	 */
	public static function yasak_yetkiler() {
		$liste = array(
			'manage_options', 'manage_network', 'manage_network_options', 'manage_network_users', 'manage_network_plugins', 'manage_network_themes', 'manage_sites',
			'create_users', 'edit_users', 'edit_user', 'promote_users', 'promote_user', 'delete_users', 'delete_user', 'remove_users', 'remove_user', 'add_users',
			'create_app_password', 'edit_app_password', 'delete_app_password', 'delete_app_passwords',
			'install_plugins', 'upload_plugins', 'activate_plugins', 'activate_plugin', 'deactivate_plugin', 'deactivate_plugins', 'update_plugins', 'delete_plugins', 'edit_plugins',
			'install_themes', 'upload_themes', 'switch_themes', 'update_themes', 'delete_themes', 'edit_themes', 'edit_files', 'edit_theme_options', 'edit_css', 'customize',
			'update_core', 'update_php', 'install_languages', 'update_languages', 'export', 'import', 'unfiltered_upload',
		);
		/**
		 * Ajanlara kapalı yetkileri değiştirmeye izin ver.
		 */
		return (array) apply_filters( 'wpgk_ajan_yasak_yetkiler', $liste );
	}

	/**
	 * Ajan isteğinde yasak yetkiyi "do_not_allow" yapar. user_has_cap yerine bu kanca
	 * kullanılır: çoklu sitede süper yöneticiyi de yalnızca do_not_allow durdurur.
	 */
	public function yetki_kis( $yetkiler, $yetki, $kullanici_id ) {
		if ( null === self::$ajan || (int) $kullanici_id !== self::$ajan['kullanici'] ) {
			return $yetkiler;
		}
		// Yazıya betik yerleştirme yolu her zaman kapalıdır: WordPress bu yetkiyi
		// istek işlenmeden önce okuyup içerik süzgecini ona göre kurar.
		if ( 'unfiltered_html' === $yetki ) {
			return 'izle' === $this->politika ? $yetkiler : array( 'do_not_allow' );
		}
		if ( ! self::$yazma || self::$okuma_araci ) {
			return $yetkiler;
		}
		// İstenen yetkinin çözüldüğü yetkilere de bakılır: şablon düzenleme "edit_post"
		// olarak sorulur ama "edit_theme_options" yetkisine çözülür.
		$yasak = array_intersect( array_merge( array( $yetki ), (array) $yetkiler ), self::yasak_yetkiler() )
			|| ( 'salt_okunur' === $this->politika && 'exist' !== $yetki && 0 !== strpos( $yetki, 'read' ) );
		if ( ! $yasak ) {
			return $yetkiler;
		}
		$this->olay( 'ajan_yetki_engel', sprintf( 'Ajan "%s" yetkisini kullanmak istedi.', $yetki ), $yetki );
		return 'izle' === $this->politika ? $yetkiler : array( 'do_not_allow' );
	}

	/* ===================== ARAÇ (ABILITY) DENETİMİ ===================== */

	/**
	 * Yeteneğin izin ve çalıştırma geri çağrılarını sarmalar. "Salt okunur" bilgisi
	 * yeteneği kaydeden eklentinin beyanıdır; ajan bunu değiştiremez.
	 */
	public function yetenek_sarmala( $args, $ad ) {
		if ( ! is_array( $args ) || empty( $args['permission_callback'] ) || ! is_callable( $args['permission_callback'] ) ) {
			return $args;
		}
		$okuma = ! empty( $args['meta']['annotations']['readonly'] );
		$izin  = $args['permission_callback'];

		$args['permission_callback'] = function () use ( $izin, $okuma, $ad ) {
			if ( null !== self::$ajan && ! $okuma && 'salt_okunur' === $this->politika ) {
				$this->olay( 'ajan_arac_engel', 'Salt okunur politika: araç engellendi: ' . $ad, $ad );
				return false;
			}
			return self::arac_calistir( $izin, func_get_args(), $okuma );
		};

		if ( ! empty( $args['execute_callback'] ) && is_callable( $args['execute_callback'] ) ) {
			$islem                    = $args['execute_callback'];
			$args['execute_callback'] = function () use ( $islem, $okuma, $ad ) {
				if ( null !== self::$ajan && ! $okuma ) {
					$this->iz( 'Araç çalıştırıldı: ' . $ad );
				}
				return self::arac_calistir( $islem, func_get_args(), $okuma );
			};
		}
		return $args;
	}

	/**
	 * Geri çağrıyı, yeteneğin okuma/yazma niteliği işaretliyken çalıştırır.
	 */
	protected static function arac_calistir( $islem, $girdi, $okuma ) {
		$onceki            = self::$okuma_araci;
		self::$okuma_araci = $okuma;
		try {
			return call_user_func_array( $islem, $girdi );
		} finally {
			self::$okuma_araci = $onceki;
		}
	}

	/* ===================== DENETİM İZİ ===================== */

	/**
	 * Ajanın sonuçlanan REST yazma isteklerini günlüğe yazar.
	 */
	public function denetim_izi( $yanit, $isleyici, $istek ) {
		if ( null === self::$ajan || ! ( $istek instanceof WP_REST_Request ) ) {
			return $yanit;
		}
		$yontem = strtoupper( (string) $istek->get_method() );
		$rota   = (string) $istek->get_route();
		if ( in_array( $yontem, array( 'GET', 'HEAD', 'OPTIONS' ), true ) || preg_match( WPGK_AI_Guard::AI_ROTA, $rota ) ) {
			return $yanit;
		}
		$this->iz( sprintf( '%s %s → %s', $yontem, $rota, is_wp_error( $yanit ) ? $yanit->get_error_code() : 'tamam' ) );
		return $yanit;
	}

	/**
	 * Denetim kaydı yazar. Ajan başına saatte 200 kayıtla sınırlıdır; aksi halde bir
	 * ajan günlüğü doldurup önceki kayıtların budanmasına yol açabilirdi.
	 */
	protected function iz( $mesaj ) {
		if ( WPGK_Logger::sayac_arttir( 'ajan_iz_' . md5( self::$ajan['kimlik'] ), HOUR_IN_SECONDS ) <= 200 ) {
			WPGK_Logger::kaydet( 'ajan', 'ajan_islem', $this->imza() . $mesaj, 'bilgi' );
		}
	}

	/**
	 * Engel olayını yazar; aynı ajanın aynı girişimi için saatte tek kayıt düşer.
	 */
	protected function olay( $kod, $mesaj, $konu, $seviye = 'uyari' ) {
		$anahtar = 'ajan_o_' . md5( self::$ajan['kimlik'] . '|' . $kod . '|' . $konu );
		if ( 1 !== WPGK_Logger::sayac_arttir( $anahtar, HOUR_IN_SECONDS ) ) {
			return;
		}
		$ek = 'izle' === $this->politika ? ' (yalnızca izleniyor, engellenmedi)' : '';
		WPGK_Logger::kaydet( 'ajan', $kod, $this->imza() . $mesaj . $ek, $seviye );
	}

	protected function imza() {
		return sprintf( '[%s, kullanıcı %d] ', '' !== self::$ajan['ad'] ? self::$ajan['ad'] : 'ajan', self::$ajan['kullanici'] );
	}

	/**
	 * Yeni uygulama parolası kalıcı bir erişim anahtarıdır; yöneticiye bildirilir.
	 */
	public function yeni_parola_bildir( $kullanici_id, $parola ) {
		$hedef = get_userdata( $kullanici_id );
		WPGK_Logger::kaydet(
			'ajan',
			'yeni_uygulama_parolasi',
			sprintf( 'Yeni uygulama parolası oluşturuldu: "%s" (hesap: %s). Siz oluşturmadıysanız hemen iptal edin.', isset( $parola['name'] ) ? WPGK_Util::kes( sanitize_text_field( $parola['name'] ), 0, 60 ) : '', $hedef ? $hedef->user_login : $kullanici_id ),
			user_can( $kullanici_id, 'edit_others_posts' ) ? 'kritik' : 'uyari'
		);
	}

	/* ===================== İSTEM (PROMPT) DUVARI ===================== */

	/**
	 * Oturumsuz ziyaretçilerin tetiklediği istemleri sınırlar: herkese açık bir AI
	 * özelliği, sitenin API faturasını şişirmek için kullanılabilir.
	 *
	 * Bu kanca "destekleniyor mu" sorgularında da çalışır; sayım yalnızca gerçek
	 * üretimde (istem_denetle) yapılır, burada sadece sınır okunur.
	 */
	public function istem_siniri( $engelle ) {
		if ( $engelle || is_user_logged_in() || wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return $engelle;
		}
		$ip_sinir   = (int) apply_filters( 'wpgk_ai_ziyaretci_ip_limiti', 30 );
		$site_sinir = (int) apply_filters( 'wpgk_ai_ziyaretci_site_limiti', 300 );
		if ( WPGK_Logger::sayac_oku( 'istem_ip_' . md5( WPGK_Logger::ip_al() ) ) < $ip_sinir && WPGK_Logger::sayac_oku( 'istem_site' ) < $site_sinir ) {
			return $engelle;
		}
		if ( 1 === WPGK_Logger::sayac_arttir( 'istem_uyari', HOUR_IN_SECONDS ) ) {
			WPGK_Logger::kaydet( 'ai', 'ai_istem_siniri', 'Ziyaretçi kaynaklı AI istem sınırı aşıldı; yeni istemler durduruldu.', 'uyari' );
		}
		return true;
	}

	/**
	 * İstemi modele gönderilmeden önce denetler. Atılan istisnayı WordPress AI
	 * istemcisi WP_Error'a çevirir; istem hiçbir sağlayıcıya ulaşmaz.
	 */
	public function istem_denetle( $olay ) {
		if ( ! is_object( $olay ) || ! method_exists( $olay, 'getMessages' ) ) {
			return;
		}
		if ( ! is_user_logged_in() && ! wp_doing_cron() && ! ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			WPGK_Logger::sayac_arttir( 'istem_ip_' . md5( WPGK_Logger::ip_al() ), HOUR_IN_SECONDS );
			WPGK_Logger::sayac_arttir( 'istem_site', HOUR_IN_SECONDS );
		}

		$metin = '';
		foreach ( $olay->getMessages() as $mesaj ) {
			foreach ( $mesaj->getParts() as $parca ) {
				$metin .= "\n" . $parca->getText();
				$yanit  = $parca->getFunctionResponse();
				if ( $yanit ) {
					$metin .= "\n" . wp_json_encode( $yanit->getResponse(), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
				}
			}
		}

		$gizli = self::gizli_veri_bul( $metin );
		if ( '' !== $gizli ) {
			WPGK_Logger::kaydet( 'ai', 'ai_gizli_veri', 'AI istemi durduruldu, içinde gizli veri var: ' . $gizli, 'kritik' );
			throw new RuntimeException( 'CK Radar Security: istem gizli veri içerdiği için gönderilmedi.' );
		}
		if ( WPGK_AI_Guard::komut_enjeksiyonu_mu( $metin ) && 1 === WPGK_Logger::sayac_arttir( 'istem_enj_' . md5( $metin ), HOUR_IN_SECONDS ) ) {
			// Engellenmez: konu hakkında yazan meşru bir metin de bu kalıbı taşıyabilir.
			WPGK_Logger::kaydet( 'ai', 'ai_istem_enjeksiyon', 'AI istemindeki metin, modele komut vermeye çalışan bir ifade içeriyor.', 'uyari' );
		}
	}

	/**
	 * Metinde sitenin kendi sırları ya da bilinen biçimde bir anahtar var mı?
	 *
	 * @return string Bulunan verinin türü (değerin kendisi asla döndürülmez) ya da ''.
	 */
	public static function gizli_veri_bul( $metin ) {
		$metin = (string) $metin;
		foreach ( array( 'DB_PASSWORD', 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT' ) as $sabit ) {
			$deger = defined( $sabit ) ? (string) constant( $sabit ) : '';
			if ( strlen( $deger ) >= 8 && 'put your unique phrase here' !== $deger && false !== strpos( $metin, $deger ) ) {
				return 'wp-config ' . $sabit;
			}
		}
		$ayarlar = get_option( 'wpgk_ayarlar', array() );
		foreach ( array( 'vt_api_key', 'wpscan_token' ) as $anahtar ) {
			if ( ! empty( $ayarlar[ $anahtar ] ) && strlen( $ayarlar[ $anahtar ] ) >= 16 && false !== strpos( $metin, $ayarlar[ $anahtar ] ) ) {
				return $anahtar;
			}
		}
		$kaliplar = array(
			'özel anahtar (PEM)'      => '/-----BEGIN [A-Z ]*PRIVATE KEY-----/',
			'AWS erişim anahtarı'     => '/\bAKIA[0-9A-Z]{16}\b/',
			'AI sağlayıcı anahtarı'   => '/\bsk-(ant|proj|svcacct)-[A-Za-z0-9_-]{20,}/',
			'GitHub anahtarı'         => '/\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})/',
			'WordPress parola özeti'  => '#\$(P\$[./0-9A-Za-z]{31}|wp\$2y\$\d\d\$[./0-9A-Za-z]{53})#',
		);
		foreach ( $kaliplar as $tur => $kalip ) {
			if ( preg_match( $kalip, $metin ) ) {
				return $tur;
			}
		}
		return '';
	}
}
